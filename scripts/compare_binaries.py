#!/usr/bin/env python3
"""Compare a binary with the model: compare_binaries.py MODEL BINARY [--unit R1]... [--documents N] [--seed N]

Both run the commands of the units of docs/rust-implementation.md on the tracked samples and on generated documents.
Exit 0: both accept the same inputs with equal results. Exit 1: they differ, or nothing ran.
`unfinished` counts the runs that the model does not finish in time, and `known` counts the recorded differences.
"""

import base64
import argparse
import contextlib
import json
import pathlib
import random
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

from binary import ROOT
from damage import damaged_spdx2, damaged_spdx3
from random_spdx2 import random_document
from test_convert_cdx import random_document as random_cyclonedx
from test_loss_list_spec import random_graph

TIMEOUT_SECONDS = 10
DAMAGED = 5
REFUSED = 2
CONTEXT = "spec-sources/spdx-context.jsonld"
SAMPLES = ("tests/**/*.json", "tests/**/*.spdx", "examples/**/*.json", "examples/**/*.spdx")
COMMANDS_WITHOUT_INPUT = {"R2": ("tables", "rules"), "R3": ("rules-to-spdx2",), "R4": ("cdx-tables",), "R5": ("loss-list-schema",)}


class Command(NamedTuple):
    unit: str
    format: str
    arguments: tuple


COMMANDS = [
    Command("R1", "spdx3", ("jsonld-roundtrip", CONTEXT, "IN", "--write")), Command("R1", "spdx3", ("read-jsonld", CONTEXT, "IN", "--nt")),
    *(Command("R2", f, ("spdx2-convert", f, to, "IN")) for f in ("json", "tv") for to in ("json", "tv")),
    Command("R2", "json", ("convert", "json", CONTEXT, "IN", "OUT", "REPORT")), Command("R2", "tv", ("convert", "tv", CONTEXT, "IN", "OUT", "REPORT")),
    Command("R3", "spdx3", ("convert", "spdx3", CONTEXT, "IN", "OUT", "REPORT", "--tv", "TV")),
    Command("R4", "cdx", ("cdx-json", "IN")), Command("R4", "cdx", ("convert", "cdx", CONTEXT, "IN", "OUT", "REPORT")),
    Command("R4", "spdx3", ("convert", "spdx3-to-cdx", CONTEXT, "IN", "OUT", "REPORT")),
    *(Command("R5", f, ("convert", d, CONTEXT, "IN", "OUT", "REPORT", "--loss-list", "LOSSES"))
      for f, d in (("json", "json"), ("tv", "tv"), ("spdx3", "spdx3"), ("cdx", "cdx"), ("spdx3", "spdx3-to-cdx"))),
    Command("R6", "spdx3", ("check", CONTEXT, "IN", "REPORT")),
]


class Case(NamedTuple):
    name: str
    format: str
    text: bytes


def samples():
    for path in sorted({p for pattern in SAMPLES for p in ROOT.glob(pattern)}):
        text = path.read_bytes()
        is_object = text.lstrip()[:1] == b"{"
        kind = "tv" if not is_object else "cdx" if b'"bomFormat"' in text else "spdx3" if b'"@graph"' in text else "json"
        yield Case(str(path.relative_to(ROOT)), kind, text)
    for case in json.loads((ROOT / "tests/spdx3-reader/cases.json").read_text(encoding="utf-8"))["cases"]:
        text = case["input"].encode() if "input" in case else base64.b64decode(case["inputBase64"])
        yield Case(f"reader case {case['name']}", "spdx3", text)


def each_name_with_each_value():
    context = json.loads((ROOT / CONTEXT).read_text(encoding="utf-8"))["@context"]
    vocabularies = sorted({d["@context"]["@vocab"] for d in context.values() if isinstance(d, dict) and "@vocab" in d.get("@context", {})})
    texts = ["", "0", "1", "01", "-1", "1.0", "1.5", "1e3", "true", "yes", "2026-01-01T00:00:00Z", "a b", "a:b", "a/b", "_:b", "_:", "sha256", "name", "spdxId",
             "Hash", "@id", "@type", "NoneElement", "https://e.org/x", "https://spdx.org/rdf/3.0.1/terms/Core/name", "https://spdx.org/rdf/3.0.1/terms/Core/Hash",
             *(v + rest for v in vocabularies for rest in ("", "other", "Hash", "a:b", "a/b"))]
    values = [*texts, [], ["b", "a", "b"], [1, "1", 1.0], 0, 1, -1, 1.5, -0.0, True, False, None, [["a"]], {}, {"@id": "_:b"}, {"spdxId": "urn:x"}, {"@id": "urn:x", "spdxId": "urn:y"},
              {"type": "Hash"}, {"type": ["Hash", "_:t", 1, None]}, {"spdxId": 1, "@id": "urn:z"}, [{"@id": "_:b"}, {"name": "n"}, {"name": "m"}]]
    names = [*(n for n in context if n not in ("spdxId", "type")), "notAName", "https://e.org/p", "_:p", ""]
    for value in values:
        graph = [{"spdxId": f"urn:n{i}", **dict.fromkeys(names[i:i + 100], value)} for i in range(0, len(names), 100)]
        graph += [{"@id": "_:b", "comment": "c"}, {"type": value, "spdxId": "urn:type"}, {"@type": value, "type": "Hash"}, {"spdxId": value, "name": "n"}, {"@id": value, "name": "n"}]
        yield Case(f"each name with {json.dumps(value)}", "spdx3", json.dumps({"@graph": graph}).encode())
        for i, node in enumerate(graph):
            yield Case(f"node {i} of each name with {json.dumps(value)}", "spdx3", json.dumps({"@graph": [node]}).encode())


def shuffled(document, seed):
    graph = list(document["@graph"])
    random.Random(seed).shuffle(graph)
    return {**document, "@graph": graph}


def generated(model, first, count):
    def of_seed(seed):
        sources = {"json": random_document(seed), "cdx": random_cyclonedx(seed), "spdx3": random_graph(seed)}
        cases = [Case(f"{kind} {seed}", kind, json.dumps(d, ensure_ascii=False).encode()) for kind, d in sources.items()]
        with tempfile.TemporaryDirectory() as folder:
            rng = random.Random(seed)
            cases += [Case(f"damaged json {seed}.{i}", "json", json.dumps(damaged_spdx2(sources["json"], rng)).encode()) for i in range(DAMAGED)]
            for case in cases[:2]:
                out = run(model, ("convert", case.format, CONTEXT, "IN", "OUT", "REPORT"), case.text, pathlib.Path(folder) / case.format)
                if "OUT" in out.files:
                    document = shuffled(json.loads(out.files["OUT"]), seed)
                    cases.append(Case(f"spdx3 of {case.name}", "spdx3", json.dumps(document, ensure_ascii=False).encode()))
                    cases += [Case(f"damaged spdx3 of {case.name}.{i}", "spdx3", json.dumps(damaged_spdx3(document, rng)).encode()) for i in range(DAMAGED)]
            tag_value = run(model, ("spdx2-convert", "json", "tv", "IN"), cases[0].text, pathlib.Path(folder) / "tv")
            if tag_value.code == 0:
                cases.append(Case(f"tv {seed}", "tv", tag_value.printed))
        return cases
    with ThreadPoolExecutor() as pool:
        return [case for cases in pool.map(of_seed, range(first, first + count)) for case in cases]


class Result(NamedTuple):
    code: int
    printed: bytes
    files: dict


def written_document(done):
    """What `jsonld-roundtrip` writes. The model prints its own check after the document, with an exit code for it."""
    end = done.stdout.rfind(b"\n}\n") + 3
    if end <= 2:
        return Result(outcome(done.returncode) or REFUSED, b"", {})
    return Result(0 if done.stdout[end:] else done.returncode, done.stdout[:end], {})


def outcome(code):
    """The model refuses an input with 1 or 2. Any other code that is not 0 is a crash, which has to stay a difference."""
    return REFUSED if code in (1, 2) else code


def run(binary, arguments, text, folder):
    folder.mkdir(parents=True, exist_ok=True)
    places = {name: folder / name for name in ("IN", "OUT", "REPORT", "TV", "LOSSES")}
    for place in places.values():
        place.unlink(missing_ok=True)
    places["IN"].write_bytes(text)
    done = subprocess.run([binary, *(places.get(a, a) for a in arguments)], cwd=ROOT, capture_output=True, timeout=TIMEOUT_SECONDS)
    files = {name: place.read_bytes() for name, place in places.items() if name != "IN" and place.exists()}
    printed = done.stdout.replace(str(places["IN"]).encode(), b"IN")
    if arguments[0] == "read-jsonld":
        printed = b"\n".join(sorted(set(printed.splitlines())))
    if arguments[0] == "spdx2-convert" and arguments[2] == "json" and done.returncode == 0:
        printed = json.dumps(json.loads(printed), sort_keys=True).encode()
    as_json = {"spdx3": ("OUT",), "cdx": ("REPORT",), "spdx3-to-cdx": ("OUT", "REPORT")}
    for name in as_json.get(arguments[1], ()) if arguments[0] == "convert" else ():
        if name in files:
            files[name] = json.dumps(json.loads(files[name]), sort_keys=True).encode()
    if arguments[0] == "jsonld-roundtrip":
        return written_document(done)
    code = done.returncode if arguments[0] == "check" else outcome(done.returncode)
    return Result(code, printed if code != REFUSED else b"", files)


def is_known(expected, actual):
    """J60 of docs/open-questions.md: the model writes an Sbom with no root for a document that describes itself through an external name."""
    if "OUT" not in expected.files or "OUT" not in actual.files or {**expected.files, "OUT": b""} != {**actual.files, "OUT": b""}:
        return False
    old, new = (json.loads(result.files["OUT"]) for result in (expected, actual))
    if "@graph" not in old or any(n.get("rootElement") for n in old["@graph"] if n.get("type") == "software_Sbom"):
        return False
    for node in new["@graph"]:
        if node.get("type") == "software_Sbom":
            node.pop("rootElement", None)
    return old == new


def differences_without_input(model, binary, units):
    differences = []
    for unit, names in COMMANDS_WITHOUT_INPUT.items():
        for name in names if units is None or unit in units else ():
            expected, actual = (subprocess.run([p, name], capture_output=True, timeout=TIMEOUT_SECONDS) for p in (model, binary))
            if (expected.returncode, expected.stdout) != (actual.returncode, actual.stdout):
                differences.append(f"{name}: the output differs")
    return differences


def without_repeats(text):
    """The document with each triple once."""
    document = json.loads(text)
    seen, moved = {}, []

    def name_of(node):
        return next((node[key] for key in ("spdxId", "@id") if isinstance(node.get(key), str)), None)

    def reduced(node):
        said = seen.setdefault(name_of(node) or id(node), {})
        kept = {}
        for key, value in node.items():
            values = value if isinstance(value, list) else [value]
            known = said.setdefault("type" if key == "@type" else key, [])
            new = []
            for one in values:
                target = name_of(one) if isinstance(one, dict) else one
                is_repeated = target is not None and target in known
                known.append(target)
                one = reduced(one) if isinstance(one, dict) else one
                if not is_repeated:
                    new.append(one)
                elif isinstance(one, dict) and len(one) > 1:
                    moved.append(one)
            if key in ("spdxId", "@id"):
                kept[key] = value
            elif new or not values:
                kept[key] = new if isinstance(value, list) else new[0]
        return kept

    document["@graph"] = [reduced(node) for node in document["@graph"]] + moved
    return json.dumps(document).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("model")
    parser.add_argument("binary")
    parser.add_argument("--unit", action="append")
    parser.add_argument("--documents", type=int, default=100)
    parser.add_argument("--seed", type=int, default=0)
    options = parser.parse_args()
    model, binary = (str(pathlib.Path(p).resolve()) for p in (options.model, options.binary))
    commands = [c for c in COMMANDS if options.unit is None or c.unit in options.unit]
    cases = [*samples(), *each_name_with_each_value(), *generated(model, options.seed, options.documents)]
    work = [(command, case) for command in commands for case in cases if case.format == command.format]
    differences = differences_without_input(model, binary, options.unit)

    def compare(item):
        command, case = item
        where = f"{' '.join(command.arguments[:2])}, {case.name}"
        with tempfile.TemporaryDirectory() as folder:
            try:
                expected = run(model, command.arguments, case.text, pathlib.Path(folder) / "a")
            except subprocess.TimeoutExpired:
                return None, None
            try:
                actual = run(binary, command.arguments, case.text, pathlib.Path(folder) / "b")
            except subprocess.TimeoutExpired:
                return expected.code, f"{where}: the binary does not finish"
            if expected != actual and command.arguments[1] == "spdx3-to-cdx" and expected.code == 0:
                # J61 of docs/open-questions.md: the model counts a triple that the input states twice as two.
                with contextlib.suppress(KeyError, TypeError, AttributeError, ValueError, subprocess.TimeoutExpired):
                    if run(model, command.arguments, without_repeats(case.text), pathlib.Path(folder) / "c") == actual:
                        return "known", None
        if expected != actual and is_known(expected, actual):
            return "known", None
        if expected.code != actual.code:
            return expected.code, f"{where}: the exit codes are {expected.code} and {actual.code}"
        parts = [name for name in {*expected.files, *actual.files} if expected.files.get(name) != actual.files.get(name)]
        if expected.printed != actual.printed:
            parts.append("printed text")
        return expected.code, f"{where}: {', '.join(sorted(parts))}" if parts else None
    with ThreadPoolExecutor() as pool:
        results = list(pool.map(compare, work))
    differences += [text for _, text in results if text]
    count = Counter(code for code, _ in results)
    print("\n".join(differences[:20]))
    print(f"runs={len(work)}\taccepted={count[0] + count[1]}\tunfinished={count[None]}\tknown={count['known']}\tdifferences={len(differences)}")
    return 1 if differences or count[None] == len(work) else 0


if __name__ == "__main__":
    sys.exit(main())
