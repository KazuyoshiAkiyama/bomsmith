#!/usr/bin/env python3
"""Compare the results of the binary with the recorded results: expected_results.py [--write]

The binary runs its commands on the tracked samples and on generated documents. The file tests/expected-results.tsv
holds one line for each input. For each command it gives the exit code and a hash of what the command wrote and printed.
Exit 0: each run gives the recorded result. Exit 1: a result differs, or a run is new or missing.
--write prints the differences and then records the results of the binary.
"""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

from binary import BOMSMITH, ROOT
from damage import damaged_spdx2, damaged_spdx3
from random_checked import random_checked
from random_spdx2 import random_document
from test_convert_cdx import random_document as random_cyclonedx
from test_loss_list_spec import random_graph

EXPECTED = ROOT / "tests" / "expected-results.tsv"
DOCUMENTS = 25
TIMEOUT_SECONDS = 60
WORKERS = max(1, (os.cpu_count() or 2) // 3)
DAMAGED = 5
CHECKED = 10
CONTEXT = "spec-sources/spdx-context.jsonld"
SAMPLES = ("tests/**/*.json", "tests/**/*.spdx", "examples/*/input*")
COMMANDS_WITHOUT_INPUT = ("tables", "rules", "rules-to-spdx2", "cdx-tables", "loss-list-schema")


class Command(NamedTuple):
    format: str
    arguments: tuple


PACKS = ("spdx-3.0.1", "core", "ntia", "cisa", "cisa-vex", "bsi-tr-03183-2")
COMMANDS = [
    *(Command(name, (name,)) for name in COMMANDS_WITHOUT_INPUT),
    Command("spdx3", ("jsonld-roundtrip", CONTEXT, "IN", "--write")), Command("spdx3", ("read-jsonld", CONTEXT, "IN", "--nt")),
    *(Command(f, ("spdx2-convert", f, to, "IN")) for f in ("json", "tv") for to in ("json", "tv")),
    Command("json", ("convert", "json", CONTEXT, "IN", "OUT", "REPORT")), Command("tv", ("convert", "tv", CONTEXT, "IN", "OUT", "REPORT")),
    Command("spdx3", ("convert", "spdx3", CONTEXT, "IN", "OUT", "REPORT", "--tv", "TV")),
    Command("cdx", ("cdx-json", "IN")), Command("cdx", ("convert", "cdx", CONTEXT, "IN", "OUT", "REPORT")),
    Command("spdx3", ("convert", "spdx3-to-cdx", CONTEXT, "IN", "OUT", "REPORT")),
    *(Command(f, ("convert", d, CONTEXT, "IN", "OUT", "REPORT", "--loss-list", "LOSSES", "--fail-on-loss", *options))
      for f, d, options in (("json", "json", ("--nt", "NT", "--verify")), ("tv", "tv", ("--nt", "NT", "--verify")), ("cdx", "cdx", ("--nt", "NT", "--verify")),
                            ("spdx3", "spdx3", ("--verify",)), ("spdx3", "spdx3-to-cdx", ()))),
    *(Command(f, ("validate", f, CONTEXT, "IN", "REPORT")) for f in ("json", "tv", "cdx", "spdx3")),
    *(Command(f, ("check", f, CONTEXT, "IN", "REPORT", *(x for pack in PACKS for x in ("--pack", pack)))) for f in ("json", "tv", "cdx", "spdx3")),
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


def generated(count):
    def of_seed(seed):
        sources = {"json": random_document(seed), "cdx": random_cyclonedx(seed), "spdx3": random_graph(seed)}
        cases = [Case(f"{kind} {seed}", kind, json.dumps(d, ensure_ascii=False).encode()) for kind, d in sources.items()]
        cases += [Case(f"checked {seed}.{i}", "spdx3", json.dumps(random_checked(seed * CHECKED + i)).encode()) for i in range(CHECKED)]
        with tempfile.TemporaryDirectory() as folder:
            rng = random.Random(seed)
            cases += [Case(f"damaged json {seed}.{i}", "json", json.dumps(damaged_spdx2(sources["json"], rng)).encode()) for i in range(DAMAGED)]
            for case in cases[:2]:
                out = run(("convert", case.format, CONTEXT, "IN", "OUT", "REPORT"), case.text, pathlib.Path(tempfile.mkdtemp(dir=folder)))
                if "OUT" in out.files:
                    document = shuffled(json.loads(out.files["OUT"]), seed)
                    cases.append(Case(f"spdx3 of {case.name}", "spdx3", json.dumps(document, ensure_ascii=False).encode()))
                    cases += [Case(f"damaged spdx3 of {case.name}.{i}", "spdx3", json.dumps(damaged_spdx3(document, rng)).encode()) for i in range(DAMAGED)]
            tag_value = run(("spdx2-convert", "json", "tv", "IN"), cases[0].text, pathlib.Path(tempfile.mkdtemp(dir=folder)))
            if tag_value.code == 0:
                cases.append(Case(f"tv {seed}", "tv", tag_value.printed.split(b"\0")[0]))
        return cases
    with ThreadPoolExecutor(WORKERS) as pool:
        return [case for cases in pool.map(of_seed, range(count)) for case in cases]


class Result(NamedTuple):
    code: int
    printed: bytes
    files: dict


def with_distinct_keys(pairs):
    assert len({key for key, _ in pairs}) == len(pairs), [key for key, _ in pairs]
    return dict(pairs)


def run(arguments, text, folder):
    places = {name: folder / name for name in ("IN", "OUT", "REPORT", "TV", "NT", "LOSSES", "RESTORED", "RESTORE-REPORT")}
    places["IN"].write_bytes(text)
    call = lambda *arguments: subprocess.run([BOMSMITH, *(places.get(a, a) for a in arguments)], cwd=ROOT, capture_output=True, timeout=TIMEOUT_SECONDS)
    done = call(*arguments)
    files = {name: place.read_bytes() for name, place in places.items() if name != "IN" and place.exists()}
    if "LOSSES" in files:
        changed = damaged_spdx3 if arguments[1] in ("json", "tv", "cdx") else damaged_spdx2
        output = json.loads(files["OUT"])
        for name, document in (("restored", output), ("restored from a changed output", changed(output, random.Random(len(files["OUT"]))))):
            places["OUT"].write_text(json.dumps(document), encoding="utf-8")
            places["RESTORED"].unlink(missing_ok=True)
            restored = call("restore", CONTEXT, "OUT", "LOSSES", "RESTORED", "RESTORE-REPORT")
            files[name] = str(restored.returncode).encode()
            if restored.returncode == 0:
                files[name] = places["RESTORED"].read_bytes()
                files[name + " (report)"] = places["RESTORE-REPORT"].read_bytes()
    for name, written in files.items():
        if written.startswith(b"{"):
            json.loads(written, object_pairs_hook=with_distinct_keys)
    assert done.returncode in EXIT_CODES, (arguments, done)
    without_folder = lambda printed: printed.replace(str(folder).encode() + b"/", b"")
    files = {name: TOOL_VERSION.sub(b"", written) for name, written in files.items()}
    return Result(done.returncode, without_folder(done.stdout) + b"\0" + without_folder(done.stderr), files)


EXIT_CODES = (0, 1, 2, 3)
TOOL_VERSION = re.compile(rb'"toolVersion": ?"[^"]*"')


def digest(result):
    whole = hashlib.sha256()
    for part in (result.printed, *(x for name in sorted(result.files) for x in (name.encode(), result.files[name]))):
        whole.update(len(part).to_bytes(8, "big") + part)
    return f"{result.code}:{whole.hexdigest()[:12]}"


def name_of(command):
    options = [a for a in command.arguments if a.startswith("--loss")]
    return " ".join([*(a for a in command.arguments[:3] if a not in (CONTEXT, "IN", "OUT")), *options])


def results():
    def one(case):
        with tempfile.TemporaryDirectory() as folder:
            return case.name, {name_of(c): digest(run(c.arguments, case.text, pathlib.Path(tempfile.mkdtemp(dir=folder)))) for c in COMMANDS if c.format == case.format}
    cases = [*(Case(name, name, b"") for name in COMMANDS_WITHOUT_INPUT), *samples(), *each_name_with_each_value(), *generated(DOCUMENTS)]
    assert len({case.name for case in cases}) == len(cases)
    with ThreadPoolExecutor(WORKERS) as pool:
        return dict(pool.map(one, cases))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    actual = results()
    rows = (line.split("\t") for line in EXPECTED.read_text(encoding="utf-8").splitlines())
    expected = {case: dict(run.rsplit("=", 1) for run in runs) for case, *runs in rows}
    runs = [(case, command) for case in sorted({*expected, *actual}) for command in {**expected.get(case, {}), **actual.get(case, {})}]
    different = [(case, command) for case, command in runs if expected.get(case, {}).get(command) != actual.get(case, {}).get(command)]
    for case, command in different[:20]:
        print(f"{command}, {case}: expected {expected.get(case, {}).get(command)}, actual {actual.get(case, {}).get(command)}")
    print(f"runs={len(runs)}\tdifferences={len(different)}")
    if options.write:
        EXPECTED.write_text("".join("\t".join([case, *(f"{c}={d}" for c, d in commands.items())]) + "\n"
                                    for case, commands in sorted(actual.items())), encoding="utf-8")
        return 0
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
