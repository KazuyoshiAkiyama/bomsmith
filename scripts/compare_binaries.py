#!/usr/bin/env python3
"""Compare a binary with the model: compare_binaries.py MODEL BINARY [--unit R1]... [--documents N] [--seed N]

Both run the commands of the units of docs/rust-implementation.md on the tracked samples and on generated documents.
Exit 0: both accept the same inputs with equal results. Exit 1: they differ.
An input that the model does not finish in time is left out and counted.
"""

import argparse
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
from random_spdx2 import random_document
from test_convert_cdx import random_document as random_cyclonedx
from test_loss_list_spec import random_graph

SECONDS_FOR_MODEL = 10
CONTEXT = "spec-sources/spdx-context.jsonld"
SAMPLES = ("tests/**/*.json", "tests/**/*.spdx", "examples/**/*.json", "examples/**/*.spdx")
PLAIN = {"R2": ("tables", "rules"), "R3": ("rules-to-spdx2",), "R4": ("cdx-tables",), "R5": ("loss-list-schema",)}


class Command(NamedTuple):
    unit: str
    format: str
    arguments: tuple


COMMANDS = [
    Command("R1", "spdx3", ("jsonld-roundtrip", CONTEXT, "IN", "--write")),
    Command("R2", "json", ("spdx2-json", "IN")), Command("R2", "tv", ("spdx2-tv", "tv", "IN")), Command("R2", "json", ("spdx2-tv", "json", "IN")),
    Command("R2", "json", ("spdx2-convert", "json", "tv", "IN")), Command("R2", "tv", ("spdx2-convert", "tv", "json", "IN")),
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
        if "input" in case:
            yield Case(f"reader case {case['name']}", "spdx3", case["input"].encode())


def shuffled(document, seed):
    graph = list(document["@graph"])
    random.Random(seed).shuffle(graph)
    return {**document, "@graph": graph}


def generated(model, first, count):
    def of_seed(seed):
        sources = {"json": random_document(seed), "cdx": random_cyclonedx(seed), "spdx3": random_graph(seed)}
        cases = [Case(f"{kind} {seed}", kind, json.dumps(d, ensure_ascii=False).encode()) for kind, d in sources.items()]
        with tempfile.TemporaryDirectory() as folder:
            for case in cases[:2]:
                out = run(model, ("convert", case.format, CONTEXT, "IN", "OUT", "REPORT"), case.text, pathlib.Path(folder) / case.format)
                if "OUT" in out.files:
                    document = shuffled(json.loads(out.files["OUT"]), seed)
                    cases.append(Case(f"spdx3 of {case.name}", "spdx3", json.dumps(document, ensure_ascii=False).encode()))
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


def run(binary, arguments, text, folder):
    folder.mkdir(parents=True, exist_ok=True)
    places = {name: folder / name for name in ("IN", "OUT", "REPORT", "TV", "LOSSES")}
    for place in places.values():
        place.unlink(missing_ok=True)
    places["IN"].write_bytes(text)
    done = subprocess.run([binary, *(places.get(a, a) for a in arguments)], cwd=ROOT, capture_output=True, timeout=SECONDS_FOR_MODEL)
    files = {name: place.read_bytes() for name, place in places.items() if name != "IN" and place.exists()}
    printed = done.stdout.replace(str(places["IN"]).encode(), b"IN")
    # `check` exits with 1 for a violation. The other commands of the model refuse an input with 1 or 2.
    code = done.returncode if arguments[0] == "check" else 2 * (done.returncode != 0)
    return Result(code, printed if code < 2 else b"", files)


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
    cases = [*samples(), *generated(model, options.seed, options.documents)]
    work = [(command, case) for command in commands for case in cases if case.format == command.format]
    differences = [f"{name}: the output differs" for unit, names in PLAIN.items() if options.unit is None or unit in options.unit for name in names
                   if subprocess.run([model, name], capture_output=True).stdout != subprocess.run([binary, name], capture_output=True).stdout]

    def compare(item):
        command, case = item
        where = f"{' '.join(command.arguments[:2])}, {case.name}"
        with tempfile.TemporaryDirectory() as folder:
            try:
                a = run(model, command.arguments, case.text, pathlib.Path(folder) / "a")
            except subprocess.TimeoutExpired:
                return None, None
            try:
                b = run(binary, command.arguments, case.text, pathlib.Path(folder) / "b")
            except subprocess.TimeoutExpired:
                return a.code, f"{where}: the binary does not finish"
        if a.code != b.code:
            return a.code, f"{where}: the exit codes are {a.code} and {b.code}"
        parts = [name for name in {*a.files, *b.files} if a.files.get(name) != b.files.get(name)] + ["printed text"] * (a.printed != b.printed)
        return a.code, f"{where}: {', '.join(sorted(parts))}" if parts else None
    with ThreadPoolExecutor() as pool:
        results = list(pool.map(compare, work))
    differences += [text for _, text in results if text]
    count = Counter(code for code, _ in results)
    print("\n".join(differences[:20]))
    print(f"runs={len(work)}\taccepted={count[0] + count[1]}\tunfinished={count[None]}\tdifferences={len(differences)}")
    return 1 if differences or not work else 0


if __name__ == "__main__":
    sys.exit(main())
