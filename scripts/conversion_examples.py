#!/usr/bin/env python3
"""Convert and restore the inputs of tests/conversions/ into a directory.

cases.json says which conversion each example shows. For each case this writes
<out>/<id>/ with the input, and for each step the output, the loss list, the
report, and the restored document, as run.json lists them. The restoration goes
through the steps in reverse. The step "check" writes only the results of the
rule packs, which "packs" can name. A "change" of a case edits the output or the loss
list of one step before the restoration, as a person would. "checks" are the
statements of the caption about the last step, and a false one is an error.

Usage: scripts/conversion_examples.py <out>
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

from binary import BOMSMITH, ROOT

CASES = ROOT / "tests" / "conversions"
CONTEXT = ROOT / "spec-sources" / "spdx-context.jsonld"
SUFFIX = {"json": "spdx3.json", "tv": "spdx3.json", "cdx": "spdx3.json",
          "spdx3": "spdx.json", "spdx3-to-cdx": "cdx.json"}


def graph_node(document, name):
    return next(n for n in document["@graph"] if n.get("spdxId", "").endswith("#" + name))


def apply_and_describe(document, edit):
    if "set" in edit:
        name, key, value = edit["set"]
        graph_node(document, name)[key] = value
        return f"`{key}` of `{name}` was set to `{value}`."
    if "drop-target" in edit:
        target = edit["drop-target"]
        for node in document["@graph"]:
            if node["type"].startswith("security_Vex"):
                node["to"] = [i for i in node["to"] if not i.endswith("#" + target)]
        document["@graph"] = [n for n in document["@graph"] if n.get("to") != []]
        return f"The VEX statement about `{target}` was removed."
    if "nest" in edit:
        value = "deep"
        for _ in range(edit["nest"]):
            value = [value]
        document["losses"][0]["original"] = value
        return f"The first entry got a value with {edit['nest']} levels."
    assert "empty" in edit, edit
    document["losses"] = []
    return "Every entry was removed."


def run(folder, *args):
    p = subprocess.run([str(BOMSMITH), *map(str, args)], cwd=folder, capture_output=True, text=True, timeout=60)
    return {"exit": p.returncode, "message": (p.stdout + p.stderr).strip()}


def check(folder, current, packs):
    step = {"direction": "check", "from": current, "output": "results.json", "losses": None}
    format = {"spdx": "json", "cdx": "cdx", "spdx3": "spdx3"}[current.split(".")[1]]
    return step | run(folder, "check", format, CONTEXT, current, step["output"], *(x for pack in packs for x in ("--pack", pack)))


def edited(folder, name, edit):
    document = json.loads((folder / name).read_text(encoding="utf-8"))
    said = apply_and_describe(document, edit)
    stem, _, suffix = name.partition(".")
    changed = f"{stem}-changed.{suffix}"
    (folder / changed).write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return changed, said


def failed_checks_of_last_step(case, folder, record):
    last = record["steps"][-1]
    failed = []
    for part, verb, text in case["checks"]:
        document = json.loads((folder / last[part]).read_text(encoding="utf-8"))
        compact = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        if (text in compact) != (verb == "has"):
            failed.append(f"{case['id']}: {part} {'lacks' if verb == 'has' else 'has'} {text}")
    return failed


def build(case, folder):
    folder.mkdir(parents=True)
    current = "input." + case["input"].partition(".")[2]
    shutil.copyfile(CASES / case["input"], folder / current)
    record = {"input": current, "steps": []}
    edit = case.get("change", {})
    if case["steps"] == ["check"]:
        record["steps"].append(check(folder, current, case.get("packs", [])))
        (folder / "run.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        return failed_checks_of_last_step(case, folder, record)
    for i, direction in enumerate(case["steps"]):
        n = "" if len(case["steps"]) == 1 else str(i + 1)
        step = {"direction": direction, "from": current, "output": f"output{n}.{SUFFIX[direction]}",
                "losses": f"losses{n}.json", "report": f"report{n}.json"}
        options = case.get("options", ["--loss-list", step["losses"]])
        step |= run(folder, "convert", direction, CONTEXT, current, step["output"], step["report"], *options)
        record["steps"].append(step)
        for part in ("output", "losses", "report"):
            if not (folder / step[part]).exists():
                step[part] = None
        if step["output"] is None:
            break
        if edit.get("after") == i:
            step[edit["part"]], record["change"] = edited(folder, step[edit["part"]], edit)
        current = step["output"]
    for i, step in reversed(list(enumerate(record["steps"]))):
        if not (step["output"] and step["losses"]):
            break
        n = "" if len(case["steps"]) == 1 else str(i + 1)
        restored = "restored" + n + "." + step["from"].partition(".")[2]
        if step["direction"] == "tv":
            restored = "restored.spdx.json"
        report = f"restore-report{n}.json"
        source = record["steps"][i + 1].get("restored", step["output"]) if i + 1 < len(record["steps"]) else step["output"]
        done = run(folder, "restore", CONTEXT, source, step["losses"], restored, report)
        step["restore"] = done
        if done["exit"] == 0:
            step["restored"] = restored
            step["restoreReport"] = report
    (folder / "run.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return failed_checks_of_last_step(case, folder, record)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    cases = json.loads((CASES / "cases.json").read_text(encoding="utf-8"))["cases"]
    failed = [f for case in cases if case["steps"] for f in build(case, out / case["id"])]
    for line in failed:
        print(line, file=sys.stderr)
    print(f"built {sum(bool(c['steps']) for c in cases)} examples in {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
