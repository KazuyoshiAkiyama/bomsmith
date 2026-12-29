#!/usr/bin/env python3
"""Run the commands of tests/commands/cases.json into a directory.

For each case this writes <out>/<id>/ with the inputs, the files that the
commands write, and run.json with the exit code and the printed text of each
command.

Usage: scripts/command_examples.py <out>
"""
import base64
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from binary import BOMSMITH, ROOT

CASES = ROOT / "tests" / "commands"
CONTEXT = ROOT / "spec-sources" / "spdx-context.jsonld"
# The P-256 key of https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5.
TEST_SCALAR = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"
TEST_POINT = ("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
              "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
TEST_PRIVATE_KEY = "308187020100301306072A8648CE3D020106082A8648CE3D030107046D306B0201010420" + TEST_SCALAR + "A14403420004" + TEST_POINT
TEST_PUBLIC_KEY = "3059301306072A8648CE3D020106082A8648CE3D030107034200" + "04" + TEST_POINT


def pem(label, der):
    text = base64.b64encode(bytes.fromhex(der)).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""])


def build(case, folder):
    folder.mkdir(parents=True)
    failed = []
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        shutil.copyfile(CONTEXT, work / "spdx-context.jsonld")
        (work / "private.pem").write_text(pem("PRIVATE KEY", TEST_PRIVATE_KEY), encoding="ascii")
        (work / "public.pem").write_text(pem("PUBLIC KEY", TEST_PUBLIC_KEY), encoding="ascii")
        for name in case["inputs"]:
            if name != "public.pem":
                shutil.copyfile(CASES / name, work / name)
        steps = []
        for step in case["steps"]:
            p = subprocess.run([str(BOMSMITH), *shlex.split(step["command"])], cwd=work, capture_output=True, text=True, timeout=60)
            if p.returncode != step["exit"]:
                failed.append(f"{case['id']}: {step['command']} exits with {p.returncode}: {p.stderr}")
            steps.append({"command": step["command"], "exit": p.returncode, "message": (p.stdout + p.stderr).strip()})
            for name in step["outputs"]:
                shutil.copyfile(work / name, folder / name)
        for name in case["inputs"]:
            shutil.copyfile(work / name, folder / name)
    (folder / "run.json").write_text(json.dumps({"steps": steps}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for name, verb, text in case["checks"]:
        if (text in (folder / name).read_text(encoding="utf-8")) != (verb == "has"):
            failed.append(f"{case['id']}: {name} {'lacks' if verb == 'has' else 'has'} {text}")
    return failed


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    cases = json.loads((CASES / "cases.json").read_text(encoding="utf-8"))["cases"]
    failed = [f for case in cases for f in build(case, out / case["id"])]
    for line in failed:
        print(line, file=sys.stderr)
    print(f"built {len(cases)} examples in {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
