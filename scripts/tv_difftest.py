#!/usr/bin/env python3
"""Differential test of the Lean SPDX 2.3 tag-value reader and writer against
bomsmith 0.1 (P1 E1).

For every input, 0.1 converts two files to SPDX 2.3 JSON (through its SPDX 3
graph) and the results must be the same text:

  read:   a tag-value file            vs  the JSON the Lean reader makes of it
  write:  a JSON file                 vs  the tag-value the Lean writer makes of it
  read01: the tag-value 0.1 writes for a JSON file
                                      vs  the JSON the Lean reader makes of that

Usage:
  BOMSMITH_01=<0.1 binary> python3 -I scripts/tv_difftest.py ORACLE WORKDIR FILE…
(FILE: `*.spdx` is tag-value, anything else SPDX 2 JSON.)
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "tests" / "difftest" / "policy-annotate.toml"


def run(cmd, out=None):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr.strip().splitlines()[-1:] or ["failed"]
    if out is not None:
        Path(out).write_text(r.stdout)
    return r.stdout, []


def old_json(old, path, fmt):
    return run([old, "--no-cache", "convert", "--from", fmt, "--to", "spdx2-json",
                "--non-interactive", "--policy", str(POLICY), str(path)])


def compare(old, a, a_fmt, b, b_fmt):
    ja, ea = old_json(old, a, a_fmt)
    jb, eb = old_json(old, b, b_fmt)
    if ja is None or jb is None:
        return "error: " + "; ".join(ea + eb)
    return "same" if ja == jb else "different"


def main(argv):
    old = os.environ.get("BOMSMITH_01")
    if not old:
        sys.exit("set BOMSMITH_01 to the bomsmith 0.1 binary")
    oracle, work = argv[0], Path(argv[1])
    work.mkdir(parents=True, exist_ok=True)
    counts = {}
    for i, f in enumerate(argv[2:]):
        f = Path(f)
        results = []
        if f.suffix == ".spdx":
            j = work / f"{i}.read.spdx.json"
            _, err = run([oracle, "spdx2-convert", "tv", "json", str(f)], j)
            results.append(("read", "error: " + "; ".join(err) if err
                            else compare(old, f, "spdx2-tv", j, "spdx2-json")))
        else:
            t = work / f"{i}.write.spdx"
            _, err = run([oracle, "spdx2-convert", "json", "tv", str(f)], t)
            results.append(("write", "error: " + "; ".join(err) if err
                            else compare(old, f, "spdx2-json", t, "spdx2-tv")))
            t01 = work / f"{i}.old.spdx"
            out, err = run([old, "--no-cache", "convert", "--from", "spdx2-json", "--to",
                            "spdx2-tv", "--non-interactive", "--policy", str(POLICY), str(f)], t01)
            if out is None:
                results.append(("read01", "error: " + "; ".join(err)))
            else:
                j = work / f"{i}.read01.spdx.json"
                _, err = run([oracle, "spdx2-convert", "tv", "json", str(t01)], j)
                results.append(("read01", "error: " + "; ".join(err) if err
                                else compare(old, t01, "spdx2-tv", j, "spdx2-json")))
        for kind, res in results:
            key = (kind, res.split(":")[0])
            counts[key] = counts.get(key, 0) + 1
            if res != "same":
                print(f"{kind}\t{res}\t{f}")
    for (kind, res), n in sorted(counts.items()):
        print(f"{kind}: {res} {n}")
    return 0 if all(res == "same" for (_, res) in counts) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
