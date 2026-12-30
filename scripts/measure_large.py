#!/usr/bin/env python3
import argparse
import json
import multiprocessing
import os
import pathlib
import resource
import statistics
import subprocess
import sys
import time

from binary import BOMSMITH, ROOT

CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
SECONDS = 900
COPIED = "http://spdx.org/spdxdocs/"
ADDRESS_SPACE = 20 << 30
CSAF = ["--publisher-name", "e", "--publisher-namespace", "https://e.org", "--publisher-category", "vendor", "--title", "t",
        "--tracking-id", "e-1", "--tracking-status", "final", "--revision-summary", "r", "--default-note", "n"]


def commands(old, new, root):
    c = CONTEXT
    return {
        "convert spdx3": ["convert", "spdx3", c, new, "2.json", "r", "--tv", "2.spdx"],
        "convert spdx3 --loss-list": ["convert", "spdx3", c, new, "2l.json", "r", "--loss-list", "2.losses"],
        "convert spdx3-to-cdx": ["convert", "spdx3-to-cdx", c, new, "c.json", "r"],
        "convert spdx3-to-cdx --loss-list": ["convert", "spdx3-to-cdx", c, new, "cl.json", "r", "--loss-list", "c.losses"],
        "convert json": ["convert", "json", c, "2.json", "3.json", "r"],
        "convert json --loss-list": ["convert", "json", c, "2.json", "3l.json", "r", "--loss-list", "3.losses"],
        "convert tv": ["convert", "tv", c, "2.spdx", "3t.json", "r"],
        "convert cdx": ["convert", "cdx", c, "c.json", "3c.json", "r"],
        "convert cdx --loss-list": ["convert", "cdx", c, "c.json", "3cl.json", "r", "--loss-list", "3c.losses"],
        "restore from SPDX 2.3": ["restore", c, "2l.json", "2.losses", "back.json", "r"],
        "restore from CycloneDX": ["restore", c, "cl.json", "c.losses", "backc.json", "r"],
        "validate spdx3": ["validate", "spdx3", c, new, "r"],
        "validate json": ["validate", "json", c, "2.json", "r"],
        "validate cdx": ["validate", "cdx", c, "c.json", "r"],
        "check spdx3": ["check", "spdx3", c, new, "r"],
        "check spdx3, 4 packs": ["check", "spdx3", c, new, "r", "--pack", "core", "--pack", "ntia", "--pack", "cisa", "--pack", "bsi-tr-03183-2"],
        "diff": ["diff", c, old, new, "r"],
        "drift": ["drift", c, old, new, "r"],
        "merge": ["merge", c, "m.json", "r", old, new],
        "merge, with a policy": ["merge", c, "mp.json", "r", "--policy", "merge.toml", old, new],
        "merge with itself": ["merge", c, "mm.json", "r", new, new],
        "slice": ["slice", c, new, "s.json", "r", "--root", root, "--drop-references"],
        "notice": ["notice", c, new, "n", "r"],
        "sign": ["sign", new, "sig", "--key", "key.pem"],
        "vex extract": ["vex", "extract", c, new, "r", "--openvex", "v.openvex.json", "--csaf", "v.csaf.json", *CSAF, "--sbom", "v.json"],
        "vex extract, old": ["vex", "extract", c, old, "r", "--openvex", "o.openvex.json"],
        "vex validate": ["vex", "validate", c, "v.openvex.json", "r"],
        "vex to-spdx3": ["vex", "to-spdx3", c, "v.openvex.json", "v3.json", "r"],
        "vex diff": ["vex", "diff", c, "o.openvex.json", "v.openvex.json", "r"],
        "vex drift": ["vex", "drift", c, "v.openvex.json", new, "r", "--approved", old],
        "vex merge": ["vex", "merge", c, "vm.json", "r", "--to", "openvex", "o.openvex.json", "v.openvex.json"],
        "vex merge of the SBOMs": ["vex", "merge", c, "vs.json", "r", "--to", "openvex", old, new],
    }


ONE_INPUT = ["convert spdx3", "convert spdx3-to-cdx", "validate spdx3", "check spdx3", "slice", "notice", "vex extract"]
POLICY = "".join(f'[[resolve]]\nfield = "{field}"\nname = "*"\nuse = "first"\nreason = "A measurement"\n' for field in ("name", "summary"))


def write_copies(source, target, copies):
    document = json.loads(source.read_text())
    outside = [node["@id"] for node in document["@graph"] if "@id" in node and not node["@id"].startswith("_:")]
    outside += [node["spdxId"] for node in document["@graph"] if not node.get("spdxId", COPIED).startswith(COPIED)]
    if outside:
        sys.exit(f"--copies needs IRIs that start with {COPIED}, unlike {outside[0]}")
    blank = [node["@id"] for node in document["@graph"] if node.get("@id", "").startswith("_:")]
    with target.open("w") as out:
        out.write(f'{{"@context":{json.dumps(document["@context"])},"@graph":[')
        for copy in range(copies):
            for i, node in enumerate(document["@graph"]):
                if copy and node["type"] in ("SpdxDocument", "software_Sbom"):
                    continue
                text = json.dumps(node)
                if copy:
                    text = text.replace(f'"{COPIED}', f'"{COPIED}copy{copy}/')
                    for label in blank:
                        text = text.replace(f'"{label}"', f'"{label}copy{copy}"')
                out.write(("," if copy or i else "") + text + "\n")
        out.write("]}\n")


def run(work, arguments):
    with open(work / "stdout", "w") as out, open(work / "stderr", "w") as err:
        start = time.monotonic()
        limit = lambda: (resource.setrlimit(resource.RLIMIT_AS, (ADDRESS_SPACE,) * 2), resource.setrlimit(resource.RLIMIT_CPU, (SECONDS,) * 2))
        p = subprocess.Popen([str(BOMSMITH), *map(str, arguments)], cwd=work, stdout=out, stderr=err, preexec_fn=limit)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        return {"code": p.returncode, "seconds": time.monotonic() - start, "cpu": usage.ru_utime + usage.ru_stime, "mb": usage.ru_maxrss / 1024}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("old", type=pathlib.Path)
    a.add_argument("new", type=pathlib.Path)
    a.add_argument("work", type=pathlib.Path)
    a.add_argument("--root", required=True)
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--only", action="append")
    a.add_argument("--copies", type=int, default=1, help="join NEW with copies of itself that have other IRIs")
    a = a.parse_args()
    a.work.mkdir(parents=True)
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(a.work / "key.pem")], check=True, capture_output=True)
    (a.work / "merge.toml").write_text(POLICY)
    new = a.new.resolve()
    if a.copies > 1:
        new = (a.work / "copies.json").resolve()
        # A child starts with the memory of this process as its peak, so another process holds the document.
        writer = multiprocessing.Process(target=write_copies, args=(a.new, new, a.copies))
        writer.start()
        writer.join()
        if writer.exitcode:
            sys.exit(writer.exitcode)
    only = a.only or (ONE_INPUT if a.copies > 1 else None)
    chosen = {n: c for n, c in commands(a.old.resolve(), new, a.root).items() if not only or n in only}
    if only and len(chosen) != len(set(only)):
        sys.exit(f"unknown command in {only}")
    runs = {n: [] for n in chosen}
    for _ in range(a.runs):
        for name, arguments in chosen.items():
            r = run(a.work, arguments)
            if r["code"] not in (0, 1) or runs[name] and r["code"] != runs[name][0]["code"]:
                sys.exit(f"{name}: exit {r['code']}: {(a.work / 'stderr').read_text()[-500:]}")
            runs[name].append(r)
            print(f"{name} | exit {r['code']} | {r['seconds']:.1f} s | CPU {r['cpu']:.1f} s | {r['mb'] / 1024:.2f} GB", flush=True)
    print("\n| Command | Exit | Time | CPU time | Memory |\n| --- | --- | --- | --- | --- |")
    for name, rs in runs.items():
        seconds, cpu = (statistics.median(r[key] for r in rs) for key in ("seconds", "cpu"))
        print(f"| `{name}` | {rs[0]['code']} | {seconds:.1f} s | {cpu:.1f} s | {max(r['mb'] for r in rs) / 1024:.2f} GB |")


if __name__ == "__main__":
    main()
