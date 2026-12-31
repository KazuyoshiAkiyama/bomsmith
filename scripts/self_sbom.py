#!/usr/bin/env python3
"""Write the SBOM of bomsmith at the last commit, with its files and the vulnerabilities that OSV lists now, in CycloneDX and in SPDX 3.0.1.

Usage: scripts/self_sbom.py <output-dir>
Needs cargo-cyclonedx and the network (osv.dev). The bomsmith command comes from $BOMSMITH, default target/release/bomsmith,
and the reuse command from $REUSE, default `reuse`.
"""

import datetime
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

import osv

ROOT = Path(__file__).resolve().parent.parent
CONTEXT = ROOT / "spec-sources" / "spdx-context.jsonld"
REPOSITORY = "https://github.com/KazuyoshiAkiyama/bomsmith"
CYCLONEDX = "bomsmith.cdx.json"
SPDX3 = "bomsmith.spdx3.json"
BUILD_TYPE = "https://kazuyoshiakiyama.github.io/bomsmith/sbom.html#build"
BUILD_COMMAND = "cargo build --release --locked -p bomsmith"
PAGES = {
    "CVE": ("CVE", "https://www.cve.org/CVERecord?id={}"),
    "GHSA": ("GitHub", "https://github.com/advisories/{}"),
    "RUSTSEC": ("RustSec", "https://rustsec.org/advisories/{}.html"),
}


def git(*arguments) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *arguments], check=True, capture_output=True, text=True).stdout.strip()


def source_url(commit: str) -> str:
    return f"git+{REPOSITORY}@{commit}"


def with_portable_names(document, tree: str, commit: str):
    """cargo-cyclonedx names a crate of the workspace by its folder on this computer, and leaves a `+` in a package URL."""
    if isinstance(document, dict):
        return {key: with_portable_names(value, tree, commit) for key, value in document.items()}
    if isinstance(document, list):
        return [with_portable_names(value, tree, commit) for value in document]
    if not isinstance(document, str):
        return document
    if document.startswith("pkg:cargo/"):
        name, is_local, rest = document.partition("?download_url=file://")
        name = name.replace("+", "%2B")
        if not is_local:
            return name
        folder, _, file = rest.partition("#")
        subpath = os.path.normpath(os.path.join("bomsmith", folder, file))
        return f"{name}?vcs_url={quote(source_url(commit), safe=':/')}#{subpath}"
    return document.replace(f"path+file://{tree}", source_url(commit))


def edges_of_cargo_tree(lines) -> set:
    edges, path = set(), []
    for line in lines:
        depth, name, version = re.match(r"(\d+)(\S+) v(\S+)", line).groups()
        del path[int(depth):]
        if path:
            edges.add((path[-1], (name, version)))
        path.append((name, version))
    return edges


def with_used_crates(document, edges):
    """cargo-cyclonedx also lists optional crates that no enabled feature uses."""
    root = document["metadata"]["component"]
    crate_by_ref = {c["bom-ref"]: (c["name"], c["version"]) for c in [root, *document["components"]]}
    used = {crate for edge in edges for crate in edge}
    if missing := used - set(crate_by_ref.values()):
        raise SystemExit(f"cargo-cyclonedx left out {sorted(missing)}")
    dependencies = []
    for entry in document["dependencies"]:
        crate = crate_by_ref[entry["ref"]]
        if crate in used:
            targets = [ref for ref in entry.get("dependsOn", []) if (crate, crate_by_ref[ref]) in edges]
            dependencies.append({"ref": entry["ref"], **({"dependsOn": targets} if targets else {})})
    if sum(len(d.get("dependsOn", [])) for d in dependencies) != len(edges):
        raise SystemExit("cargo-cyclonedx left out a dependency")
    return {**document, "components": [c for c in document["components"] if crate_by_ref[c["bom-ref"]] in used], "dependencies": dependencies}


def check_out(tree: Path, commit: str):
    with subprocess.Popen(["git", "-C", str(ROOT), "archive", commit], stdout=subprocess.PIPE) as archive:
        subprocess.run(["tar", "-x", "-C", str(tree)], stdin=archive.stdout, check=True)
    if archive.returncode:
        raise SystemExit("git archive failed")


def declared_licenses(report) -> dict:
    """`reuse lint --json` also takes text such as "Copyright Example" in test data for a notice, so only the entries of REUSE.toml count."""
    by_path = {}
    for file in report["files"]:
        expressions, notices = ([e["value"] for e in file[key] if e["source_type"] == "reuse-toml"] for key in ("spdx_expressions", "copyrights"))
        names = [n.removeprefix("SPDX-FileCopyrightText: ") for n in notices]
        by_path[file["path"]] = {
            **({"licenses": [{"expression": " AND ".join(f"({e})" for e in expressions) if expressions[1:] else expressions[0], "acknowledgement": "declared"}]} if expressions else {}),
            **({"copyright": "\n".join(known)} if (known := [n for n in names if n != "NOASSERTION"]) else {}),
        }
    return by_path


def file_components(tree: Path, paths, licenses: dict) -> list:
    components = []
    for path in paths:
        file = tree / path
        components.append({
            "type": "file", "bom-ref": f"file:{path}", "name": path,
            **({"description": f"Symbolic link to {os.readlink(file)}"} if file.is_symlink() else {}),
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(file.read_bytes()).hexdigest()}],
            **licenses.get(str(file.resolve().relative_to(tree)), {}),
        })
    return components


def source_purl(commit: str) -> str:
    return f"pkg:github/kazuyoshiakiyama/bomsmith@{commit}"


def with_files(document, files, commit: str):
    source = {"type": "application", "bom-ref": source_url(commit), "name": document["metadata"]["component"]["name"], "version": commit,
              "description": "Source code of bomsmith: the files that Git tracks at the commit", "purl": source_purl(commit), "components": files}
    return {**document, "components": [*document["components"], source]}


def with_build(spdx3, document, commit: str):
    root = document["metadata"]["component"]
    ids = {e["software_packageUrl"]: e["spdxId"] for e in spdx3["@graph"] if "software_packageUrl" in e}
    source = ids[source_purl(commit)]
    namespace = source.partition("#")[0]

    def element(kind, fragment, **properties):
        return {"type": kind, "spdxId": f"{namespace}#{fragment}", "creationInfo": "_:creationinfo", **properties}

    build = element("build_Build", "build", name=root["name"], build_buildType=BUILD_TYPE,
                    build_parameter=[{"type": "DictionaryEntry", "key": "command", "value": BUILD_COMMAND}])
    ends = {"from": build["spdxId"], "scope": "build"}
    added = [build,
             element("LifecycleScopedRelationship", "build-input", **ends, relationshipType="hasInput", to=[source], completeness="incomplete"),
             element("LifecycleScopedRelationship", "build-output", **ends, relationshipType="hasOutput", to=[ids[c["purl"]] for c in [root, *root["components"]]])]

    def changed(own):
        if own.get("spdxId") == source:
            return {**own, "software_primaryPurpose": "source"}
        if own["type"] == "SpdxDocument":
            return {**own, "element": [*own["element"], *(e["spdxId"] for e in added)]}
        return own

    return {**spdx3, "@graph": [*map(changed, spdx3["@graph"]), *added]}


def crates_of(document) -> list:
    return [c for c in [document["metadata"]["component"], *document["components"]] if c["purl"].startswith("pkg:cargo/")]


def files_of(document) -> list:
    return [file for c in document["components"] for file in c.get("components", []) if file["type"] == "file"]


def generate(tree: Path, commit: str):
    lock = (tree / "Cargo.lock").read_bytes()
    subprocess.run(["cargo", "cyclonedx", "--manifest-path", str(tree / "bomsmith" / "Cargo.toml"), "--format", "json",
                    "--spec-version", "1.6", "--target", "all", "--override-filename", "sbom"],
                   check=True, env={**os.environ, "SOURCE_DATE_EPOCH": git("log", "-1", "--format=%ct", commit)})
    if (tree / "Cargo.lock").read_bytes() != lock:
        raise SystemExit("Cargo.lock does not fit the Cargo.toml files of the commit")
    listed = subprocess.run(["cargo", "tree", "--manifest-path", str(tree / "bomsmith" / "Cargo.toml"), "--edges", "normal,build", "--target", "all",
                             "--no-dedupe", "--prefix", "depth"], check=True, capture_output=True, text=True).stdout
    return with_used_crates(json.loads((tree / "bomsmith" / "sbom.json").read_text(encoding="utf-8")), edges_of_cargo_tree(listed.splitlines()))


def references(finding) -> list:
    known = [(name, *PAGES[name.partition("-")[0]]) for name in finding["names"] if name != finding["id"] and name.partition("-")[0] in PAGES]
    return [{"id": name, "source": {"name": source, "url": page.format(name)}} for name, source, page in known]


def with_vulnerabilities(document, findings, scanned: str):
    root = document["metadata"]["component"]
    crates = [root, *document["components"]]
    refs = {(c["name"], c["version"]): c["bom-ref"] for c in crates}
    by_crate = {}
    for finding in findings:
        if not finding["is_notice"]:
            by_crate.setdefault((finding["id"], finding["name"]), []).append(finding)
    vulnerabilities = [{
        "bom-ref": f"{name}/{crate}", "id": name, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{name}"},
        **({"references": others} if (others := references(same[0])) else {}),
        **({"description": same[0]["title"]} if same[0]["title"] else {}),
        **({"recommendation": f"Fixed in {same[0]['fixed']}"} if same[0]["fixed"] else {}),
        "affects": [{"ref": refs[f["name"], f["version"]]} for f in same],
    } for (name, crate), same in by_crate.items()]
    note = {"subjects": [root["bom-ref"]], "annotator": {"component": {"type": "application", "name": "scripts/self_sbom.py"}}, "timestamp": scanned,
            "text": f"Known vulnerabilities that OSV (https://osv.dev) lists for the {len(crates)} crates of this SBOM: {count(vulnerabilities)}"}
    return {**document, **({"vulnerabilities": vulnerabilities} if vulnerabilities else {}), "annotations": [note]}


def count(vulnerabilities) -> int:
    return len({v["id"] for v in vulnerabilities})


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    commit = git("rev-parse", "HEAD")
    with tempfile.TemporaryDirectory() as temporary:
        tree = Path(temporary).resolve()
        check_out(tree, commit)
        reuse = subprocess.run([*shlex.split(os.environ.get("REUSE", "reuse")), "--root", str(tree), "lint", "--json"], check=True, capture_output=True, text=True)
        files = file_components(tree, git("ls-tree", "-r", "-z", "--name-only", commit).split("\0")[:-1], declared_licenses(json.loads(reuse.stdout)))
        document = with_portable_names(generate(tree, commit), str(tree), commit)
        findings = osv.scan({osv.crate(c["name"], c["version"]): c["version"] for c in crates_of(document)})
        document = with_vulnerabilities(document, findings.values(), datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        document = with_files(document, files, commit)
        if "file://" in (text := json.dumps(document, ensure_ascii=False, indent=2)):
            raise SystemExit("the SBOM has a path of this computer")
        (out / CYCLONEDX).write_text(text + "\n", encoding="utf-8")
        bomsmith = os.environ.get("BOMSMITH", str(ROOT / "target" / "release" / "bomsmith"))
        report = str(tree / "report.json")

        def run(*command):
            subprocess.run([bomsmith, *map(str, command)], check=True)

        run("validate", "cdx", CONTEXT, out / CYCLONEDX, report)
        run("convert", "cdx", CONTEXT, out / CYCLONEDX, out / SPDX3, report, "--loss-list", tree / "losses.json", "--fail-on-loss")
        spdx3 = with_build(json.loads((out / SPDX3).read_text(encoding="utf-8")), document, commit)
        (out / SPDX3).write_text(json.dumps(spdx3, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        run("validate", "spdx3", CONTEXT, out / SPDX3, report)
    print(f"wrote {out / CYCLONEDX} and {out / SPDX3} for commit {commit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
