#!/usr/bin/env python3
"""Release a fix of a vulnerable dependency as a patch version, for .github/workflows/patch-release.yml.

Usage:
  scripts/patch_release.py prepare <tree> <dir>      Check out the last release into <tree>, and make the next patch version there, or write to <dir>/release.json why not.
  scripts/patch_release.py gate <tree> <dir>         Compare <tree> with the last release, and write <dir>/release.json and <dir>/release.patch.
  scripts/patch_release.py apply <tree> <dir>        Check out the last release into <tree>, and commit <dir>/release.patch.
  scripts/patch_release.py tag <tree> <dir>          Pass the gate again, and push the tag.
  scripts/patch_release.py publish <tree> [OPTION]...  Publish each crate that crates.io does not have in this version.
  scripts/patch_release.py record <dir>              Open a pull request that brings the version and its changelog to main.
  scripts/patch_release.py notify <dir>              Write the GitHub issue. $NEEDS holds the results of the jobs.
Run it at the root of a checkout of main with every tag. It needs cargo and the network. record and notify need gh.
"""

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from dependency_update import LOCK, THIRD_PARTY, changes_of, locked, numbers, only_in, plain, run, set_output, use_bot_identity, with_new_versions
from osv import crate, fetch, scan

MANIFEST = Path("Cargo.toml")
CHANGELOG = Path("CHANGELOG.md")
LABEL = "patch-release"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def last_release() -> str:
    tags = [t for t in run("git", "tag", "--list", "v*").split() if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    return max(tags, key=lambda t: numbers(t[1:]))


def next_patch(version: str) -> str:
    major, minor, patch = numbers(version)
    return f"{major}.{minor}.{patch + 1}"


def text_of(path: Path) -> str:
    """Unlike read_text, this keeps the line endings."""
    return path.read_bytes().decode("utf-8", "surrogateescape")


def text_at(commit: str, name) -> str:
    return subprocess.run(["git", "show", f"{commit}:{name}"], check=True, stdout=subprocess.PIPE).stdout.decode("utf-8", "surrogateescape")


def write(path: Path, text: str):
    path.write_bytes(text.encode("utf-8", "surrogateescape"))


def write_release(folder: Path, **release):
    folder.mkdir(parents=True, exist_ok=True)
    set_output("stopped", str(bool(release["reasons"])).lower())
    (folder / "release.json").write_text(json.dumps(release, indent=1) + "\n", encoding="utf-8")


def read_release(folder: Path) -> dict:
    return json.loads((folder / "release.json").read_text(encoding="utf-8"))


def version_of(manifest: str) -> str:
    return tomllib.loads(manifest)["workspace"]["package"]["version"]


def with_version(text: str, old: str, new: str) -> str:
    old = re.escape(old)
    return re.sub(rf'(?m)^(version = "){old}("$)|(\{{ path = "crates/[^"]+", version = "=){old}(")|("toolVersion": "){old}(")',
                  lambda m: f"{m[1] or m[3] or m[5]}{new}{m[2] or m[4] or m[6]}", text)


def shipped_crates(tree: Path) -> set:
    lines = run("cargo", "tree", "--locked", "--package", "bomsmith", "--edges", "normal,build", "--target", "all", "--prefix", "none", "--format", "{p}", cwd=tree)
    return {crate(name, version[1:]) for name, version, *_ in (line.split() for line in lines.splitlines() if line)}


def known(versions: dict) -> dict:
    return {key: f for key, f in scan(versions).items() if not f["is_notice"]}


def shipped_vulnerabilities(tree: Path) -> dict:
    shipped = shipped_crates(tree)
    return known({c: v for c, v in locked((tree / LOCK).read_text(encoding="utf-8")).items() if c in shipped})


def section(version: str, changes: list, findings: dict) -> str:
    lines = []
    for change in changes:
        fixed = sorted(f["id"] for f in findings.values() if (f["name"], f["version"]) == (change["name"], change["from"]))
        lines.append(f"- `{change['name']}` is updated from {change['from']} to {change['to']}." + (f" The update fixes {', '.join(fixed)}." if fixed else "") + "\n")
    return f"## Version {version}\n\n### Security\n\n{''.join(lines)}\n"


def with_section(changelog: str, text: str) -> str:
    return re.sub(r"(?m)^(?=## Version )", lambda _: text, changelog, count=1)


def write_version(tree: Path, old: str, new: str):
    for name in run("git", "grep", "--files-with-matches", "--fixed-strings", old, cwd=tree).splitlines():
        path = tree / name
        if path.name != LOCK.name and (text := text_of(path)) != (changed := with_version(text, old, new)):
            write(path, changed)


def check_out(tree: Path, tag: str):
    run("git", "worktree", "add", "--quiet", "--detach", tree, tag)


def missing_crates(tree: Path) -> tuple:
    """The crates to publish that crates.io does not have in the version of the tree, and all others of the workspace."""
    missing, others = [], []
    for package in json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", "--locked", cwd=tree))["packages"]:
        is_there = package["publish"] == [] or any(v["num"] == package["version"] for v in fetch(f"https://crates.io/api/v1/crates/{package['name']}/versions")["versions"])
        (others if is_there else missing).append(package["name"])
    return missing, others


def unfinished(tree: Path, tag: str) -> list:
    missing, _ = missing_crates(tree)
    reasons = [f"crates.io does not have {', '.join(missing)} in the version of {tag}"] if missing else []
    if f"\n## Version {tag[1:]}\n" not in text_of(CHANGELOG):
        reasons.append(f"the changelog on main has no section for {tag}")
    return reasons


def prepare(tree: Path, folder: Path):
    tag = last_release()
    check_out(tree, tag)
    set_output("candidate", "false")
    if reasons := unfinished(tree, tag):
        write_release(folder, reasons=reasons)
        print("\n".join(reasons))
        return
    old, new = tag[1:], next_patch(tag[1:])
    on_main = locked(LOCK.read_text(encoding="utf-8"))
    before = (tree / LOCK).read_text(encoding="utf-8")
    findings = shipped_vulnerabilities(tree)
    vulnerable = {crate(f["name"], f["version"]): f["version"] for f in findings.values()}
    left = known({c: on_main[c] for c in vulnerable if c in on_main})
    if not only_in(findings, left):
        print(f"{tag} has {len(findings)} known vulnerabilities, and main has no fix for them. There is nothing to release.")
        return
    if left:
        reason = f"main fixes a vulnerability of {tag}, but still has {', '.join(sorted(f['id'] for f in left.values()))}"
        write_release(folder, reasons=[reason])
        print(reason)
        return
    for target, version in vulnerable.items():
        if target in on_main:
            subprocess.run(["cargo", "update", "--quiet", f"{target.name}@{version}", "--precise", on_main[target]], cwd=tree, check=False)
    changes = changes_of(before, (tree / LOCK).read_text(encoding="utf-8"))
    write_version(tree, old, new)
    run("cargo", "update", "--quiet", "--workspace", cwd=tree)
    for path, change in ((THIRD_PARTY, lambda t: with_new_versions(t, changes)), (CHANGELOG, lambda t: with_section(t, section(new, changes, findings)))):
        write(tree / path, change(text_of(tree / path)))
    set_output("candidate", "true")


def packages(lock: str) -> dict:
    return {(p["name"], p["version"]): p for p in tomllib.loads(lock)["package"]}


def reasons_in_lock(before: str, after: str, on_main: dict, old: str, new: str) -> list:
    changes = changes_of(before, after)
    reasons = []
    for change in changes:
        name, start, end = change["name"], change["from"], change["to"]
        if not start or not end:
            reasons.append(f"{name} is added or removed")
        elif numbers(start)[:2] != numbers(end)[:2] or numbers(start) >= numbers(end) or "-" in end.split("+")[0]:
            reasons.append(f"the update of {name} from {start} to {end} is no patch update")
        elif on_main.get(crate(name, end)) != end:
            reasons.append(f"{name} {end} is not the version of main")
    if not known({crate(c["name"], c["from"]): c["from"] for c in changes if c["from"]}):
        reasons.append("no update fixes a known vulnerability")
    first, last = packages(before), packages(after)
    if any(p.get("source", REGISTRY) != REGISTRY for p in last.values()):
        reasons.append("a crate is not from crates.io")
    local = sorted(name for (name, _), p in first.items() if "source" not in p)
    expected = sorted((name, new if version == old else version) for (name, version), p in first.items() if "source" not in p)
    if sorted(key for key, p in last.items() if "source" not in p) != expected:
        reasons.append(f"the versions of {', '.join(local)} are not {new}")
    same = {key for key in first.keys() & last.keys() if "source" in first[key]}
    if any(first[key].get("checksum") != last[key].get("checksum") for key in same):
        reasons.append("a crate has another checksum in the same version")
    return reasons


def reasons_to_stop(tree: Path, tag: str) -> list:
    old, new = tag[1:], next_patch(tag[1:])
    reasons = []
    if (version := version_of((tree / MANIFEST).read_text(encoding="utf-8"))) != new:
        reasons.append(f"version {version} is not the next patch version after {old}")
    newest = fetch("https://crates.io/api/v1/crates/bomsmith")["crate"]["max_version"]
    if newest not in (old, new):
        reasons.append(f"crates.io has version {newest}, and the last tag is {tag}")
    run("git", "add", "--all", cwd=tree)
    changed = [line.split(maxsplit=5) for line in run("git", "diff", "--cached", "--raw", "--no-renames", tag, cwd=tree).splitlines()]
    for mode, new_mode, _, _, status, name in changed:
        if status != "M" or mode[1:] != new_mode:
            reasons.append(f"{name} is added, removed, or has another mode")
            continue
        before, after = text_at(tag, name), text_of(tree / name)
        if name == str(LOCK):
            reasons += reasons_in_lock(before, after, locked(LOCK.read_text(encoding="utf-8")), old, new)
        elif name == str(THIRD_PARTY):
            if after != with_new_versions(before, changes_of(text_at(tag, LOCK), text_of(tree / LOCK))):
                reasons.append(f"{name} has another change than the versions of the crates")
        elif name == str(CHANGELOG):
            added = re.search(rf"(?ms)^## Version {re.escape(new)}\n.*?(?=^## Version )", after)
            if not added or after.replace(added[0], "", 1) != before:
                reasons.append(f"{name} has another change than a section for {new}")
        elif after != with_version(before, old, new):
            reasons.append(f"{name} has another change than the version")
    if not {str(LOCK), str(MANIFEST), str(CHANGELOG)} <= {name for *_, name in changed}:
        reasons.append("the lock file, the version, or the changelog did not change")
    try:
        reasons += [f"{f['id']} is still in {f['name']} {f['version']}" for f in shipped_vulnerabilities(tree).values()]
    except subprocess.CalledProcessError:
        reasons.append("Cargo.lock does not fit the manifests")
    return reasons


def gate(tree: Path, folder: Path):
    tag = last_release()
    reasons = reasons_to_stop(tree, tag)
    new = next_patch(tag[1:])
    text = (tree / CHANGELOG).read_text(encoding="utf-8")
    added = re.search(rf"(?ms)^## Version {re.escape(new)}\n.*?(?=^## Version )", text)
    write_release(folder, **{"from": tag[1:], "to": new, "section": added[0] if added else "", "reasons": reasons})
    (folder / "release.patch").write_bytes(subprocess.run(["git", "diff", "--cached", "--binary", tag], cwd=tree, check=True, stdout=subprocess.PIPE).stdout)
    set_output("ready", str(not reasons).lower())
    print("\n".join(["The gate stops the release:", *(f"- {r}" for r in reasons)]) if reasons else f"The gate lets {new} pass.")


def apply(tree: Path, folder: Path):
    release = read_release(folder)
    check_out(tree, f"v{release['from']}")
    use_bot_identity()
    run("git", "apply", "--index", (folder / "release.patch").resolve(), cwd=tree)
    run("git", "commit", "--quiet", "-m", f"Prepare version {release['to']}", "-m", "The workflow patch-release made this commit.", cwd=tree)


def tag(tree: Path, folder: Path):
    release = read_release(folder)
    name = f"v{release['to']}"
    if run("git", "tag", "--list", name):
        if run("git", "rev-parse", f"{name}^{{tree}}") != run("git", "rev-parse", "HEAD^{tree}", cwd=tree):
            raise SystemExit(f"::error::The tag {name} exists with other files.")
        print(f"The tag {name} exists with these files.")
        run("git", "checkout", "--quiet", "--detach", name, cwd=tree)
        return
    if reasons := reasons_to_stop(tree, f"v{release['from']}"):
        raise SystemExit("::error::The gate stops the release: " + "; ".join(reasons))
    run("git", "tag", "--annotate", name, "-m", f"bomsmith {release['to']}", cwd=tree)
    run("git", "push", "origin", f"refs/tags/{name}", cwd=tree)


def publish(tree: Path, *options):
    missing, others = missing_crates(tree)
    print(f"crates.io does not have {missing}")
    if not missing:
        return
    # Without a build here, no code of a crate can read the token.
    subprocess.run(["cargo", "publish", "--workspace", "--locked", "--no-verify", *(part for name in others for part in ("--exclude", name)), *options], cwd=tree, check=True)


def record(folder: Path):
    release = read_release(folder)
    old, new = release["from"], release["to"]
    if version_of(text_of(MANIFEST)) != old:
        raise SystemExit(f"::error::main is not at version {old}, so a person must add the changelog of {new}.")
    branch, title = f"patch-release/{new}", f"Record version {new} on main"
    if not run("git", "ls-remote", "origin", f"refs/heads/{branch}"):
        write_version(Path("."), old, new)
        write(CHANGELOG, with_section(text_of(CHANGELOG), release["section"]))
        run("cargo", "update", "--quiet", "--workspace")
        use_bot_identity()
        run("git", "commit", "--quiet", "--all", "-m", title)
        run("git", "push", "origin", f"HEAD:refs/heads/{branch}")
    if not json.loads(run("gh", "pr", "list", "--head", branch, "--state", "all", "--json", "number")):
        run("gh", "pr", "create", "--base", "main", "--head", branch, "--title", title, "--body", f"Version {new} is on crates.io. This change brings its number and its changelog to main.")
    run("gh", "workflow", "run", "ci.yml", "--ref", branch)


def notify(folder: Path):
    needs = json.loads(os.environ["NEEDS"])
    release = read_release(folder) if (folder / "release.json").exists() else {"reasons": []}
    lines = [f"{plain(r)}." for r in release["reasons"]] + [f"`{job}` did not succeed." for job, state in needs.items() if state["result"] in ("failure", "cancelled")]
    if needs["prepare"]["outputs"].get("stopped") == "true" and not release["reasons"]:
        lines.append("The gate stopped the release. The summary of the run has the reasons.")
    if needs["release"]["result"] == "failure":
        lines.append("The tag or a part of the crates can be public. Look at crates.io, and then run the failed jobs of this run again. A second run publishes only the missing crates.")
    issues = json.loads(run("gh", "issue", "list", "--label", LABEL, "--state", "open", "--limit", "1", "--json", "number,body"))
    if not lines:
        if issues:
            run("gh", "issue", "close", issues[0]["number"], "--comment", "Nothing waits for you.")
        return
    url = f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    text = f"The automatic patch release stopped. You decide what happens next.\n\n{''.join(f'- {line}{chr(10)}' for line in lines)}"
    if not issues:
        run("gh", "label", "create", LABEL, "--description", "Opened by the workflow patch-release", "--force")
        run("gh", "issue", "create", "--title", "A patch release needs you", "--label", LABEL, "--assignee", os.environ["GITHUB_REPOSITORY_OWNER"], "--body", f"{text}\nRun: {url}\n")
    elif not issues[0]["body"].startswith(text):
        run("gh", "issue", "edit", issues[0]["number"], "--body", f"{text}\nRun: {url}\n")
        run("gh", "issue", "comment", issues[0]["number"], "--body", "The state changed.")


def main() -> int:
    steps = {"prepare": prepare, "gate": gate, "apply": apply, "tag": tag, "publish": publish, "record": record, "notify": notify}
    if len(sys.argv) < 3 or sys.argv[1] not in steps:
        print(__doc__)
        return 2
    steps[sys.argv[1]](*(a if a.startswith("--") else Path(a) for a in sys.argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
