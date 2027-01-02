#!/usr/bin/env python3
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import patch_release as pr
from osv import crate

FAKE = """#!/bin/sh
echo "$(basename "$0") $*" >> "$LOG"
[ "$1 $2" = "pr list" ] && echo "[]"
[ "$1 $2" = "run list" ] && echo '[{"databaseId": 5}]'
[ "$1 $2" = "pr create" ] && [ -e "$LOG.fail" ] && exit 1
exit 0
"""


def lock(own="0.2.0", **versions):
    local = "".join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\n' for n, v in (("bomsmith", own), ("xtask", "0.0.0")))
    return "version = 4\n" + local + "".join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "{pr.REGISTRY}"\nchecksum = "{n}{v}"\n' for n, v in versions.items())


def manifest(version):
    return f'[workspace.package]\nversion = "{version}"\n\n[workspace.dependencies]\nbomsmith-check = {{ path = "crates/bomsmith-check", version = "={version}" }}\nother = {{ version = "0.2.0" }}\n'


def losses(version, other):
    return json.dumps({"toolVersion": version, "other": other})


def scan(versions):
    fixed_in = {"a": ("BAD-a", (1, 0, 2), False), "tool": ("BAD-tool", (9, 0, 0), False), "quiet": ("NOTE-quiet", (9, 0, 0), True)}
    return {(fixed_in[c.name][0], *c): {"id": fixed_in[c.name][0], "names": [fixed_in[c.name][0]], "name": c.name, "version": v, "is_notice": fixed_in[c.name][2]}
            for c, v in versions.items() if c.name in fixed_in and pr.numbers(v) < fixed_in[c.name][1]}


class Repository(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.main, self.tree = self.root / "main", self.root / "tree"
        self.addCleanup(os.chdir, os.getcwd())
        self.git("init", "-q", "--bare", "-b", "main", self.root / "origin", cwd=self.root)
        self.git("clone", "-q", self.root / "origin", self.main, cwd=self.root)
        os.chdir(self.main)
        self.git("checkout", "-q", "-b", "main")
        self.git("config", "user.name", "t")
        self.git("config", "user.email", "t@example.com")
        self.write(self.main, {"Cargo.lock": lock(a="1.0.1", b="1.0.0", tool="1.0.0", quiet="1.0.0"), "Cargo.toml": manifest("0.2.0"), "THIRD-PARTY.md": "| a | 1.0.1 | MIT |\n| b | 1.0.0 | MIT |\n",
                               "CHANGELOG.md": "# Changelog\n\n## Version 0.2.0\n\n- First.\n", "CHANGELOG.ja.md": f"# J\n\n{pr.in_japanese('## Version 0.2.0')}\n\n- J.\n", "src.rs": "code\n", "losses.json": losses("0.2.0", "0.2.0")})
        self.commit("release")
        for tag in ("v0.2.0", "v0.1.9", "v0.10"):
            self.git("tag", tag)
        self.write(self.main, {"Cargo.lock": lock(a="1.0.3", b="1.0.1", tool="1.0.0", quiet="1.0.0"), "src.rs": "a new feature\n"})
        self.commit("work after the release")
        self.git("push", "-q", "--all", "origin")
        (self.root / "bin").mkdir()
        self.newest = "0.2.0"
        for patch in (mock.patch.object(pr, "scan", scan), mock.patch.object(pr, "shipped_crates", lambda tree: {crate("a", "1.0.1"), crate("b", "1.0.0"), crate("quiet", "1.0.0")}),
                      mock.patch.object(pr, "fetch", lambda url: {"crate": {"max_version": self.newest}})):
            patch.start()
            self.addCleanup(patch.stop)

    def git(self, *command, cwd=None):
        return subprocess.run(["git", *map(str, command)], cwd=cwd or self.main, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, folder, files):
        for name, text in files.items():
            (folder / name).write_text(text)

    def commit(self, subject):
        self.git("add", ".")
        self.git("commit", "-q", "-m", subject)

    def reasons_for(self, **files):
        pr.check_out(self.tree, "v0.2.0")
        before, after = lock(a="1.0.1", b="1.0.0", tool="1.0.0", quiet="1.0.0"), lock("0.2.1", a="1.0.3", b="1.0.0", tool="1.0.0", quiet="1.0.0")
        pr.write_version(self.tree, "0.2.0", "0.2.1")
        changes = pr.changes_of(before, after)
        added = pr.section("0.2.1", changes, scan(pr.locked(before)))
        self.write(self.tree, {"Cargo.lock": after, "THIRD-PARTY.md": pr.with_new_versions((self.tree / "THIRD-PARTY.md").read_text(), changes),
                               "CHANGELOG.md": pr.with_section((self.tree / "CHANGELOG.md").read_text(), added),
                               "CHANGELOG.ja.md": pr.with_section((self.tree / "CHANGELOG.ja.md").read_text(), pr.in_japanese(added))})
        self.write(self.tree, files)
        return pr.reasons_to_stop(self.tree, "v0.2.0")


class Gate(Repository):
    def test_a_fix_with_its_version_and_changelog_passes_without_the_new_feature(self):
        self.assertEqual(self.reasons_for(), [])
        self.assertEqual((self.tree / "src.rs").read_text(), "code\n")
        self.assertEqual((self.tree / "losses.json").read_text(), losses("0.2.1", "0.2.0"))
        self.assertIn('other = { version = "0.2.0" }', (self.tree / "Cargo.toml").read_text())
        self.assertIn("## Version 0.2.1\n\n### Security\n\n- `a` is updated from 1.0.1 to 1.0.3. The update fixes BAD-a.\n\n## Version 0.2.0", (self.tree / "CHANGELOG.md").read_text())
        self.assertEqual((self.tree / "CHANGELOG.ja.md").read_text().count("\n## "), 2)

    def test_the_japanese_section_is_the_one_of_the_published_changelog(self):
        english, japanese = ((pathlib.Path(pr.__file__).parent.parent / name).read_text(encoding="utf-8") for name in ("CHANGELOG.md", "CHANGELOG.ja.md"))
        section = pr.section_of(english, "0.2.1")
        self.assertIn("RUSTSEC-2026-0650", section)
        self.assertIn("\n" + pr.in_japanese(section), japanese)

    def test_every_other_change_stops_the_release(self):
        fixed = {"a": "1.0.3", "b": "1.0.0", "tool": "1.0.0", "quiet": "1.0.0"}
        cases = {
            "src.rs has another change": {"src.rs": "changed\n"},
            "src.rs has another change than the version": {"src.rs": "code\r\n"},
            "new.rs is added": {"new.rs": "x\n"},
            "losses.json has another change": {"losses.json": losses("0.2.1", "0.2.1")},
            "Cargo.toml has another change": {"Cargo.toml": manifest("0.2.1") + 'c = "1"\n'},
            "version 0.3.0 is not the next patch version": {"Cargo.toml": manifest("0.3.0")},
            "version 0.2.2 is not the next patch version": {"Cargo.toml": manifest("0.2.2")},
            "CHANGELOG.md has another change": {"CHANGELOG.md": "# Changelog\n\n## Version 0.2.1\n\n- Fix.\n\n## Version 0.2.0\n\n- Another text.\n"},
            "CHANGELOG.ja.md has another change": {"CHANGELOG.ja.md": "# J\n\n- Another text.\n"},
            "the changelog did not change": {"CHANGELOG.ja.md": f"# J\n\n{pr.in_japanese('## Version 0.2.0')}\n\n- J.\n"},
            "THIRD-PARTY.md has another change": {"THIRD-PARTY.md": "| a | 1.0.3 | GPL |\n| b | 1.0.0 | MIT |\n"},
            "BAD-a is still in a 1.0.1": {"Cargo.lock": lock("0.2.1", **{**fixed, "a": "1.0.1"})},
            "no update fixes a known vulnerability": {"Cargo.lock": lock("0.2.1", **{**fixed, "a": "1.0.1", "b": "1.0.1"})},
            "from 1.0.1 to 1.1.0 is no patch update": {"Cargo.lock": lock("0.2.1", **{**fixed, "a": "1.1.0"})},
            "a 1.0.2 is not the version of main": {"Cargo.lock": lock("0.2.1", **{**fixed, "a": "1.0.2"})},
            "c is added or removed": {"Cargo.lock": lock("0.2.1", **fixed, c="1.0.0")},
            "a crate is not from crates.io": {"Cargo.lock": lock("0.2.1", **fixed).replace(pr.REGISTRY, "git+https://example.com/a", 1)},
            "another checksum": {"Cargo.lock": lock("0.2.1", **fixed).replace("b1.0.0", "other")},
            "the versions of bomsmith, xtask are not 0.2.1": {"Cargo.lock": lock("0.2.0", **fixed)},
        }
        for reason, files in cases.items():
            with self.subTest(reason):
                self.assertIn(reason, "; ".join(self.reasons_for(**files)))
                self.git("worktree", "remove", "--force", self.tree)

    def test_a_removed_file_or_a_new_mode_stops_the_release(self):
        for change in (lambda f: f.unlink(), lambda f: f.chmod(0o755)):
            self.reasons_for()
            change(self.tree / "src.rs")
            self.assertIn("src.rs is added, removed, or has another mode", pr.reasons_to_stop(self.tree, "v0.2.0"))
            self.git("worktree", "remove", "--force", self.tree)

    def test_a_release_by_hand_that_has_no_tag_stops_the_release(self):
        self.newest = "0.3.0"
        self.assertEqual(self.reasons_for(), ["crates.io has version 0.3.0, and the last tag is v0.2.0"])

    def test_the_tag_step_refuses_what_the_gate_refuses(self):
        self.reasons_for(**{"src.rs": "changed\n"})
        pr.gate(self.tree, self.root / "release")
        with self.assertRaises(SystemExit):
            pr.tag(self.tree, self.root / "release")
        self.assertNotIn("v0.2.1", self.git("ls-remote", "--tags", "origin"))

    def test_the_tag_has_the_files_that_passed_and_main_stays(self):
        self.reasons_for()
        before = self.git("ls-remote", "origin", "main")
        pr.gate(self.tree, self.root / "release")
        self.git("worktree", "remove", "--force", self.tree)
        pr.apply(self.tree, self.root / "release")
        pr.tag(self.tree, self.root / "release")
        self.assertEqual(self.git("show", "v0.2.1:Cargo.lock"), (self.tree / "Cargo.lock").read_text().strip())
        self.assertIn("refs/tags/v0.2.1", self.git("ls-remote", "--tags", "origin"))
        self.assertEqual(self.git("ls-remote", "origin", "main"), before)
        self.assertEqual(pr.last_release(), "v0.2.1")
        self.git("worktree", "remove", "--force", self.tree)
        pr.apply(self.tree, self.root / "release")
        first = self.git("rev-parse", "v0.2.1")
        with mock.patch.object(pr, "scan", side_effect=AssertionError):
            pr.tag(self.tree, self.root / "release")
        self.assertEqual(self.git("rev-parse", "v0.2.1"), first)
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=self.tree), self.git("rev-parse", "v0.2.1^{commit}"))
        self.git("tag", "--force", "v0.2.1", "main")
        with self.assertRaisesRegex(SystemExit, "other files"):
            pr.tag(self.tree, self.root / "release")


class Commands(Repository):
    def setUp(self):
        super().setUp()
        for name in ("cargo", "gh"):
            (self.root / "bin" / name).write_text(FAKE)
            (self.root / "bin" / name).chmod(0o755)
        environment = {"PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "LOG": str(self.root / "log"), "GITHUB_OUTPUT": str(self.root / "output")}
        patch = mock.patch.dict(os.environ, environment)
        patch.start()
        self.addCleanup(patch.stop)

    def log(self):
        path = self.root / "log"
        return path.read_text().splitlines() if path.exists() else []

    def prepared(self, missing=(), **versions):
        self.write(self.main, {"Cargo.lock": lock(**versions)})
        for path in ("output", "release/release.json"):
            (self.root / path).unlink(missing_ok=True)
        with mock.patch.object(pr, "missing_crates", lambda tree: (list(missing), [])):
            pr.prepare(self.tree, self.root / "release")
        self.git("worktree", "remove", "--force", self.tree)
        path = self.root / "release" / "release.json"
        outputs = dict(line.split("=", 1) for line in (self.root / "output").read_text().splitlines())
        self.assertEqual("waiting" in outputs, path.exists())
        return outputs["candidate"], outputs.get("waiting", "").removeprefix("The patch release stopped: ")

    def test_a_candidate_needs_a_fix_on_main(self):
        self.assertEqual(self.prepared(a="1.0.1"), ("false", ""))
        self.assertEqual(self.prepared(a="1.0.3"), ("true", ""))
        self.assertEqual(self.prepared(), ("true", ""))

    def test_a_fix_that_waits_for_another_one_is_reported(self):
        def scan_of_two(versions):
            return {**scan(versions), **{("BAD-b", *c): {"id": "BAD-b", "names": ["BAD-b"], "name": "b", "version": v, "is_notice": False} for c, v in versions.items() if c.name == "b"}}
        with mock.patch.object(pr, "scan", scan_of_two):
            self.assertEqual(self.prepared(a="1.0.3", b="1.0.0"), ("false", "main fixes a vulnerability of v0.2.0, but still has BAD-b"))

    def test_a_fix_of_one_of_two_vulnerabilities_in_a_crate_is_reported(self):
        def scan_of_two(versions):
            return {**scan(versions), **{("BAD-a2", *c): {"id": "BAD-a2", "names": ["BAD-a2"], "name": "a", "version": v, "is_notice": False} for c, v in versions.items() if c.name == "a"}}
        with mock.patch.object(pr, "scan", scan_of_two):
            self.assertEqual(self.prepared(a="1.0.1"), ("false", ""))
            self.assertEqual(self.prepared(a="1.0.3"), ("false", "main fixes a vulnerability of v0.2.0, but still has BAD-a2"))

    def test_a_release_that_is_not_finished_is_reported_until_it_is(self):
        self.assertEqual(self.prepared(missing=["bomsmith"], a="1.0.3"), ("false", "crates.io does not have bomsmith in the version of v0.2.0"))
        self.git("tag", "v0.2.1")
        self.assertEqual(self.prepared(a="1.0.3"), ("false", "the changelog on main has no section for v0.2.1"))

    def test_publish_leaves_out_what_crates_io_has(self):
        members = {"packages": [{"name": n, "version": "0.2.1", "publish": p} for n, p in (("one", None), ("two", None), ("xtask", []))]}
        there = {"one": ["0.2.1"], "two": ["0.2.0"]}
        real = pr.run
        with mock.patch.object(pr, "run", lambda *c, **o: json.dumps(members) if c[:2] == ("cargo", "metadata") else real(*c, **o)), \
                mock.patch.object(pr, "fetch", lambda url: {"versions": [{"num": v} for v in there[url.split("/")[-2]]]}):
            pr.publish(self.main, "--dry-run")
            there["two"].append("0.2.1")
            pr.publish(self.main)
        self.assertEqual(self.log(), ["cargo publish --workspace --locked --no-verify --exclude one --exclude xtask --dry-run"])

    def test_record_proposes_the_version_and_the_changelog_and_does_not_push_to_main(self):
        self.write(self.main, {"CHANGELOG.md": "# Changelog\n\n## Unreleased\n\n- New.\n\n## Version 0.2.0\n\n- First.\n"})
        self.commit("changelog")
        before = self.git("ls-remote", "origin", "main")
        (self.root / "release").mkdir()
        (self.root / "release" / "release.json").write_text(json.dumps({"from": "0.2.0", "to": "0.2.1", "section": "## Version 0.2.1\n\n- Fix.\n\n", "reasons": []}))
        (self.root / "log.fail").touch()
        with self.assertRaises(subprocess.CalledProcessError):
            pr.record(self.root / "release")
        (self.root / "log.fail").unlink()
        self.git("checkout", "-q", "--detach", "origin/main")
        pr.record(self.root / "release")
        self.assertEqual(self.git("show", "origin/patch-release/0.2.1:CHANGELOG.md"), "# Changelog\n\n## Unreleased\n\n- New.\n\n## Version 0.2.1\n\n- Fix.\n\n## Version 0.2.0\n\n- First.")
        self.assertEqual(self.git("show", "origin/patch-release/0.2.1:CHANGELOG.ja.md"), pr.in_japanese("# J\n\n## Version 0.2.1\n\n- Fix.\n\n## Version 0.2.0\n\n- J."))
        self.assertEqual(self.git("show", "origin/patch-release/0.2.1:src.rs"), "a new feature")
        self.assertEqual(self.git("ls-remote", "origin", "main"), before)
        self.assertTrue(any(line.startswith("gh pr create --base main --head patch-release/0.2.1") for line in self.log()))
        head = self.git("rev-parse", "origin/patch-release/0.2.1")
        self.assertTrue(any(line.startswith(f"gh run list --workflow ci.yml --commit {head} --event pull_request --user github-actions[bot] --status action_required") for line in self.log()))
        self.assertEqual(self.log()[-1], "gh run delete 5")


if __name__ == "__main__":
    unittest.main()
