#!/usr/bin/env python3
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import threading
import tomllib
import unittest
from unittest import mock

import dependency_update as du
import osv

SCRIPT = pathlib.Path(du.__file__).resolve()
NEWEST = {"a": "1.0.3", "b": "1.1.0", "c": "0.3.1", "d": "0.3.1", "e": "1.0.1", "f": "1.1.0", "g": "2.6.4", "h": "2.6.0", "young": "1.0.1"}
OLD = {"a": "1.0.1", "b": "1.0.0", "c": "0.3.0", "d": "0.3.0", "e": "1.0.0", "f": "1.0.0", "g": "2.5.0", "h": "2.5.0", "young": "1.0.0", "still": "2.0.0"}
OLD_ENOUGH = {"a": ["1.0.1", "1.0.2"], "b": ["1.1.0"], "c": ["0.3.1"], "d": ["0.3.1"], "e": ["1.0.1"], "f": ["1.1.0", "1.0.5"], "g": ["2.8.1", "2.6.3"], "h": ["2.8.1", "2.6.0"], "added": ["1.0.0"]}
FORBIDDEN = ("2.8.1",)


def lock_text(versions) -> str:
    links = {"c": 'dependencies = ["d", "h"]\n'}
    return "version = 4\n" + "".join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "registry"\n{links.get(n, "")}' for n, v in versions.items())


def finding(name, version):
    return {(f"CVE-{name}", *du.crate(name, version)): {"id": f"CVE-{name}", "names": [f"CVE-{name}"], "name": name, "version": version, "is_notice": False, "fixed": "", "title": "t"}}


class Update(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        du.LOCK.write_text(lock_text(OLD))

    def cargo_update(self, *command):
        versions = {c.name: v for c, v in du.locked(du.LOCK.read_text()).items()}
        names = {part.partition("@")[0] for part in command[3:] if "@" in part} or set(NEWEST)
        if len(names & {"c", "d"}) == 1 or command[-1] in FORBIDDEN:
            raise subprocess.CalledProcessError(101, command)
        chosen = {name: command[-1] for name in names} if "--precise" in command else NEWEST
        versions.update({name: chosen[name] for name in names & NEWEST.keys()})
        if "e" in names:
            versions["added"] = "1.0.0"
        du.LOCK.write_text(lock_text(versions))

    def update(self, fixed_in=()):
        def scan(versions):
            return {k: v for c, version in versions.items() if c.name in dict(fixed_in) and du.numbers(version) < du.numbers(dict(fixed_in)[c.name])
                    for k, v in finding(c.name, version).items()}
        with mock.patch.object(du, "run", self.cargo_update), mock.patch.object(du, "scan", scan), \
                mock.patch.object(du, "usable_versions", lambda name: frozenset(OLD_ENOUGH.get(name, []))):
            updates, proposals, self.waiting, self.ripening, left = du.update({du.Crate("a", "1"): "1.0.1", du.Crate("b", "1"): "1.0.0"}, scan(du.locked(du.LOCK.read_text())))
        return {u["name"]: u for u in updates}, {tuple(c["name"] for c in p["changes"]): p for p in proposals.values()}, left

    def test_a_minor_update_goes_unless_the_crate_is_shipped(self):
        updates, proposals, _ = self.update()
        self.assertEqual(set(updates), {"a", "c", "d", "f", "h"})
        self.assertEqual((updates["f"]["to"], updates["a"]["to"]), ("1.1.0", "1.0.2"))
        self.assertEqual({names: p["reasons"] for names, p in proposals.items()}, {
            ("b",): ["b is part of bomsmith, and its minor update fixes no known vulnerability"], ("added", "e"): ["added adds a crate"]})
        self.assertEqual(self.waiting, {"dependency-update/g-2"})
        self.assertEqual(proposals["b",]["branch"], "dependency-update/b-1")
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("b", "1")], "1.0.0")
        self.assertTrue(updates["a"]["shipped"])
        self.assertFalse(updates["c"]["shipped"])

    def test_a_fix_goes_although_it_is_minor_or_young(self):
        updates, proposals, left = self.update([("b", "1.1.0"), ("young", "1.0.1")])
        self.assertEqual((updates["b"]["fixes"], updates["young"]["fixes"], left), (["CVE-b"], ["CVE-young"], {}))
        self.assertNotIn(("b",), proposals)

    def test_a_fix_uses_a_young_version_only_when_no_older_one_has_it(self):
        self.assertEqual(self.update([("a", "1.0.2")])[0]["a"]["to"], "1.0.2")
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("a", "1")], "1.0.2")
        du.LOCK.write_text(lock_text(OLD))
        self.update([("a", "1.0.3")])
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("a", "1")], "1.0.3")

    def test_a_young_fix_waits_when_the_requirement_allows_an_older_one(self):
        self.assertEqual(self.update([("g", "2.6.1")])[0]["g"]["to"], "2.6.3")

    def test_a_crate_that_moves_only_with_others_is_fixed_although_another_one_waits(self):
        updates, proposals, left = self.update([("c", "0.3.1")])
        self.assertEqual((updates["c"]["fixes"], updates["d"]["to"], left), (["CVE-c"], "0.3.1", {}))

    def test_a_fix_that_is_only_too_young_is_known_as_such(self):
        with mock.patch.dict(OLD_ENOUGH, {"c": [], "d": []}):
            left = self.update([("c", "0.3.1")])[2]
        self.assertEqual((list(left), self.ripening), ([("CVE-c", "c", "0.3")], {("CVE-c", "c", "0.3")}))
        self.update([("still", "9.0.0")])
        self.assertEqual(self.ripening, set())

    def test_a_vulnerability_without_an_update_stays_in_the_list(self):
        self.assertEqual(list(self.update([("still", "9.0.0")])[2]), [("CVE-still", "still", "2")])


class Plan(unittest.TestCase):
    def test_only_a_vulnerability_without_any_way_to_a_fix_needs_the_owner(self):
        names = ("fixed", "proposed", "young", "notice", "open")
        findings = {k: {**v, "is_notice": n == "notice"} for n in names for k, v in finding(n, "1.0.0").items()}
        key = {n: (f"CVE-{n}", *du.crate(n, "1.0.0")) for n in names}
        proposals = {"lock": {"branch": "x", "reasons": [], "changes": [{"name": "proposed", "from": "1.0.0", "to": "1.1.0", "fixes": ["CVE-proposed"]}]}}
        left = {k: v for k, v in findings.items() if k != key["fixed"]}
        self.addCleanup(os.chdir, os.getcwd())
        with tempfile.TemporaryDirectory() as folder, mock.patch.multiple(
                du, shipped_crates=lambda _: {}, scan=lambda _: findings, context_of=lambda _: {}, update=lambda *_: ([], proposals, set(), {key["young"]}, left)):
            os.chdir(folder)
            du.LOCK.write_text(lock_text({"other": "1.0.0"}))
            du.THIRD_PARTY.write_text("")
            with mock.patch.dict(os.environ, GITHUB_OUTPUT="output", GITHUB_STEP_SUMMARY="summary"):
                du.plan(pathlib.Path("plan"))
            output, summary = pathlib.Path("output").read_text(), pathlib.Path("summary").read_text()
            entries = json.loads(pathlib.Path("plan/plan.json").read_text())["vulnerabilities"]
        self.assertEqual({v["name"]: (v["is_left"], v["needs_owner"]) for v in entries},
                         {"fixed": (False, False), "proposed": (True, False), "young": (True, False), "notice": (True, False), "open": (True, True)})
        self.assertEqual(output, "unfixed=true\nwaiting=No update fixes CVE-open in open 1.0.0\n")
        self.assertEqual(re.findall("`CVE-([a-z]+)` in", summary), ["proposed", "young", "notice", "open"])
        self.assertEqual([v["name"] for v in du.unfixed({"vulnerabilities": entries})], ["proposed", "young", "open"])


class Confirm(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.chdir, os.getcwd())

    def confirm(self, versions, found, left=(), **values):
        vulnerabilities = [{"id": f"alias-{n}", "names": [f"CVE-{n}", f"alias-{n}"], "name": n, "version": "1.0.0", "is_left": n in left} for n in ("a", "b")]
        plan = {"vulnerabilities": vulnerabilities, "updates": [{"name": "a", "from": "1.0.0", "to": "1.0.1"}, {"name": "gone", "from": "1.0.0", "to": None}]}
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, GITHUB_OUTPUT="output"):
            os.chdir(folder)
            pathlib.Path("plan.json").write_text(json.dumps(plan))
            du.LOCK.write_text(lock_text(versions))
            scans = []
            with mock.patch.object(du, "scan", lambda v: scans.append(v) or {k: {**f, **values} for name in found for k, f in finding(name, v[du.crate(name, "1.0.0")]).items()}):
                try:
                    du.confirm(pathlib.Path("."))
                finally:
                    self.assertEqual(scans, [du.locked(lock_text(versions))])
                    self.waiting = pathlib.Path("output").read_text() if pathlib.Path("output").exists() else ""

    def test_an_update_goes_only_when_the_second_scan_no_longer_has_its_vulnerability(self):
        versions = {"a": "1.0.1", "b": "1.0.0", "other": "1.0.0"}
        self.confirm(versions, [])
        self.confirm(versions, ["b"], left=["b"])
        with self.assertRaises(SystemExit):
            self.confirm(versions, ["a"])
        self.assertIn("OSV lists CVE-a in a 1.0.1 after the tests", self.waiting)

    def test_a_known_vulnerability_that_the_update_leaves_or_one_of_another_crate_does_not_hold_it(self):
        self.confirm({"a": "1.0.1", "b": "1.0.0", "other": "1.0.0"}, ["a", "other"], left=["a"])
        self.confirm({"a": "1.0.1"}, ["a"], is_notice=True)


class Scan(unittest.TestCase):
    def scan(self, *answers):
        entries = {"GHSA-1": {"aliases": ["RUSTSEC-1", "CVE-1"]}, "RUSTSEC-1": {"aliases": ["GHSA-1"]}, "RUSTSEC-2": {}}
        affected = [{"package": {"name": "a"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.2"}]}]}]

        def fetch(url, body=None):
            return {"results": list(answers)} if body else {"summary": "s", "affected": affected, **entries[url.rpartition("/")[2]]}
        osv.advisory.cache_clear()
        self.addCleanup(osv.advisory.cache_clear)
        with mock.patch.object(osv, "fetch", fetch):
            return du.scan({du.Crate("a", "1"): "1.0.1+x"})

    def test_two_names_of_one_vulnerability_count_once(self):
        found = self.scan({"vulns": [{"id": "GHSA-1"}, {"id": "RUSTSEC-1"}, {"id": "RUSTSEC-2"}]})
        self.assertEqual([(v["id"], v["fixed"]) for v in found.values()], [("GHSA-1", "1.0.2"), ("RUSTSEC-2", "1.0.2")])
        other_name = self.scan({"vulns": [{"id": "RUSTSEC-1"}]})
        self.assertEqual(du.only_in(other_name, found), [])
        self.assertEqual([key[0] for key in du.only_in(found, other_name)], ["RUSTSEC-2"])

    def test_the_fix_of_either_name_counts(self):
        def fetch(url, body=None):
            if body:
                return {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "RUSTSEC-1"}]}]}
            is_first = url.endswith("GHSA-1")
            return {"aliases": [] if is_first else ["GHSA-1"], "affected": [{"package": {"name": "a"}, "database_specific": {} if is_first else {"informational": "notice"},
                    "ranges": [{"events": [{"last_affected": "1.0.1"} if is_first else {"fixed": "1.0.2"}]}]}]}
        osv.advisory.cache_clear()
        self.addCleanup(osv.advisory.cache_clear)
        with mock.patch.object(osv, "fetch", fetch):
            [found] = osv.scan({osv.Crate("a", "1"): "1.0.1"}).values()
        self.assertEqual((found["fixed"], found["is_notice"]), ("1.0.2", False))

    def test_no_crate_needs_no_answer(self):
        with mock.patch.object(osv, "fetch", side_effect=AssertionError):
            self.assertEqual(osv.scan({}), {})

    def test_an_incomplete_answer_is_no_clean_result(self):
        for answers in ([], [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "x"}]):
            with self.assertRaises(SystemExit):
                self.scan(*answers)


class Rules(unittest.TestCase):
    def held(self, old, new, fixes=()):
        return du.why_held({"from": old, "to": new, "fixes": list(fixes), "shipped": True})

    def test_versions(self):
        self.assertIsNone(self.held("0.3.5", "0.3.6"))
        self.assertIsNone(self.held("1.0.9+a", "1.0.10+b"))
        self.assertIn("older", self.held("1.0.10", "1.0.9", ["CVE"]))
        self.assertIn("prerelease", self.held("1.0.0", "1.0.1-rc.1", ["CVE"]))
        self.assertNotEqual(du.crate("x", "0.3.1"), du.crate("x", "0.4.0"))

    def test_the_table_changes_only_the_row_of_the_same_version(self):
        table = "| sha2 | 0.11.3 | MIT |\n| sha2 | 0.10.9 | MIT |\n| toml | 1.2.3 | MIT |\n"
        updates = [{"name": "sha2", "from": "0.10.9", "to": "0.10.10"}, {"name": "toml", "from": "1.2.3+spec", "to": "1.2.4+spec"}]
        self.assertEqual(du.with_new_versions(table, updates), "| sha2 | 0.11.3 | MIT |\n| sha2 | 0.10.10 | MIT |\n| toml | 1.2.4 | MIT |\n")


def needs(**results):
    state = {job: {"result": "success", "outputs": {}} for job in ("plan", "triage", "check", "pyshacl", "publish", "watch", "propose")}
    for job, value in results.items():
        state[job].update(value)
    return state


def draft(name, crate, explanation, version="1.0.1"):
    return {"id": name, "name": crate, "version": version, "reach": "not_reached", "explanation": explanation, "justification": "vulnerableCodeNotPresent"}


class ShippedCrates(unittest.TestCase):
    def test_the_sbom_comes_from_the_files_of_the_commit(self):
        def generate(tree, commit):
            self.assertTrue((tree / "bomsmith/Cargo.toml").exists())
            return {"components": [{"name": p["name"], "version": p["version"]} for p in tomllib.loads((tree / "Cargo.lock").read_text())["package"]]}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(du.self_sbom, "generate", generate):
            self.assertIn(du.Crate("serde_json", "1"), du.shipped_crates(pathlib.Path(folder)))


class Triage(unittest.TestCase):
    entry = {"id": "CVE-1", "names": ["CVE-1"], "name": "a", "version": "1.0.1", "fixed": "1.0.2", "title": "t", "details": "x" * 9000,
             "uses": ["src/a.rs:1:use a;"], "tree": ["0a v1.0.1"], "shipped": True, "is_left": True, "is_notice": False, "needs_owner": False}
    left = {"vulnerabilities": [entry, {**entry, "id": "CVE-fixed", "is_left": False}, {**entry, "id": "notice", "is_notice": True}], "updates": [], "proposals": []}

    def triage(self, *answers, plan=left, key="k", **environment):
        waiting, self.requests = list(answers), []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(handler):
                self.requests.append((dict(handler.headers), json.loads(handler.rfile.read(int(handler.headers["content-length"])))))
                status, body = waiting.pop(0)
                if status is None:
                    handler.wfile.write(body.encode())
                    return
                handler.send_response(status)
                handler.end_headers()
                handler.wfile.write(body.encode())

            def log_message(self, *_):
                pass
        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as folder:
            threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
            root = pathlib.Path(folder)
            (root / "plan").mkdir()
            (root / "plan/plan.json").write_text(json.dumps(plan))
            result = subprocess.run(["python3", SCRIPT, "triage", str(root / "plan")], capture_output=True, text=True, env={
                **os.environ, "ANTHROPIC_API_KEY": key, "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}", "POLL_SECONDS": "0",
                "GITHUB_OUTPUT": str(root / "output"), "GITHUB_STEP_SUMMARY": str(root / "summary"), **environment})
            server.shutdown()
            self.assertEqual(waiting, [])
            self.assertNotIn("Traceback", result.stderr)
            self.code = result.returncode
            self.assertFalse((root / "output").exists())
            self.summary = (root / "summary").read_text()
            return json.loads((root / "verdict/verdict.json").read_text())

    @staticmethod
    def answer(stop="end_turn", text=None):
        verdict = {"findings": [draft("CVE-1", "a", "e")]}
        return 200, json.dumps({"stop_reason": stop, "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text or json.dumps(verdict)}]})

    def test_the_model_drafts_only_about_what_the_update_leaves(self):
        self.assertEqual(self.triage(self.answer())["findings"][0]["id"], "CVE-1")
        headers, request = self.requests[0]
        self.assertEqual((headers["X-Api-Key"], request["model"]), ("k", "claude-haiku-5-5"))
        sent = json.loads(request["messages"][0]["content"])["vulnerabilities"]
        self.assertEqual([(v["id"], len(v["details"])) for v in sent], [("CVE-1", 4000)])
        self.assertIn("- `CVE-1` in `a` `1.0.1`\n  - Draft of Claude Haiku: `CVE-1` is `not_reached`. `e`", self.summary)

    def test_a_failure_of_the_model_is_only_a_line_in_the_summary(self):
        busy, garbage, cut = (529, "{}"), (None, "garbage\r\n\r\n"), (None, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{")
        for answers in ([self.answer(stop="max_tokens")], [self.answer(stop="refusal")], [self.answer(text="{")], [self.answer(text="[]")], [self.answer(text='{"findings": "yes"}')],
                        [self.answer(text='{"findings": [{}]}')],
                        [self.answer(text="[" * 200000)], [(200, "no JSON")], [(200, "{}")], [(401, "{}")], [busy, busy, busy], [garbage, cut, cut]):
            with self.subTest(answers=answers):
                self.assertEqual((list(self.triage(*answers)), self.code), (["unavailable"], 0))
                self.assertIn("Claude Haiku gave no draft: `", self.summary)
        self.assertEqual((list(self.triage(key="")), self.code), (["unavailable"], 0))
        self.assertIn("401: invalid x-api-key", self.triage((401, "invalid x-api-key"))["unavailable"])
        self.assertIn("findings", self.triage(self.answer(), key="k\n"))
        self.assertIn("findings", self.triage(busy, self.answer()))

    def test_a_rehearsal_asks_about_fixed_vulnerabilities_and_fails_without_a_draft(self):
        fixed = {**self.left, "vulnerabilities": self.left["vulnerabilities"][1:2]}
        self.triage((401, "{}"), plan=fixed, REHEARSE="true")
        self.assertEqual(self.code, 1)
        self.triage(self.answer(), plan=fixed, REHEARSE="true")
        self.assertEqual(self.code, 0)
        self.assertIn("CVE-fixed", self.requests[0][1]["messages"][0]["content"])

    def test_an_update_that_is_not_on_main_says_why(self):
        self.assertEqual(du.why_not_on_main(needs()), [])
        self.assertEqual(du.why_not_on_main(needs(triage={"result": "failure"})), [])
        self.assertEqual(du.why_not_on_main(needs(check={"result": "failure"})), ["`check` did not succeed."])

    def test_a_draft_belongs_to_one_version(self):
        text = du.drafts_of([self.entry, {**self.entry, "version": "2.0.0"}], {"findings": [draft("CVE-1", "a", "one"), draft("CVE-1", "a", "two", "2.0.0")]})
        self.assertIn("`one`", text.splitlines()[1])
        self.assertIn("`two`", text.splitlines()[3])

    def test_no_draft_can_keep_a_pull_request_from_opening(self):
        changes = [{"name": "a", "from": "1.0.1", "to": "1.0.2", "shipped": True, "fixes": ["CVE-1"]}]
        plain = du.pull_request_text(changes, [], {})
        forged = du.pull_request_text(changes, [], {"findings": [draft("CVE-1", "a", f"<!-- {'0' * 64} -->")]})
        self.assertIn("0" * 64, forged)
        self.assertEqual(du.IDENTITY.findall(forged), du.IDENTITY.findall(plain))
        self.assertEqual(du.pull_request_text(changes, [], {"findings": [draft("CVE-1", "a", "x" * 1000)] * 70}), plain)

    def test_other_words_of_the_model_are_no_news(self):
        first, second = (du.pull_request_text([{"name": "a", "from": "1.0.1", "to": "1.0.2", "shipped": True, "fixes": ["CVE-1"]}], [], {"findings": [draft("CVE-1", "a", words)]}) for words in ("one", "two"))
        self.assertNotEqual(first, second)
        self.assertEqual(du.without_drafts(first), du.without_drafts(second.replace("\n", "\r\n")))
        self.assertNotEqual(du.without_drafts(first), du.without_drafts(second.replace("CVE-1", "CVE-2")))


class Workflow(unittest.TestCase):
    text = (SCRIPT.parent.parent / ".github/workflows/dependency-update.yml").read_text()
    jobs = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n|  #.*\n)+)", text.partition("\njobs:\n")[2], re.M))

    def test_the_key_is_only_in_a_job_that_installs_nothing_and_cannot_write(self):
        self.assertEqual(list(self.jobs), ["plan", "triage", "check", "pyshacl", "publish", "watch", "propose", "headline", "attention"])
        self.assertEqual([name for name, job in self.jobs.items() if "secrets." in job or "environment:" in job], ["triage"])
        self.assertNotRegex(self.jobs["triage"], r"permissions:|cargo|\bpip\b|rust")
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n\w")

    def test_no_step_toward_main_depends_on_the_model(self):
        self.assertEqual([name for name, job in self.jobs.items() if re.search(r"needs\.triage|needs: .*\btriage\b", job)], ["propose", "headline"])
        self.assertIn("    if: ${{ inputs.rehearse || needs.plan.outputs.unfixed == 'true' }}\n", self.jobs["triage"])
        for name in ("check", "pyshacl"):
            self.assertIn("    needs: plan\n    if: ${{ !inputs.rehearse && needs.plan.outputs.updates == 'true' }}\n", self.jobs[name])
        for name in ("updates", "unfixed"):
            self.assertIn(f"      {name}: ${{{{ steps.plan.outputs.{name} }}}}\n", self.jobs["plan"])
        self.assertIn('"updates=\\(.updates | length > 0)"', self.jobs["plan"])
        self.assertIn("    if: ${{ !cancelled() && needs.plan.result == 'success' &&", self.jobs["propose"])
        self.assertIn("        if: needs.triage.result == 'success'\n        with:\n          name: verdict\n", self.jobs["propose"])
        self.assertIn("    if: ${{ always() && needs.publish.outputs.commit != '' }}\n", self.jobs["watch"])

    def test_the_second_scan_runs_after_the_tests_and_before_the_push(self):
        publish = self.jobs["publish"]
        self.assertIn("    needs: [plan, check, pyshacl]\n    if: ${{ !cancelled() && needs.check.result == 'success' && needs.pyshacl.result == 'success' &&", publish)
        self.assertEqual(re.findall(r"dependency_update\.py (\w+ .*)", publish), ['confirm "$RUNNER_TEMP/plan"', 'publish "$BASE"'])
        self.assertLess(publish.index("plan/Cargo.lock"), publish.index("dependency_update.py confirm"))
        self.assertNotIn("continue-on-error", publish)

    def test_the_event_of_a_pull_request_starts_nothing(self):
        self.assertEqual(re.findall(r"^  (\w+):", self.text.partition("\non:\n")[2].partition("\npermissions:")[0], re.M), ["schedule", "workflow_dispatch"])


class Text(unittest.TestCase):
    def test_the_text_of_an_advisory_is_a_code_span(self):
        self.assertEqual(du.plain("a\0b\ud83d\u202ec"), "`a b c`")
        self.assertEqual(len(du.plain("x" * 9000)), 1002)
        title = "`@someone` &commat;someone <b>\nhttps://evil.example"
        entry = {"id": "CVE-1", "name": "a", "version": "1.0.1", "fixed": "", "title": title, "shipped": True, "is_left": True}
        text = du.left_on_main({"vulnerabilities": [entry]})
        self.assertIn("`CVE-1` in `a` `1.0.1`, part of bomsmith: `@someone &commat;someone <b> https://evil.example`.", text)


class Push(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.work = self.root / "work"
        self.git("init", "-q", "--bare", "-b", "main", self.root / "origin", cwd=self.root)
        self.git("clone", "-q", self.root / "origin", self.work, cwd=self.root)
        self.git("checkout", "-q", "-b", "main")
        self.git("config", "user.name", "t")
        self.git("config", "user.email", "t@example.com")
        self.commit("base", "old")
        self.git("push", "-q", "origin", "main")
        (self.root / "gh").write_text('#!/bin/sh\necho "$*" >> "$GH_LOG"\n[ "$1 $2" = "run list" ] && echo "[{\\"conclusion\\":\\"$CONCLUSION\\",\\"headSha\\":\\"$(git rev-parse origin/main)\\"}]"\nexit 0\n')
        (self.root / "gh").chmod(0o755)

    def git(self, *command, cwd=None):
        return subprocess.run(["git", *map(str, command)], cwd=cwd or self.work, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, subject, content):
        for name in ("Cargo.lock", "THIRD-PARTY.md"):
            (self.work / name).write_text(content)
        self.git("add", ".")
        self.git("commit", "-q", "-m", subject)

    def step(self, *command, conclusion="success", event="schedule"):
        environment = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "GH_LOG": str(self.root / "log"), "CONCLUSION": conclusion, "POLL_SECONDS": "0",
                       "GITHUB_OUTPUT": str(self.root / "output"), "GITHUB_EVENT_NAME": event}
        return subprocess.run(["python3", SCRIPT, *command], cwd=self.work, env=environment, capture_output=True, text=True)

    def update(self, content="new", **options):
        base = self.git("rev-parse", "HEAD")
        for name in ("Cargo.lock", "THIRD-PARTY.md"):
            (self.work / name).write_text(content)
        (self.work / "other").write_text("not part of an update")
        return self.step("publish", base, **options)

    def on_main(self):
        self.git("fetch", "-q")
        return self.git("log", "--format=%s", "origin/main").splitlines()

    def output(self):
        return dict(line.split("=") for line in (self.root / "output").read_text().splitlines())

    def test_publish_pushes_only_the_two_files(self):
        self.assertEqual(self.update().returncode, 0)
        self.assertEqual(self.on_main(), [du.SUBJECT, "base"])
        self.assertEqual(self.git("show", "--format=", "--name-only", "origin/main").split(), ["Cargo.lock", "THIRD-PARTY.md"])

    def test_publish_pushes_nothing_when_main_moved(self):
        base = self.git("rev-parse", "HEAD")
        self.commit("a person", "other")
        self.git("push", "-q", "origin", "main")
        self.assertEqual(self.step("publish", base).returncode, 0)
        self.assertEqual(self.on_main(), ["a person", "base"])

    def test_watch_publishes_the_site_after_ci_passed(self):
        self.update()
        self.assertEqual(self.step("watch", self.output()["commit"]).returncode, 0)
        self.assertEqual(self.output()["passed"], "true")
        self.assertEqual([line for line in (self.root / "log").read_text().splitlines() if "workflow run" in line], ["workflow run ci.yml --ref main", "workflow run pages.yml --ref main"])

    def test_a_site_that_could_not_be_published_is_named(self):
        self.update()
        gh = self.root / "gh"
        gh.write_text(gh.read_text().replace("exit 0", '[ "$3" != pages.yml ]'))
        self.assertNotEqual(self.step("watch", self.output()["commit"]).returncode, 0)
        self.assertIn("the site could not be published", self.output()["waiting"])

    def person_pushes(self):
        self.git("checkout", "-q", "--detach", "origin/main")
        (self.work / "third").write_text(str(len(self.on_main())))
        self.git("add", "third")
        self.git("commit", "-q", "-m", "a person", "-m", du.SUBJECT)
        self.git("push", "-q", "origin", "HEAD:main")

    def test_a_push_of_a_person_during_ci_causes_no_revert(self):
        for conclusion, code in (("success", 0), ("failure", 1)):
            self.git("checkout", "-q", "-B", "main", "origin/main")
            self.assertEqual(self.update(content=conclusion).returncode, 0)
            self.person_pushes()
            self.assertEqual(self.step("watch", self.output()["commit"], conclusion=conclusion).returncode, code)
            self.assertEqual(self.on_main()[:2], ["a person", du.SUBJECT])

    def test_an_error_of_the_push_does_not_hide_an_update_on_main(self):
        real = shutil.which("git")
        for lands in (False, True):
            (self.root / "git").write_text(f'#!/bin/sh\n[ "$1" = push ] && {{ {f'{real} "$@"' if lands else "true"}; exit 1; }}\nexec {real} "$@"\n')
            (self.root / "git").chmod(0o755)
            self.assertNotEqual(self.update(content=str(lands)).returncode, 0)
            (self.root / "git").unlink()
            self.assertEqual(self.step("watch", self.output()["commit"]).returncode, 0)
            self.assertEqual("passed" in self.output(), lands)
            (self.root / "output").unlink()
            self.git("checkout", "-q", "-B", "main", "origin/main")

    def test_a_failed_ci_takes_the_update_back_and_stops_the_scheduled_runs(self):
        self.update()
        (self.work / "other").unlink()
        self.assertNotEqual(self.step("watch", self.output()["commit"], conclusion="failure").returncode, 0)
        self.assertEqual(self.on_main()[0], f'Revert "{du.SUBJECT}"')
        self.assertEqual(self.git("show", "origin/main:Cargo.lock"), "old")
        self.assertEqual(self.output()["reverted"], "true")
        self.assertIn("A revert is on main", self.output()["waiting"])
        self.assertNotIn("pages.yml", (self.root / "log").read_text())
        self.person_pushes()
        self.assertEqual(self.update().returncode, 0)
        self.assertEqual((len(self.on_main()), self.output()["after_revert"]), (4, "true"))
        self.git("checkout", "-q", "--detach", "origin/main")
        self.assertEqual(self.update(event="workflow_dispatch").returncode, 0)
        self.assertEqual(len(self.on_main()), 5)

    def test_a_squash_merge_after_a_revert_lets_the_scheduled_runs_push_again(self):
        self.update()
        (self.work / "other").unlink()
        self.step("watch", self.output()["commit"], conclusion="failure")
        self.git("checkout", "-q", "-B", "main", "origin/main")
        self.commit(f"{du.SUBJECT} (#1)", "merged")
        self.git("push", "-q", "origin", "main")
        self.assertEqual(self.update(content="next").returncode, 0)
        self.assertEqual(self.on_main()[0], du.SUBJECT)


class PullRequests(Push):
    GH = """#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
open(os.environ["GH_LOG"], "a").write(" ".join(a[:3]) + "\\n")
path = os.environ["GH_LOG"] + ".prs"
head = lambda branch: subprocess.run(["git", "ls-remote", "origin", "refs/heads/" + branch], capture_output=True, text=True).stdout[:40]
runs = os.environ["GH_LOG"] + ".runs"
waiting = os.environ["GH_LOG"] + ".waiting"
unapproved = json.load(open(waiting)) if os.path.exists(waiting) else {}
if a[:2] == ["run", "list"] and "pull_request" in a:
    assert a[a.index("--status") + 1] == "action_required" and a[a.index("--user") + 1] == "github-actions[bot]"
    commit = a[a.index("--commit") + 1]
    print(json.dumps([{"databaseId": commit}] if unapproved.get(commit) == "there" else []))
    if commit in unapproved and unapproved[commit] != "deleted":
        unapproved[commit] = "there"
elif a[:2] == ["run", "delete"]:
    if os.environ.get("DELETE_FAILS"):
        sys.exit(1)
    unapproved[a[2]] = "deleted"
elif a[:2] == ["run", "list"]:
    print(json.dumps([1] if "workflow_dispatch" not in a or os.path.exists(runs) and a[a.index("--commit") + 1] in open(runs).read() else []))
if a[:2] == ["workflow", "run"]:
    if os.environ.get("CI_FAILS"):
        sys.exit(1)
    open(runs, "a").write(head(a[a.index("--ref") + 1]))
prs = json.load(open(path)) if os.path.exists(path) else []
option = lambda name: a[a.index(name) + 1]
if a[:2] == ["pr", "list"]:
    print(json.dumps([{"headRefOid": head(p["headRefName"]), **p} for p in prs]))
elif a[:2] == ["pr", "create"]:
    prs.append({"number": len(prs) + 1, "title": option("--title"), "body": option("--body"), "state": "OPEN", "headRefName": option("--head"), "isCrossRepository": False})
elif a[:2] == ["pr", "edit"]:
    prs[int(a[2]) - 1].update({key: option("--" + key) for key in ("title", "body") if "--" + key in a})
elif a[:2] == ["pr", "close"]:
    prs[int(a[2]) - 1]["state"] = "CLOSED"
for p in prs:
    if p["state"] == "OPEN":
        unapproved.setdefault(head(p["headRefName"]), "late")
json.dump(unapproved, open(waiting, "w"))
json.dump(prs, open(path, "w"))
"""

    def setUp(self):
        super().setUp()
        (self.root / "gh").write_text(self.GH)
        self.base = self.git("rev-parse", "HEAD")

    def proposal(self, name, version):
        return {"branch": f"dependency-update/{name}-1", "changes": [{"name": name, "from": "1.0.0", "to": version, "shipped": True, "fixes": []}], "reasons": ["it is minor"]}

    def propose(self, proposals=(), updates=(), text="", waiting=(), code=0, **results):
        folder = self.root / "plan"
        shutil.rmtree(folder, ignore_errors=True)
        for number, proposal in enumerate(proposals):
            (folder / "proposals" / str(number)).mkdir(parents=True)
            for name in ("Cargo.lock", "THIRD-PARTY.md"):
                (folder / "proposals" / str(number) / name).write_text(proposal["changes"][0]["to"] + text)
        folder.mkdir(exist_ok=True)
        for name in ("Cargo.lock", "THIRD-PARTY.md"):
            (folder / name).write_text("bundle" + text)
        (folder / "plan.json").write_text(json.dumps({"vulnerabilities": [], "updates": list(updates), "proposals": list(proposals), "waiting": list(waiting)}))
        with mock.patch.dict(os.environ, NEEDS=json.dumps(needs(**results)), BASE=self.base):
            result = self.step("propose", str(folder))
        self.assertEqual(result.returncode, code, result.stderr)

    def requests(self):
        path = self.root / "log.prs"
        return [(r["headRefName"].removeprefix("dependency-update/"), r["title"], r["state"]) for r in json.loads(path.read_text())] if path.exists() else []

    def set_state(self, number, **values):
        path = self.root / "log.prs"
        prs = json.loads(path.read_text())
        prs[number].update(values)
        path.write_text(json.dumps(prs))

    def checkout(self, branch):
        self.git("fetch", "-q", "origin", branch)
        self.git("checkout", "-q", "--force", "--detach", "FETCH_HEAD")
        self.git("config", "user.email", "person@example.com")

    def push(self, branch):
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{branch}")
        self.git("fetch", "-q")
        self.base = self.git("rev-parse", "origin/main")

    def at(self, branch, name="Cargo.lock"):
        self.git("fetch", "-q", "origin", f"dependency-update/{branch}")
        return self.git("show", f"FETCH_HEAD:{name}")

    def test_each_update_gets_one_pull_request_with_ci(self):
        proposals = [self.proposal("b", "1.1.0"), self.proposal("e", "1.2.0")]
        for _ in range(2):
            self.propose(proposals)
            self.assertEqual(self.requests(), [("b-1", "Update b to 1.1.0", "OPEN"), ("e-1", "Update e to 1.2.0", "OPEN")])
        self.assertEqual((self.at("b-1"), self.at("e-1", "THIRD-PARTY.md")), ("1.1.0", "1.2.0"))
        self.assertEqual((self.root / "log").read_text().count("workflow run ci.yml"), 2)
        self.assertEqual(self.on_main(), ["base"])

    def unapproved(self):
        return list(json.loads((self.root / "log.waiting").read_text()).values())

    def test_the_ci_run_that_waits_for_an_approval_is_deleted(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual(self.unapproved(), ["deleted"])
        self.propose([self.proposal("b", "1.2.0")])
        self.assertEqual(self.unapproved(), ["deleted", "deleted"])

    def test_a_ci_run_that_stays_does_not_stop_the_proposals_and_goes_in_the_next_run(self):
        with mock.patch.dict(os.environ, DELETE_FAILS="1"):
            self.propose([self.proposal("b", "1.1.0"), self.proposal("e", "1.2.0")])
        self.assertEqual((len(self.requests()), self.unapproved()), (2, ["there", "there"]))
        self.assertEqual((self.root / "log").read_text().count("run delete"), 2)
        self.propose([self.proposal("b", "1.1.0"), self.proposal("e", "1.2.0")])
        self.assertEqual(self.unapproved(), ["deleted", "deleted"])

    def test_a_newer_version_moves_the_branch_and_keeps_the_new_main(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.git("checkout", "-q", "--force", "main")
        self.person_pushes()
        self.propose([self.proposal("b", "1.2.0")])
        self.assertEqual(self.requests(), [("b-1", "Update b to 1.2.0", "OPEN")])
        self.assertEqual((self.at("b-1"), self.at("b-1", "third")), ("1.2.0", "1"))

    def test_a_closed_pull_request_comes_back_only_with_another_version(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.set_state(0, state="CLOSED")
        self.propose([self.proposal("b", "1.1.0")], text="x")
        self.assertEqual(len(self.requests()), 1)
        self.propose([self.proposal("b", "1.2.0")])
        self.assertEqual([r[2] for r in self.requests()], ["CLOSED", "OPEN"])

    def test_the_workflow_leaves_a_branch_that_a_person_changed(self):
        for change in (["commit", "-q", "--amend", "-am", "x"], ["commit", "-q", "-am", "x"]):
            name = "ab"[len(change) == 4]
            self.propose([self.proposal(name, "1.1.0")], waiting=["dependency-update/a-1"])
            self.checkout(f"dependency-update/{name}-1")
            (self.work / "Cargo.lock").write_text("by hand")
            self.git("config", "user.name", "person")
            self.git(*change)
            if "--amend" in change:
                self.git("push", "-q", "origin", f":refs/heads/dependency-update/{name}-1")
            self.push(f"dependency-update/{name}-1")
            self.propose([self.proposal(name, "1.2.0")], waiting=["dependency-update/a-1"])
            self.propose([])
            self.assertEqual((self.at(f"{name}-1"), self.requests()[-1][1:]), ("by hand", (f"Update {name} to 1.1.0", "OPEN")))

    def test_an_update_that_is_no_longer_proposed_is_closed_and_can_come_back(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.propose([], waiting=["dependency-update/b-1"])
        self.assertEqual(self.requests()[0][2], "OPEN")
        self.propose([])
        self.assertEqual(self.requests()[0][2], "CLOSED")
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual([r[2] for r in self.requests()], ["CLOSED", "OPEN"])

    def merge(self, branch):
        self.checkout("main")
        self.git("fetch", "-q", "origin", branch)
        head = self.git("rev-parse", "FETCH_HEAD")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "FETCH_HEAD")
        self.push("main")
        self.set_state(-1, state="MERGED", headRefOid=head)

    def test_a_closed_pull_request_with_a_commit_of_a_person_comes_back_with_other_versions(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.checkout("dependency-update/b-1")
        self.commit("by hand", "by hand")
        self.push("dependency-update/b-1")
        self.set_state(0, state="CLOSED")
        self.propose([self.proposal("b", "1.2.0")])
        self.assertEqual((self.at("b-1"), [r[2] for r in self.requests()]), ("1.2.0", ["CLOSED", "OPEN"]))

    def test_the_owner_declines_versions_and_not_a_branch(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.set_state(0, state="CLOSED")
        self.propose([{**self.proposal("b", "1.1.0"), "branch": "dependency-update/d-1"}])
        self.assertEqual(len(self.requests()), 1)
        self.propose([self.proposal("b", "1.2.0")])
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual([r[2] for r in self.requests()], ["CLOSED", "CLOSED"])

    def test_text_after_the_identity_does_not_make_the_owner_the_closer(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.set_state(0, body=json.loads((self.root / "log.prs").read_text())[0]["body"] + "a note")
        self.propose([])
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual([r[2] for r in self.requests()], ["CLOSED", "OPEN"])

    def test_a_merged_branch_is_used_again(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.checkout("dependency-update/b-1")
        self.commit("by hand", "by hand")
        self.push("dependency-update/b-1")
        self.merge("dependency-update/b-1")
        self.propose([self.proposal("b", "1.2.0")])
        self.assertEqual((self.at("b-1"), [r[2] for r in self.requests()]), ("1.2.0", ["MERGED", "OPEN"]))

    def test_an_update_that_was_reverted_after_its_merge_gets_a_new_commit(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.merge("dependency-update/b-1")
        self.checkout("main")
        self.git("revert", "--no-edit", "-m", "1", "HEAD")
        self.push("main")
        self.propose([self.proposal("b", "1.1.0")])
        self.at("b-1")
        self.assertEqual(self.git("rev-list", "--count", "origin/main..FETCH_HEAD"), "1")

    def test_ci_starts_in_the_next_run_when_its_start_failed(self):
        with mock.patch.dict(os.environ, CI_FAILS="1"):
            self.propose([self.proposal("b", "1.1.0")], code=1)
        self.assertFalse((self.root / "log.runs").exists())
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual(len((self.root / "log.runs").read_text()), 40)

    def test_a_branch_follows_the_dependencies_of_main(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.checkout("main")
        self.commit("a person", "other")
        self.push("main")
        self.propose([self.proposal("b", "1.1.0")])
        self.at("b-1")
        self.assertEqual(self.git("merge-base", "origin/main", "FETCH_HEAD"), self.base)

    def test_a_crate_that_changes_its_range_can_be_proposed(self):
        proposal = self.proposal("b", "1.1.0")
        proposal["changes"] += [{**proposal["changes"][0], "name": "c", "from": "0.7.0", "to": None}, {**proposal["changes"][0], "name": "c", "from": None}]
        self.propose([proposal])
        self.assertEqual(self.requests(), [("b-1", "Update b to 1.1.0", "OPEN")])

    def test_a_pull_request_of_a_fork_has_no_influence(self):
        self.propose([self.proposal("b", "1.1.0")])
        self.set_state(0, state="CLOSED", isCrossRepository=True)
        self.propose([self.proposal("b", "1.1.0")])
        self.assertEqual([r[2] for r in self.requests()], ["CLOSED", "OPEN"])

    def test_the_whole_update_goes_to_a_pull_request_when_it_cannot_go_to_main(self):
        updates = self.proposal("a", "1.0.2")["changes"]
        self.propose([self.proposal("b", "1.1.0")], updates, check={"result": "failure"}, publish={"result": "skipped"})
        self.assertEqual((self.requests(), self.at("all")), ([("all", du.SUBJECT, "OPEN")], "bundle"))
        self.propose([self.proposal("b", "1.1.0")], updates, publish={"result": "failure"})
        self.assertEqual(len(self.requests()), 1)

    def test_a_fix_whose_pull_request_the_owner_closed_still_waits(self):
        fix = self.proposal("b", "1.1.0")
        fix["changes"][0]["fixes"] = ["CVE-b"]
        for proposals, updates in (([fix], []), ([], fix["changes"])):
            (self.root / "log.prs").unlink(missing_ok=True)
            for state in ("OPEN", "CLOSED"):
                (self.root / "output").write_text("")
                self.propose(proposals, updates, check={"result": "failure" if updates else "success"}, publish={"result": "skipped"})
                self.set_state(0, state="CLOSED")
                self.assertEqual(self.output().get("waiting"), None if state == "OPEN" else "No open pull request fixes CVE-b in b 1.0.0")

    def test_no_pull_request_starts_from_other_dependencies_on_main(self):
        (self.work / "crates").mkdir()
        for name in ("third", "crates/Cargo.toml"):
            (self.work / name).write_text("a person")
            self.git("add", name)
            self.git("commit", "-q", "-m", name)
            self.git("push", "-q", "origin", "HEAD:main")
            self.propose([self.proposal(name[:5], "1.1.0")])
        self.assertEqual([r[0] for r in self.requests()], ["third-1"])


for inherited in [name for name in dir(Push) if name.startswith("test_")]:
    setattr(PullRequests, inherited, None)


if __name__ == "__main__":
    unittest.main()
