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
import unittest
from unittest import mock

import dependency_update as du

SCRIPT = pathlib.Path(du.__file__).resolve()
NEWEST = {"a": "1.0.3", "b": "1.1.0", "c": "0.3.1", "d": "0.3.1", "e": "1.0.1", "f": "1.1.0", "g": "2.6.4", "h": "2.6.0", "young": "1.0.1"}
OLD = {"a": "1.0.1", "b": "1.0.0", "c": "0.3.0", "d": "0.3.0", "e": "1.0.0", "f": "1.0.0", "g": "2.5.0", "h": "2.5.0", "young": "1.0.0", "still": "2.0.0"}
OLD_ENOUGH = {"a": ["1.0.1", "1.0.2"], "b": ["1.1.0"], "c": ["0.3.1"], "d": ["0.3.1"], "e": ["1.0.1"], "f": ["1.1.0", "1.0.5"], "g": ["2.8.1", "2.6.3"], "h": ["2.8.1", "2.6.0"], "added": ["1.0.0"]}
FORBIDDEN = ("2.8.1",)


def lock_text(versions) -> str:
    links = {"c": 'dependencies = ["d", "h"]\n'}
    return "version = 4\n" + "".join(f'\n[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "registry"\n{links.get(n, "")}' for n, v in versions.items())


def finding(name, version):
    return {(f"CVE-{name}", *du.crate(name, version)): {"id": f"CVE-{name}", "names": [f"CVE-{name}"], "name": name, "version": version, "fixed": "", "title": "t"}}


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
            updates, held, left = du.update({du.Crate("a", "1"): "1.0.1", du.Crate("b", "1"): "1.0.0"}, scan(du.locked(du.LOCK.read_text())))
        return {u["name"]: u for u in updates}, {c["name"]: h["reasons"] for h in held for c in h["changes"]}, left

    def test_patches_go_and_a_minor_update_or_a_new_crate_waits(self):
        updates, held, _ = self.update()
        self.assertEqual(set(updates), {"a", "c", "d", "f"})
        self.assertEqual(updates["f"]["to"], "1.0.5")
        minor = "is a minor update that fixes no known vulnerability"
        self.assertEqual(held, {"b": [f"b {minor}"], "e": ["added adds a crate"], "f": [f"f {minor}"], "g": [du.TOO_YOUNG, f"g {minor}"], "h": [f"h {minor}"]})
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("b", "1")], "1.0.0")
        self.assertEqual(updates["a"]["to"], "1.0.2")
        self.assertTrue(updates["a"]["shipped"])
        self.assertFalse(updates["c"]["shipped"])

    def test_a_fix_goes_although_it_is_minor_or_young(self):
        updates, held, left = self.update([("b", "1.1.0"), ("young", "1.0.1")])
        self.assertEqual((updates["b"]["fixes"], updates["young"]["fixes"], left), (["CVE-b"], ["CVE-young"], {}))
        self.assertNotIn("b", held)

    def test_a_fix_uses_a_young_version_only_when_no_older_one_has_it(self):
        self.assertEqual(self.update([("a", "1.0.2")])[0]["a"]["to"], "1.0.2")
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("a", "1")], "1.0.2")
        du.LOCK.write_text(lock_text(OLD))
        self.update([("a", "1.0.3")])
        self.assertEqual(du.locked(du.LOCK.read_text())[du.Crate("a", "1")], "1.0.3")

    def test_a_young_fix_waits_when_the_requirement_allows_an_older_one(self):
        self.assertEqual(self.update([("g", "2.6.1")])[0]["g"]["to"], "2.6.3")

    def test_a_crate_that_moves_only_with_others_is_fixed_although_another_one_waits(self):
        updates, held, left = self.update([("c", "0.3.1")])
        self.assertEqual((updates["c"]["fixes"], updates["d"]["to"], left), (["CVE-c"], "0.3.1", {}))
        self.assertIn("h", held)

    def test_a_vulnerability_without_an_update_stays_in_the_list(self):
        self.assertEqual(list(self.update([("still", "9.0.0")])[2]), [("CVE-still", "still", "2")])


class Scan(unittest.TestCase):
    def scan(self, *answers):
        entries = {"GHSA-1": {"aliases": ["RUSTSEC-1", "CVE-1"]}, "RUSTSEC-1": {"aliases": ["GHSA-1"]}, "RUSTSEC-2": {}}
        affected = [{"package": {"name": "a"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.2"}]}]}]

        def fetch(url, body=None):
            return {"results": list(answers)} if body else {"summary": "s", "affected": affected, **entries[url.rpartition("/")[2]]}
        du.advisory.cache_clear()
        self.addCleanup(du.advisory.cache_clear)
        with mock.patch.object(du, "fetch", fetch):
            return du.scan({du.Crate("a", "1"): "1.0.1+x"})

    def test_two_names_of_one_vulnerability_count_once(self):
        found = self.scan({"vulns": [{"id": "GHSA-1"}, {"id": "RUSTSEC-1"}, {"id": "RUSTSEC-2"}]})
        self.assertEqual([(v["id"], v["fixed"]) for v in found.values()], [("GHSA-1", "1.0.2"), ("RUSTSEC-2", "1.0.2")])
        other_name = self.scan({"vulns": [{"id": "RUSTSEC-1"}]})
        self.assertEqual(du.only_in(other_name, found), [])
        self.assertEqual([key[0] for key in du.only_in(found, other_name)], ["RUSTSEC-2"])

    def test_an_incomplete_answer_is_no_clean_result(self):
        for answers in ([], [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "x"}]):
            with self.assertRaises(SystemExit):
                self.scan(*answers)


class Rules(unittest.TestCase):
    def held(self, old, new, fixes=()):
        return du.why_held({"from": old, "to": new, "fixes": list(fixes)})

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
    state = {job: {"result": "success", "outputs": {}} for job in ("plan", "triage", "check", "pyshacl", "publish", "watch")}
    state["triage"]["outputs"]["proceed"] = "true"
    for job, value in results.items():
        state[job].update(value)
    return state


def draft(name, crate, explanation, version="1.0.1"):
    return {"id": name, "name": crate, "version": version, "reach": "not_reached", "explanation": explanation, "justification": "vulnerableCodeNotPresent"}


class Triage(unittest.TestCase):
    fixing = {"vulnerabilities": [{"id": "CVE-1", "names": ["CVE-1"], "name": "a", "version": "1.0.1", "fixed": "1.0.2", "title": "t", "details": "x" * 9000,
                                   "uses": ["src/a.rs:1:use a;"], "tree": ["0a v1.0.1"], "shipped": True, "is_left": False}],
              "updates": [{"name": "a", "from": "1.0.1", "to": "1.0.2", "shipped": True, "fixes": ["CVE-1"]}]}
    not_fixing = {**fixing, "updates": [{**fixing["updates"][0], "fixes": []}]}

    def triage(self, *answers, plan=fixing, key="k", **environment):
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
            (root / "plan.json").write_text(json.dumps(plan))
            result = subprocess.run(["python3", SCRIPT, "triage", folder], capture_output=True, text=True, env={
                **os.environ, "ANTHROPIC_API_KEY": key, "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}", "POLL_SECONDS": "0",
                "GITHUB_OUTPUT": str(root / "output"), **environment})
            server.shutdown()
            self.assertEqual(waiting, [])
            self.assertNotIn("Traceback", result.stderr)
            self.code = result.returncode
            return (root / "output").read_text().strip().removeprefix("proceed="), json.loads((root / "verdict.json").read_text())

    @staticmethod
    def answer(proceed=True, stop="end_turn", text=None):
        verdict = {"proceed": proceed, "reason": "r", "findings": [draft("CVE-1", "a", "e")]}
        return 200, json.dumps({"stop_reason": stop, "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text or json.dumps(verdict)}]})

    def test_the_verdict_of_the_model_decides(self):
        self.assertEqual(self.triage(self.answer())[0], "true")
        headers, request = self.requests[0]
        self.assertEqual((headers["X-Api-Key"], request["model"]), ("k", "claude-haiku-5-5"))
        sent = json.loads(request["messages"][0]["content"])
        self.assertEqual((sent["updates"], len(sent["vulnerabilities"][0]["details"])), (self.fixing["updates"], 4000))
        proceed, verdict = self.triage(self.answer(proceed=False))
        self.assertEqual((proceed, verdict["reason"]), ("false", "r"))
        self.assertEqual(self.triage(self.answer(proceed=False), plan=self.not_fixing)[0], "false")

    def test_a_fix_waits_without_a_verdict_and_other_updates_go(self):
        busy, garbage, cut = (529, "{}"), (None, "garbage\r\n\r\n"), (None, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{")
        for answers in ([self.answer(stop="max_tokens")], [self.answer(stop="refusal")], [self.answer(text="{")], [self.answer(text="[]")], [self.answer(text='{"proceed": "yes", "reason": "", "findings": []}')],
                        [self.answer(text='{"proceed": true, "reason": "", "findings": [{}]}')],
                        [(200, "no JSON")], [(200, "{}")], [(401, "{}")], [busy, busy, busy], [garbage, cut, cut]):
            for plan, expected in ((self.fixing, "false"), (self.not_fixing, "true")):
                with self.subTest(answers=answers):
                    proceed, verdict = self.triage(*answers, plan=plan)
                    self.assertEqual((proceed, list(verdict), self.code), (expected, ["unavailable"], 0))
        self.assertEqual(self.triage(key="")[0], "false")
        self.assertEqual(self.triage(self.answer(), key="k\n")[0], "true")
        self.assertEqual(self.triage(busy, self.answer())[0], "true")

    def test_a_rehearsal_fails_without_a_verdict(self):
        self.triage((401, "{}"), REHEARSE="true")
        self.assertEqual(self.code, 1)
        self.triage(self.answer(), REHEARSE="true")
        self.assertEqual(self.code, 0)

    def test_the_issue_names_a_stopped_fix(self):
        stopped = needs(triage={"outputs": {"proceed": "false"}})
        text = du.state_text(self.fixing, stopped, {"proceed": False, "reason": "@someone", "findings": []})
        self.assertIn("Claude Haiku stopped it.\n  - Draft of Claude Haiku: `@someone`", text)
        self.assertIn("fixes `CVE-1`", text)
        self.assertIn("gave no verdict: `no key`", du.state_text(self.fixing, stopped, {"unavailable": "no key"}))

    def test_no_issue_blames_the_model_without_reason(self):
        self.assertEqual(du.state_text({**self.fixing, "updates": []}, needs(triage={"outputs": {"proceed": "false"}}), {"proceed": False, "reason": "r"}), "")
        self.assertNotIn("Haiku", du.state_text(self.fixing, needs(triage={"result": "failure", "outputs": {"proceed": "false"}}), {}))

    def test_a_draft_names_its_vulnerability_and_belongs_to_one_version(self):
        entries = [{**self.fixing["vulnerabilities"][0], "version": version, "is_left": True} for version in ("1.0.1", "2.0.0")]
        text = du.state_text({**self.not_fixing, "vulnerabilities": entries}, needs(), {"findings": [draft("CVE-1", "a", "one"), draft("CVE-1", "a", "two", "2.0.0")]})
        self.assertIn("`CVE-1` is `not_reached`. `one`", text.splitlines()[3])
        self.assertIn("`two`", text.splitlines()[5])

    def test_other_words_of_the_model_are_no_news(self):
        plan = {**self.not_fixing, "vulnerabilities": [{**self.fixing["vulnerabilities"][0], "is_left": True}]}
        first, second = (du.state_text(plan, needs(), {"findings": [draft("CVE-1", "a", words)]}) for words in ("one", "two"))
        self.assertNotEqual(first, second)
        self.assertEqual(du.without_drafts(first), du.without_drafts(second.replace("\n", "\r\n")))
        self.assertNotEqual(du.without_drafts(first), du.without_drafts(second.replace("CVE-1", "CVE-2")))


class Workflow(unittest.TestCase):
    text = (SCRIPT.parent.parent / ".github/workflows/dependency-update.yml").read_text()
    jobs = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n|  #.*\n)+)", text.partition("\njobs:\n")[2], re.M))

    def test_the_key_is_only_in_a_job_that_installs_nothing_and_cannot_write(self):
        self.assertEqual(list(self.jobs), ["plan", "triage", "check", "pyshacl", "publish", "watch", "notify"])
        self.assertEqual([name for name, job in self.jobs.items() if "secrets." in job or "environment:" in job], ["triage"])
        self.assertNotRegex(self.jobs["triage"], r"permissions:|cargo|\bpip\b|rust")
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n\w")

    def test_the_event_of_a_pull_request_starts_nothing(self):
        self.assertEqual(re.findall(r"^  (\w+):", self.text.partition("\non:\n")[2].partition("\npermissions:")[0], re.M), ["schedule", "workflow_dispatch"])


class Text(unittest.TestCase):
    fix = {"name": "a", "from": "1.0.1", "to": "1.0.2", "shipped": True, "fixes": ["CVE-1"]}

    def test_nothing_to_do_gives_no_text(self):
        self.assertEqual(du.state_text({"vulnerabilities": [], "updates": [self.fix], "held": []}, needs(), {}), "")

    def test_the_text_of_an_advisory_is_a_code_span(self):
        self.assertEqual(du.plain("a\0b\ud83d\u202ec"), "`a b c`")
        self.assertEqual(len(du.plain("x" * 9000)), 1002)
        title = "`@someone` &commat;someone <b>\nhttps://evil.example"
        entry = {"id": "CVE-1", "name": "a", "version": "1.0.1", "fixed": "", "title": title, "shipped": True, "is_left": True}
        text = du.state_text({"vulnerabilities": [entry], "updates": [], "held": []}, needs(), {})
        self.assertIn("`CVE-1` in `a` `1.0.1`, part of bomsmith: `@someone &commat;someone <b> https://evil.example`.", text)

    def test_a_failed_job_is_named_without_a_plan(self):
        self.assertIn("`plan` did not succeed", du.state_text(None, needs(plan={"result": "failure"}), {}))

    def test_the_follow_up_says_what_is_on_main(self):
        plan = {"updates": [self.fix, {**self.fix, "name": "gone", "to": None}, {**self.fix, "name": "tool", "shipped": False}]}
        verdict = {"findings": [draft("CVE-1", "a", "@someone"), draft("CVE-1", "other", "not this one")]}

        def text(result, **outputs):
            return du.follow_up_text(plan, needs(publish={"outputs": {"commit": "c"}}, watch={"result": result, "outputs": outputs}), verdict)
        self.assertEqual(du.follow_up_text(plan, needs(), verdict), "")
        self.assertEqual(text("success", absent="true"), "")
        passed = text("success", passed="true")
        self.assertIn("`a` `1.0.1` to `1.0.2`", passed)
        self.assertIn("`gone` `1.0.1` to `removed`", passed)
        self.assertNotIn("tool", passed)
        self.assertIn("`not_reached`. `@someone`", passed)
        self.assertNotIn("not this one", passed)
        self.assertNotIn("Look at main", passed)
        for result in ("failure", "cancelled", "skipped"):
            self.assertIn("Look at main now", text(result))
            self.assertIn("in no release", text(result))
        self.assertIn("a revert is on main", text("failure", reverted="true"))
        self.assertNotIn("in no release", text("failure", reverted="true"))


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
            self.assertEqual("absent" in self.output(), not lands)
            (self.root / "output").unlink()
            self.git("checkout", "-q", "-B", "main", "origin/main")

    def test_a_failed_ci_takes_the_update_back_and_stops_the_scheduled_runs(self):
        self.update()
        (self.work / "other").unlink()
        self.assertNotEqual(self.step("watch", self.output()["commit"], conclusion="failure").returncode, 0)
        self.assertEqual(self.on_main()[0], f'Revert "{du.SUBJECT}"')
        self.assertEqual(self.git("show", "origin/main:Cargo.lock"), "old")
        self.assertEqual(self.output()["reverted"], "true")
        self.assertNotIn("pages.yml", (self.root / "log").read_text())
        self.person_pushes()
        self.assertNotEqual(self.update().returncode, 0)
        self.assertEqual(len(self.on_main()), 4)
        self.git("checkout", "-q", "--detach", "origin/main")
        self.assertEqual(self.update(event="workflow_dispatch").returncode, 0)
        self.assertEqual(len(self.on_main()), 5)


if __name__ == "__main__":
    unittest.main()
