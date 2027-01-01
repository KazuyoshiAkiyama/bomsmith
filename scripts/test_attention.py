#!/usr/bin/env python3
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

import attention

SCRIPT = pathlib.Path(attention.__file__).resolve()
WORKFLOWS = SCRIPT.parent.parent / ".github/workflows"


def request(number, branch, fork=False):
    return {"number": number, "title": "Update b to 1.1.0", "headRefName": branch, "isCrossRepository": fork}


class Attention(unittest.TestCase):
    def headline(self, requests=(), **jobs):
        needs = {"plan": {"result": "success", "outputs": {"updates": "true"}}, "check": {"result": "skipped", "outputs": {}}, **jobs}
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            if requests is not None:
                (root / "requests").write_text(json.dumps(list(requests)))
            (root / "gh").write_text('#!/bin/sh\n[ "$1 $2" = "pr list" ] && cat "$REQUESTS" 2>/dev/null\n')
            (root / "gh").chmod(0o755)
            self.printed = subprocess.run(["python3", SCRIPT, "dependency-update/"], check=True, capture_output=True, text=True, env={
                **os.environ, "PATH": f"{root}:{os.environ['PATH']}", "REQUESTS": str(root / "requests"), "NEEDS": json.dumps(needs), "GITHUB_OUTPUT": str(root / "output")}).stdout
            return (root / "output").read_text() if (root / "output").exists() else ""

    def test_nothing_waits(self):
        self.assertEqual(self.headline([request(1, "other"), request(2, "dependency-update/b-1", fork=True)]), "")
        self.assertEqual(self.printed, "")

    def test_the_title_says_what_waits(self):
        self.assertEqual(self.headline([request(7, "dependency-update/b-1")]), "title=Pull request #7 waits for you: Update b to 1.1.0\n")
        self.assertEqual(self.headline(triage={"result": "success", "outputs": {"waiting": "CVE-1 stays"}}), "title=CVE-1 stays\n")

    def test_a_failure_comes_first_and_the_summary_has_everything(self):
        for result in ("failure", "cancelled"):
            title = self.headline([request(7, "dependency-update/b-1")], plan={"result": result, "outputs": {}})
            self.assertEqual(title, f"title={attention.FAILURES['plan']} (and 1 more)\n")
            self.assertIn("#7", self.printed)

    def test_a_pull_request_comes_before_a_job_that_waits_for_it(self):
        title = self.headline([request(7, "dependency-update/b-1")], triage={"result": "success", "outputs": {"waiting": "no section"}})
        self.assertTrue(title.startswith("title=Pull request #7"), title)

    def test_an_error_of_github_does_not_hide_a_known_problem(self):
        self.assertEqual(self.headline(None, plan={"result": "failure", "outputs": {}}), f"title={attention.FAILURES['plan']} (and 1 more)\n")
        self.assertIn("could not be read", self.headline(None))

    def test_a_job_names_its_own_failure(self):
        self.assertEqual(self.headline(watch={"result": "failure", "outputs": {"waiting": "a revert"}}), "title=a revert\n")

    def test_a_long_text_stays_one_short_line(self):
        title = attention.title_of(["a\n" * 500, "b"])
        self.assertEqual(len(title), attention.LONGEST_TITLE)
        self.assertNotIn("\n", title)
        self.assertTrue(title.endswith("... (and 1 more)"))


class Workflows(unittest.TestCase):
    CONDITIONS = {
        "dependency-update": "${{ always() && needs.plan.result != 'skipped' && !inputs.dry-run && !inputs.rehearse }}",
        "patch-release": ">- always() && needs.prepare.result != 'skipped' && (github.event_name == 'schedule' || (!inputs.dry-run && inputs.break == 'nothing'))"}
    WAITING = {"plan": "steps.plan.outputs.waiting", "publish": "steps.confirm.outputs.waiting", "watch": "steps.watch.outputs.waiting", "propose": "steps.propose.outputs.waiting",
               "prepare": "steps.gate.outputs.waiting || steps.prepare.outputs.waiting"}

    def test_every_job_reaches_the_name_of_the_job_that_fails(self):
        for name, condition in self.CONDITIONS.items():
            text = (WORKFLOWS / f"{name}.yml").read_text()
            jobs = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n|  #.*\n)+)", text.partition("\njobs:\n")[2], re.M))
            *others, headline, last = jobs
            self.assertEqual((headline, last), ("headline", "attention"))
            self.assertLessEqual(set(others), attention.FAILURES.keys())
            for job in set(others) & self.WAITING.keys():
                self.assertIn(f"      waiting: ${{{{ {self.WAITING[job]} }}}}\n", jobs[job])
            self.assertIn(f"needs: [{', '.join(others)}]\n", jobs[headline])
            self.assertEqual(" ".join(jobs[headline].partition("    if: ")[2].partition("    runs-on")[0].split()), condition)
            self.assertIn("      title: ${{ steps.title.outputs.title }}\n", jobs[headline])
            self.assertIn(f'attention.py {name}/ | tee -a "$GITHUB_STEP_SUMMARY"', jobs[headline])
            self.assertIn("    name: ${{ needs.headline.outputs.title || needs.headline.result == 'success' && 'Nothing waits for you' || 'Not checked what waits for you' }}\n    needs: headline\n"
                          "    if: ${{ !cancelled() }}\n", jobs[last])
            self.assertRegex(jobs[last], r"\n        if: needs.headline.outputs.title != ''\n        run: \|\n.*\n          exit 1\n")

    def test_no_workflow_can_open_an_issue(self):
        for path in WORKFLOWS.iterdir():
            self.assertNotRegex(path.read_text(), r"issues: *write|write-all", path.name)


if __name__ == "__main__":
    unittest.main()
