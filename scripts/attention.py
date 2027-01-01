#!/usr/bin/env python3
"""Say in one line what waits for the owner. dependency-update.yml and patch-release.yml make it the name of a job that fails.

Usage: scripts/attention.py <prefix of the branches of the workflow>
$NEEDS holds the results of the jobs. It needs gh.
"""

import json
import os
import subprocess
import sys

from dependency_update import plain, run, set_output

LONGEST_TITLE = 120
FAILURES = {
    "plan": "The scan for vulnerabilities or the update of Cargo.lock failed",
    "triage": "The model could not draft a text about the vulnerabilities",
    "check": "scripts/check.sh fails with the updated crates",
    "pyshacl": "The comparison with pyshacl fails with the updated crates",
    "publish": "The last scan of the update or its push to main failed",
    "watch": "An update is on main without a passed CI",
    "propose": "The pull requests of the updates could not be written",
    "prepare": "The patch release could not be made",
    "release": "The patch release failed, and a part of it can be public",
    "record": "The version of the patch release could not be proposed for main",
}


def problems(needs: dict, requests: list) -> list:
    """Failures first, and a pull request before a job that waits, because its merge can be what the job waits for."""
    failed = {job for job, state in needs.items() if state["result"] in ("failure", "cancelled")}
    waiting = {job: state["outputs"].get("waiting") for job, state in needs.items()}
    return ([waiting[job] or FAILURES[job] for job in needs if job in failed]
            + [f"Pull request #{r['number']} waits for you: {r['title']}" for r in requests]
            + [waiting[job] for job in needs if job not in failed and waiting[job]])


def open_requests(prefix: str) -> list:
    requests = json.loads(run("gh", "pr", "list", "--state", "open", "--limit", "1000", "--json", "number,title,headRefName,isCrossRepository"))
    return [r for r in requests if r["headRefName"].startswith(prefix) and not r["isCrossRepository"]]


def title_of(found: list) -> str:
    more = f" (and {len(found) - 1} more)" if found[1:] else ""
    first = " ".join(found[0].split())
    limit = LONGEST_TITLE - len(more)
    return (first if len(first) <= limit else first[:limit - 3] + "...") + more


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    needs = json.loads(os.environ["NEEDS"])
    try:
        found = problems(needs, open_requests(sys.argv[1]))
    except subprocess.CalledProcessError:
        found = [*problems(needs, []), "The open pull requests could not be read"]
    if found:
        set_output("title", title_of(found))
        print("## What waits for you\n\n" + "\n".join(f"- {plain(f)}" for f in found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
