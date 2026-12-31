import functools
import json
import re
import urllib.request
from typing import NamedTuple


class Crate(NamedTuple):
    """Cargo locks one version of a crate for each compatible range."""
    name: str
    range: str


def crate(name: str, version: str) -> Crate:
    return Crate(name, re.match(r"0\.0\.\d+|0\.\d+|\d+", version)[0])


def fetch(url: str, body=None):
    request = urllib.request.Request(url, headers={"User-Agent": "dependency-update", "Content-Type": "application/json"},
                                     data=None if body is None else json.dumps(body).encode())
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


@functools.cache
def advisory(name: str) -> dict:
    return fetch(f"https://api.osv.dev/v1/vulns/{name}")


def scan(versions: dict) -> dict:
    if not versions:
        return {}
    crates = sorted(versions)
    queries = [{"package": {"name": c.name, "ecosystem": "crates.io"}, "version": versions[c].split("+")[0]} for c in crates]
    results = fetch("https://api.osv.dev/v1/querybatch", {"queries": queries})["results"]
    if len(results) != len(crates) or any("next_page_token" in result for result in results):
        raise SystemExit("OSV did not answer for every crate")
    findings = {}
    for owner, result in zip(crates, results):
        listed = []
        for name in sorted(entry["id"] for entry in result.get("vulns", [])):
            entry = advisory(name)
            affected = [a for a in entry["affected"] if a["package"]["name"] == owner.name]
            fixed = {event["fixed"] for a in affected for limits in a.get("ranges", []) for event in limits["events"] if "fixed" in event}
            is_notice = any(a.get("database_specific", {}).get("informational") in ("unmaintained", "notice") for a in affected)
            names = {name, *entry.get("aliases", [])}
            if same := next((f for f in listed if names.intersection(f["names"])), None):
                same.update(names=sorted(names.union(same["names"])), fixed=fixed.union(same["fixed"]), is_notice=is_notice and same["is_notice"])
            else:
                listed.append({"id": name, "names": sorted(names), "name": owner.name, "version": versions[owner], "fixed": fixed, "is_notice": is_notice, "title": entry.get("summary", ""), "details": entry.get("details", "")})
        findings.update({(f["id"], *owner): {**f, "fixed": ", ".join(sorted(f["fixed"]))} for f in listed})
    return findings
