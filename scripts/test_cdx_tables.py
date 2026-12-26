#!/usr/bin/env python3
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal" / ".lake" / "build" / "bin" / "oracle"
MAPPING = (ROOT / "docs" / "mapping" / "spdx3-cdx16.md").read_text()


def oracle_tables():
    out = subprocess.run([ORACLE, "cdx-tables"], capture_output=True, text=True, check=True, timeout=20).stdout
    tables = {}
    for line in out.splitlines():
        table, cdx, spdx = line.split("\t")
        tables.setdefault(table, {})[cdx] = spdx
    return tables


def between(start, end):
    [text] = re.findall(re.escape(start) + r"(.*?)" + re.escape(end), MAPPING, re.DOTALL)
    return text


def prose_rows(text):
    rows, sources = [], []
    for part in re.split(r", (?:and )?| and ", text):
        source, to, target = part.partition(" to ")
        sources.append(source)
        if to:
            rows += [(source, target) for source in sources]
            sources = []
    assert not sources, sources
    return without_duplicates(rows)


def without_duplicates(rows):
    assert len(dict(rows)) == len(rows), rows
    return dict(rows)


class CdxTables(unittest.TestCase):
    def setUp(self):
        self.tables = oracle_tables()

    def test_components(self):
        same = between("`software_primaryPurpose` keeps ", " as they are.")
        rows = [(name, name) for name in re.split(r", (?:and )?", same)]
        rows += prose_rows(between("as they are. ", " (plus an extension).")).items()
        rows.append(("file", between("| `type` is `file` | `software_", "` (")))
        self.assertEqual(self.tables["component"], without_duplicates(rows))

    def test_hashes(self):
        text = between("`verifiedUsing` (a `Hash`). ", ". |")
        rows = []
        for part in text.split(", "):
            source, to, target = part.partition(" to ")
            rows.append((source, target if to else source.lower().replace("sha-", "sha").replace(
                "blake2b-", "blake2b").replace("-", "_")))
        self.assertEqual(self.tables["hash"], without_duplicates(rows))

    def test_references(self):
        rows = prose_rows(between("External-reference types. ", ", and anything else to other (the original type"))
        table = self.tables["reference"]
        self.assertEqual(len(table), 43)
        self.assertLessEqual(rows.keys(), table.keys())
        self.assertEqual(table, {name: rows.get(name, "other") for name in table})

    def test_phases(self):
        rows = prose_rows(between("`software_sbomType`. ", ", discovery and decommission to an extension."))
        self.assertEqual(self.tables["phase"], rows | {"discovery": "-", "decommission": "-"})

    def test_aggregates(self):
        rows = prose_rows(between("of that element's `dependsOn` relationship. ", ". |"))
        self.assertEqual(rows.keys(), {"complete", "incomplete", "incomplete_*", "partial", "unknown",
                                       "not_specified"})
        table = self.tables["aggregate"]
        self.assertEqual(len(table), 10)
        self.assertEqual(table, {name: rows["incomplete_*" if name.startswith("incomplete_") else name]
                                 for name in table})

    def test_states(self):
        rows = re.findall(r"((?:\w+)(?: and \w+)?) becomes? `(?:security_)?…?(\w+?)(?:VulnAssessmentRelationship)?…?` \((?:[^`)]*`)(\w+)`",
                          between("| `affects[]` and `analysis.state` | ", "No `analysis` becomes"))
        found = {name: f"{cls}VulnAssessmentRelationship {kind}" for names, cls, kind in rows for name in names.split(" and ")}
        self.assertEqual(self.tables["state"], found)

    def test_justifications(self):
        rows = {}
        for names, target in re.findall(r"^\| (`.*) \| (.*) \|$", between("VEX reasons (", "`componentNotPresent` is not mapped"), re.M):
            for name in re.findall(r"`(\w+)`", names):
                rows[name] = target.strip("`") if target.startswith("`") else "-"
        self.assertEqual(self.tables["justification"], rows)


if __name__ == "__main__":
    unittest.main()
