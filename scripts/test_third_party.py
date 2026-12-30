#!/usr/bin/env python3
import json
import pathlib
import re
import subprocess
import tomllib
import unittest

ROOT = pathlib.Path(__file__).parent.parent


class ThirdParty(unittest.TestCase):
    def test_the_table_of_dependencies_names_each_crate_with_its_version_license_and_users(self):
        meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT))
        packages = {p["id"]: p for p in meta["packages"]}
        users = {}
        for node in meta["resolve"]["nodes"]:
            if node["id"] in meta["workspace_members"]:
                folder = pathlib.Path(packages[node["id"]]["manifest_path"]).parent.relative_to(ROOT.resolve())
                for dependency in {d["pkg"] for d in node["deps"]} - set(meta["workspace_members"]):
                    users.setdefault(dependency, set()).add(f"`{folder}/`")
        expected = {(p["name"], p["version"].split("+")[0], p["license"]): users[i] for i, p in packages.items() if i in users}
        text = (ROOT / "THIRD-PARTY.md").read_text(encoding="utf-8")
        rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in text.partition("| Dependency |")[2].partition("\n\n")[0].splitlines()[2:]]
        table = {tuple(row[:3]): set(row[3].split(", ")) for row in rows if row[3] != "CI checks"}
        self.assertEqual(table, expected)


class Changelog(unittest.TestCase):
    def test_the_first_version_is_the_version_of_the_workspace(self):
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
        first = re.search(r"(?m)^## Version (.+)$", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))[1]
        self.assertEqual(first, version)


if __name__ == "__main__":
    unittest.main()
