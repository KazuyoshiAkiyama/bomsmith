#!/usr/bin/env python3
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROSE = ROOT / "target" / "japanese" / "examples.md"


def write_prose() -> None:
    japanese = json.loads((ROOT / "docs" / "ja" / "pages.json").read_text(encoding="utf-8"))
    cases = [case for kind in ("conversions", "commands") for case in json.loads((ROOT / "tests" / kind / "cases.json").read_text(encoding="utf-8"))["cases"]]
    introduction = next(text for english, text in japanese.items() if english.startswith("SPDX 2.3, SPDX 3.0.1, and CycloneDX hold"))
    parts = [f"# {japanese['Conversion examples']}\n", introduction + "\n"]
    for case in cases:
        parts.append(f"## {japanese[case['title']]}\n")
        parts += [japanese[case[part]] + "\n" for part in ("situation", "result", "reason", "look")]
    PROSE.parent.mkdir(parents=True, exist_ok=True)
    PROSE.write_text("\n".join(parts), encoding="utf-8")


def main() -> int:
    write_prose()
    documents = sorted([*(p for p in (ROOT / "docs" / "ja").glob("*.md") if p.name != "examples-head.md"), *(ROOT / path for path in ("README.ja.md", "CHANGELOG.ja.md", "examples/README.ja.md", "spec-sources/packs/README.ja.md"))])
    return subprocess.run(["suikou", "check", str(PROSE), *map(str, documents), "--lang", "ja", "--format", "text", "--fail-on", "warning"], cwd=ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
