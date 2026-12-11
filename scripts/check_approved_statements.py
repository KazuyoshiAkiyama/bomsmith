#!/usr/bin/env python3
"""Check that the approved declarations of Stage 1 did not change.

The baseline is `formal/Drafts/Stage1.lean` at commit aa2fb3b. Each approved
declaration must appear exactly once under formal/ with the same text, after
doc comments are removed and runs of white space are collapsed. For a theorem
only the statement (from `theorem` to the first `:=`) is compared.
"""

from __future__ import annotations

import difflib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

BASELINE_COMMIT = "aa2fb3b"
BASELINE_PATH = "formal/Drafts/Stage1.lean"
NAMESPACE = "Bomsmith.Stage1"
CONTEXT_TOKENS = 4

DEFINITIONS = (
    "Loc", "Loss23", "Out3", "Out2", "Item", "objItems", "items", "Emit", "toSpdx3",
    "Equiv", "Sub", "Mem", "SubKV", "MemKV", "DocEquiv", "Kept", "elementIds",
    "ExternalRefTo", "Resolves", "I1", "I2", "I3", "I4", "I5", "I7",
    "licenseExpressions", "operands", "Valid2", "WellFormed2",
)
STATEMENTS = (
    "toSpdx3_sound", "toSpdx3_complete", "roundtrip_2_3_2", "norm23_losses",
    "toSpdx2_valid", "toSpdx2_respects_equiv",
)

# Recorded decision (2026-12-05): a definition that was empty at approval goes
# to review again when it is filled. Move a name from UNFILLED to
# PENDING_REVIEW when you fill it, and to DEFINITIONS, with a new baseline,
# when the user approves it.
PENDING_REVIEW = ("structural", "rule", "NoInformation")
UNFILLED = ("toSpdx2", "norm23", "KnownValues")

DOC_COMMENT = re.compile(r"/-[-!].*?-/", re.DOTALL)
DECL = re.compile(
    r"(?:@\[[^\]]*\]\s*)?"
    r"(?:(?:private|protected|noncomputable|partial|unsafe|nonrec)\s+)*"
    r"(def|theorem|structure|inductive|abbrev|instance|class|lemma)\s+([^\s(:{\[]+)"
)
ATTRIBUTES_ONLY = re.compile(r"\s*(?:@\[[^\]]*\]\s*)+$")
SCOPE = re.compile(r"(namespace|section|mutual|end)(?:\s+(\S+))?\s*$")


@dataclass(frozen=True)
class Found:
    path: str
    kind: str
    text: str


def normalize(text: str) -> str:
    return " ".join(text.split())


def chunks(source: str) -> list[str]:
    """Split a file into commands: a command starts at a line in column 0."""
    out: list[list[str]] = []
    for line in DOC_COMMENT.sub("", source).splitlines():
        if line.strip() == "":
            if out:
                out[-1].append(line)
        elif line[0] not in " \t":
            out.append([line])
        elif out:
            out[-1].append(line)
    joined = ["\n".join(c) for c in out]
    merged: list[str] = []
    pending = ""
    for c in joined:
        if ATTRIBUTES_ONLY.match(c):
            pending += c + "\n"
        else:
            merged.append(pending + c)
            pending = ""
    return merged


def declarations(path: str, source: str) -> dict[str, list[Found]]:
    """Map the full name of each declaration to where it is written."""
    found: dict[str, list[Found]] = {}
    scopes: list[tuple[str, str]] = []
    for c in chunks(source):
        head = c.splitlines()[0].strip()
        scope = SCOPE.match(head)
        if scope:
            kind, name = scope.group(1), scope.group(2) or ""
            if kind == "end":
                if scopes:
                    scopes.pop()
            else:
                scopes.append((kind, name))
            continue
        m = DECL.match(c)
        if not m:
            continue
        prefix = ".".join(n for k, n in scopes if k == "namespace" and n)
        full = f"{prefix}.{m.group(2)}" if prefix else m.group(2)
        found.setdefault(full, []).append(Found(path, m.group(1), c))
    return found


def statement(text: str) -> str:
    flat = normalize(text)
    cut = flat.find(" :=")
    return flat if cut < 0 else flat[:cut]


def view(f: Found, whole: bool) -> str:
    return normalize(f.text) if whole else statement(f.text)


def diff(old: str, new: str) -> str:
    a, b = old.split(), new.split()
    lines = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        before = " ".join(a[max(0, i1 - CONTEXT_TOKENS):i1])
        after = " ".join(a[i2:i2 + CONTEXT_TOKENS])
        lines.append(f"    at token {i1 + 1}: ... {before} [{' '.join(a[i1:i2])}] {after} ...")
        lines.append(f"      approved: {' '.join(a[i1:i2]) or '(nothing)'}")
        lines.append(f"      current:  {' '.join(b[j1:j2]) or '(nothing)'}")
    return "\n".join(lines)


def formal_files() -> list[Path]:
    return sorted(p for p in Path("formal").rglob("*.lean") if ".lake" not in p.parts)


def main() -> int:
    baseline_text = subprocess.check_output(
        ["git", "show", f"{BASELINE_COMMIT}:{BASELINE_PATH}"], text=True
    )
    approved = declarations(BASELINE_PATH, baseline_text)
    current: dict[str, list[Found]] = {}
    for path in formal_files():
        for name, hits in declarations(str(path), path.read_text(encoding="utf-8")).items():
            current.setdefault(name, []).extend(hits)

    checks = [(n, True) for n in DEFINITIONS] + [(n, False) for n in STATEMENTS]
    failures = 0
    for short, whole in checks:
        name = f"{NAMESPACE}.{short}"
        old = approved.get(name)
        if not old or len(old) != 1:
            print(f"{name}: not in the baseline {BASELINE_COMMIT}:{BASELINE_PATH}")
            failures += 1
            continue
        hits = current.get(name, [])
        if not hits:
            print(f"{name}: missing under formal/")
            failures += 1
            continue
        if len(hits) > 1:
            print(f"{name}: written {len(hits)} times: {', '.join(h.path for h in hits)}")
            failures += 1
            continue
        want, got = view(old[0], whole), view(hits[0], whole)
        if want != got:
            what = "text" if whole else "statement"
            print(f"{name}: {what} differs ({hits[0].path})")
            print(diff(want, got))
            failures += 1
    for short in PENDING_REVIEW + UNFILLED:
        name = f"{NAMESPACE}.{short}"
        hits = current.get(name, [])
        if len(hits) != 1:
            print(f"{name}: written {len(hits)} times under formal/")
            failures += 1
            continue
        empty = normalize(hits[0].text).endswith(":= sorry")
        if empty and short in PENDING_REVIEW:
            print(f"{name}: listed as filled, but it is `sorry`")
            failures += 1
        if not empty and short in UNFILLED:
            print(f"{name}: filled; move it to PENDING_REVIEW, it is not approved")
            failures += 1
    print(f"filled, awaiting the user's review: {', '.join(PENDING_REVIEW)}")
    print(f"still empty: {', '.join(UNFILLED)}")
    print(f"declarations {len(checks)} differing {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
