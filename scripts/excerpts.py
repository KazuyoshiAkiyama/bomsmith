"""Excerpts of a file that show marked lines with the elements that hold them.

A mark is a text that a line holds, or a pair of texts. A pair marks the lines
with the second text in the smallest object that holds a line with the first. A
mark on the first line of an object or an array marks the whole value.
"""
import re

NAMES_OF_ELEMENT = re.compile(r'\s*"(type|spdxId|@id|SPDXID|name|bom-ref|id|ref|kind|relationshipType|externalDocumentId)": "')
SHORT_OBJECT = 14
CONTEXT_OF_PLAIN_TEXT = 2
LONG_RUN = 20
ENDS_OF_LONG_RUN = 4
LEFT_OUT = None


def blocks_innermost_first(lines):
    found, open_blocks = [], []
    for i, line in enumerate(lines):
        if line.strip()[:1] in ("}", "]"):
            found.append((open_blocks.pop(), i))
        if line.rstrip()[-1:] in ("{", "["):
            open_blocks.append(i)
    return found


def marked_lines(lines, marks):
    nested = blocks_innermost_first(lines)
    marked = set()
    for mark in marks:
        scope, text = mark if isinstance(mark, list) else (None, mark)
        among = range(len(lines))
        if scope is not None:
            objects = [next(((a, b) for a, b in nested if a < i < b and lines[a].rstrip().endswith("{")), None)
                       for i in among if scope in lines[i]]
            among = [i for block in objects if block for i in range(block[0], block[1] + 1)]
        hits = [i for i in among if text in lines[i]]
        if not hits:
            raise ValueError(f"no line for the mark {mark}")
        for i in hits:
            marked.update(range(i, dict(nested).get(i, i) + 1))
    return marked


def runs(numbers):
    found = []
    for i in sorted(numbers):
        if found and found[-1][-1] == i - 1:
            found[-1].append(i)
        else:
            found.append([i])
    return found


def excerpt(lines, marked):
    nested = blocks_innermost_first(lines)
    shown = set(marked)
    if not nested:
        shown.update(j for i in marked for j in range(i - CONTEXT_OF_PLAIN_TEXT, i + CONTEXT_OF_PLAIN_TEXT + 1) if 0 <= j < len(lines))
    for i in marked:
        around = [(a, b) for a, b in nested if a < i < b]
        for depth, (first, last) in enumerate(around):
            shown.update((first, last))
            inner = [j for j in range(first + 1, last) if not any(first < a < j <= b < last for a, b in nested)]
            if depth == 0 and last - first <= SHORT_OBJECT:
                shown.update(range(first, last))
            elif depth < len(around) - 1:
                shown.update(j for j in inner if NAMES_OF_ELEMENT.match(lines[j]))
    for run in runs(marked):
        if len(run) > LONG_RUN:
            shown.difference_update(run[ENDS_OF_LONG_RUN:-ENDS_OF_LONG_RUN])
    result = []
    for i in range(len(lines)):
        if i in shown:
            result.append(i)
        elif result[-1:] != [LEFT_OUT]:
            result.append(LEFT_OUT)
    return result
