#!/usr/bin/env python3
"""Draw the figures of docs/slicing.md: one SVG for each choice of options.

usage: slice_figures.py

test_slice.py runs `bomsmith slice` on the same SBOMs and compares the components.
"""
import html
import pathlib
import typing

FOLDER = pathlib.Path(__file__).resolve().parent.parent / "docs" / "assets" / "figures"
WIDTH, HEIGHT = 130, 38


class Component(typing.NamedTuple):
    x: int
    y: int
    note: str


class Choice(typing.NamedTuple):
    options: str
    selected: str


class Figure(typing.NamedTuple):
    size: tuple[int, int]
    components: dict[str, Component]
    relationships: list[tuple[str, str, str, str]]
    choices: dict[str, Choice]


FIGURES = {
    "slice-build": Figure(
        (700, 466),
        {"image": Component(330, 20, "filesystemImage"), "make-image": Component(30, 84, "Build"), "rootfs": Component(330, 148, "archive"),
         "make-rootfs": Component(30, 212, "Build"), "tool": Component(330, 276, "install"), "lib": Component(560, 276, "install"),
         "make-tool": Component(30, 340, "Build"), "tool-src": Component(330, 404, "source")},
        [("make-image", "hasOutput", "image", "build"), ("make-image", "hasInput", "rootfs", "build"), ("make-rootfs", "hasOutput", "rootfs", "build"),
         ("make-rootfs", "hasInput", "tool", "build"), ("make-tool", "hasOutput", "tool", "build"), ("make-tool", "hasInput", "tool-src", "build"),
         ("tool", "dependsOn", "lib", "runtime")],
        {"all": Choice("--root image", "image make-image rootfs make-rootfs tool lib make-tool tool-src"),
         "runtime": Choice("--root image --scope runtime", "image make-image rootfs make-rootfs tool lib"),
         "up": Choice("--root lib --up --scope runtime", "lib tool make-rootfs rootfs make-image image")}),
    "slice-marks": Figure(
        (700, 274),
        {"app": Component(30, 84, ""), "server": Component(300, 20, "required"), "linter": Component(300, 84, "development"),
         "lint-rules": Component(540, 84, ""), "test-kit": Component(300, 148, "excluded"), "driver": Component(300, 212, "optional")},
        [("app", "dependsOn", "server", ""), ("app", "dependsOn", "linter", ""), ("app", "dependsOn", "test-kit", ""), ("app", "dependsOn", "driver", ""),
         ("linter", "dependsOn", "lint-rules", "")],
        {"all": Choice("--root app", "app server linter lint-rules test-kit driver"),
         "runtime": Choice("--root app --scope runtime", "app server driver"),
         "test": Choice("--root app --scope runtime --scope test", "app server test-kit driver")}),
}


def arrow(figure: Figure, selected: set[str], relationship) -> str:
    start, kind, end, scope = relationship
    a, b = figure.components[start], figure.components[end]
    x1, y1, x2, y2 = a.x + WIDTH, a.y + HEIGHT // 2, b.x, b.y + HEIGHT // 2
    is_followed = {start, end} <= selected
    color, dash = ("#1d4ed8", "") if is_followed else ("#6b7280", ' stroke-dasharray="5 4"')
    line = f'<path d="M{x1} {y1}L{x2 - 3} {y2}" stroke="{color}" stroke-width="{2 if is_followed else 1.2}"{dash} marker-end="url(#{"followed" if is_followed else "left"})"/>'
    if not scope and any(r[0] == start for r in figure.relationships[:figure.relationships.index(relationship)]):
        return line
    x, y = (x1 + x2) // 2, (y1 + y2) // 2
    label = f"{kind} ({scope})" if scope else kind
    if y1 == y2:
        return line + f'<text x="{x}" y="{y - 24 if scope else y - 8}" fill="{color}" text-anchor="middle">{label}</text>'
    return line + f'<text x="{x - 14}" y="{y - 6 if y2 < y1 else y + 16}" fill="{color}" text-anchor="end">{label}</text>'


def box(name: str, component: Component, is_selected: bool, is_root: bool) -> str:
    fill, stroke, text, dash = ("#dbeafe", "#1d4ed8", "#111827", "") if is_selected else ("#ffffff", "#6b7280", "#4b5563", ' stroke-dasharray="5 4"')
    x, y = component.x, component.y
    weight = ' font-weight="bold"' if is_root else ""
    shape = f'<rect x="{x}" y="{y}" width="{WIDTH}" height="{HEIGHT}" rx="5" fill="{fill}" stroke="{stroke}" stroke-width="{3.5 if is_root else 1.5}"{dash}/>'
    middle = x + WIDTH // 2
    title = f'<text x="{middle}" y="{y + (16 if component.note else 24)}" fill="{text}" text-anchor="middle" font-size="13"{weight}>{name}</text>'
    note = f'<text x="{middle}" y="{y + 31}" fill="{text}" text-anchor="middle" font-size="11">{component.note}</text>' if component.note else ""
    return shape + title + note


def draw(name: str, view: str) -> str:
    figure = FIGURES[name]
    choice = figure.choices[view]
    selected = set(choice.selected.split())
    root = choice.options.split()[1]
    width, height = figure.size
    ids = {kind: f"{name}-{view}-{kind}" for kind in ("followed", "left")}
    heads = "".join(f'<marker id="{ids[kind]}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L8 4L0 8z" fill="{color}"/></marker>'
                    for kind, color in (("followed", "#1d4ed8"), ("left", "#6b7280")))
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" font-family="sans-serif" font-size="12">',
             f"<title>{html.escape(choice.options)}</title>", f"<defs>{heads}</defs>", f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
             *(arrow(figure, selected, r) for r in figure.relationships),
             *(box(n, c, n in selected, n == root) for n, c in figure.components.items()), "</svg>"]
    text = "\n".join(lines) + "\n"
    for kind, full in ids.items():
        text = text.replace(f"url(#{kind})", f"url(#{full})")
    return text


def files() -> dict[str, str]:
    return {f"{name}-{view}.svg": draw(name, view) for name, figure in FIGURES.items() for view in figure.choices}


if __name__ == "__main__":
    for file, text in files().items():
        (FOLDER / file).write_text(text, encoding="utf-8")
