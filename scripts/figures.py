#!/usr/bin/env python3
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
    title: str
    selected: str
    roots: str
    notes: dict[str, str] = {}


class Figure(typing.NamedTuple):
    size: tuple[int, int]
    components: dict[str, Component]
    relationships: list[tuple[str, str, str, str]]
    choices: dict[str, Choice]


FIGURES = {
    "convert-package": Figure(
        (700, 270),
        {"shop": Component(30, 116, "1.0"), "log": Component(270, 116, "2.0"), "log-2.0.tgz": Component(540, 20, "packageFileName"), "MIT": Component(540, 116, "licenseDeclared"),
         "approved": Component(540, 212, "vendorNote")},
        [("shop", "dependsOn", "log", ""), ("log", "", "log-2.0.tgz", ""), ("log", "", "MIT", ""), ("log", "", "approved", "")],
        {"input": Choice("Input", "shop, log", "shop"),
         "output": Choice("Output", "shop, log, log-2.0.tgz, MIT", "shop", {"log-2.0.tgz": "software_File", "MIT": "LicenseExpression"}),
         "losses": Choice("Loss list", "log, approved", "")}),
    "vex-merge": Figure(
        (560, 206),
        {"Acme, 1 January": Component(30, 20, "affected"), "Acme, 1 February": Component(30, 84, "not_affected"), "Upstream": Component(30, 148, "affected"),
         "shop 1.0": Component(400, 84, "CVE-2026-0001")},
        [(name, "", "shop 1.0", "") for name in ("Acme, 1 January", "Acme, 1 February", "Upstream")],
        {"inputs": Choice("Inputs", "Acme, 1 January; Acme, 1 February; Upstream; shop 1.0", "shop 1.0"),
         "newest": Choice("Newest of each author", "Acme, 1 February; Upstream; shop 1.0", "shop 1.0", {"shop 1.0": "violation: conflict"}),
         "policy": Choice("With a policy", "Acme, 1 February; shop 1.0", "shop 1.0", {"shop 1.0": "not_affected"})}),
    "vex-drift": Figure(
        (700, 206),
        {"not_affected": Component(30, 84, "CVE-2026-0001"), "shop": Component(250, 84, "1.0"), "log": Component(540, 20, "2.0"), "linter": Component(540, 148, "3.0")},
        [("not_affected", "claim", "shop", ""), ("shop", "dependsOn", "log", "runtime"), ("shop", "dependsOn", "linter", "development")],
        {"approved": Choice("Approved SBOM", "not_affected, shop, log", "shop"),
         "version": Choice("version-changed", "not_affected, shop, log", "shop", {"shop": "violation: 1.1"}),
         "basis": Choice("basis-changed", "not_affected, shop, log", "shop", {"log": "violation: 2.1", "linter": "3.1"})}),
    "convert-files": Figure(
        (640, 206),
        {"INPUT": Component(30, 84, ""), "OUTPUT": Component(260, 20, ""), "LOSSES": Component(260, 148, ""), "RESTORED": Component(490, 84, "")},
        [("INPUT", "convert", "OUTPUT", ""), ("INPUT", "convert", "LOSSES", ""), ("OUTPUT", "restore", "RESTORED", ""), ("LOSSES", "restore", "RESTORED", "")],
        {"convert": Choice("convert", "INPUT, OUTPUT, LOSSES", ""),
         "restore": Choice("restore", "OUTPUT, LOSSES, RESTORED", "", {"RESTORED": "content of INPUT"}),
         "edited": Choice("restore after an edit", "OUTPUT, LOSSES, RESTORED", "", {"OUTPUT": "edited", "RESTORED": "INPUT with the edit"})}),
    "slice-build": Figure(
        (700, 466),
        {"image": Component(330, 20, "filesystemImage"), "make-image": Component(30, 84, "Build"), "rootfs": Component(330, 148, "archive"),
         "make-rootfs": Component(30, 212, "Build"), "tool": Component(330, 276, "install"), "lib": Component(560, 276, "install"),
         "make-tool": Component(30, 340, "Build"), "tool-src": Component(330, 404, "source")},
        [("make-image", "hasOutput", "image", "build"), ("make-image", "hasInput", "rootfs", "build"), ("make-rootfs", "hasOutput", "rootfs", "build"),
         ("make-rootfs", "hasInput", "tool", "build"), ("make-tool", "hasOutput", "tool", "build"), ("make-tool", "hasInput", "tool-src", "build"),
         ("tool", "dependsOn", "lib", "runtime")],
        {"all": Choice("--root image", "image, make-image, rootfs, make-rootfs, tool, lib, make-tool, tool-src", "image"),
         "runtime": Choice("--root image --scope runtime", "image, make-image, rootfs, make-rootfs, tool, lib", "image"),
         "up": Choice("--root lib --up --scope runtime", "lib, tool, make-rootfs, rootfs, make-image, image", "lib")}),
    "slice-marks": Figure(
        (700, 274),
        {"app": Component(30, 84, ""), "server": Component(300, 20, "required"), "linter": Component(300, 84, "development"),
         "lint-rules": Component(540, 84, ""), "test-kit": Component(300, 148, "excluded"), "driver": Component(300, 212, "optional")},
        [("app", "dependsOn", "server", ""), ("app", "dependsOn", "linter", ""), ("app", "dependsOn", "test-kit", ""), ("app", "dependsOn", "driver", ""),
         ("linter", "dependsOn", "lint-rules", "")],
        {"all": Choice("--root app", "app, server, linter, lint-rules, test-kit, driver", "app"),
         "runtime": Choice("--root app --scope runtime", "app, server, driver", "app"),
         "test": Choice("--root app --scope runtime --scope test", "app, server, test-kit, driver", "app")}),
    "merge-components": Figure(
        (490, 270),
        {"shop 1.0": Component(30, 52, ""), "admin 2.0": Component(30, 180, ""), "log 1.0": Component(330, 20, ""),
         "openssl 3.0.11": Component(330, 116, ""), "log 2.0": Component(330, 212, "")},
        [("shop 1.0", "dependsOn", "log 1.0", ""), ("shop 1.0", "dependsOn", "openssl 3.0.11", ""),
         ("admin 2.0", "dependsOn", "openssl 3.0.11", ""), ("admin 2.0", "dependsOn", "log 2.0", "")],
        {"first": Choice("Input 1", "shop 1.0, log 1.0, openssl 3.0.11", "shop 1.0"),
         "second": Choice("Input 2", "admin 2.0, openssl 3.0.11, log 2.0", "admin 2.0"),
         "output": Choice("Output", "shop 1.0, admin 2.0, log 1.0, openssl 3.0.11, log 2.0", "shop 1.0, admin 2.0")}),
    "merge-dependencies": Figure(
        (660, 206),
        {"shop 1.0": Component(30, 84, ""), "httpretty 0.2.0": Component(270, 84, ""), "NoneElement": Component(510, 20, ""), "x/tools 0.53.0": Component(510, 148, "")},
        [("shop 1.0", "dependsOn", "httpretty 0.2.0", ""), ("httpretty 0.2.0", "dependsOn", "NoneElement", ""), ("httpretty 0.2.0", "dependsOn", "x/tools 0.53.0", "")],
        {"first": Choice("Input 1", "shop 1.0, httpretty 0.2.0, NoneElement", "shop 1.0"),
         "second": Choice("Input 2", "shop 1.0, httpretty 0.2.0, x/tools 0.53.0", "shop 1.0"),
         "output": Choice("Output", "shop 1.0, httpretty 0.2.0, x/tools 0.53.0", "shop 1.0")}),
    "compare-diff": Figure(
        (490, 206),
        {"app": Component(30, 84, "1.0"), "left-pad": Component(330, 20, "1.3.0"), "openssl": Component(330, 84, "3.0.1"), "zlib": Component(330, 148, "1.3.1")},
        [("app", "dependsOn", name, "") for name in ("left-pad", "openssl", "zlib")],
        {"old": Choice("OLD", "app, left-pad, openssl", "app"),
         "new": Choice("NEW", "app, openssl, zlib", "app", {"openssl": "3.0.2"}),
         "result": Choice("diff", "app, openssl, zlib", "app", {"left-pad": "removed", "openssl": "changed: 3.0.2", "zlib": "added"})}),
    "compare-drift": Figure(
        (490, 206),
        {"app": Component(30, 84, "1.0"), "left-pad": Component(330, 20, "removed"), "openssl": Component(330, 84, "changed"), "zlib": Component(330, 148, "added")},
        [("app", "dependsOn", name, "") for name in ("left-pad", "openssl", "zlib")],
        {"none": Choice("drift without a policy", "app, openssl, zlib", "app", {"left-pad": "violation: removed", "openssl": "violation: changed", "zlib": "violation: added"}),
         "patch": Choice("drift with one entry", "app, openssl, zlib", "app", {"left-pad": "violation: removed", "openssl": "allowed: changed", "zlib": "violation: added"}),
         "all": Choice("drift with three entries", "app, openssl, zlib", "app", {"left-pad": "allowed: removed", "openssl": "allowed: changed", "zlib": "allowed: added"})}),
}


def names(text: str) -> set[str]:
    return set(text.split("; " if ";" in text else ", "))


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
    if component.note.startswith("violation"):
        fill, stroke, text = "#fee2e2", "#b91c1c", "#7f1d1d"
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
    selected, roots = names(choice.selected), names(choice.roots)
    width, height = figure.size
    ids = {kind: f"{name}-{view}-{kind}" for kind in ("followed", "left")}
    heads = "".join(f'<marker id="{ids[kind]}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L8 4L0 8z" fill="{color}"/></marker>'
                    for kind, color in (("followed", "#1d4ed8"), ("left", "#6b7280")))
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" font-family="sans-serif" font-size="12">',
             f"<title>{html.escape(choice.title)}</title>", f"<defs>{heads}</defs>", f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
             *(arrow(figure, selected, r) for r in figure.relationships),
             *(box(n, c._replace(note=choice.notes.get(n, c.note)), n in selected, n in roots) for n, c in figure.components.items()), "</svg>"]
    text = "\n".join(lines) + "\n"
    for kind, full in ids.items():
        text = text.replace(f"url(#{kind})", f"url(#{full})")
    return text


def files() -> dict[str, str]:
    return {f"{name}-{view}.svg": draw(name, view) for name, figure in FIGURES.items() for view in figure.choices}


if __name__ == "__main__":
    for file, text in files().items():
        (FOLDER / file).write_text(text, encoding="utf-8")
