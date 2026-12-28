import json
import random
import re

from binary import ROOT

TERMS = "https://spdx.org/rdf/3.0.1/terms/"
XSD = "http://www.w3.org/2001/XMLSchema#"
RULES = (ROOT / "crates/bomsmith-check/src/generated.rs").read_text(encoding="utf-8")
CONTEXT = json.loads((ROOT / "spec-sources/spdx-context.jsonld").read_text(encoding="utf-8"))["@context"]
NAMES = {definition["@id"]: name for name, definition in CONTEXT.items() if isinstance(definition, dict)}
SUPER_CLASSES = {}
for name, above in re.findall(r'\("([^"]+)", "([^"]+)"\)', RULES.partition("INDIVIDUALS")[0]):
    SUPER_CLASSES.setdefault(name, []).append(above)
TEXTS = ("", " ", "\n a", "NOASSERTION", "a", "0", "1", "2", "-1", "0.5", "1.0", "7.25", "true", "false", "1e3", "2026-01-01T00:00:00Z", "2026-02-30T00:00:00Z", "2024-02-29T24:00:00Z",
         "2026-03-01T00:00:00+09:00", "2025-12-31T23:59:59.5Z", "3.0.1", "2.0.0-rc.1+b", "pkg:npm/a@1", "pkg:npm", "cpe:2.3:a:b:c:1:*:*:*:*:*:*:*", "cpe:/a:b:c", "MIT", "MIT OR",
         "GPL-2.0-only WITH Classpath-exception-2.0", "LicenseRef-x", "a@b.org", "ab" * 32, "AB" * 20, "gitoid:blob:sha1:" + "ab" * 20, "swh:1:cnt:" + "ab" * 20, "CVE-2026-12345", "text/plain", "\u0660",
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "https://e.org/x", "{?value}")
OF_DATATYPE = {"string": TEXTS, "anyURI": ("https://e.org/x", "LicenseRef-x", ""), "boolean": (True, False), "decimal": (0, 0.5, 1, 7.25, -1, 10, "0.5"),
               "dateTimeStamp": tuple(t for t in TEXTS if t[:2] == "20"), "integer": (0, 1, 2, -1)}
CORE = TERMS + "Core/"
OFTEN = [name for name in sorted({*SUPER_CLASSES}) if any(word in name for word in ("Vuln", "Package", "SpdxDocument", "Sbom", "Relationship", "Agent", "Licens"))]


def shapes():
    found, name = {}, None
    for line in RULES.partition("static CORE:")[0].splitlines():
        rule = re.match(r'  Rule \{ targets: &\[Target::Class\("([^"]+)"\)', line)
        name = rule[1] if rule else name
        path = re.search(r'message: None, path: &\["([^"]+)"\]', line)
        if path:
            place = found.setdefault(name, {}).setdefault(path[1], set())
        elif "constraints" in line:
            continue
        for kind, value in re.findall(r'ValueTest::(Class|Datatype)\("([^"]+)"\)', line) if name in found else ():
            place.add((kind, value))
        for members in re.findall(r"ValueTest::IsIn\(&\[(.*?)\]\)", line) if name in found else ():
            place.update(("In", iri) for iri in re.findall(r'Iri\("([^"]+)"\)', members))
    return found


SHAPES = shapes()
CLASSES = sorted({*SUPER_CLASSES, *SHAPES})


def random_checked(seed):
    rng = random.Random(seed)
    classes = [rng.choice(OFTEN if rng.random() < 0.6 else CLASSES) for _ in range(rng.randint(3, 14))]
    classes += rng.choices([CORE + n for n in ("SpdxDocument", "Organization", "Person")] + [TERMS + "Security/Vulnerability", TERMS + "Software/Package", TERMS + "Software/Sbom"], k=5)
    names = {f"https://e.org/{seed}#{i}": name for i, name in enumerate(classes)}
    fitting = lambda wanted: [n for n, name in names.items() if wanted == name or wanted in SUPER_CLASSES.get(name, ())]

    def value(tests):
        choice = rng.random()
        kind, wanted = rng.choice(sorted(tests)) if tests and choice < 0.93 else ("Datatype", XSD + "string")
        if kind == "In":
            return {"@id": wanted}
        if kind == "Class":
            return {"@id": rng.choice(fitting(wanted) or [*names, "https://e.org/other"])}
        return rng.choice(OF_DATATYPE.get(wanted.removeprefix(XSD), TEXTS))

    share = rng.choice((0.3, 0.6, 0.95))
    info = {"@id": "_:c", "type": "CreationInfo", CORE + "specVersion": rng.choice(("3.0.1", "3.0.0", "3")), CORE + "created": "2026-01-01T00:00:00Z",
            CORE + "createdBy": {"@id": rng.choice(fitting(CORE + "Agent") or [*names])}}
    graph = [info]
    for node, name in names.items():
        fields = {"@id": node, "type": [name] if rng.random() < 0.95 else [name, rng.choice(classes)]}
        for shape in (name, *SUPER_CLASSES.get(name, ())):
            for path, tests in SHAPES.get(shape, {}).items():
                if rng.random() < share:
                    fields[path] = [value(tests) for _ in range(rng.choice((1, 1, 1, 1, 2, 3)))]
        if rng.random() < 0.9:
            fields[CORE + "creationInfo"] = {"@id": "_:c"}
        if CORE + "Relationship" in (name, *SUPER_CLASSES.get(name, ())) and rng.random() < 0.8:
            suffix = name.rsplit("/", 1)[-1]
            kinds = [t[1] for t in sorted(SHAPES[CORE + "Relationship"].get(CORE + "relationshipType", ())) if t[0] == "In"]
            likely = [k for k in kinds if k.rsplit("/", 1)[-1] in {"VexAffected": ["affects"], "VexFixed": ["fixedIn"], "VexNotAffected": ["doesNotAffect"],
                      "VexUnderInvestigation": ["underInvestigationFor"]}.get(suffix.removesuffix("VulnAssessmentRelationship"), ["hasAssessmentFor", "hasDeclaredLicense", "hasConcludedLicense", "contains", "dependsOn", "hasStaticLink", "hasDistributionArtifact"])]
            fields[CORE + "relationshipType"] = {"@id": rng.choice(likely or kinds or ["urn:x"])}
            if "License" in str(fields[CORE + "relationshipType"]) and rng.random() < 0.3:
                fields[CORE + "to"] = [{"@id": TERMS + "ExpandedLicensing/NoAssertionLicense"}]
        graph.append({NAMES.get(key, key): value for key, value in fields.items()})
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}
