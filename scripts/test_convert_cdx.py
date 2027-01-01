#!/usr/bin/env python3
"""Usage: test_convert_cdx.py, or test_convert_cdx.py compare FILE... for CycloneDX files outside the repository."""
import concurrent.futures
import datetime
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

from binary import BOMSMITH, ROOT, TIME_OF_RUN
from identifiers import hash16

CONTEXT = str(ROOT / "spec-sources/spdx-context.jsonld")
SERIAL = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"
KEPT = "bomsmith:cdx:"
RANDOM_DOCUMENTS = 300

HASHES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
          "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "blake2b256": "BLAKE2b-256",
          "blake2b384": "BLAKE2b-384", "blake2b512": "BLAKE2b-512", "blake3": "BLAKE3"}
PURPOSES = {"operatingSystem": "operating-system", "deviceDriver": "device-driver", "model": "machine-learning-model"}
PHASES = {"design": "design", "source": "pre-build", "build": "build", "analyzed": "post-build", "deployed": "operations"}
REFERENCES = {"vcs": "vcs", "issueTracker": "issue-tracker", "altWebPage": "website", "securityAdvisory": "advisories",
              "mailingList": "mailing-list", "socialMedia": "social", "chat": "chat", "documentation": "documentation",
              "support": "support", "sourceArtifact": "source-distribution", "altDownloadLocation": "distribution",
              "license": "license", "buildMeta": "build-meta", "buildSystem": "build-system", "releaseNotes": "release-notes",
              "securityThreatModel": "threat-model", "securityAdversaryModel": "adversary-model",
              "riskAssessment": "risk-assessment", "vulnerabilityDisclosureReport": "vulnerability-assertion",
              "vulnerabilityExploitabilityAssessment": "exploitability-statement", "securityPenTestReport": "pentest-report",
              "staticAnalysisReport": "static-analysis-report", "dynamicAnalysisReport": "dynamic-analysis-report",
              "runtimeAnalysisReport": "runtime-analysis-report", "componentAnalysisReport": "component-analysis-report",
              "certificationReport": "certification-report", "securityPolicy": "rfc-9116"}


def run(text, name="bom.json"):
    with tempfile.TemporaryDirectory() as d:
        source, out, report = (pathlib.Path(d) / n for n in (name, "out.json", "report.json"))
        source.write_text(text, encoding="utf-8")
        p = subprocess.run([str(BOMSMITH), "convert", "cdx", CONTEXT, str(source), str(out), str(report), "--verify"],
                           capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            assert not out.exists() and not report.exists()
            return p.returncode, p.stderr, None
        return 0, json.loads(out.read_text(encoding="utf-8")), json.loads(report.read_text(encoding="utf-8"))


class Output:
    def __init__(self, document):
        self.nodes = {n.get("spdxId") or n["@id"]: n for n in document["@graph"]}
        self.document = self.of_type("SpdxDocument")[0]
        self.sbom = self.of_type("software_Sbom")[0]
        self.info = self.nodes[self.document["creationInfo"]]
        self.base = self.document["spdxId"].removesuffix("SPDXRef-DOCUMENT")

    def creation(self, node):
        info = node["creationInfo"]
        return info if isinstance(info, dict) else self.nodes[info]

    def of_type(self, *types):
        return [n for n in self.nodes.values() if n["type"] in types]

    def entries(self, node):
        return [(e["extension_cdxPropName"], e.get("extension_cdxPropValue"))
                for x in node.get("extension", []) for e in x["extension_cdxProperty"]]

    def kept(self, node):
        return {n.removeprefix(KEPT): json.loads(v) for n, v in self.entries(node) if n.startswith(KEPT)}

    def target_iris(self, node, kind):
        return [t for r in self.of_type("Relationship")
                if r["from"] == node["spdxId"] and r["relationshipType"] == kind for t in r["to"]]

    def targets(self, node, kind):
        return [self.nodes[t] for t in self.target_iris(node, kind)]


def contacts(agents):
    return [{**({"name": a["name"]} if "name" in a else {}), **({"email": a["externalIdentifier"][0]["identifier"]} if "externalIdentifier" in a else {})}
            for a in agents]


def references(node):
    return [{"url": r["locator"][0], "type": REFERENCES[r["externalRefType"]],
             **({"comment": r["comment"]} if "comment" in r else {})} for r in node.get("externalRef", [])]


def properties(o, node):
    return [{"name": n, **({} if v is None else {"value": v})} for n, v in o.entries(node) if not n.startswith("bomsmith:")]


INDIVIDUALS = {"https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoneLicense": "NONE",
               "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense": "NOASSERTION"}


def license_of(o, iri, marks):
    text = INDIVIDUALS.get(iri) or o.nodes[iri]["simplelicensing_licenseExpression"]
    for e in o.nodes.get(iri, {}).get("simplelicensing_customIdToUri", []):
        return {"license": {"name": o.nodes[e["value"]]["name"], **marks}}
    if re.fullmatch("[A-Za-z0-9.+-]+", text):
        return {"license": {"id": text, **marks}}
    return {"expression": text, **marks}


def without_empty(members):
    return {k: v for k, v in members.items() if v != [] and v is not None}


def component(o, node):
    c = {"name": node["name"], "components": [component(o, t) for t in o.targets(node, "contains")]}
    purpose = node.get("software_primaryPurpose")
    c["type"] = "file" if node["type"] == "software_File" else PURPOSES.get(purpose, purpose)
    name = node["spdxId"].removeprefix(o.base)
    if not name.startswith("bomsmith-"):
        c["bom-ref"] = urllib.parse.unquote(name)
    of_class = {"software_File": [("mime-type", "contentType")],
                "software_Package": [("version", "software_packageVersion"), ("purl", "software_packageUrl")]}
    for key, p in [("description", "description"), ("copyright", "software_copyrightText"), *of_class[node["type"]]]:
        if p in node:
            c[key] = node[p]
    if "suppliedBy" in node:
        agent = o.nodes[node["suppliedBy"]]
        entries = (e for x in agent.get("extension", []) for e in x["extension_cdxProperty"])
        name = next((e["extension_cdxPropValue"] for e in entries if e["extension_cdxPropName"] == "bomsmith:cdx-supplier-text"), agent["name"])
        c.update({"publisher": name} if agent["type"] == "Agent" else {"supplier": {"name": name}})
    agents = [o.nodes[a] for a in node.get("originatedBy", [])]
    c["authors"] = contacts(a for a in agents if a["type"] == "Person")
    for a in agents:
        if a["type"] == "Organization":
            c["manufacturer"] = {"name": a["name"]}
        if a["type"] == "Agent":
            c["author"] = a["name"]
    c["hashes"] = [{"alg": HASHES.get(h["algorithm"]), "content": h["hashValue"]} for h in node.get("verifiedUsing", [])]
    c["properties"] = properties(o, node)
    marked = {p.get("value") for p in c["properties"] if p["name"] == "syft:cpe23"}
    for e in node.get("externalIdentifier", []):
        if e["externalIdentifierType"].startswith("cpe") and e["identifier"] not in marked:
            c["cpe"] = e["identifier"]
    for i in node.get("software_contentIdentifier", []):
        key = "omniborId" if i["software_contentIdentifierType"] == "gitoid" else "swhid"
        c.setdefault(key, []).append(i["software_contentIdentifierValue"])
    kept = {k: v for k, v in o.kept(node).items() if not k.startswith("dependency.")}
    if "externalReferences" not in kept:
        c["externalReferences"] = references(node)
    if "licenses" not in kept:
        c["licenses"] = [license_of(o, t, {"acknowledgement": a}) for kind, a in
                         (("hasDeclaredLicense", "declared"), ("hasConcludedLicense", "concluded")) for t in o.target_iris(node, kind)]
    c = {**without_empty(c), **kept}
    if "group" in c and c.get("purl", "").startswith(("pkg:npm/", "pkg:composer/")):
        c["name"] = c["name"].removeprefix(c["group"] + "/") if c["group"] else c["name"]
    return c


SERVICE = "This package is a CycloneDX service."
NONE_ELEMENT = "NoneElement"
ANNOTATORS = {"Organization": "organization", "Person": "individual"}


def reference(o, iri):
    return iri if iri.startswith("urn:cdx:") else urllib.parse.unquote(iri.removeprefix(o.base))


def dependencies(o):
    for r in o.of_type("Relationship"):
        if r["relationshipType"] == "dependsOn":
            d = {"ref": reference(o, r["from"]), "dependsOn": [reference(o, t) for t in r["to"] if t != NONE_ELEMENT]}
            for key, value in o.kept(o.nodes.get(r["from"], {})).items():
                if key.startswith("dependency."):
                    d[key.removeprefix("dependency.")] = value
            yield {k: v for k, v in d.items() if v is not None}


def annotations(o):
    subjects = {}
    for a in o.of_type("Annotation"):
        info = o.creation(a)
        agent = o.nodes[info["createdBy"][0]]
        kept = o.kept(a)
        annotator = kept["annotator"] if "annotator" in kept else {ANNOTATORS[agent["type"]]: contacts([agent])[0]}
        key = json.dumps([annotator, info["created"], a["statement"]])
        subjects.setdefault(key, []).append(reference(o, a["subject"]))
    for key, refs in subjects.items():
        annotator, timestamp, text = json.loads(key)
        yield {"subjects": refs, "annotator": annotator, "timestamp": timestamp, "text": text}


def original(output):
    o = Output(output)
    kept = o.kept(o.document)
    lifecycles = [{"name": "runtime"} if t == "runtime" else {"phase": PHASES[t]} for t in o.sbom.get("software_sbomType", [])]
    metadata = {"timestamp": o.info["created"], "lifecycles": lifecycles,
                "authors": contacts(a for a in (o.nodes[i] for i in o.info["createdBy"]) if a["type"] == "Person")}
    if "dataLicense" in o.document and "metadata.licenses" not in kept:
        metadata["licenses"] = [license_of(o, o.document["dataLicense"], {})]
    vulnerabilities = o.of_type("security_Vulnerability")
    roots = [i for i in o.sbom.get("rootElement", []) if o.nodes[i].get("comment") != SERVICE and o.nodes[i] not in vulnerabilities]
    roots = [component(o, o.nodes[i]) for i in roots]
    services = [n for n in o.of_type("software_Package") if n.get("comment") == SERVICE]
    top = [component(o, o.nodes[i]) for i in o.sbom.get("element", []) if o.nodes[i] not in services + vulnerabilities]
    if ("bomsmith:cdx-roots", "true") not in o.entries(o.document) and roots:
        metadata["component"] = roots[0]
    d = {"bomFormat": "CycloneDX", "components": top, "properties": properties(o, o.document)}
    assert o.document["rootElement"] == [o.sbom["spdxId"]]
    if o.base.startswith("urn:uuid:"):
        d["serialNumber"] = o.base[:-1]
    d["services"] = [o.kept(n)["service"] for n in services if ("bomsmith:cdx:nestedService", "true") not in o.entries(n)]
    d["vulnerabilities"] = [o.kept(n)["vulnerability"] for n in vulnerabilities]
    for key, read in (("externalReferences", lambda o: references(o.document)), ("dependencies", dependencies), ("annotations", annotations)):
        if key not in kept:
            d[key] = list(read(o))
    d, metadata = without_empty(d), without_empty(metadata)
    for k, v in kept.items():
        section, _, key = k.rpartition(".")
        (metadata if section == "metadata" else d)[key] = v
    for members, filled_in in ((d, ["serialNumber"]), (metadata, ["authors"])):
        for key in filled_in:
            if members.get(key, "") is None:
                del members[key]
    return {**d, "metadata": metadata} if metadata else d


UNORDERED = {"components", "hashes", "properties", "authors", "lifecycles", "externalReferences", "omniborId", "swhid",
             "services", "dependencies", "dependsOn", "annotations", "subjects", "vulnerabilities"}
MULTISET = {"components", "services"}


def shape(v, key=None):
    if isinstance(v, dict):
        return {k: shape(x, k) for k, x in v.items()}
    if isinstance(v, list):
        xs = [shape(x) for x in v]
        if key in UNORDERED:
            texts = [json.dumps(x, sort_keys=True) for x in xs]
            return sorted(texts if key in MULTISET else set(texts))
        return xs
    return int(v) if isinstance(v, float) and v.is_integer() else v


def pick(r, *values):
    return r.choice(values)


def random_license(r):
    mark = pick(r, {}, {"acknowledgement": "declared"}, {"acknowledgement": "concluded"}, {"acknowledgement": "odd"})
    if r.random() < .3:
        return {"expression": pick(r, "MIT", "MIT OR Apache-2.0", "(MIT AND ISC)", "NOASSERTION", "NONE", "", "GPL-2.0/MIT"), **mark}
    body = pick(r, {"id": "MIT"}, {"id": "Apache-2.0"}, {"name": "Own"}, {"name": "Own License"}, {"id": "MIT", "url": "https://e.org"},
                {"name": "Own", "text": {"content": pick(r, "a", "b")}}, {"name": ""}, {"name": "LicenseRef-Own"}, {"name": "bomsmith-1"})
    return {"license": {**body, **mark}, **(mark if r.random() < .1 else {})}


def random_component(r, depth=0):
    c = {"type": pick(r, "application", "framework", "library", "container", "platform", "operating-system", "device",
                      "device-driver", "firmware", "file", "file", "machine-learning-model", "data", "cryptographic-asset", "odd"),
         "name": pick(r, "a", "b", "", "x/y", "\u65e5\u672c \u8a9e")}
    optional = {
        "bom-ref": lambda: pick(r, "a", "b", "a b", "a%20b", "SPDXRef-DOCUMENT", "bomsmith-1", "\u00e9#/?", "pkg:npm/a@1", "LicenseRef-Own", ""),
        "version": lambda: pick(r, "1", ""), "description": lambda: "text", "copyright": lambda: "(c)",
        "group": lambda: pick(r, "@g", "", "g/h"), "purl": lambda: pick(r, "pkg:npm/a@1", "pkg:composer/a/b", "pkg:pypi/a@1"),
        "cpe": lambda: pick(r, "cpe:2.3:a:b:c:1:*:*:*:*:*:*:*", "cpe:2.3:a:b:d:1:*:*:*:*:*:*:*", "cpe:/a:b:c", "other"),
        "mime-type": lambda: pick(r, "text/plain", "text", "a/b/c", "image/*", "Text/Plain"), "scope": lambda: "required", "tags": lambda: pick(r, [], ["t"]),
        "supplier": lambda: pick(r, {"name": "S"}, {"name": "S", "url": ["https://e.org"]}, {}, {"name": ""}, {"name": "S", "contact": []}),
        "publisher": lambda: pick(r, "S", "", " "), "author": lambda: pick(r, "S", "", "NOASSERTION"),
        "swid": lambda: pick(r, {"tagId": "t", "name": "n"}, {"tagId": "", "name": "n"}, {"name": "n"}, "t"),
        "manufacturer": lambda: pick(r, {"name": "S"}, {"url": []}),
        "authors": lambda: [pick(r, {"name": "S"}, {"name": "P\x1fp@e.org"}, {"name": "P", "email": "p@e.org"}, {"email": "p@e.org"}, {"email": "p"}, {"name": "P", "phone": "1"})
                            for _ in range(r.randrange(3))],
        "hashes": lambda: [{"alg": pick(r, *HASHES.values(), "ODD"), "content": pick(r, "aa", "AA", "bb")} for _ in range(r.randrange(3))],
        "licenses": lambda: [random_license(r) for _ in range(pick(r, 0, 1, 1, 1, 2, 3))],
        "omniborId": lambda: pick(r, ["gitoid:blob:sha1:aa"], [], ["b", "a"]), "swhid": lambda: ["swh:1:cnt:aa"],
        "externalReferences": lambda: [random_reference(r) for _ in range(r.randrange(4))],
        "properties": lambda: [random_property(r) for _ in range(r.randrange(4))],
        "isExternal": lambda: True, "unknown": lambda: pick(r, [], {}, 1.5, "s", [1, "b", {"c": "d"}]),
    }
    for key, make in optional.items():
        if r.random() < .3:
            c[key] = make()
    if depth < 3 and r.random() < .3:
        c["components"] = [random_component(r, depth + 1) for _ in range(r.randrange(3))]
    return c


def random_reference(r):
    return {"url": pick(r, "https://e.org", "https://e.org/2", "https://e.org\x1fc"),
            "type": pick(r, *REFERENCES.values(), "attestation", "other", "bom", "odd"),
            **pick(r, {}, {}, {"comment": "c"}, {"comment": "cdx:bom"}, {"hashes": [{"alg": "MD5", "content": "aa"}]}, {"hashes": []})}


def random_property(r):
    return {"name": pick(r, "p", "q", "p\x1fv", "syft:cpe23", *(["bomsmith:cdx:name"] if r.random() < .2 else [])),
            **pick(r, {}, {"value": ""}, {"value": "v"}, {"value": "cpe:2.3:a:b:d:1:*:*:*:*:*:*:*"})}


REFS = ["a", "b", "a b", "a%20b", "pkg:npm/a@1", "\u00e9#/?", "s", "t", "nowhere", "bomsmith-1", "",
        "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x", "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x y",
        "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x%20y", "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1"]


STATES = {"exploitable": ("Affected", "affects"), "not_affected": ("NotAffected", "doesNotAffect"),
          "false_positive": ("NotAffected", "doesNotAffect"), "resolved": ("Fixed", "fixedIn"),
          "resolved_with_pedigree": ("Fixed", "fixedIn"), "in_triage": ("UnderInvestigation", "underInvestigationFor")}


def random_vulnerability(r, refs):
    ref = lambda: pick(r, *refs) if r.random() < .8 else pick(r, *REFS)
    analysis = {"state": lambda: pick(r, *STATES, "odd"), "justification": lambda: pick(r, "code_not_present", "requires_configuration", "odd"),
                "response": lambda: pick(r, [], ["update", "rollback"]), "detail": lambda: pick(r, "x", "")}
    optional = {"bom-ref": lambda: pick(r, "a", "v", "v w", "bomsmith-1"), "id": lambda: pick(r, "CVE-2024-12345", "GHSA-1", ""),
                "source": lambda: pick(r, {}, {"name": "NVD", "url": "https://e.org/v"}), "description": lambda: "d",
                "published": lambda: pick(r, "2024-01-01T00:00:00Z", "2024-01-01T00:00:00.5+09:00", "yesterday"),
                "updated": lambda: "2024-02-01T00:00:00Z", "ratings": lambda: [{"score": pick(r, 0.0, 1.5)}],
                "analysis": lambda: {k: make() for k, make in analysis.items() if r.random() < .6},
                "affects": lambda: [{"ref": ref(), **pick(r, {}, {"versions": [{"version": "1", "status": "unaffected"}]})}
                                    for _ in range(r.randrange(4))]}
    return {k: make() for k, make in optional.items() if r.random() < .6}


def refs_of(d):
    named = [c["bom-ref"] for key in ("components", "services", "vulnerabilities") for c in d.get(key, []) if "bom-ref" in c]
    return named * 4 + ["urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"]


def random_dependency(r, refs):
    ref = lambda: pick(r, *refs) if r.random() < .97 else pick(r, *REFS)
    optional = {"dependsOn": (.8, lambda: [ref() for _ in range(r.randrange(4))]),
                "provides": (.15, lambda: pick(r, [], ["b"])), "odd": (.02, lambda: 1)}
    return {"ref": ref(), **{k: make() for k, (p, make) in optional.items() if r.random() < p}}


def random_dependencies(r, refs):
    entries = [random_dependency(r, refs) for _ in range(r.randrange(4))]
    return entries if r.random() < .1 else list({d["ref"]: d for d in entries}.values())


def random_service(r, depth=0):
    s = {"name": pick(r, "s", "")}
    optional = {"bom-ref": lambda: pick(r, "s", "t", "a", "bomsmith-1"), "version": lambda: "1", "description": lambda: "d",
                "provider": lambda: pick(r, {"name": "S"}, {}, {"name": "S", "url": ["https://e.org"]}),
                "endpoints": lambda: ["https://e.org"], "authenticated": lambda: False, "properties": lambda: [random_property(r)],
                "services": lambda: [random_service(r, depth + 1) for _ in range(r.randrange(3) if depth < 3 else 0)]}
    return {**s, **{k: make() for k, make in optional.items() if r.random() < .4}}


def random_annotation(r, refs):
    ref = lambda: pick(r, *refs) if r.random() < .97 else pick(r, *REFS)
    a = {"subjects": [ref() for _ in range(r.choice([0, 1, 1, 2, 3]) if r.random() < .3 else 1)],
         "annotator": pick(r, {"organization": {"name": "O"}}, {"organization": {}}, {"individual": {"name": "P", "email": "p@e.org"}},
                           {"individual": {"name": "P", "phone": "1"}}, {"component": {"type": "application", "name": "c", "version": "1"}},
                           {"service": {"name": "s"}}, {"organization": {"name": "O"}, "individual": {"name": "P"}}, {}),
         "timestamp": pick(r, *["2024-01-01T00:00:00Z"] * 8, "2024-01-01T00:00:00+09:00", "yesterday"), "text": pick(r, "x", "y", "")}
    return {**a, **pick(r, *[{}] * 9, {"bom-ref": "n"})}


def random_document(seed):
    r = random.Random(seed)
    metadata = {}
    optional = {
        "timestamp": lambda: pick(r, "2024-01-01T00:00:00Z", "2024-01-01T00:00:00+09:00", "2024-01-01T00:00:00.123Z", "yesterday"),
        "authors": lambda: [pick(r, {"name": "P"}, {"name": "P", "email": "p@e.org"}, {"email": "p@e.org"}) for _ in range(r.randrange(3))],
        "manufacturer": lambda: pick(r, {"name": "M"}, {}), "supplier": lambda: {"name": "S"},
        "tools": lambda: pick(r, [{"vendor": "v", "name": "t", "version": "1"}], [], {"components": [random_component(r, 3)]}, {}),
        "lifecycles": lambda: [pick(r, {"phase": "build"}, {"phase": "post-build"}, {"phase": "operations"}, {"phase": "pre-build"},
                                    {"name": "runtime"}, {"name": "Runtime"}, {"phase": "discovery"}, {"name": "runtime", "description": "d"})
                               for _ in range(r.randrange(3))],
        "component": lambda: random_component(r), "licenses": lambda: [random_license(r) for _ in range(r.randrange(3))],
        "properties": lambda: [random_property(r)], "odd": lambda: 1,
    }
    for key, make in optional.items():
        if r.random() < .4:
            metadata[key] = make()
    d = {"bomFormat": "CycloneDX", "specVersion": pick(r, "1.4", "1.6", "1.7")}
    if r.random() < .8:
        d["serialNumber"] = pick(r, SERIAL, SERIAL, "not a urn", SERIAL + "#x", "urn:uuid:a b")
    if metadata or r.random() < .5:
        d["metadata"] = metadata
    if r.random() < .8:
        d["components"] = [random_component(r) for _ in range(r.randrange(5))]
        d["components"] += [dict(c) for c in d["components"] if r.random() < .1]
    for key, make in {"externalReferences": lambda: [random_reference(r)], "properties": lambda: [random_property(r)],
                      "services": lambda: [random_service(r) for _ in range(r.randrange(3))],
                      "vulnerabilities": lambda: [random_vulnerability(r, refs_of(d)) for _ in range(r.randrange(4))],
                      "dependencies": lambda: random_dependencies(r, refs_of(d)),
                      "compositions": lambda: [{"aggregate": pick(r, "complete", "incomplete", "unknown", "odd"),
                                                "dependencies": [pick(r, *refs_of(d))]} for _ in range(r.randrange(3))],
                      "annotations": lambda: [random_annotation(r, refs_of(d)) for _ in range(r.randrange(4))],
                      "version": lambda: 3, "$schema": lambda: "http://cyclonedx.org/schema/bom-1.6.schema.json"}.items():
        if r.random() < .3:
            d[key] = make()
    return d


def with_time(document):
    metadata = document.get("metadata", {})
    return {**document, "metadata": {"timestamp": TIME_OF_RUN, **metadata}} if isinstance(metadata, dict) else document


def difference(document):
    code, output, report = run(json.dumps(document, ensure_ascii=False))
    if code != 0:
        return f"exit code {code}: {output}"
    back = original(output)
    if report["losses"] or shape(with_time(document)) != shape(back):
        return json.dumps({"input": shape(with_time(document)), "back": shape(back), "losses": report["losses"]}, ensure_ascii=False)
    return None


def bom(**fields):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": SERIAL, **fields}


class ConvertCdx(unittest.TestCase):
    maxDiff = None

    def convert(self, document):
        code, output, report = run(json.dumps(document))
        self.assertEqual(code, 0, output)
        self.assertEqual(report, {"losses": []})
        return Output(output)

    def one(self, **fields):
        o = self.convert(bom(components=[{"type": "library", "name": "n", **fields}]))
        return o, o.nodes[o.sbom["rootElement"][0]]

    def test_random_documents_come_back(self):
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = pool.map(lambda seed: (seed, difference(random_document(seed))), range(RANDOM_DOCUMENTS))
            self.assertEqual([r for r in results if r[1]][:2], [])

    def test_a_security_policy_that_is_no_security_txt_is_kept(self):
        for url, kept in (("https://e.org/security.txt", False), ("https://e.org/.well-known/security.txt?x#y", False), ("https://e.org/policy", True)):
            o, n = self.one(externalReferences=[{"type": "rfc-9116", "url": url}])
            self.assertEqual("externalReferences" in o.kept(n), kept)

    def test_a_missing_author_and_time_are_filled_in_and_recorded(self):
        o = self.convert(bom())
        agents = [(o.nodes[i]["type"], o.nodes[i]["name"]) for i in o.info["createdBy"]]
        self.assertEqual((o.info["created"], agents), (TIME_OF_RUN, [("SoftwareAgent", "bomsmith")]))
        kept = o.kept(o.document)
        self.assertIsNone(kept["metadata.authors"])
        self.assertNotIn("metadata.timestamp", kept)

    def test_the_time_of_the_run_is_the_clock_or_the_variable(self):
        with tempfile.TemporaryDirectory() as folder:
            source, output, report = (pathlib.Path(folder) / name for name in ("in", "out", "report"))
            source.write_text(json.dumps(bom()))
            def run(**variable):
                environment = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"} | variable
                return subprocess.run([str(BOMSMITH), "convert", "cdx", CONTEXT, source, output, report], env=environment, capture_output=True, text=True)
            def created():
                return next(n["created"] for n in json.loads(output.read_text())["@graph"] if n["type"] == "CreationInfo")
            now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            before = now()
            self.assertEqual(run().returncode, 0)
            self.assertTrue(before <= created() <= now(), created())
            for seconds, time in (("0", "1970-01-01T00:00:00Z"), ("951827696", "2000-02-29T12:34:56Z"), ("253402300799", "9999-12-31T23:59:59Z")):
                self.assertEqual((run(SOURCE_DATE_EPOCH=seconds).returncode, created()), (0, time))
            for seconds in ("", "x", "-1", "253402300800", str(2**64)):
                with self.subTest(seconds):
                    done = run(SOURCE_DATE_EPOCH=seconds)
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn("SOURCE_DATE_EPOCH", done.stderr)

    def test_the_publisher_supplies_a_component_that_names_no_supplier(self):
        for supplier, expected, is_kept in ((None, ("Agent", "P"), False), ({"name": "S"}, ("Organization", "S"), True),
                                            ({"url": ["https://e.org"]}, ("Agent", "P"), False), ({"name": " "}, ("Agent", "P"), False)):
            with self.subTest(supplier):
                o, n = self.one(publisher="P", **({"supplier": supplier} if supplier else {}))
                agent = o.nodes[n["suppliedBy"]]
                self.assertEqual(((agent["type"], agent["name"]), "publisher" in o.kept(n)), (expected, is_kept))
        o, n = self.one(publisher=" ", author="")
        self.assertFalse({"suppliedBy", "originatedBy"} & n.keys())

    def test_the_text_of_a_supplier_gives_a_name_and_an_email(self):
        for text, name, emails in (("Ann <ann@example.org>", "Ann", ["ann@example.org"]), ("Ann (ann@example.org)", "Ann", ["ann@example.org"]),
                                   ("ann@example.org", "ann@example.org", ["ann@example.org"]), ("Ann", "Ann", []),
                                   ("A <a@example.org>, B <b@example.org>", "A <a@example.org>, B <b@example.org>", []), ("lodash@4.17.21", "lodash@4.17.21", [])):
            for field, value, kind in (("publisher", text, "Agent"), ("supplier", {"name": text}, "Organization")):
                with self.subTest(field=field, text=text):
                    o, n = self.one(**{field: value})
                    agent = o.nodes[n["suppliedBy"]]
                    self.assertEqual((agent["type"], agent["name"], [i["identifier"] for i in agent.get("externalIdentifier", [])]), (kind, name, emails))
                    self.assertNotIn(field, o.kept(n))
                    for more in ({}, {"author": text}, {"manufacturer": {"name": text}}):
                        document = bom(components=[{"type": "library", "name": "n", field: value, **more}])
                        self.assertIsNone(difference(document))

    def test_an_author_and_a_swid_tag_have_an_spdx_value(self):
        o, n = self.one(author="A and B", swid={"tagId": "t", "name": "n"})
        self.assertEqual([(o.nodes[a]["type"], o.nodes[a]["name"]) for a in n["originatedBy"]], [("Agent", "A and B")])
        self.assertEqual([(i["externalIdentifierType"], i["identifier"]) for i in n["externalIdentifier"]], [("swid", "t")])
        self.assertEqual(o.kept(n)["swid"], {"tagId": "t", "name": "n"})

    def test_an_author_with_only_an_email_is_a_person(self):
        o = self.convert(bom(metadata={"tools": [{"name": "t"}], "authors": [{"email": "p@e.org"}, {"email": "p"}, {}]}))
        [person] = [o.nodes[i] for i in o.info["createdBy"]]
        self.assertEqual((person["type"], "name" in person, person["externalIdentifier"][0]["identifier"]), ("Person", False, "p@e.org"))
        self.assertEqual(len(o.kept(o.document)["metadata.authors"]), 3)

    def test_a_tool_is_the_author_only_when_nobody_is_named(self):
        tools = [{"name": "t", "version": "1"}]
        for metadata, expected in (({"tools": tools}, [("SoftwareAgent", "t-1")]),
                                   ({"tools": tools, "authors": [{"name": "P"}]}, [("Person", "P")]),
                                   ({"tools": tools, "manufacturer": {"name": "M"}}, [("Organization", "M")])):
            o = self.convert(bom(metadata=metadata))
            self.assertEqual([(o.nodes[i]["type"], o.nodes[i]["name"]) for i in o.info["createdBy"]], expected)
            self.assertEqual([o.nodes[i]["name"] for i in o.info["createdUsing"]], ["t-1"])
            self.assertNotIn("metadata.authors", o.kept(o.document))

    def test_times_are_utc(self):
        for text, expected in (("2024-03-01T00:30:00+01:00", "2024-02-29T23:30:00Z"), ("2023-12-31T23:59:59-00:01", "2024-01-01T00:00:59Z"),
                               ("1900-03-01T00:00:00+00:01", "1900-02-28T23:59:00Z"), ("2024-01-01t00:00:00z", "2024-01-01T00:00:00Z"),
                               ("2016-12-31T23:59:60Z", "2016-12-31T23:59:59Z"),
                               ("2023-02-29T00:00:00Z", TIME_OF_RUN), ("2024-01-01T24:00:00Z", TIME_OF_RUN)):
            o = self.convert(bom(metadata={"timestamp": text}))
            self.assertEqual((o.info["created"], o.kept(o.document)["metadata.timestamp"]), (expected, text))

    def test_random_times_agree_with_datetime(self):
        r = random.Random(1)
        texts = []
        for _ in range(60):
            zone = datetime.timezone(datetime.timedelta(minutes=r.randrange(-1439, 1440)))
            t = datetime.datetime(r.randrange(2, 9999), r.randrange(1, 13), r.randrange(1, 29), r.randrange(24), r.randrange(60), tzinfo=zone)
            texts.append((t.isoformat(), t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ").rjust(20, "0")))
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(lambda x: self.convert(bom(metadata={"timestamp": x[0]})).info["created"], texts)),
                             [x[1] for x in texts])

    def test_the_first_component_with_a_reference_has_its_name(self):
        o = self.convert(bom(components=[{"type": "library", "name": str(i), "bom-ref": ref}
                                         for i, ref in enumerate(["a b", "a b", "a%20b", "SPDXRef-DOCUMENT"])]))
        named = {n["name"]: (n["spdxId"].removeprefix(o.base), o.kept(n).get("bom-ref")) for n in o.of_type("software_Package")}
        self.assertEqual((named["0"], named["2"]), (("a%20b", None), ("a%2520b", None)))
        for name, ref in (("1", "a b"), ("3", "SPDXRef-DOCUMENT")):
            self.assertRegex(named[name][0], "^bomsmith-[0-9a-f]{16}$")
            self.assertEqual(named[name][1], ref)

    def test_an_npm_name_has_its_scope(self):
        for purl, name in (("pkg:npm/%40babel/core@1", "@babel/core"), ("pkg:composer/x/y", "@babel/core"), ("pkg:pypi/core", "core")):
            self.assertEqual(self.one(name="core", group="@babel", purl=purl)[1]["name"], name)

    def test_references(self):
        o, n = self.one(externalReferences=[
            {"type": "website", "url": "https://e.org/1"}, {"type": "website", "url": "https://e.org/2"},
            {"type": "distribution", "url": "https://e.org/d"}, {"type": "attestation", "url": "https://e.org/a", "comment": "c"},
            {"type": "vulnerability-assertion", "url": "https://e.org/v"}])
        self.assertEqual((n["software_homePage"], n["software_downloadLocation"]), ("https://e.org/1", "https://e.org/d"))
        rows = {r["locator"][0]: (r["externalRefType"], r.get("comment")) for r in n["externalRef"]}
        self.assertEqual(rows["https://e.org/a"], ("other", "cdx:attestation c"))
        self.assertEqual(rows["https://e.org/v"], ("vulnerabilityDisclosureReport", None))
        self.assertIn("externalReferences", o.kept(n))

    def test_licenses(self):
        o, n = self.one(licenses=[{"license": {"id": "MIT"}}, {"license": {"name": "Own", "text": {"content": "T"}}},
                                  {"license": {"id": "ISC", "acknowledgement": "concluded"}}])
        declared, = o.targets(n, "hasDeclaredLicense")
        concluded, = o.targets(n, "hasConcludedLicense")
        self.assertRegex(declared["simplelicensing_licenseExpression"], "^MIT AND LicenseRef-bomsmith-[0-9a-f]{16}$")
        self.assertEqual(concluded["simplelicensing_licenseExpression"], "ISC")
        custom, = o.of_type("expandedlicensing_CustomLicense")
        self.assertEqual((custom["name"], custom["simplelicensing_licenseText"]), ("Own", "T"))
        self.assertIn("licenses", o.kept(n))

    def test_empty_texts_become_no_assertion_and_stay_in_the_kept_json(self):
        for license in ({"expression": ""}, {"license": {"id": " "}}, {"license": {"name": ""}}, {"license": {"name": "", "text": {"content": ""}}}):
            with self.subTest(license=license):
                o, n = self.one(licenses=[license])
                self.assertEqual(o.target_iris(n, "hasDeclaredLicense"), ["expandedlicensing_NoAssertionLicense"])
                self.assertEqual(o.kept(n)["licenses"], [license])
        o, n = self.one(copyright="")
        self.assertEqual((n["software_copyrightText"], o.kept(n)["copyright"]), ("NOASSERTION", ""))
        o, n = self.one(externalReferences=[{"type": "website", "url": ""}, {"type": "distribution", "url": ""}])
        self.assertFalse({"software_homePage", "software_downloadLocation"} & set(n))

    def test_a_license_with_a_text_and_no_name_keeps_its_text(self):
        o, n = self.one(licenses=[{"license": {"name": "", "text": {"content": "T"}}}])
        self.assertEqual([x["simplelicensing_licenseText"] for x in o.of_type("expandedlicensing_CustomLicense")], ["T"])

    def test_the_spdx_value_of_a_field_that_is_also_kept(self):
        for fields, expected in (
                ({"supplier": {"name": "S", "url": []}}, lambda o, n: o.nodes[n["suppliedBy"]]["name"] == "S"),
                ({"type": "cryptographic-asset"}, lambda o, n: n["software_primaryPurpose"] == "other"),
                ({"type": "file"}, lambda o, n: n["software_fileKind"] == "file"),
                ({"hashes": [{"alg": "ODD", "content": "aa"}]},
                 lambda o, n: [(h["algorithm"], h["hashValue"]) for h in n["verifiedUsing"]] == [("other", "aa")]),
                ({"cpe": "cpe:/a:b"}, lambda o, n: n["externalIdentifier"][0]["externalIdentifierType"] == "cpe22"),
                ({"cpe": "cpe:2.3:a"}, lambda o, n: n["externalIdentifier"][0]["externalIdentifierType"] == "cpe23")):
            with self.subTest(fields):
                o, n = self.one(**fields)
                self.assertTrue(expected(o, n), n)

    def relationships(self, o):
        return [(r["from"].removeprefix(o.base), [t.removeprefix(o.base) for t in r["to"]], r.get("completeness"))
                for r in o.of_type("Relationship") if r["relationshipType"] == "dependsOn"]

    def test_an_annotation_that_starts_with_reviewed_is_a_review(self):
        person, tool = {"individual": {"name": "Ann"}}, {"component": {"type": "application", "name": "t"}}
        for text, annotator, expected in (("Reviewed.", person, "review"), ("reviewed by Ann", {"organization": {"name": "O"}}, "review"),
                                          ("**REVIEWED**: fine", person, "review"), ("Reviewed.", tool, "other"), ("", person, "other"),
                                          ("Not reviewed.", person, "other"), ("Reviewer: Ann", person, "other"), ("To be reviewed", person, "other")):
            with self.subTest(text, annotator=annotator):
                note = {"subjects": ["a"], "annotator": annotator, "timestamp": "2024-01-01T00:00:00Z", "text": text}
                [a] = self.convert(bom(components=[{"type": "library", "name": "a", "bom-ref": "a"}], annotations=[note])).of_type("Annotation")
                self.assertEqual((a["annotationType"], a["statement"]), (expected, text))

    def test_dependencies(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "abc"]
        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"
        for dependency, expected, kept, external in (
                ({"ref": "a", "dependsOn": ["b", "c"]}, [("a", ["b", "c"], None)], {}, []),
                ({"ref": "a", "dependsOn": []}, [("a", [NONE_ELEMENT], "complete")], {}, []),
                ({"ref": "a"}, [("a", [NONE_ELEMENT], "complete")], {"dependency.dependsOn": None}, []),
                ({"ref": "a", "dependsOn": ["b"], "provides": ["c"]}, [("a", ["b"], None)], {"dependency.provides": ["c"]}, []),
                ({"ref": "a", "dependsOn": [link]}, [("a", [link], None)], {}, [link])):
            with self.subTest(dependency):
                o = self.convert(bom(components=parts, dependencies=[dependency]))
                self.assertEqual(self.relationships(o), expected)
                a = o.nodes[o.base + "a"]
                self.assertEqual({k: v for k, v in o.kept(a).items() if k.startswith("dependency")}, kept)
                self.assertEqual([m["externalSpdxId"] for m in o.document.get("import", [])], external)
                self.assertNotIn("dependencies", o.kept(o.document))

    def test_what_the_graph_does_not_hold_exactly_is_kept(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "ab"]
        annotation = {"subjects": ["a"], "annotator": {"organization": {"name": "O"}}, "timestamp": "2024-01-01T00:00:00Z", "text": "x"}
        for key, value in (("dependencies", [{"ref": "a"}, {"ref": "a", "dependsOn": ["b"]}]),
                           ("dependencies", [{"ref": "a", "dependsOn": ["b"], "odd": 1}]),
                           ("dependencies", [{"ref": "a", "dependsOn": ["b"]}, {"ref": "a", "dependsOn": ["a"], "provides": ["b"]}]),
                           ("annotations", [{**annotation, "signature": {}}]),
                           ("annotations", [annotation, {**annotation, "subjects": ["b"]}]),
                           ("annotations", [{**annotation, "subjects": []}]), ("annotations", [{**annotation, "bom-ref": "n"}])):
            with self.subTest(value):
                o = self.convert(bom(components=parts, **{key: value}))
                self.assertEqual(o.kept(o.document)[key], value)
        annotator = {"organization": {"name": "O"}, "odd": 1}
        o = self.convert(bom(components=parts, annotations=[{**annotation, "annotator": annotator}]))
        self.assertEqual(o.kept(o.of_type("Annotation")[0]), {"annotator": annotator})

    def test_a_repeated_ref_gives_no_statement_about_all_dependencies(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "abc"]
        for entries, expected in (([[], ["b"]], [["b"]]), ([None, ["b"]], [["b"]]), ([["b"], ["c"]], [["b"], ["c"]]), ([[], []], [])):
            dependencies = [{"ref": "a", **({} if refs is None else {"dependsOn": refs})} for refs in entries]
            o = self.convert(bom(components=parts, dependencies=dependencies, compositions=[{"aggregate": "complete", "dependencies": ["a"]}]))
            self.assertEqual(sorted(self.relationships(o)), [("a", to, None) for to in expected])

        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a"
        for refs, stated in (([], []), (["b"], [{"aggregate": "complete", "dependencies": [link + " b"]}, {"aggregate": "incomplete", "dependencies": [link + "%20b"]}])):
            dependencies = [{"ref": link + " b", "dependsOn": refs}, {"ref": link + "%20b", "dependsOn": ["b"]}]
            o = self.convert(bom(components=parts, dependencies=dependencies, compositions=stated))
            self.assertEqual(self.relationships(o), [(link + "%20b", ["b"], None)])

    def assessment(self, analysis, affects=("a",), **members):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "ab"]
        vulnerability = {"bom-ref": "v", "id": "CVE-2024-12345", "affects": [a if isinstance(a, dict) else {"ref": a} for a in affects], **members}
        if analysis is not None:
            vulnerability["analysis"] = analysis
        o = self.convert(bom(components=parts, vulnerabilities=[vulnerability]))
        return o, [n for n in o.nodes.values() if "relationshipType" in n]

    def test_the_states_of_an_analysis(self):
        for state, (name, kind) in STATES.items():
            with self.subTest(state):
                o, [r] = self.assessment({"state": state}, "ab")
                self.assertEqual((r["type"], r["relationshipType"]), (f"security_Vex{name}VulnAssessmentRelationship", kind))
                self.assertEqual((r["from"], sorted(r["to"])), (o.base + "v", [o.base + "a", o.base + "b"]))
        for analysis in (None, {}, {"detail": "x"}):
            o, relationships = self.assessment(analysis, "ab")
            self.assertEqual(sorted((r["type"], r["from"], r["relationshipType"], r["to"]) for r in relationships),
                             [("Relationship", o.base + n, "hasAssociatedVulnerability", [o.base + "v"]) for n in "ab"])

    def test_the_versions_of_an_affected_component(self):
        silent = [["unaffected"], ["unknown"], ["unaffected", "unknown"]]
        ranges = [[{"range": "vers:npm/1", "status": "unaffected"}], [{"range": "vers:npm/1", "status": "affected"}]]
        for versions, ends in zip(ranges, (0, 1)):
            _, relationships = self.assessment({"state": "exploitable"}, affects=[{"ref": "a", "versions": versions}])
            self.assertEqual(len(relationships), ends)
        stated = [[], ["affected"], [None], ["unaffected", None], ["unknown", "affected"], ["odd"], ["unaffected", "unknown", "affected"]]
        for analysis in (None, {"state": "odd"}, *({"state": s} for s in STATES)):
            for statuses in silent + stated:
                with self.subTest(analysis=analysis, statuses=statuses):
                    versions = [{"range" if i % 2 else "version": "vers:npm/1", **({"status": s} if s else {})} for i, s in enumerate(statuses)]
                    affects = [{"ref": "a", "versions": versions}, {"ref": "b"}]
                    o, relationships = self.assessment(analysis, affects=affects)
                    ends = {t.removeprefix(o.base) for r in relationships for t in [r["from"], *r["to"]]} - {"v"}
                    says_affected = analysis is None or analysis["state"] in ("odd", "exploitable")
                    self.assertEqual(ends, {"b"} if says_affected and statuses in silent else {"a", "b"})
                    [v] = o.of_type("security_Vulnerability")
                    self.assertEqual(o.kept(v)["vulnerability"]["affects"], affects)
        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a"
        o, relationships = self.assessment({"state": "exploitable"},
                                           affects=[{"ref": link, "versions": [{"version": "1", "status": "unaffected"}]}])
        self.assertEqual((relationships, o.document.get("import")), ([], None))

    def test_the_statement_of_an_assessment(self):
        action, impact, reason = "security_actionStatement", "security_impactStatement", "security_justificationType"
        state = "CycloneDX analysis state: "
        for analysis, expected in (
                ({"state": "exploitable", "detail": "d", "response": ["update"]}, {action: "d"}),
                ({"state": "exploitable", "detail": "", "response": ["update", "rollback"]}, {action: "CycloneDX response: update, rollback"}),
                ({"state": "exploitable", "response": []}, {action: state + "exploitable"}),
                ({"state": "not_affected", "detail": "d", "justification": "code_not_present"}, {impact: "d", reason: "vulnerableCodeNotPresent"}),
                ({"state": "not_affected", "justification": "code_not_reachable"}, {reason: "vulnerableCodeNotInExecutePath"}),
                ({"state": "not_affected", "justification": "requires_dependency"}, {impact: "CycloneDX justification: requires_dependency"}),
                ({"state": "not_affected", "detail": "d", "justification": "requires_dependency"},
                 {impact: "d\nCycloneDX justification: requires_dependency"}),
                ({"state": "not_affected", "detail": ""}, {impact: state + "not_affected"}),
                ({"state": "false_positive"}, {impact: state + "false_positive"}),
                ({"state": "resolved", "detail": "d", "justification": "code_not_present"}, {}),
                ({"state": "in_triage", "detail": "d"}, {})):
            with self.subTest(analysis):
                _, [r] = self.assessment(analysis)
                self.assertEqual({k: v for k, v in r.items() if k.startswith("security_")}, expected)

    def test_a_vulnerability(self):
        o, _ = self.assessment(None, source={"name": "NVD", "url": "https://e.org/v"}, description="d",
                               published="2024-01-01T00:00:00+09:00", updated="2024-02-01T00:00:00.5Z")
        v = o.nodes[o.base + "v"]
        self.assertEqual((v["type"], v["name"], v["description"]), ("security_Vulnerability", "CVE-2024-12345", "d"))
        self.assertEqual((v["security_publishedTime"], v["security_modifiedTime"]), ("2023-12-31T15:00:00Z", "2024-02-01T00:00:00Z"))
        self.assertEqual(v["externalIdentifier"], [{"type": "ExternalIdentifier", "externalIdentifierType": "cve",
                                                    "identifier": "CVE-2024-12345", "identifierLocator": ["https://e.org/v"]}])
        self.assertIn(v["spdxId"], o.sbom["element"])
        self.assertNotIn(v["spdxId"], o.sbom.get("rootElement", []))
        o, _ = self.assessment(None, id="CVE-2024-0001", source={"name": "NVD", "url": ""})
        self.assertEqual(o.nodes[o.base + "v"]["externalIdentifier"],
                         [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2024-0001"}])
        o, _ = self.assessment(None, id="")
        self.assertEqual(o.nodes[o.base + "v"]["name"], "")
        self.assertNotIn("externalIdentifier", o.nodes[o.base + "v"])
        for name in ("GHSA-1", "CVE-abcd-12345", "CVE-24-12345", "CVE-2024-123", "CVE-2024-1234x", "cve-2024-12345"):
            o, _ = self.assessment(None, id=name)
            self.assertEqual(o.nodes[o.base + "v"]["externalIdentifier"][0]["externalIdentifierType"], "securityOther")

    def test_vulnerabilities_with_one_id_are_two_elements(self):
        twice = [{"id": "CVE-2024-12345", "analysis": {"state": s}, "affects": [{"ref": "a"}]} for s in ("resolved", "in_triage")]
        for name in ({}, {"bom-ref": "v"}):
            o = self.convert(bom(components=[{"type": "library", "name": "a", "bom-ref": "a"}], vulnerabilities=[{**x, **name} for x in twice]))
            self.assertEqual(len(o.of_type("security_Vulnerability")), 2)
            self.assertEqual(sorted(n["relationshipType"] for n in o.nodes.values() if "relationshipType" in n), ["fixedIn", "underInvestigationFor"])

    def test_two_equal_vulnerabilities_are_one_element(self):
        o = self.convert(bom(vulnerabilities=[{"id": "CVE-2024-12345"}] * 2))
        self.assertEqual(len(o.of_type("security_Vulnerability")), 1)

    def test_references_to_a_vulnerability(self):
        parts = [{"type": "library", "name": "a", "bom-ref": "a"}]
        note = {"subjects": ["v"], "annotator": {"organization": {"name": "O"}}, "timestamp": "2024-01-01T00:00:00Z", "text": "x"}
        d = bom(components=parts, vulnerabilities=[{"bom-ref": "v"}], annotations=[note], dependencies=[{"ref": "a", "dependsOn": ["v"]}])
        o = self.convert(d)
        self.assertEqual([a["subject"] for a in o.of_type("Annotation")], [o.base + "v"])
        self.assertEqual(self.relationships(o), [("a", ["v"], None)])
        d["vulnerabilities"][0]["bom-ref"] = "a"
        d["annotations"][0]["subjects"] = ["a"]
        o = self.convert(d)
        [a] = o.of_type("Annotation")
        self.assertEqual(o.nodes[a["subject"]]["type"], "software_Package")

    def test_the_roots_of_a_vex_document(self):
        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a"
        d = bom(vulnerabilities=[{"bom-ref": "v", "analysis": {"state": "in_triage"}, "affects": [{"ref": link}, {"ref": "nowhere"}]}])
        o = self.convert(d)
        self.assertEqual(o.sbom["rootElement"], [o.base + "v"])
        self.assertEqual([m["externalSpdxId"] for m in o.document["import"]], [link])
        [r] = o.of_type("security_VexUnderInvestigationVulnAssessmentRelationship")
        self.assertEqual(r["to"], [link])
        del d["vulnerabilities"][0]["analysis"]
        o = self.convert(d)
        self.assertEqual([m["externalSpdxId"] for m in o.document["import"]], [link])
        [r] = o.of_type("Relationship")
        self.assertEqual((r["from"], r["to"]), (link, [o.base + "v"]))
        for others in ({"services": [{"name": "s"}]}, {"metadata": {"component": {"type": "library", "name": "a"}}}):
            o = self.convert(bom(vulnerabilities=[{"bom-ref": "v"}], **others))
            self.assertEqual([o.nodes[i]["type"] for i in o.sbom["rootElement"]], ["software_Package"])
        o = self.convert(bom(vulnerabilities=[]))
        self.assertEqual(o.kept(o.document)["vulnerabilities"], [])

    def test_an_annotation_on_a_bom_link_declares_it(self):
        link = "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"
        o = self.convert(bom(annotations=[{"subjects": [link], "annotator": {"organization": {"name": "O"}},
                                           "timestamp": "2024-01-01T00:00:00Z", "text": "x"}]))
        self.assertEqual(([a["subject"] for a in o.of_type("Annotation")], [m["externalSpdxId"] for m in o.document["import"]]), ([link], [link]))

    def test_the_name_of_a_nested_service_is_a_hash_of_its_outermost_service_and_its_place(self):
        top = {"name": "t", "services": [{"name": "a"}, {"name": "b", "services": [{"name": "c"}]}]}
        text = json.dumps(top, separators=(",", ":"))
        for services in ([top], [{"name": "other"}, top]):
            o = self.convert(bom(services=services))
            names = {n["name"]: n["spdxId"] for n in o.of_type("software_Package")}
            for name, place in ("a", ["services", "0"]), ("b", ["services", "1"]), ("c", ["services", "1", "services", "0"]):
                parts = [f"{len(part)}:{part}" for part in [text, *place]]
                digits = hash16(f"16:{hash16(*parts)}")
                self.assertEqual(names[name], f"{o.base}bomsmith-{digits}")

    def test_the_first_element_with_a_name_is_the_one_that_a_reference_means(self):
        o = self.convert(bom(components=[{"type": "library", "name": n, "bom-ref": "x"} for n in "ab"], services=[{"name": "s", "bom-ref": "x"}],
                             dependencies=[{"ref": "x", "dependsOn": []}]))
        frm, = (r["from"] for r in o.of_type("Relationship"))
        self.assertEqual((o.nodes[frm]["name"], len(o.of_type("software_Package"))), ("a", 3))

    def test_the_form_of_a_bom_link(self):
        serial = "3e671687-395b-41f5-a30f-a58921a69b79"
        parts = [{"type": "library", "name": "a", "bom-ref": "a"}]
        for link, iri in ((f"urn:cdx:{serial}/12#x", f"urn:cdx:{serial}/12#x"), (f"urn:cdx:{serial}/1#a%20b#c", f"urn:cdx:{serial}/1#a%20b%23c"),
                          (f"urn:cdx:{serial}/1#a b%", f"urn:cdx:{serial}/1#a%20b%25"), (f"urn:cdx:{serial.upper()}/1#x", None),
                          (f"urn:cdx:{serial}/0#x", None), (f"urn:cdx:{serial}/1_0#x", None), (f"urn:cdx:{serial}/1", None), (f"urn:cdx:{serial}/1#", None),
                          ("urn:cdx:x/1#y", None), (f"urn:cdx:{serial}/#x", None), (f"urn:cdx:{serial}/1#x\ny", None), (f"urn:cdx:{serial}/1#a%zz", f"urn:cdx:{serial}/1#a%25zz"), (f"urn:cdx:{serial}/1#" + "x" * 32768, None)):
            with self.subTest(link):
                dependencies = [{"ref": "a", "dependsOn": [link]}]
                o = self.convert(bom(components=parts, dependencies=dependencies))
                self.assertEqual(self.relationships(o), [("a", [iri], None)] if iri else [])
                self.assertEqual(o.kept(o.document).get("dependencies"), None if link == iri else dependencies)

    def test_a_dependency_on_nothing_that_is_an_element_gives_no_relationship(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "ab"]
        complete = [{"aggregate": "complete", "dependencies": ["a"]}]
        for refs, expected in ((["nowhere"], []), (["b", "nowhere"], [("a", ["b"], None)])):
            dependencies = [{"ref": "a", "dependsOn": refs}]
            o = self.convert(bom(components=parts, dependencies=dependencies, compositions=complete))
            self.assertEqual(self.relationships(o), expected)
            self.assertEqual(o.kept(o.document)["dependencies"], dependencies)

    def test_the_completeness_of_compositions(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "ab"]
        for aggregate, expected in (("complete", "complete"), ("incomplete", "incomplete"), ("unknown", "noAssertion"),
                                    ("incomplete_third_party_only", "incomplete"), ("not_specified", "noAssertion")):
            for refs, to in ((["b"], "b"), ([], NONE_ELEMENT)):
                compositions = [{"aggregate": aggregate, "dependencies": ["a"]}, {"aggregate": "complete", "dependencies": ["a"]}]
                o = self.convert(bom(components=parts, dependencies=[{"ref": "a", "dependsOn": refs}], compositions=compositions))
                self.assertEqual(self.relationships(o), [("a", [to], expected)])
                self.assertEqual(o.kept(o.document)["compositions"], compositions)

    def test_a_service_is_a_package(self):
        service = {"name": "s", "bom-ref": "s", "version": "1", "description": "d", "provider": {"name": "P"}, "endpoints": ["https://e.org"],
                   "services": [{"name": "t", "bom-ref": "t"}]}
        o = self.convert(bom(services=[service], components=[{"type": "file", "name": "f", "bom-ref": "f"}],
                             dependencies=[{"ref": "s", "dependsOn": ["t"]}]))
        s, t = o.nodes[o.base + "s"], o.nodes[o.base + "t"]
        self.assertEqual((s["type"], s["name"], s["software_packageVersion"], s["description"], o.nodes[s["suppliedBy"]]["name"], s["comment"]),
                         ("software_Package", "s", "1", "d", "P", SERVICE))
        self.assertEqual((o.kept(s), o.kept(t)), ({"service": service}, {"nestedService": True}))
        self.assertEqual(self.relationships(o), [("s", ["t"], None)])
        self.assertEqual(o.sbom["rootElement"], [o.base + "f", o.base + "s"])
        self.assertIn(o.base + "t", o.sbom["element"])
        alone = self.convert(bom(services=[service]))
        self.assertIn(("bomsmith:cdx-roots", "true"), alone.entries(alone.document))
        o = self.convert(bom(services=[service], metadata={"component": {"type": "file", "name": "f", "bom-ref": "f"}}))
        self.assertEqual(o.sbom["rootElement"], [o.base + "f"])

    def test_annotations(self):
        parts = [{"type": "library", "name": n, "bom-ref": n} for n in "ab"]
        for annotator, kind, name, kept in (
                ({"organization": {"name": "O"}}, "Organization", "O", False),
                ({"individual": {"name": "P", "email": "p@e.org"}}, "Person", "P", False),
                ({"individual": {"name": "P", "phone": "1"}}, "Person", "P", True),
                ({"component": {"type": "application", "name": "c", "version": "1"}}, "SoftwareAgent", "c", True),
                ({"service": {"name": "s"}}, "SoftwareAgent", "s", True), ({}, "SoftwareAgent", "bomsmith", True)):
            with self.subTest(annotator):
                o = self.convert(bom(components=parts, annotations=[
                    {"subjects": ["a", "b"], "annotator": annotator, "timestamp": "2024-01-01T00:00:00Z", "text": "x"}]))
                found = o.of_type("Annotation")
                self.assertEqual(sorted(a["subject"] for a in found), [o.base + "a", o.base + "b"])
                for a in found:
                    info = o.creation(a)
                    agent, = (o.nodes[i] for i in info["createdBy"])
                    self.assertEqual((a["statement"], a["annotationType"], info["created"], agent["type"], agent["name"]),
                                     ("x", "other", "2024-01-01T00:00:00Z", kind, name))
                    self.assertEqual(o.kept(a), {"annotator": annotator} if kept else {})
                self.assertNotIn("annotations", o.kept(o.document))

    def test_a_component_below_the_one_of_metadata_is_marked(self):
        o = self.convert(bom(metadata={"component": {"type": "application", "name": "a", "components": [{"type": "file", "name": "f"}]}}))
        root = o.nodes[o.sbom["rootElement"][0]]
        self.assertIn(("bomsmith:cdx-nested-in-metadata", "true"), o.entries(root))

    def test_a_component_that_the_root_contains(self):
        def mark(value):
            return [{"name": "bomsmith:cdx-contained-by", "value": value}]
        for ref, marked, contained in (("r", "r", True), ("r", "x", False)):
            o = self.convert(bom(metadata={"component": {"type": "application", "name": "r", "bom-ref": ref}},
                                 components=[{"type": "library", "name": "a", "bom-ref": "a", "properties": mark(marked)}]))
            root, a = ([n for n in o.of_type("software_Package") if n["name"] == name][0] for name in "ra")
            self.assertEqual([n["name"] for n in o.targets(root, "contains")], ["a"] if contained else [])
            self.assertEqual("properties" in o.kept(a), not contained)
        o = self.convert(bom(metadata={"component": {"type": "application", "name": "r", "bom-ref": "r"}},
                             components=[{"type": "library", "name": "a", "components": [{"type": "library", "name": "b", "properties": mark("r")}]}]))
        root, a, b = ([n for n in o.of_type("software_Package") if n["name"] == name][0] for name in "rab")
        self.assertEqual((o.targets(root, "contains"), o.targets(a, "contains")), ([], [b]))
        o = self.convert(bom(metadata={"component": {"type": "application", "name": "r"}},
                             components=[{"type": "library", "name": "a", "properties": [{"name": "bomsmith:cdx-contained-by"}]}]))
        self.assertEqual(o.targets(o.nodes[o.sbom["rootElement"][0]], "contains"), [])

    def test_a_license_name_does_not_meet_the_name_of_another_license(self):
        o = self.convert(bom(components=[{"type": "file", "name": "f", "licenses": [{"license": {"name": "Own", "text": {"content": "T"}}}]}]))
        custom, = o.of_type("expandedlicensing_CustomLicense")
        name = custom["spdxId"].rpartition("LicenseRef-")[2]
        document = bom(components=[{"type": "file", "name": "f", "licenses": [{"license": x}]}
                                   for x in ({"name": "Own", "text": {"content": "T"}}, {"name": name})])
        self.assertEqual(len(self.convert(document).of_type("expandedlicensing_CustomLicense")), 2)

    def test_a_name_that_the_conversion_generates_is_kept_when_the_input_has_it(self):
        o = self.convert(bom(serialNumber="none", components=[{"type": "file", "name": "f"}]))
        file, = o.of_type("software_File")
        namespace, _, name = file["spdxId"].partition("#")
        o = self.convert(bom(serialNumber=namespace, components=[{"type": "file", "name": "f", "bom-ref": name}]))
        file, = o.of_type("software_File")
        self.assertEqual((o.kept(o.document)["serialNumber"], o.kept(file)["bom-ref"]), (namespace, name))

    def test_a_serial_number_that_is_no_uuid_gives_no_namespace(self):
        for serial in ("urn:uuid:12", "urn:uuid:", SERIAL[:-1], SERIAL + "0"):
            with self.subTest(serial):
                o = self.convert(bom(serialNumber=serial))
                self.assertTrue(o.document["spdxId"].startswith("urn:bomsmith:cdx:"))
                self.assertEqual(o.kept(o.document)["serialNumber"], serial)

    def test_a_long_reference_gives_an_output_that_bomsmith_reads(self):
        o = self.convert(bom(components=[{"type": "file", "name": "f", "bom-ref": " " * 11000}]))
        file, = o.of_type("software_File")
        self.assertLess(len(file["spdxId"]), 100)
        self.assertEqual(o.kept(file)["bom-ref"], " " * 11000)

    def test_a_property_with_a_name_of_the_conversion_is_not_taken_for_its_own(self):
        o, n = self.one(properties=[{"name": "bomsmith:cdx:name", "value": '"x"'}])
        self.assertNotIn("name", o.kept(n))
        self.assertEqual(original({"@graph": list(o.nodes.values())})["components"][0]["name"], "n")

    def test_a_lone_surrogate_is_declared(self):
        code, _, report = run('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"file","name":"\\ud800"}]}')
        self.assertEqual((code, [(x["pattern"], x["location"]) for x in report["losses"]]),
                         (0, [("cdx-to-spdx3/lone-surrogate", "/components/0/name")]))

    def test_other_input_is_refused(self):
        for change in ({"bomFormat": "SPDX"}, {"specVersion": "2.0"}, {"components": [{"type": "file"}]}, {"components": {}}, {"metadata.x": 1},
                       *({"components": [{"type": "file", "name": "f", key: 1}]} for key in ("dependency.provides", "service", "nestedService"))):
            code, message, _ = run(json.dumps({**bom(), **change}))
            self.assertEqual(code, 2, message)


if __name__ == "__main__":
    if sys.argv[1:2] == ["compare"]:
        bad = 0
        for path in sys.argv[2:]:
            result = difference(json.loads(pathlib.Path(path).read_text(encoding="utf-8")))
            if result:
                bad += 1
                print(path, result[:2000])
        print(f"{len(sys.argv) - 2} files, {bad} differ")
        sys.exit(bad != 0)
    unittest.main()
