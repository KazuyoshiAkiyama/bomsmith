#!/usr/bin/env python3
"""Usage: test_convert_cdx.py, or test_convert_cdx.py compare FILE... for CycloneDX files outside the repository."""
import concurrent.futures
import datetime
import json
import pathlib
import random
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = ROOT / "formal/.lake/build/bin/oracle"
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
        p = subprocess.run([str(ORACLE), "convert", "cdx", CONTEXT, str(source), str(out), str(report), "--verify"],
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
    return [{"name": a["name"], **({"email": a["externalIdentifier"][0]["identifier"]} if "externalIdentifier" in a else {})}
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
        c["supplier"] = {"name": o.nodes[node["suppliedBy"]]["name"]}
    agents = [o.nodes[a] for a in node.get("originatedBy", [])]
    c["authors"] = contacts(a for a in agents if a["type"] == "Person")
    for a in agents:
        if a["type"] == "Organization":
            c["manufacturer"] = {"name": a["name"]}
    c["hashes"] = [{"alg": HASHES.get(h["algorithm"]), "content": h["hashValue"]} for h in node.get("verifiedUsing", [])]
    c["properties"] = properties(o, node)
    marked = {p.get("value") for p in c["properties"] if p["name"] == "syft:cpe23"}
    for e in node.get("externalIdentifier", []):
        if e["externalIdentifierType"].startswith("cpe") and e["identifier"] not in marked:
            c["cpe"] = e["identifier"]
    for i in node.get("software_contentIdentifier", []):
        key = "omniborId" if i["software_contentIdentifierType"] == "gitoid" else "swhid"
        c.setdefault(key, []).append(i["software_contentIdentifierValue"])
    kept = o.kept(node)
    if "externalReferences" not in kept:
        c["externalReferences"] = references(node)
    if "licenses" not in kept:
        c["licenses"] = [license_of(o, t, {"acknowledgement": a}) for kind, a in
                         (("hasDeclaredLicense", "declared"), ("hasConcludedLicense", "concluded")) for t in o.target_iris(node, kind)]
    c = {**without_empty(c), **kept}
    if "group" in c and c.get("purl", "").startswith(("pkg:npm/", "pkg:composer/")):
        c["name"] = c["name"].removeprefix(c["group"] + "/") if c["group"] else c["name"]
    return c


def original(output):
    o = Output(output)
    kept = o.kept(o.document)
    lifecycles = [{"name": "runtime"} if t == "runtime" else {"phase": PHASES[t]} for t in o.sbom.get("software_sbomType", [])]
    metadata = {"timestamp": o.info["created"], "lifecycles": lifecycles,
                "authors": contacts(a for a in (o.nodes[i] for i in o.info["createdBy"]) if a["type"] == "Person")}
    if "dataLicense" in o.document and "metadata.licenses" not in kept:
        metadata["licenses"] = [license_of(o, o.document["dataLicense"], {})]
    roots = [component(o, o.nodes[i]) for i in o.sbom.get("rootElement", [])]
    top = [component(o, o.nodes[i]) for i in o.sbom.get("element", [])]
    if ("bomsmith:cdx-roots", "true") not in o.entries(o.document) and roots:
        metadata["component"] = roots[0]
    d = {"bomFormat": "CycloneDX", "components": top, "properties": properties(o, o.document)}
    assert o.document["rootElement"] == [o.sbom["spdxId"]]
    if o.base.startswith("urn:uuid:"):
        d["serialNumber"] = o.base[:-1]
    if "externalReferences" not in kept:
        d["externalReferences"] = references(o.document)
    d, metadata = without_empty(d), without_empty(metadata)
    for k, v in kept.items():
        section, _, key = k.rpartition(".")
        (metadata if section == "metadata" else d)[key] = v
    for members, filled_in in ((d, ["serialNumber"]), (metadata, ["timestamp", "authors"])):
        for key in filled_in:
            if members.get(key, "") is None:
                del members[key]
    return {**d, "metadata": metadata} if metadata else d


UNORDERED = {"components", "hashes", "properties", "authors", "lifecycles", "externalReferences", "omniborId", "swhid"}


def shape(v, key=None):
    if isinstance(v, dict):
        return {k: shape(x, k) for k, x in v.items()}
    if isinstance(v, list):
        xs = [shape(x) for x in v]
        if key in UNORDERED:
            texts = [json.dumps(x, sort_keys=True) for x in xs]
            return sorted(texts if key == "components" else set(texts))
        return xs
    return v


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
        "mime-type": lambda: pick(r, "text/plain", "text", "a/b/c"), "scope": lambda: "required", "tags": lambda: pick(r, [], ["t"]),
        "supplier": lambda: pick(r, {"name": "S"}, {"name": "S", "url": ["https://e.org"]}, {}, {"name": "S", "contact": []}),
        "manufacturer": lambda: pick(r, {"name": "S"}, {"url": []}),
        "authors": lambda: [pick(r, {"name": "S"}, {"name": "P\x1fp@e.org"}, {"name": "P", "email": "p@e.org"}, {"email": "p@e.org"}, {"name": "P", "phone": "1"})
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
                      "dependencies": lambda: [{"ref": "a", "dependsOn": ["b"]}], "services": lambda: [{"name": "s"}],
                      "version": lambda: 3, "$schema": lambda: "http://cyclonedx.org/schema/bom-1.6.schema.json"}.items():
        if r.random() < .3:
            d[key] = make()
    return d


def difference(document):
    code, output, report = run(json.dumps(document, ensure_ascii=False))
    if code != 0:
        return f"exit code {code}: {output}"
    back = original(output)
    if report["losses"] or shape(document) != shape(back):
        return json.dumps({"input": shape(document), "back": shape(back), "losses": report["losses"]}, ensure_ascii=False)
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

    def test_a_missing_author_and_time_are_filled_in_and_recorded(self):
        o = self.convert(bom())
        agents = [(o.nodes[i]["type"], o.nodes[i]["name"]) for i in o.info["createdBy"]]
        self.assertEqual((o.info["created"], agents), ("1970-01-01T00:00:00Z", [("SoftwareAgent", "bomsmith-0.0.1")]))
        self.assertLessEqual({"metadata.timestamp": None, "metadata.authors": None}.items(), o.kept(o.document).items())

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
                               ("2023-02-29T00:00:00Z", "1970-01-01T00:00:00Z"), ("2024-01-01T24:00:00Z", "1970-01-01T00:00:00Z")):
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

    def test_a_component_below_the_one_of_metadata_is_marked(self):
        o = self.convert(bom(metadata={"component": {"type": "application", "name": "a", "components": [{"type": "file", "name": "f"}]}}))
        root = o.nodes[o.sbom["rootElement"][0]]
        self.assertIn(("bomsmith:cdx-nested-in-metadata", "true"), o.entries(root))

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
        for change in ({"bomFormat": "SPDX"}, {"specVersion": "2.0"}, {"components": [{"type": "file"}]}, {"components": {}}, {"metadata.x": 1}):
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
