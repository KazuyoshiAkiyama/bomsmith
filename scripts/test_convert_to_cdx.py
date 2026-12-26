#!/usr/bin/env python3
import concurrent.futures
import json
import pathlib
import subprocess
import tempfile
import unittest

from test_convert_cdx import CONTEXT, HASHES, ORACLE, PHASES, PURPOSES, REFERENCES, SERIAL, bom, random_document, shape

BASE = SERIAL + "#"
TERMS = "https://spdx.org/rdf/3.0.1/terms/"
UNSUPPORTED = "spdx3-to-cdx/unsupported"
RANDOM_DOCUMENTS = 300
NODE_IRI = "spdx3-to-cdx/node-iri"


def convert(kind, text):
    with tempfile.TemporaryDirectory() as d:
        source, out, report = (pathlib.Path(d) / n for n in ("bom.json", "out.json", "report.json"))
        source.write_text(text, encoding="utf-8")
        p = subprocess.run([str(ORACLE), "convert", kind, CONTEXT, str(source), str(out), str(report)],
                           capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            assert not out.exists() and not report.exists()
            return p.returncode, p.stderr, None
        return 0, out.read_text(encoding="utf-8"), json.loads(report.read_text(encoding="utf-8"))["losses"]


def there_and_back(document):
    code, text, losses = convert("cdx", json.dumps(document, ensure_ascii=False))
    assert code == 0, text
    code, text, losses = convert("spdx3-to-cdx", text)
    assert code == 0, text
    return json.loads(text), losses


def graph(*nodes, info={}, document={}, sbom={}, base=BASE, roots=()):
    named = [{"spdxId": f"{base}n{i}", "creationInfo": "_:c", **n} for i, n in enumerate(nodes)]
    head = [{"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2024-01-01T00:00:00Z", "createdBy": [base + "p"], **info},
            {"type": "Person", "spdxId": base + "p", "creationInfo": "_:c", "name": "P"},
            {"type": "SpdxDocument", "spdxId": base + "SPDXRef-DOCUMENT", "creationInfo": "_:c", "rootElement": [base + "SPDXRef-Sbom"], **document},
            {"type": "software_Sbom", "spdxId": base + "SPDXRef-Sbom", "creationInfo": "_:c", "element": [n["spdxId"] for n in named],
             **({"rootElement": [base + r for r in roots]} if roots else {}), **sbom}]
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": head + named}


def package(**members):
    return {"type": "software_Package", "name": "n", **members}


def references(value):
    if isinstance(value, dict):
        return [value[k] for k in value if k == "bom-ref"] + [r for x in value.values() for r in references(x)]
    return [r for x in value for r in references(x)] if isinstance(value, list) else []


def without_later_stages(document):
    document = {k: v for k, v in document.items() if k not in ("services", "vulnerabilities", "annotations")}
    if document["specVersion"] == "1.4":
        document["specVersion"] = "1.6"
    return document


class Conversion(unittest.TestCase):
    maxDiff = None

    def out(self, *nodes, **options):
        code, text, losses = convert("spdx3-to-cdx", json.dumps(graph(*nodes, **options)))
        self.assertEqual(code, 0, text)
        rows = {(x["subject"].removeprefix(options.get("base", BASE)), x.get("property", x["pattern"]), x.get("detail")) for x in losses}
        creator = {r for r in rows if r[:2] == ("p", NODE_IRI)}
        self.assertEqual(len(creator), 1)
        return json.loads(text), rows - creator

    def component(self, node, **options):
        d, losses = self.out(node, **options)
        [c] = d["components"]
        return c, losses


class ConvertToCdx(Conversion):
    def test_random_cyclonedx_documents_come_back(self):
        def difference(seed):
            document = json.loads(json.dumps(without_later_stages(random_document(seed))).replace("e.org\\u001fc", "e.org/c"))
            back, losses = there_and_back(document)
            if "version" not in document:
                self.assertEqual(back.pop("version"), 1)
            if "serialNumber" not in document:
                back.pop("serialNumber", None)
            names = references(document)
            if len(set(names)) < len(names):
                losses = []
            return seed, [] if (shape(back), losses) == (shape(document), []) else [shape(document), shape(back), losses]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            self.assertEqual([r for r in pool.map(difference, range(RANDOM_DOCUMENTS)) if r[1]][:1], [])

    def test_the_document(self):
        d, losses = self.out(package(), roots=["n0"], sbom={"software_sbomType": ["runtime", *PHASES]})
        lifecycles = d["metadata"].pop("lifecycles")
        self.assertEqual({json.dumps(x) for x in lifecycles}, {json.dumps(x) for x in ({"name": "runtime"}, *({"phase": p} for p in PHASES.values()))})
        self.assertEqual(d, {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": SERIAL, "version": 1, "metadata": {
            "timestamp": "2024-01-01T00:00:00Z", "authors": [{"name": "P"}], "component": {"type": "application", "bom-ref": "n0", "name": "n"}}})
        self.assertEqual(losses, set())

    def test_a_name_space_that_is_no_uuid(self):
        base = "https://e.org/d#"
        d, losses = self.out(package(), base=base)
        self.assertRegex(d["serialNumber"], "^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual(d["components"][0]["bom-ref"], "n0")
        self.assertEqual(losses, {("", NODE_IRI, d["serialNumber"] + "#")})
        self.assertEqual(self.out(package(), base=base)[0]["serialNumber"], d["serialNumber"])
        self.assertNotEqual(self.out(package(), base="https://e.org/e#")[0]["serialNumber"], d["serialNumber"])

    def test_the_creators(self):
        agents = [{"type": "Organization", "name": "O1"}, {"type": "Organization", "name": "O2"}, {"type": "Tool", "name": "syft-1.2.3"},
                  {"type": "Tool", "name": "a-b"}, {"type": "Tool", "name": "x-v2"}, {"type": "SoftwareAgent", "name": "bot"},
                  {"type": "Person", "name": "Q", "externalIdentifier": [
                      {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "q@e.org"}]},
                  {"type": "Person", "name": "R", "externalIdentifier": [
                      {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "A <a@x>, B"}]},
                  {"type": "Person", "name": "T", "externalIdentifier": [
                      {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "a b@x"}]},
                  {"type": "Person", "name": "U", "externalIdentifier": [
                      {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "a,b@x"}]}]
        n = lambda *ks: [f"{BASE}n{k}" for k in ks]
        d, losses = self.out(*agents, info={"createdBy": [BASE + "p", *n(0, 1, 5, 6, 7, 8, 9)], "createdUsing": n(2, 3, 4)})
        m = d["metadata"]
        self.assertEqual(m["manufacturer"], {"name": "O1"})
        self.assertEqual(m["authors"], [{"name": "Q", "email": "q@e.org"}, {"name": "R (A <a@x>, B)"}, {"name": "T (a b@x)"}, {"name": "U (a,b@x)"}, {"name": "P"}])
        self.assertEqual(m["tools"], {"components": [{"type": "application", **t} for t in (
            {"name": "syft", "version": "1.2.3"}, {"name": "a-b"}, {"name": "x", "version": "v2"})]})
        lost = {(s, p) for s, p, _ in losses}
        self.assertLessEqual({("n1", "name"), ("n5", "name"), ("n7", "name")}, lost)
        self.assertFalse({("n0", "name"), ("n2", "name"), ("n6", "name"), ("n6", "externalIdentifier")} & lost)
        self.assertEqual({d for s, p, d in losses if p == "createdBy"}, {BASE + "n1", BASE + "n5"})

    def test_the_type_of_a_component(self):
        for purpose in ("application", "framework", "library", "container", "platform", "firmware", "device", "data", *PURPOSES):
            c, losses = self.component(package(software_primaryPurpose=purpose))
            self.assertEqual((c["type"], losses & {("n0", "software_primaryPurpose", purpose)}), (PURPOSES.get(purpose, purpose), set()))
        for purpose in ("archive", "other", "source", "install"):
            c, losses = self.component(package(software_primaryPurpose=purpose))
            self.assertEqual((c["type"], [d.rpartition("/")[2] for s, p, d in losses if p == "software_primaryPurpose"]), ("application", [purpose]))
        c, losses = self.component({"type": "software_File", "name": "f", "software_primaryPurpose": "library", "contentType": "text/plain; charset=utf-8"})
        self.assertEqual(c, {"type": "file", "bom-ref": "n0", "name": "f", "mime-type": "text/plain"})
        self.assertEqual({p for _, p, _ in losses}, {"software_primaryPurpose", "contentType"})
        c, losses = self.component({"type": "software_File", "name": "f", "contentType": "text/plain"})
        self.assertEqual((c["mime-type"], losses), ("text/plain", set()))

    def test_the_fields_of_a_component(self):
        h = lambda a, v: {"type": "Hash", "algorithm": a, "hashValue": v}
        cid = lambda t, v: {"type": "software_ContentIdentifier", "software_contentIdentifierType": t, "software_contentIdentifierValue": v}
        node = package(description="d", software_packageVersion="1", software_copyrightText="c", software_packageUrl="pkg:pypi/a@1",
                       verifiedUsing=[h(a, "aa") for a in HASHES], software_contentIdentifier=[cid("gitoid", "gitoid:a"), cid("swhid", "swh:1")])
        c, losses = self.component(node)
        hashes = c.pop("hashes")
        self.assertEqual(c, {"type": "application", "bom-ref": "n0", "name": "n", "version": "1", "description": "d", "copyright": "c",
                             "purl": "pkg:pypi/a@1", "omniborId": ["gitoid:a"], "swhid": ["swh:1"]})
        self.assertEqual(({x["alg"] for x in hashes}, losses), (set(HASHES.values()), set()))
        c, losses = self.component(package(summary="s", comment="k", software_sourceInfo="i", verifiedUsing=[h("md2", "aa"), h("md5", "bb")]))
        self.assertEqual(c["hashes"], [{"alg": "MD5", "content": "bb"}])
        self.assertEqual({p for _, p, _ in losses}, {"summary", "comment", "software_sourceInfo", "verifiedUsing"})

    def test_the_agents_of_a_component(self):
        agents = [{"type": "Organization", "name": "S"}, {"type": "Organization", "name": "M"}, {"type": "Person", "name": "A"}]
        d, losses = self.out(*agents, package(suppliedBy=BASE + "n0", originatedBy=[BASE + "n1", BASE + "n2"]),
                             package(suppliedBy=BASE + "n2"))
        a, b = d["components"]
        self.assertEqual((a["supplier"], a["manufacturer"], a["authors"]), ({"name": "S"}, {"name": "M"}, [{"name": "A"}]))
        self.assertNotIn("supplier", b)
        self.assertEqual({(s, p, d) for s, p, d in losses if s in ("n3", "n4")}, {("n4", "suppliedBy", BASE + "n2")})

    def test_external_references(self):
        ref = lambda t, *urls, **m: {"type": "ExternalRef", "externalRefType": t, "locator": list(urls), **m}
        for kind, name in REFERENCES.items():
            url = "https://e.org/.well-known/security.txt" if kind == "securityPolicy" else "https://e.org"
            c, losses = self.component(package(externalRef=[ref(kind, url, comment="c")]))
            self.assertEqual((c["externalReferences"], losses), ([{"url": url, "type": name, "comment": "c"}], set()))
        for kind, url in (("metrics", "https://e.org"), ("securityPolicy", "https://e.org/security.txt.html"), ("securityPolicy", "https://e.org/p?/security.txt")):
            c, losses = self.component(package(externalRef=[ref(kind, url)]))
            self.assertEqual((c["externalReferences"], {p for _, p, _ in losses}), ([{"url": url, "type": "other"}], {"externalRef"}))
        c, losses = self.component(package(externalRef=[ref("other", "https://e.org", comment="cdx:attestation c")]))
        self.assertEqual((c["externalReferences"], losses), ([{"url": "https://e.org", "type": "attestation", "comment": "c"}], set()))
        c, losses = self.component(package(software_homePage="https://e.org/h", software_downloadLocation="https://e.org/a b",
                                           externalRef=[ref("altWebPage", "https://e.org/a"), ref("altWebPage", "https://e.org/h", comment="c")]))
        self.assertEqual(c["externalReferences"], [{"url": "https://e.org/h", "type": "website", "comment": "c"},
                                                   {"url": "https://e.org/a%20b", "type": "distribution"}, {"url": "https://e.org/a", "type": "website"}])
        self.assertEqual({p for _, p, _ in losses}, {"software_downloadLocation"})

    def test_cpes_keep_the_order_of_the_input(self):
        x = lambda t, v: {"type": "ExternalIdentifier", "externalIdentifierType": t, "identifier": v}
        z, a, old = "cpe:2.3:a:z:z:1:*:*:*:*:*:*:*", "cpe:2.3:a:a:a:1:*:*:*:*:*:*:*", "cpe:/a:b:c"
        c, losses = self.component(package(externalIdentifier=[x("cpe23", z), x("cpe23", a), x("cpe22", old), x("swid", "s")]))
        self.assertEqual((c["cpe"], c["properties"]), (z, [{"name": "syft:cpe23", "value": a}]))
        self.assertEqual({p for _, p, _ in losses}, {"externalIdentifier"})
        self.assertEqual(len(losses), 2)
        c, losses = self.component(package(externalIdentifier=[x("cpe22", z), x("cpe23", old)]))
        self.assertNotIn("cpe", c)
        self.assertEqual(len(losses), 2)

    def test_a_kept_group_leaves_the_name(self):
        def names(purl, group='"g"', name="g/n"):
            entry = {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:cdx:group", "extension_cdxPropValue": group}
            c, losses = self.component(package(name=name, software_packageUrl=purl, extension=[
                {"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [entry]}]))
            self.assertEqual(losses, set())
            return c["group"], c["name"]
        self.assertEqual(names("pkg:composer/g/n@1"), ("g", "n"))
        self.assertEqual(names("pkg:maven/g/n@1"), ("g", "g/n"))

    def test_a_kept_value_wins_and_the_value_it_hides_is_a_loss(self):
        def extension(**kept):
            return [{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [
                {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": k.replace("__", ":"), "extension_cdxPropValue": v} for k, v in kept.items()]}]
        c, losses = self.component(package(software_packageVersion="new", extension=extension(bomsmith__cdx__version='"old"', bomsmith__cdx__group='"g"', p="v")))
        self.assertEqual(c, {"type": "application", "bom-ref": "n0", "name": "n", "version": "old", "group": "g", "properties": [{"name": "p", "value": "v"}]})
        self.assertIn(("n0", "software_packageVersion", "new"), losses)
        for value in ("{", "5"):
            c, losses = self.component(package(extension=extension(bomsmith__cdx__name=value)))
            self.assertEqual((c["name"], [p for _, p, _ in losses]), ("n", ["extension"]))

    def test_an_empty_list_of_the_extension_removes_nothing(self):
        entry = {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:cdx:hashes", "extension_cdxPropValue": "[]"}
        c, _ = self.component(package(verifiedUsing=[{"type": "Hash", "algorithm": "md5", "hashValue": "aa"}],
                                      extension=[{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [entry]}]))
        self.assertEqual(c["hashes"], [{"alg": "MD5", "content": "aa"}])

    def test_references_and_names(self):
        d, losses = self.out(package(spdxId="https://other.org/x"), package(spdxId=BASE + "a%20b"), package(spdxId=BASE + "bomsmith-0123456789abcdef"),
                             {"type": "software_Package", "spdxId": BASE + "z"})
        self.assertEqual([c.get("bom-ref") for c in d["components"]], ["a b", "https://other.org/x", None, "z"])
        self.assertEqual(d["components"][3]["name"], BASE + "z")
        self.assertEqual(losses, {("https://other.org/x", NODE_IRI, BASE + "https%3A%2F%2Fother.org%2Fx")})

    def test_an_element_with_no_place_is_a_loss(self):
        d, losses = self.out({"type": "Relationship", "from": BASE + "n1", "relationshipType": "generates", "to": [BASE + "n2"]}, package(), package())
        self.assertEqual({p for s, p, _ in losses if s == "n0"}, {"type", "creationInfo", "from", "relationshipType", "to"})
        self.assertIn(("n0", "creationInfo", "(the creation information of the document)"), losses)
        self.assertEqual({s for s, _, _ in losses}, {"n0", "SPDXRef-Sbom"})

    def test_the_members_of_other_collections_and_other_roots(self):
        bundle = {"type": "Bundle", "element": [BASE + "n1"], "rootElement": [BASE + "n1"]}
        d, losses = self.out(bundle, package(), package(), roots=["n1", "n2"])
        self.assertEqual((d["metadata"]["component"]["bom-ref"], [c["bom-ref"] for c in d["components"]]), ("n1", ["n2"]))
        self.assertEqual({x for x in losses if x[1] in ("element", "rootElement")}, {
            ("n0", "element", BASE + "n1"), ("n0", "rootElement", BASE + "n1"),
            ("SPDXRef-Sbom", "element", BASE + "n0"), ("SPDXRef-Sbom", "rootElement", BASE + "n2")})

    def test_every_change_of_an_iri_is_a_loss(self):
        def kept(name, value):
            return [{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [
                {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:cdx:" + name, "extension_cdxPropValue": value}]}]
        other = "urn:uuid:11111111-1111-4111-8111-111111111111"
        iris = lambda losses: {(s, d) for s, p, d in losses if p == NODE_IRI}
        d, losses = self.out(package(), document={"extension": kept("serialNumber", json.dumps(other))})
        self.assertEqual((d["serialNumber"], iris(losses)), (other, {("", other + "#")}))
        for base in (SERIAL + "/", "urn:bomsmith:cdx:0123456789abcdef#"):
            d, losses = self.out(package(), base=base)
            self.assertNotEqual(d["serialNumber"], SERIAL)
            self.assertEqual(iris(losses), {("", d["serialNumber"] + "#")})
        d, losses = self.out(package(extension=kept("bom-ref", '"x"')))
        self.assertEqual((d["components"][0]["bom-ref"], iris(losses)), ("x", {("n0", BASE + "x")}))
        d, losses = self.out(package(spdxId=BASE + "bomsmith-0123456789abcdef", extension=kept("bom-ref", '"x"')))
        self.assertEqual(iris(losses), {("bomsmith-0123456789abcdef", BASE + "x")})
        d, losses = self.out(package(spdxId=BASE + "https%3A%2F%2Fother.org%2Fx", name="a"), package(spdxId="https://other.org/x", name="b"))
        self.assertEqual([(c["name"], c.get("bom-ref")) for c in d["components"]], [
            ("b", "https://other.org/x"), ("a", BASE + "https%3A%2F%2Fother.org%2Fx")])
        self.assertEqual({s for s, _ in iris(losses)}, {"https%3A%2F%2Fother.org%2Fx", "https://other.org/x"})
        no_document = graph(package(), base="https://e.org/d#")
        no_document["@graph"] = [n for n in no_document["@graph"] if n["type"] != "SpdxDocument"]
        code, text, losses = convert("spdx3-to-cdx", json.dumps(no_document))
        self.assertIn("https://e.org/d#", [x["subject"] for x in losses if x["pattern"] == NODE_IRI])

    def test_a_reference_that_is_taken_or_needed(self):
        d, losses = self.out(package(spdxId=BASE + "a b", name="1"), package(spdxId=BASE + "a%20b", name="2"))
        self.assertEqual({c["name"]: c["bom-ref"] for c in d["components"]}, {"1": "a b", "2": BASE + "a%20b"})
        made = BASE + "bomsmith-0123456789abcdef"
        d, _ = self.out(package(spdxId=made), {"type": "Relationship", "from": made, "relationshipType": "dependsOn", "to": [made]})
        self.assertEqual(d["components"][0]["bom-ref"], "bomsmith-0123456789abcdef")

    def test_kept_values_that_make_the_output_unreadable(self):
        entry = lambda k, v: {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:cdx:" + k, "extension_cdxPropValue": v}
        kept = lambda *kv: [{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [entry(k, v) for k, v in kv]}]
        d, losses = self.out(package(extension=kept(("name", "null"))), document={"extension": kept(
            ("bomFormat", "null"), ("components", '"abc"'), ("metadata.authors", "5"))})
        self.assertEqual((d["bomFormat"], d["components"][0]["name"], d["metadata"]["authors"]), ("CycloneDX", "n", [{"name": "P"}]))
        self.assertEqual(convert("cdx", json.dumps(d))[0], 0)
        lost = " ".join(d for _, _, d in losses)
        for name in ("name", "bomFormat", "components", "metadata.authors"):
            self.assertIn("bomsmith:cdx:" + name, lost)

    def test_the_root_of_the_document_comes_first(self):
        d, _ = self.out(package(), package(), document={"rootElement": [BASE + "n1", BASE + "SPDXRef-Sbom"]}, roots=["n0"])
        self.assertEqual(d["metadata"]["component"]["bom-ref"], "n1")

    def test_a_service_is_no_component(self):
        entry = {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:cdx:service", "extension_cdxPropValue": "{}"}
        d, _ = self.out(package(extension=[{"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [entry]}]))
        self.assertNotIn("components", d)

    def test_the_email_of_an_organization_is_the_only_loss(self):
        mail = [{"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "c@acme.org"}]
        d, losses = self.out({"type": "Organization", "name": "ACME", "externalIdentifier": mail}, package(suppliedBy=BASE + "n0"))
        self.assertEqual(d["components"][0]["supplier"], {"name": "ACME"})
        self.assertEqual({(s, p) for s, p, _ in losses}, {("n0", "externalIdentifier"), ("n0", NODE_IRI)})

    def test_the_report_holds_every_level_of_a_nested_value(self):
        def chain(n):
            node = {"type": "Annotation", "annotationType": "other", "statement": f"s{n}", "creationInfo": "_:c"}
            return {**node, "subject": chain(n - 1)} if n else {**node, "subject": BASE + "p"}
        _, losses = self.out({"type": "Annotation", "annotationType": "other", "subject": chain(12)})
        text = json.dumps(sorted(map(str, losses)))
        for n in range(13):
            self.assertIn(f"statement s{n}", text)

    def test_blank_nodes_that_refer_to_each_other(self):
        k = 10
        ring = [{"@id": f"_:r{i}", "type": "Relationship", "creationInfo": "_:c", "relationshipType": "other",
                 "from": BASE + "p", "to": [f"_:r{j}" for j in range(k)]} for i in range(k)]
        document = graph(package())
        document["@graph"] += ring
        code, text, losses = convert("spdx3-to-cdx", json.dumps(document))
        self.assertEqual(code, 0, text)
        self.assertEqual(sum(x.get("property") == "to" for x in losses), k * k)

    def test_the_mime_type_and_the_url(self):
        c, losses = self.component({"type": "software_File", "name": "f", "contentType": "plain"})
        self.assertNotIn("mime-type", c)
        self.assertEqual({p for _, p, _ in losses}, {"contentType"})
        c, _ = self.component(package(software_homePage="https://e.org/a\tb\u0001"))
        self.assertEqual(c["externalReferences"][0]["url"], "https://e.org/a%09b%01")

    def test_input_that_is_not_read(self):
        self.assertEqual(convert("spdx3-to-cdx", "{")[0], 2)


def relation(kind, frm, to, **members):
    return {"type": "Relationship", "from": BASE + frm, "relationshipType": kind, "to": [x if ":" in x else BASE + x for x in to], **members}


def expression(name, text, **members):
    return {"type": "simplelicensing_LicenseExpression", "spdxId": BASE + name, "simplelicensing_licenseExpression": text, **members}


def tree(components):
    return {c["bom-ref"]: tree(c.get("components", [])) for c in components}


class Relationships(Conversion):
    def packages(self, *names):
        return [package(spdxId=BASE + n, name=n) for n in names]

    def unsupported(self, losses):
        return {(s, p, d) for s, p, d in losses if p != NODE_IRI}

    def test_a_child_with_one_parent_is_nested(self):
        d, losses = self.out(*self.packages("a", "b", "c", "x"), relation("contains", "a", ["b"]), relation("contains", "b", ["c"]),
                             relation("contains", "a", ["x"]), relation("contains", "b", ["x"]))
        self.assertEqual(tree(d["components"]), {"a": {"b": {"c": {}}}, "x": {}})
        self.assertEqual({d for _, p, d in losses if p == "to"}, {BASE + "x"})

    def test_components_that_contain_each_other_are_all_written(self):
        d, losses = self.out(*self.packages("a", "b", "c"), relation("contains", "a", ["b"]), relation("contains", "b", ["a"]), relation("contains", "c", ["c"]))
        self.assertEqual(tree(d["components"]), {"a": {}, "b": {}, "c": {}})
        self.assertEqual({d for _, p, d in losses if p == "to"}, {BASE + x for x in "abc"})

    def test_a_chain_that_is_too_deep_is_flat_from_there(self):
        names = [f"n{i:02}" for i in range(40)]
        d, losses = self.out(*self.packages(*names), *(relation("contains", a, [b]) for a, b in zip(names, names[1:])))
        found = []
        def walk(components, depth):
            for c in components:
                found.append(c["name"])
                self.assertLess(depth, 25)
                walk(c.get("components", []), depth + 1)
        walk(d["components"], 1)
        self.assertEqual(sorted(found), names)
        self.assertTrue(losses)

    def test_what_the_root_contains_stays_at_the_top(self):
        d, losses = self.out(*self.packages("r", "a", "b"), relation("contains", "r", ["a"]), relation("contains", "a", ["b"]), roots=["r"])
        self.assertNotIn("components", d["metadata"]["component"])
        self.assertEqual(tree(d["components"]), {"a": {"b": {}}})
        self.assertEqual(d["components"][0]["properties"], [{"name": "bomsmith:cdx-contained-by", "value": "r"}])
        self.assertNotIn("properties", d["components"][0]["components"][0])
        self.assertEqual(self.unsupported(losses), set())

    def test_dependencies_and_their_completeness(self):
        d, losses = self.out(*self.packages("a", "b", "c", "d"),
                             relation("dependsOn", "a", ["b"], completeness="complete"), relation("dependsOn", "a", ["c"], completeness="complete"),
                             relation("dependsOn", "b", ["c"], completeness="complete"), relation("dependsOn", "b", ["d"]),
                             relation("dependsOn", "c", ["https://spdx.org/rdf/3.0.1/terms/Core/NoneElement"], completeness="complete"),
                             relation("dependsOn", "d", ["a"], completeness="noAssertion"))
        self.assertEqual(d["dependencies"], [{"ref": "a", "dependsOn": ["b", "c"]}, {"ref": "b", "dependsOn": ["c", "d"]},
                                             {"ref": "c", "dependsOn": []}, {"ref": "d", "dependsOn": ["a"]}])
        self.assertEqual({(c["aggregate"], *c["dependencies"]) for c in d["compositions"]}, {("complete", "a"), ("unknown", "d")})
        self.assertEqual([p for _, p, _ in self.unsupported(losses)], ["completeness"])

    def test_an_end_that_is_no_component_is_a_loss(self):
        outside = "https://other.org/x"
        d, losses = self.out(*self.packages("a", "b"), relation("dependsOn", "a", ["b", outside], completeness="complete"),
                             relation("dependsOn", "b", [outside]))
        self.assertEqual(d["dependencies"], [{"ref": "a", "dependsOn": ["b"]}])
        self.assertNotIn("compositions", d)
        self.assertEqual({(p, d) for _, p, d in losses if p in ("to", "completeness")}, {("to", outside), ("completeness", TERMS + "Core/RelationshipCompleteness/complete")})

    def test_another_relationship_is_a_loss(self):
        d, losses = self.out(*self.packages("a", "b"), relation("generates", "a", ["b"]))
        self.assertNotIn("dependencies", d)
        self.assertEqual({p for _, p, _ in self.unsupported(losses)}, {"element", "type", "creationInfo", "from", "relationshipType", "to"})

    def licenses(self, *licenses, nodes=()):
        kinds = {"declared": "hasDeclaredLicense", "concluded": "hasConcludedLicense"}
        rows = [relation(kinds[k], "a", [f"l{i}" if isinstance(x, str) else x[0]]) for i, (k, x) in enumerate(licenses)]
        made = [expression(f"l{i}", x) for i, (_, x) in enumerate(licenses) if isinstance(x, str)]
        d, losses = self.out(*self.packages("a"), *made, *nodes, *rows)
        return d["components"][0].get("licenses"), {(p, d) for _, p, d in losses}

    def test_a_list_of_licenses_or_one_expression(self):
        mit = {"license": {"id": "MIT", "acknowledgement": "declared"}}
        self.assertEqual(self.licenses(("declared", "MIT"))[0], [mit])
        self.assertEqual(self.licenses(("declared", "MIT"), ("concluded", "MIT OR Apache-2.0"))[0], [mit])
        self.assertIn(("simplelicensing_licenseExpression", "MIT OR Apache-2.0"), self.licenses(("declared", "MIT"), ("concluded", "MIT OR Apache-2.0"))[1])
        self.assertEqual(self.licenses(("concluded", "MIT"), ("declared", "MIT OR Apache-2.0"))[0], [{"expression": "MIT OR Apache-2.0", "acknowledgement": "declared"}])
        self.assertEqual(self.licenses(("concluded", "MIT"))[0], [{"license": {"id": "MIT", "acknowledgement": "concluded"}}])

    def test_a_custom_license(self):
        custom = {"type": "simplelicensing_SimpleLicensingText", "spdxId": BASE + "t", "simplelicensing_licenseText": "words"}
        named = {"type": "expandedlicensing_CustomLicense", "spdxId": BASE + "c", "name": "Mine", "simplelicensing_licenseText": "words"}
        self.assertEqual(self.licenses(("declared", ("c",)), nodes=[named])[0],
                         [{"license": {"name": "Mine", "text": {"content": "words"}, "acknowledgement": "declared"}}])
        self.assertIsNone(self.licenses(("declared", ("t",)), nodes=[custom])[0])

    def test_a_set_of_licenses_is_one_expression(self):
        nodes = [{"type": "expandedlicensing_DisjunctiveLicenseSet", "spdxId": BASE + "s", "expandedlicensing_member": [BASE + "x", BASE + "y"]},
                 expression("x", "MIT"), expression("y", "Apache-2.0 AND BSD-3-Clause")]
        self.assertEqual(self.licenses(("declared", ("s",)), nodes=nodes)[0],
                         [{"expression": "(Apache-2.0 AND BSD-3-Clause) OR MIT", "acknowledgement": "declared"}])

    def test_no_license_and_no_assertion(self):
        for name in ("NoneLicense", "NoAssertionLicense"):
            iri = TERMS + "ExpandedLicensing/" + name
            licenses, losses = self.licenses(("declared", (iri,)))
            self.assertIsNone(licenses)
            self.assertIn(("to", iri), losses)

    def test_the_license_of_the_document(self):
        for text, written in (("CC0-1.0", {"license": {"id": "CC0-1.0"}}), ("MIT OR CC0-1.0", {"expression": "MIT OR CC0-1.0"})):
            d, losses = self.out(expression("l", text), document={"dataLicense": BASE + "l"})
            self.assertEqual(d["metadata"]["licenses"], [written])
            self.assertEqual(self.unsupported(losses), set())


if __name__ == "__main__":
    unittest.main()
