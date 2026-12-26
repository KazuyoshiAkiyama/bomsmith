"""Damage a document at random, so that it is still JSON but holds values that no program writes on purpose."""

import copy
import json

SPDX2_VALUES = ("NONE", "NOASSERTION", "", "DocumentRef-x:SPDXRef-DOCUMENT", "DocumentRef-ext", "SPDXRef-DOCUMENT", "a#", "Person: A ()", "Tool: t", "Person: A (b)",
                "(x@y)", " (x@y)", "a, b", "LicenseRef-a AND (DocumentRef-x:LicenseRef-b OR MIT)", "1.2.0", "3", "3.1", "sha1", "package_manager")
DOCUMENT_NAMES = ("DocumentRef-a", "DocumentRef-b", "DocumentRef-a:c", "DocumentRef-A")
SPDX3_TEXTS = ("", "NOASSERTION", "NONE", "a b", "x\ny", " s ", "ABCDEF", "3.27.0", "1", "0", "5", "https://e.org/x", "NoneElement", "NoAssertionElement", "SPDXRef-DOCUMENT",
               "DocumentRef-x", "DocumentRef-x:SPDXRef-p", "LicenseRef-a", "MIT AND LicenseRef-a", "DocumentRef-x:LicenseRef-1", "Bob (b@e.org)", "sha1", "contains",
               "hasDeclaredLicense", "2020-01-01T00:00:00Z", "https://e.org/d#SPDXRef-p1", "https://e.org/other#SPDXRef-q", "_:b1", "_:c</text>")
SPDX3_NODES = (
    {"type": "Person", "name": "P"}, {"type": "SoftwareAgent", "name": "S"}, {"type": "Agent"}, {"type": "Hash", "algorithm": "sha256", "hashValue": "AB"},
    {"type": "PackageVerificationCode", "algorithm": "sha1", "hashValue": "cd", "packageVerificationCodeExcludedFile": ["b", "a"]},
    {"type": "PositiveIntegerRange", "beginIntegerRange": 3, "endIntegerRange": 4},
    {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "b@e.org"},
    {"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:b", "comment": ["c", "d"]},
    {"type": "ExternalRef", "externalRefType": "other", "locator": ["l m", "k"]},
    {"type": "ExternalMap", "externalSpdxId": "https://e.org/other#SPDXRef-DOCUMENT", "verifiedUsing": [{"type": "Hash", "algorithm": "sha1", "hashValue": "EF"}]},
    {"type": "NamespaceMap", "prefix": "DocumentRef-x", "namespace": "https://e.org/other#"},
    {"type": "software_ContentIdentifier", "software_contentIdentifierType": "gitoid", "software_contentIdentifierValue": "gitoid:x"},
    {"type": "CreationInfo", "specVersion": "3.0.1", "created": "2021-01-01T00:00:00Z", "createdBy": ["https://e.org/a"]},
    {"type": "expandedlicensing_ConjunctiveLicenseSet", "expandedlicensing_member": ["https://spdx.org/licenses/MIT", "https://e.org/l"]},
    {"type": "extension_CdxPropertiesExtension", "extension_cdxProperty": [
        {"type": "extension_CdxPropertyEntry", "extension_cdxPropName": "bomsmith:spdx2:relationship", "extension_cdxPropValue": "{}"}]},
)
SPDX3_TYPES = ("Person", "Organization", "Tool", "SoftwareAgent", "Agent", "software_File", "software_Package", "software_Snippet", "Relationship",
               "LifecycleScopedRelationship", "Annotation", "software_Sbom", "SpdxDocument", "expandedlicensing_CustomLicense", "expandedlicensing_ListedLicense",
               "expandedlicensing_OrLaterOperator", "ai_AIPackage", "Bom", "simplelicensing_LicenseExpression")
SPDX3_PROPERTIES = """comment name extension scope completeness rootElement element import namespaceMap verifiedUsing software_primaryPurpose contentType originatedBy suppliedBy
dataLicense unknownKey software_byteRange software_lineRange relationshipType to from externalIdentifier software_packageUrl software_homePage""".split()


LISTED = "https://spdx.org/licenses/"
EXPANDED = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/"


def objects(value):
    if isinstance(value, dict):
        yield value
    if isinstance(value, (dict, list)):
        for member in value.values() if isinstance(value, dict) else value:
            yield from objects(member)


def damaged_spdx2(document, rng):
    document = copy.deepcopy(document)
    texts = [(o, key) for o in objects(document) for key, value in o.items() if isinstance(value, str)]
    for _ in range(rng.randint(0, 6)):
        (one, key), (other, other_key) = rng.choice(texts), rng.choice(texts)
        one[key] = rng.choice(SPDX2_VALUES) if rng.random() < 0.6 else other[other_key]
    for key in ("packages", "files", "snippets", "externalDocumentRefs", "relationships"):
        if document.get(key) and rng.random() < 0.2:
            document[key].append(copy.deepcopy(rng.choice(document[key])))
    if rng.random() < 0.5:
        rename_external_documents(document, rng)
    return document


def rename_external_documents(document, rng):
    own = document.get("documentNamespace", "https://e.org/d")
    namespaces = (own, own + "#", "https://x.org/1", "https://x.org/1#", "https://x.org/2/", "", "#")
    document["externalDocumentRefs"] = [{"externalDocumentId": rng.choice(DOCUMENT_NAMES), "spdxDocument": rng.choice(namespaces)} for _ in range(rng.randint(1, 4))]
    for entry in document["externalDocumentRefs"]:
        if rng.random() < 0.6:
            entry["checksum"] = {"algorithm": "SHA1", "checksumValue": rng.choice(("aa", "AA"))}
    ids = [e["SPDXID"] for key in ("packages", "files", "snippets") for e in document.get(key, ())] + ["SPDXRef-DOCUMENT", "NONE", "SPDXRef-zz"]

    def reference():
        return f"{rng.choice(DOCUMENT_NAMES)}:{rng.choice([*ids, 'SPDXRef-q'])}" if rng.random() < 0.6 else rng.choice(ids)
    kinds = ("CONTAINS", "CONTAINED_BY", "DESCRIBES", "DESCRIBED_BY", "PATCH_FOR", "PATCH_APPLIED", "DEPENDS_ON", "OTHER")
    made = [{"spdxElementId": reference(), "relatedSpdxElement": reference(), "relationshipType": rng.choice(kinds)} for _ in range(rng.randint(1, 5))]
    for snippet in document.get("snippets", ()):
        if rng.random() < 0.5:
            snippet["snippetFromFile"] = reference()
        if rng.random() < 0.3:
            made.append({"spdxElementId": snippet.get("snippetFromFile", ""), "relatedSpdxElement": snippet["SPDXID"], "relationshipType": "CONTAINS"})
        for pointer in (p for r in snippet.get("ranges", ()) for p in r.values()):
            if rng.random() < 0.4:
                pointer["reference"] = rng.choice((snippet.get("snippetFromFile", ""), reference(), ""))
    made += [{**r, "comment": "c"} for r in made if rng.random() < 0.3]
    document["relationships"] = [*document.get("relationships", ()), *made]
    document["documentDescribes"] = [reference() for _ in range(rng.randint(0, 2))]
    for package in document.get("packages", ()):
        if rng.random() < 0.4:
            licenses = (rng.choice(DOCUMENT_NAMES) + ":LicenseRef-1", "MIT", "a, b", "a,", "", "NONE")
            package["licenseInfoFromFiles"] = rng.sample(licenses, rng.randint(1, 3))
        if rng.random() < 0.3:
            package["hasFiles"] = [reference()]


def license_nodes(places, rng):
    """Licenses that hold each other at random, also in rings, and relationships that give them to the places."""
    own = [f"https://e.org/d#LicenseRef-{i}" for i in range(6)]
    others = [LISTED + "MIT", LISTED + "GPL-2.0-only", LISTED + "Classpath-exception-2.0", EXPANDED + "NoneLicense", EXPANDED + "NoAssertionLicense"]

    def one():
        return rng.choice((*own, *others))
    kinds = (
        lambda: {"type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": rng.choice(("MIT", "MIT OR Apache-2.0", "MIT AND b", " ", "NONE")),
                 "simplelicensing_licenseListVersion": rng.choice(("3.20.0", "3.27", "3.27.0"))},
        lambda: {"type": "expandedlicensing_ConjunctiveLicenseSet", "expandedlicensing_member": [one() for _ in range(rng.randrange(4))]},
        lambda: {"type": "expandedlicensing_DisjunctiveLicenseSet", "expandedlicensing_member": [one() for _ in range(rng.randrange(4))]},
        lambda: {"type": "expandedlicensing_OrLaterOperator", "expandedlicensing_subjectLicense": one()},
        lambda: {"type": "expandedlicensing_WithAdditionOperator", "expandedlicensing_subjectExtendableLicense": one(),
                 "expandedlicensing_subjectAddition": rng.choice((one(), others[2]))},
        lambda: {"type": "expandedlicensing_CustomLicense", "simplelicensing_licenseText": rng.choice(("a", ""))},
    )
    yield from ({"spdxId": place, **rng.choice(kinds)()} for place in own)
    yield {"spdxId": others[0], "type": "expandedlicensing_ListedLicense", "simplelicensing_licenseText": "t"}
    yield {"spdxId": others[1], "type": "expandedlicensing_ListedLicense"}
    yield {"spdxId": others[2], "type": "expandedlicensing_ListedLicenseException"}
    for i in range(rng.randrange(1, 8)):
        kind = rng.choice(("hasDeclaredLicense", "hasConcludedLicense"))
        yield {"spdxId": f"https://e.org/d#license-of-{i}", "type": "Relationship", "relationshipType": kind, "from": rng.choice(places), "to": [one()]}


def name_external_documents(document, places, rng):
    """Namespaces that start each other, names that two of them have, and checksums that agree in part."""
    namespaces = ("https://e.org/o", "https://e.org/o#", "https://e.org/o/", "https://e.org/o/x#", "https://e.org/o/x/", "#", "https://e.org/d#")
    names = [f"DocumentRef-{name}" for name in "abc"]

    def element():
        return rng.choice(namespaces) + rng.choice(("SPDXRef-DOCUMENT", "SPDXRef-q", "SPDXRef-r", "q r", "SPDXRef-s SPDXRef-t"))

    def some(make, most):
        return [make() for _ in range(rng.randrange(most))]
    document["namespaceMap"] = some(lambda: {"type": "NamespaceMap", "prefix": rng.choice((*names, "x")), "namespace": rng.choice(namespaces)}, 5)
    document["import"] = some(lambda: {
        "type": "ExternalMap", "externalSpdxId": rng.choice((element(), "urn:q")),
        **rng.choice(({}, {"locationHint": rng.choice(namespaces)})),
        "verifiedUsing": some(lambda: {"type": "Hash", "algorithm": rng.choice(("sha1", "sha256")), "hashValue": rng.choice(("aa", "AA", "bb"))}, 4)}, 7)
    for i in range(rng.randrange(6)):
        yield {"spdxId": f"https://e.org/d#to-{i}", "type": "Relationship", "relationshipType": "dependsOn", "from": rng.choice(places), "to": [element()]}
    if rng.random() < 0.4:
        yield {"spdxId": element(), "type": rng.choice(("software_Package", "Person"))}
    if rng.random() < 0.4:
        expression = f"{rng.choice(names)}:LicenseRef-1 OR DocumentRef-c:x:LicenseRef-2"
        yield {"spdxId": "https://e.org/d#expression", "type": "simplelicensing_LicenseExpression", "simplelicensing_licenseExpression": expression}
        yield {"spdxId": "https://e.org/d#of-expression", "type": "Relationship", "relationshipType": "hasDeclaredLicense",
               "from": rng.choice(places), "to": ["https://e.org/d#expression"]}


def emails(rng):
    texts = ("b@e.org", "a@e.org", "z@e.org", "no address")
    return [{"type": "ExternalIdentifier", "externalIdentifierType": rng.choice(("email", "email", "other")), "identifier": rng.choice(texts), "comment": rng.choice("xyz")}
            for _ in range(3)]


def damaged_spdx3(document, rng):
    document = copy.deepcopy(document)
    graph = document["@graph"]
    places = [n["spdxId"] for n in graph if isinstance(n.get("spdxId"), str)] or ["urn:x"]
    if rng.random() < 0.3:
        graph += license_nodes(places, rng)
    for root in [n for n in graph if n.get("type") == "SpdxDocument"]:
        if rng.random() < 0.3:
            graph += name_external_documents(root, places, rng)
    for actor in graph:
        if actor.get("type") in ("Person", "Organization") and rng.random() < 0.1:
            actor["externalIdentifier"] = emails(rng)
    for _ in range(rng.choice((0, 1, 2, 3, 6, 12, 25))):
        document = damaged_once(document, rng)
    return document


def full_iri(name):
    """A key that is a full IRI has no type in the context, so its text becomes a string."""
    profile, _, rest = name.partition("_")
    profiles = {"software": "Software", "simplelicensing": "SimpleLicensing", "expandedlicensing": "ExpandedLicensing",
                "security": "Security", "extension": "Extension"}
    place = f"{profiles[profile]}/{rest}" if profile in profiles else f"Core/{name}"
    return f"https://spdx.org/rdf/3.0.1/terms/{place}"


def damaged_once(document, rng):
    graph = document["@graph"]
    every = list(objects(graph))
    if not every:
        return document
    names = [o[key] for o in every for key in ("spdxId", "@id") if isinstance(o.get(key), str)] or ["urn:x"]
    one, other = rng.choice(every), rng.choice(every)
    key = rng.choice(list(one) or ["name"])
    value = rng.choice(SPDX3_TEXTS) if rng.random() < 0.6 else rng.choice(names)
    node = copy.deepcopy(rng.choice(SPDX3_NODES))
    match rng.randrange(12):
        case 11 if isinstance(one.get(key), str) and key not in ("spdxId", "@id", "type"):
            one[key] = {"@id": one[key]} if rng.random() < 0.5 else one[key]
            if rng.random() < 0.5:
                one[full_iri(key)] = one.pop(key)
        case 0:
            one.pop(key, None)
        case 1:
            one[key] = value
        case 2:
            old = one.get(key, [])
            one[key] = [*(old if isinstance(old, list) else [old]), value if rng.random() < 0.7 else node]
        case 3:
            one["type"] = rng.choice(SPDX3_TYPES) if rng.random() < 0.6 else rng.sample(SPDX3_TYPES, 2)
        case 4 if other and other is not one:
            taken = rng.choice(list(other))
            one[taken] = copy.deepcopy(other[taken])
        case 5:
            one[rng.choice(("spdxId", "@id"))] = rng.choice((*names, f"https://e.org/other#SPDXRef-{rng.randrange(3)}", f"_:n{rng.randrange(4)}", "urn:q"))
        case 6:
            graph.append(copy.deepcopy(one))
        case 7:
            place = rng.choice((f"https://e.org/n{rng.randrange(5)}", f"https://e.org/d#SPDXRef-n{rng.randrange(5)}", "https://e.org/d#LicenseRef-n"))
            graph.append({"spdxId": place, **node, "type": rng.choice(SPDX3_TYPES)})
        case 8:
            rng.shuffle(graph)
        case 9:
            values = (value, node, rng.sample(names, 1) * 2, rng.choices(names, k=2), 5, [])
            one[rng.choice(SPDX3_PROPERTIES)] = rng.choice(values)
        case 10:
            old, new = rng.choice(((rng.choice(names), f"_:z{rng.randrange(3)}"), (rng.choice(names), "https://e.org/d#x y"), ("https://e.org/d#", "https://e.org/other#"),
                                   ("contains", "dependsOn"), ("DocumentRef-", "DocumentRef-x")))
            old, new = (json.dumps(text)[1:-1] for text in (old, new))
            return json.loads(json.dumps(document).replace(old, new, rng.choice((1, -1))) if old else json.dumps(document))
    return document
