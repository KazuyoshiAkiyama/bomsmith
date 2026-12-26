#!/usr/bin/env python3
"""Print a random SPDX 2.3 document: random_spdx2.py SEED"""

import json
import random
import sys

PACKAGES, FILES, SNIPPETS, LICENSES = (tuple(f"{prefix}{i}" for i in range(4)) for prefix in ("SPDXRef-p", "SPDXRef-f", "SPDXRef-s", "LicenseRef-l"))
ELEMENTS = ("SPDXRef-DOCUMENT", *PACKAGES, *FILES, *SNIPPETS)
TEXTS = ("a", "b", "", " a ", "two\nlines", "\u3042\U0001f600", "<text>x</text>", "NONE", "NOASSERTION", "a: b", "\\ \" \t", "z" * 1200)
TIMES = ("2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z", "2020-02-29T23:59:59Z", "2024-01-01T09:00:00+09:00", "2024-01-01T00:00:00.5Z", "yesterday", "")
ACTORS = ("Person: A (a@e.org)", "Person: A ()", "Person: A", "Organization: O (o@e.org)", "Organization: O", "Tool: t-1.0", "Tool: t", "Person: A (b) (a@e.org)", "person: x", "NOASSERTION")
ALGORITHMS = ("SHA1", "SHA256", "SHA3-384", "MD5", "MD2", "MD6", "ADLER32", "BLAKE2b-256", "BLAKE3", "sha1")
LICENSE_TEXTS = ("MIT", "Apache-2.0", "NONE", "NOASSERTION", "MIT OR Apache-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", *LICENSES,
                 "(LicenseRef-l0 AND MIT)", "DocumentRef-d0:LicenseRef-l9", "MIT AND", "")
PURPOSES = ("OTHER", "INSTALL", "ARCHIVE", "FIRMWARE", "APPLICATION", "FRAMEWORK", "LIBRARY", "CONTAINER", "SOURCE", "DEVICE", "OPERATING-SYSTEM", "OPERATING_SYSTEM", "FILE", "ODD")
FILE_TYPES = ("OTHER", "DOCUMENTATION", "IMAGE", "VIDEO", "ARCHIVE", "SPDX", "APPLICATION", "SOURCE", "BINARY", "TEXT", "AUDIO", "ODD")
RELATIONSHIPS = tuple("""VARIANT_OF COPY_OF PATCH_FOR TEST_DEPENDENCY_OF CONTAINED_BY DATA_FILE_OF OPTIONAL_COMPONENT_OF ANCESTOR_OF GENERATES CONTAINS
OPTIONAL_DEPENDENCY_OF FILE_ADDED REQUIREMENT_DESCRIPTION_FOR DEV_DEPENDENCY_OF DEPENDENCY_OF BUILD_DEPENDENCY_OF DESCRIBES PREREQUISITE_FOR HAS_PREREQUISITE
PROVIDED_DEPENDENCY_OF DYNAMIC_LINK DESCRIBED_BY METAFILE_OF DEPENDENCY_MANIFEST_OF PATCH_APPLIED RUNTIME_DEPENDENCY_OF TEST_OF TEST_TOOL_OF DEPENDS_ON
SPECIFICATION_FOR FILE_MODIFIED DISTRIBUTION_ARTIFACT AMENDS DOCUMENTATION_OF GENERATED_FROM STATIC_LINK OTHER BUILD_TOOL_OF TEST_CASE_OF PACKAGE_OF
DESCENDANT_OF FILE_DELETED EXPANDED_FROM_ARCHIVE DEV_TOOL_OF EXAMPLE_OF ODD""".split())
REFERENCES = (("PACKAGE-MANAGER", "purl", "pkg:npm/a@1"), ("PACKAGE-MANAGER", "purl", "pkg:npm/b@2"), ("PACKAGE_MANAGER", "npm", "a@1"),
              ("SECURITY", "cpe23Type", "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*"), ("SECURITY", "cpe22Type", "cpe:/a:v:p:1"), ("SECURITY", "advisory", "https://e.org/a"),
              ("PERSISTENT-ID", "swh", "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2"), ("PERSISTENT-ID", "gitoid", "gitoid:blob:sha1:" + "a" * 40),
              ("OTHER", "odd", "x y"), ("ODD", "purl", ""))
SAME_VALUE_AGAIN = 0.1


def random_document(seed):
    r = random.Random(seed)
    # The share of the optional fields that a document has: some documents are nearly empty, and some have every field.
    share = r.choice((0.1, 0.3, 0.6, 1.0))

    def some(make, most=3):
        values = [make() for _ in range(r.randint(0, most))]
        return values + [v for v in values if r.random() < SAME_VALUE_AGAIN]

    def fields(required, optional, extra=True):
        out = {k: make() for k, make in required.items()}
        out.update({k: make() for k, make in optional.items() if r.random() < share})
        if extra and r.random() < 0.05:
            out["odd"] = r.choice((1, "x", None, True, [], {"a": [1]}))
        return out

    def one(values):
        return lambda: r.choice(values)

    def many(values):
        return lambda: some(one(values))

    def objects(required, optional, most=3):
        return lambda: some(lambda: fields(required, optional), most)

    text, time, actor, license_text, element = map(one, (TEXTS, TIMES, ACTORS, LICENSE_TEXTS, ELEMENTS))
    related = one((*ELEMENTS, "NONE", "NOASSERTION", "DocumentRef-d0:SPDXRef-x", "DocumentRef-d1", "DocumentRef-odd:SPDXRef-x", "SPDXRef-gone"))
    checksum = {"algorithm": one(ALGORITHMS), "checksumValue": one(("aa", "bb", "AA", "a" * 40))}
    annotations = objects({"annotationDate": time, "annotationType": one(("OTHER", "REVIEW", "ODD")), "annotator": actor, "comment": text}, {})
    common = {"comment": text, "annotations": annotations, "attributionTexts": many(TEXTS), "copyrightText": text, "licenseComments": text, "licenseConcluded": license_text}

    def reference():
        category, kind, locator = r.choice(REFERENCES)
        return fields({"referenceCategory": lambda: category, "referenceType": lambda: kind, "referenceLocator": lambda: locator}, {"comment": text})

    def pointer(key):
        return {"reference": r.choice(FILES), key: r.randint(0, 9)}

    def snippet_range():
        key = r.choice(("offset", "lineNumber"))
        return {"startPointer": pointer(key), "endPointer": pointer(key)}

    package = {**common, "builtDate": time, "releaseDate": time, "validUntilDate": time, "checksums": objects(checksum, {}), "description": text, "summary": text,
               "externalRefs": lambda: some(reference), "filesAnalyzed": one((True, False)), "hasFiles": many(FILES), "homepage": one(("https://e.org", "NONE", "", "x y")),
               "licenseDeclared": license_text, "licenseInfoFromFiles": many(LICENSE_TEXTS), "originator": actor, "supplier": actor, "packageFileName": text,
               "packageVerificationCode": lambda: fields({"packageVerificationCodeValue": one(("cc", ""))}, {"packageVerificationCodeExcludedFiles": many(("./a", "b"))}),
               "primaryPackagePurpose": one(PURPOSES), "sourceInfo": text, "versionInfo": text}
    file = {**common, "fileContributors": many((*ACTORS, "A <a@e.org>", "A (a@e.org)", " (a@e.org)")), "fileDependencies": many(FILES), "fileTypes": many(FILE_TYPES),
            "licenseInfoInFiles": many(LICENSE_TEXTS), "noticeText": text}
    snippet = {**common, "licenseInfoInSnippets": many(LICENSE_TEXTS)}
    cross_reference = objects({"url": one(("https://e.org/l", "x"))}, {"isLive": one((True, False)), "isValid": one((True, False)), "isWayBackLink": one((True, False)),
                                                                     "match": text, "order": one((0, 1, 7)), "timestamp": time})

    def elements(ids, required, optional):
        return [{"SPDXID": i, **fields(required, optional)} for i in ids if r.random() < 0.6] + \
               [{"SPDXID": ids[0], **fields(required, optional)} for _ in range(r.random() < 0.03)]
    return fields(
        {"spdxVersion": lambda: "SPDX-2.3", "SPDXID": lambda: "SPDXRef-DOCUMENT", "dataLicense": one(("CC0-1.0", "CC0-1.0", "MIT")), "name": text,
         "documentNamespace": one(("https://e.org/d", "https://e.org/d#", "https://e.org/d/")),
         "creationInfo": lambda: fields({"created": time, "creators": many(ACTORS)}, {"comment": text, "licenseListVersion": one(("3.20", ""))}),
         "packages": lambda: elements(PACKAGES, {"name": text, "downloadLocation": one(("NONE", "NOASSERTION", "https://e.org/x", "git+https://e.org/x@1", ""))}, package)},
        {"files": lambda: elements(FILES, {"fileName": one(("./a", "b", "")), "checksums": objects(checksum, {})}, file),
         "snippets": lambda: elements(SNIPPETS, {"name": text, "ranges": lambda: some(snippet_range, 2), "snippetFromFile": one(FILES)}, snippet),
         "hasExtractedLicensingInfos": lambda: [{"licenseId": i, **fields({"extractedText": text}, {"comment": text, "name": text, "seeAlsos": many(("https://e.org/l", "x")),
                                                                                                  "crossRefs": cross_reference})} for i in LICENSES if r.random() < 0.7],
         "externalDocumentRefs": lambda: [{"externalDocumentId": f"DocumentRef-d{i}", **fields({"spdxDocument": one(("https://e.org/x", "https://e.org/y"))}, {"checksum": lambda: fields(checksum, {})})}
                                          for i in range(r.randint(0, 2))],
         "documentDescribes": many((*PACKAGES, *FILES, "DocumentRef-d0:SPDXRef-x")), "comment": text, "annotations": annotations,
         "revieweds": objects({"reviewDate": time}, {"reviewer": actor, "comment": text}),
         "relationships": objects({"spdxElementId": element, "relationshipType": one(RELATIONSHIPS), "relatedSpdxElement": related}, {"comment": text}, 8)})


if __name__ == "__main__":
    print(json.dumps(random_document(int(sys.argv[1])), ensure_ascii=False, indent=1))
