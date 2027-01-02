//! The tables of `docs/development/mapping/spdx2-spdx3.md`. Each row has the SPDX 2.3 name first, and the rows have the order of that file.

use crate::cdx_to_spdx3::KEPT_TYPE;

#[derive(Debug, PartialEq)]
pub(crate) struct RelationshipRow {
    pub(crate) spdx2: &'static str,
    pub(crate) spdx3: &'static str,
    pub(crate) is_swapped: bool,
    pub(crate) scope: Option<&'static str>,
}

const fn row(
    spdx2: &'static str,
    spdx3: &'static str,
    is_swapped: bool,
    scope: Option<&'static str>,
) -> RelationshipRow {
    RelationshipRow {
        spdx2,
        spdx3,
        is_swapped,
        scope,
    }
}

pub(crate) const RELATIONSHIPS: &[RelationshipRow] = &[
    row("AMENDS", "amendedBy", true, None),
    row("ANCESTOR_OF", "ancestorOf", false, None),
    row("BUILD_DEPENDENCY_OF", "dependsOn", true, Some("build")),
    row("BUILD_TOOL_OF", "usesTool", true, Some("build")),
    row("CONTAINED_BY", "contains", true, None),
    row("CONTAINS", "contains", false, None),
    row("COPY_OF", "copiedTo", true, None),
    row("DATA_FILE_OF", "hasDataFile", true, None),
    row(
        "DEPENDENCY_MANIFEST_OF",
        "hasDependencyManifest",
        true,
        None,
    ),
    row("DEPENDENCY_OF", "dependsOn", true, None),
    row("DEPENDS_ON", "dependsOn", false, None),
    row("DESCENDANT_OF", "descendantOf", false, None),
    row("DESCRIBED_BY", "describes", true, None),
    row("DESCRIBES", "describes", false, None),
    row("DEV_DEPENDENCY_OF", "dependsOn", true, Some("development")),
    row("DEV_TOOL_OF", "usesTool", true, Some("development")),
    row(
        "DISTRIBUTION_ARTIFACT",
        "hasDistributionArtifact",
        false,
        None,
    ),
    row("DOCUMENTATION_OF", "hasDocumentation", true, None),
    row("DYNAMIC_LINK", "hasDynamicLink", false, None),
    row("EXAMPLE_OF", "hasExample", true, None),
    row("EXPANDED_FROM_ARCHIVE", "expandsTo", true, None),
    row("FILE_ADDED", "hasAddedFile", true, None),
    row("FILE_DELETED", "hasDeletedFile", true, None),
    row("FILE_MODIFIED", "modifiedBy", true, None),
    row("GENERATED_FROM", "generates", true, None),
    row("GENERATES", "generates", false, None),
    row("HAS_PREREQUISITE", "hasPrerequisite", false, None),
    row("METAFILE_OF", "hasMetadata", true, None),
    row("OPTIONAL_COMPONENT_OF", "hasOptionalComponent", true, None),
    row(
        "OPTIONAL_DEPENDENCY_OF",
        "hasOptionalDependency",
        true,
        None,
    ),
    row("OTHER", "other", false, None),
    row("PACKAGE_OF", "packagedBy", true, None),
    row("PATCH_FOR", "patchedBy", true, None),
    row("PATCH_APPLIED", "patchedBy", true, None),
    row("PREREQUISITE_FOR", "hasPrerequisite", true, None),
    row(
        "PROVIDED_DEPENDENCY_OF",
        "hasProvidedDependency",
        true,
        None,
    ),
    row("REQUIREMENT_DESCRIPTION_FOR", "hasRequirement", true, None),
    row("RUNTIME_DEPENDENCY_OF", "dependsOn", true, Some("runtime")),
    row("SPECIFICATION_FOR", "hasSpecification", true, None),
    row("STATIC_LINK", "hasStaticLink", false, None),
    row("TEST_CASE_OF", "hasTestCase", true, None),
    row("TEST_DEPENDENCY_OF", "dependsOn", true, Some("test")),
    row("TEST_OF", "hasTest", true, None),
    row("TEST_TOOL_OF", "usesTool", true, Some("test")),
    row("VARIANT_OF", "hasVariant", true, None),
];

pub(crate) const PURPOSES: &[(&str, &str)] = &[
    ("APPLICATION", "application"),
    ("FRAMEWORK", "framework"),
    ("LIBRARY", "library"),
    ("CONTAINER", "container"),
    ("OPERATING-SYSTEM", "operatingSystem"),
    ("DEVICE", "device"),
    ("FIRMWARE", "firmware"),
    ("SOURCE", "source"),
    ("ARCHIVE", "archive"),
    ("FILE", "file"),
    ("INSTALL", "install"),
    ("OTHER", "other"),
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ReferenceTarget {
    Identifier(&'static str),
    Content(&'static str),
    Reference(&'static str),
}

/// The type of an external reference, the category that SPDX 2.3 gives it, and what it becomes.
pub(crate) const EXTERNAL_REFERENCES: &[(&str, &str, ReferenceTarget)] = &[
    (
        "purl",
        "PACKAGE-MANAGER",
        ReferenceTarget::Identifier("packageUrl"),
    ),
    (
        "cpe22Type",
        "SECURITY",
        ReferenceTarget::Identifier("cpe22"),
    ),
    (
        "cpe23Type",
        "SECURITY",
        ReferenceTarget::Identifier("cpe23"),
    ),
    ("swid", "SECURITY", ReferenceTarget::Identifier("swid")),
    (
        "gitoid",
        "PERSISTENT-ID",
        ReferenceTarget::Content("gitoid"),
    ),
    ("swh", "PERSISTENT-ID", ReferenceTarget::Content("swhid")),
    (
        "advisory",
        "SECURITY",
        ReferenceTarget::Reference("securityAdvisory"),
    ),
    ("fix", "SECURITY", ReferenceTarget::Reference("securityFix")),
    (
        "url",
        "SECURITY",
        ReferenceTarget::Reference("securityOther"),
    ),
    (
        "maven-central",
        "PACKAGE-MANAGER",
        ReferenceTarget::Reference("mavenCentral"),
    ),
    ("npm", "PACKAGE-MANAGER", ReferenceTarget::Reference("npm")),
    (
        "nuget",
        "PACKAGE-MANAGER",
        ReferenceTarget::Reference("nuget"),
    ),
    (
        "bower",
        "PACKAGE-MANAGER",
        ReferenceTarget::Reference("bower"),
    ),
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum FileTarget {
    Purpose(&'static str),
    ContentType(&'static str),
}

pub(crate) const FILE_TYPES: &[(&str, FileTarget)] = &[
    ("SOURCE", FileTarget::Purpose("source")),
    (
        "BINARY",
        FileTarget::ContentType("application/octet-stream"),
    ),
    ("ARCHIVE", FileTarget::Purpose("archive")),
    ("APPLICATION", FileTarget::Purpose("application")),
    ("AUDIO", FileTarget::ContentType("audio/*")),
    ("IMAGE", FileTarget::ContentType("image/*")),
    ("TEXT", FileTarget::ContentType("text/plain")),
    ("VIDEO", FileTarget::ContentType("video/*")),
    ("DOCUMENTATION", FileTarget::Purpose("documentation")),
    ("SPDX", FileTarget::ContentType("text/spdx")),
    ("OTHER", FileTarget::Purpose("other")),
];

pub(crate) const HASHES: &[(&str, &str)] = &[
    ("ADLER32", "adler32"),
    ("BLAKE2b-256", "blake2b256"),
    ("BLAKE2b-384", "blake2b384"),
    ("BLAKE2b-512", "blake2b512"),
    ("BLAKE3", "blake3"),
    ("MD2", "md2"),
    ("MD4", "md4"),
    ("MD5", "md5"),
    ("MD6", "md6"),
    ("SHA1", "sha1"),
    ("SHA224", "sha224"),
    ("SHA256", "sha256"),
    ("SHA3-256", "sha3_256"),
    ("SHA3-384", "sha3_384"),
    ("SHA3-512", "sha3_512"),
    ("SHA384", "sha384"),
    ("SHA512", "sha512"),
];

pub(crate) fn is_keyword(id: &str) -> bool {
    id == "NONE" || id == "NOASSERTION"
}

pub(crate) fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// The rows of a type and scope. A scope that has no row is left out when the type has a row with no scope (G26 of `docs/development/ambiguities.md`).
pub(crate) fn relationship_rows(
    spdx3: &str,
    scope: Option<&str>,
) -> (Vec<&'static RelationshipRow>, bool) {
    let of_scope = |scope: Option<&str>| {
        RELATIONSHIPS
            .iter()
            .filter(|row| row.spdx2 != "PATCH_APPLIED" && row.spdx3 == spdx3 && row.scope == scope)
            .collect::<Vec<_>>()
    };
    let exact = of_scope(scope);
    if exact.is_empty() && scope.is_some() {
        (of_scope(None), true)
    } else {
        (exact, false)
    }
}

/// The first row whose `spdxElementId` is not a keyword, and the two identifiers of SPDX 2.3 (G30 of `docs/development/ambiguities.md`).
pub(crate) fn relationship_from_spdx3<'a>(
    rows: &[&'static RelationshipRow],
    from: &'a str,
    to: &'a str,
) -> Option<(&'static RelationshipRow, &'a str, &'a str)> {
    let in_order = rows
        .iter()
        .filter(|row| !row.is_swapped)
        .chain(rows.iter().filter(|row| row.is_swapped));
    let mut with_ids = in_order.map(|row| {
        if row.is_swapped {
            (*row, to, from)
        } else {
            (*row, from, to)
        }
    });
    with_ids.find(|(_, element, _)| !is_keyword(element))
}

pub(crate) fn type_and_comment_in(comment: Option<&str>) -> (&str, Option<&str>) {
    let plain = ("other", comment);
    let Some(comment) = comment else {
        return plain;
    };
    let (kind, rest) = split_first_line(comment);
    let (mut first, mut after) = (kind, rest);
    while let ("other", Some(next)) = (first, after) {
        (first, after) = split_first_line(next);
    }
    if first == "other" || !is_unmapped_type(first) || after == Some("") {
        return plain;
    }
    (kind, rest)
}

pub(crate) fn comment_with_type(kind: &str, comment: Option<&str>) -> Option<Option<String>> {
    let named = match comment {
        Some(comment) => format!("{kind}\n{comment}"),
        None => kind.to_owned(),
    };
    [comment.map(str::to_owned), Some(named)]
        .into_iter()
        .find(|written| type_and_comment_in(written.as_deref()) == (kind, comment))
}

fn split_first_line(text: &str) -> (&str, Option<&str>) {
    match text.split_once('\n') {
        Some((first, rest)) => (first, Some(rest)),
        None => (text, None),
    }
}

fn is_unmapped_type(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(|c: char| c.is_whitespace() || c.is_control())
        && !name.starts_with(KEPT_TYPE)
        && EXTERNAL_REFERENCES.iter().all(|(kind, ..)| *kind != name)
}

pub fn tables() -> String {
    let relationships = RELATIONSHIPS.iter().map(|r| {
        format!(
            "rel\t{}\t{}\t{}\t{}\n",
            r.spdx2,
            r.spdx3,
            r.is_swapped,
            r.scope.unwrap_or("-")
        )
    });
    let purposes = PURPOSES.iter().map(|(a, b)| format!("purpose\t{a}\t{b}\n"));
    let references = EXTERNAL_REFERENCES.iter().map(|(kind, category, target)| {
        let (name, value) = match target {
            ReferenceTarget::Identifier(value) => ("identifier", value),
            ReferenceTarget::Content(value) => ("content", value),
            ReferenceTarget::Reference(value) => ("reference", value),
        };
        format!("ref\t{kind}\t{category}\t{name}\t{value}\n")
    });
    let file_types = FILE_TYPES.iter().map(|(name, target)| match target {
        FileTarget::Purpose(value) => format!("file\t{name}\tpurpose\t{value}\n"),
        FileTarget::ContentType(value) => format!("file\t{name}\tcontent\t{value}\n"),
    });
    let hashes = HASHES.iter().map(|(a, b)| format!("hash\t{a}\t{b}\n"));
    relationships
        .chain(purposes)
        .chain(references)
        .chain(file_types)
        .chain(hashes)
        .collect()
}
