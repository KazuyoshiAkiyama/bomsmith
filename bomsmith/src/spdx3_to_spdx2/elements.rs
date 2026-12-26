use std::collections::HashSet;

use super::field;
use super::identifiers::{
    RANGES, Written, checksum_of, checksums_of, has_range, range, sort_checksums,
};
use super::nodes::{Node, key, literal, sorted};
use super::read::{Converter, Reading, Site};
use super::relationships::{LicenseUse, Licensed};
use crate::graph::Term;
use crate::mapping::{self, FileTarget, ReferenceTarget};
use crate::spdx2::document::{
    Annotation, Checksum, ExternalRef, ExtractedLicensingInfo, File, Natural, Package,
    PackageVerificationCode, Pointer, Range, Snippet,
};
use crate::spdx2_to_spdx3::Owner;
use crate::spdx2_to_spdx3::identifiers::ActorKind;
use crate::vocabulary::{iri, member};

use super::context::{local_name, member_or_value};

const IN_LOWERCASE: &str = "SPDX 2.3 writes the value of a checksum in lowercase.";

/// What the nodes around an element say about it.
#[derive(Default)]
pub(super) struct Around<'g> {
    pub licensed: Licensed<'g>,
    pub annotations: Vec<Annotation>,
    pub license_info: Vec<String>,
}

fn is_url(text: &str) -> bool {
    let scheme = text.split_once(':').map(|(scheme, _)| scheme);
    let has_scheme = scheme.is_some_and(|scheme| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    });
    has_scheme || mapping::is_keyword(text)
}

fn is_locator(text: &str) -> bool {
    !text.is_empty() && !text.contains([' ', '\t', '\r', '\n'])
}

impl<'g> Converter<'_, 'g> {
    /// The first value that has a text. Each other value is a loss.
    fn first_valid(
        &mut self,
        reading: &mut Reading<'g>,
        property: &str,
        text: impl Fn(&Term) -> Option<String>,
    ) -> Option<String> {
        let values = reading.values(property);
        let chosen = values.iter().find_map(|value| Some((value, text(value)?)));
        for value in values
            .iter()
            .filter(|value| chosen.as_ref().is_none_or(|(chosen, _)| chosen != value))
        {
            self.lose_value(&reading.site, property, value);
        }
        chosen.map(|(_, text)| text)
    }

    fn url(&mut self, reading: &mut Reading<'g>, property: &str) -> Option<String> {
        self.first_valid(reading, property, |value| {
            literal(value)
                .filter(|text| is_url(text))
                .map(str::to_owned)
        })
    }

    fn supplier(&mut self, reading: &mut Reading<'g>, property: &str) -> Option<String> {
        let texts = reading.values(property).iter().filter_map(|value| {
            let info = self.actor_info(value)?;
            matches!(info.kind, Some(ActorKind::Person | ActorKind::Organization))
                .then(|| Some((info.text()?, value)))?
        });
        let chosen = texts.min_by(|a, b| a.0.cmp(&b.0));
        for value in reading.values(property) {
            if chosen.as_ref().is_none_or(|(_, chosen)| *chosen != value) {
                self.lose_value(&reading.site, property, value);
            }
        }
        let (text, actor) = chosen?;
        self.actor(actor, false);
        Some(text)
    }

    fn algorithm_and_value(&mut self, hash: &mut Reading<'g>) -> (Option<String>, Option<String>) {
        let algorithm = self
            .only(hash, "algorithm")
            .map(|value| member_or_value("HashAlgorithm", value));
        (algorithm, self.text(hash, "hashValue"))
    }

    fn checksums(&mut self, reading: &mut Reading<'g>, owner: Owner, id: &str) -> Vec<Checksum> {
        let mut checksums = Vec::new();
        for value in reading.values("verifiedUsing") {
            let is_code = self.context.is_a(value, &["PackageVerificationCode"])
                && !self.context.is_a(value, &["Hash"]);
            if is_code && owner == Owner::Package {
                continue;
            }
            let Some(mut hash) = self.child(&reading.site, "verifiedUsing", "Hash", value) else {
                continue;
            };
            let read = self.algorithm_and_value(&mut hash);
            self.finish(&hash, "Hash");
            let algorithm = read
                .0
                .and_then(|name| mapping::HASHES.iter().find(|(_, spdx3)| *spdx3 == name));
            let (Some((algorithm, _)), Some(value_of_hash)) = (algorithm, read.1) else {
                self.lose_value(&reading.site, "verifiedUsing", value);
                continue;
            };
            let in_lowercase = value_of_hash.to_ascii_lowercase();
            if value_of_hash != in_lowercase {
                self.lose_value(&reading.site, "verifiedUsing", value);
                self.synthesize(field(owner, id, "checksums"), &in_lowercase, IN_LOWERCASE);
            }
            checksums.push(Checksum {
                algorithm: (*algorithm).to_owned(),
                value: in_lowercase,
            });
        }
        sort_checksums(&mut checksums);
        checksums
    }

    fn verification_code(&mut self, reading: &mut Reading<'g>) -> Option<PackageVerificationCode> {
        let mut found = Vec::new();
        for value in reading.values("verifiedUsing") {
            if !self.context.is_a(value, &["PackageVerificationCode"]) {
                continue;
            }
            let Some(mut code) = self.child(
                &reading.site,
                "verifiedUsing",
                "PackageVerificationCode",
                value,
            ) else {
                continue;
            };
            let read = self.algorithm_and_value(&mut code);
            let excluded_files = self.texts(&mut code, "packageVerificationCodeExcludedFile");
            self.finish(&code, "PackageVerificationCode");
            match read {
                (Some(algorithm), Some(code)) if algorithm == "sha1" => {
                    found.push((
                        value,
                        PackageVerificationCode {
                            value: code,
                            excluded_files,
                        },
                    ));
                }
                _ => self.lose_value(&reading.site, "verifiedUsing", value),
            }
        }
        found.reverse();
        found.sort_by_cached_key(|(_, code)| {
            format!("{} {}", code.value, code.excluded_files.join(" "))
        });
        let mut found = found.into_iter();
        let first = found.next();
        for (value, _) in found {
            self.lose_value(&reading.site, "verifiedUsing", value);
        }
        first.map(|(_, code)| code)
    }

    fn external_refs(&mut self, reading: &mut Reading<'g>) -> Vec<ExternalRef> {
        let mut refs = Vec::new();
        for value in reading.values("software_packageUrl") {
            match literal(value).filter(|text| is_locator(text)) {
                Some(locator) => refs.push(ExternalRef {
                    category: "PACKAGE-MANAGER".to_owned(),
                    kind: "purl".to_owned(),
                    locator: locator.to_owned(),
                    comment: None,
                }),
                None => self.lose_value(&reading.site, "software_packageUrl", value),
            }
        }
        self.typed_refs(
            reading,
            &mut refs,
            [
                "externalIdentifier",
                "ExternalIdentifier",
                "externalIdentifierType",
                "identifier",
            ],
            &|kind| {
                let kind = member("ExternalIdentifierType", kind)?;
                known_ref(
                    |target| matches!(target, ReferenceTarget::Identifier(name) if *name == kind),
                )
            },
        );
        self.typed_refs(
            reading,
            &mut refs,
            [
                "software_contentIdentifier",
                "software_ContentIdentifier",
                "software_contentIdentifierType",
                "software_contentIdentifierValue",
            ],
            &|kind| {
                let kind = member("software_ContentIdentifierType", kind)?;
                known_ref(
                    |target| matches!(target, ReferenceTarget::Content(name) if *name == kind),
                )
            },
        );
        self.typed_refs(
            reading,
            &mut refs,
            ["externalRef", "ExternalRef", "externalRefType", "locator"],
            &|kind| {
                let kind = member("ExternalRefType", kind)?;
                known_ref(
                    |target| matches!(target, ReferenceTarget::Reference(name) if *name == kind),
                )
                .or((kind == "other").then_some(("OTHER", "other")))
            },
        );
        refs.reverse();
        refs.sort_by_cached_key(|r| {
            [
                &r.category,
                &r.kind,
                &r.locator,
                r.comment.as_deref().unwrap_or_default(),
            ]
            .join("\u{1f}")
        });
        refs.dedup();
        refs
    }

    /// One entry for each pair of a value and a comment.
    fn typed_refs(
        &mut self,
        reading: &mut Reading<'g>,
        refs: &mut Vec<ExternalRef>,
        [property, class, type_property, value_property]: [&str; 4],
        category_and_type: &dyn Fn(&str) -> Option<(&'static str, &'static str)>,
    ) {
        for value in reading.values(property) {
            let Some(mut child) = self.child(&reading.site, property, class, value) else {
                continue;
            };
            let types = child.values(type_property);
            let types = self.wanted(&child.site, type_property, types, |value| {
                matches!(value, Term::Iri(_))
            });
            let kind = self.one(&child.site, type_property, types);
            let locators = self.texts(&mut child, value_property);
            let comments = self.texts(&mut child, "comment");
            self.finish(&child, class);
            let Some((kind, (category, name))) =
                kind.and_then(|kind| Some((kind, category_and_type(&key(kind))?)))
            else {
                self.lose_value(&reading.site, property, value);
                continue;
            };
            if locators.is_empty() {
                self.lose_value(&reading.site, property, value);
            }
            let comments = if comments.is_empty() {
                vec![None]
            } else {
                comments.into_iter().map(Some).collect()
            };
            for locator in locators {
                if !is_locator(&locator) {
                    self.lose_at(
                        &reading.site,
                        &iri(property),
                        format!("{property} {} {locator}", local_name(&key(kind))),
                    );
                    continue;
                }
                refs.extend(comments.iter().map(|comment| ExternalRef {
                    category: category.to_owned(),
                    kind: name.to_owned(),
                    locator: locator.clone(),
                    comment: comment.clone(),
                }));
            }
        }
    }

    /// The first license by its text. Each other relationship is a loss.
    fn one_license(&mut self, mut uses: Vec<LicenseUse<'g>>) -> Option<String> {
        uses.sort_by_cached_key(|u| {
            format!(
                "{}\u{1f}{}\u{1f}{}",
                u.expression,
                key(u.relationship),
                key(u.license)
            )
        });
        let mut uses = uses.into_iter();
        let first = uses.next()?;
        self.license(first.license);
        for other in uses {
            self.lose_to(other.relationship, other.license);
        }
        Some(first.expression)
    }

    fn all_licenses(&mut self, uses: Vec<LicenseUse<'g>>) -> Vec<String> {
        uses.iter().for_each(|u| self.license(u.license));
        sorted(uses.into_iter().map(|u| u.expression))
    }

    pub fn license(&mut self, license: &'g Term) {
        let context = self.context;
        for node in context
            .license(license)
            .into_iter()
            .flat_map(|license| license.nodes)
        {
            let Some(node) = context.node(node) else {
                continue;
            };
            let class = |classes: &[&'static str]| {
                classes.iter().copied().find(|class| node.is_a(&[class]))
            };
            let is_custom = node.is_a(&["expandedlicensing_CustomLicense"]);
            let kinds: [(&[&str], &[&str]); 5] = [
                (
                    &["simplelicensing_LicenseExpression"],
                    &["simplelicensing_licenseExpression"],
                ),
                (
                    &[
                        "expandedlicensing_ListedLicense",
                        "expandedlicensing_ListedLicenseException",
                    ],
                    &[],
                ),
                (
                    &[
                        "expandedlicensing_ConjunctiveLicenseSet",
                        "expandedlicensing_DisjunctiveLicenseSet",
                    ],
                    &["expandedlicensing_member"],
                ),
                (
                    &["expandedlicensing_OrLaterOperator"],
                    &["expandedlicensing_subjectLicense"],
                ),
                (
                    &["expandedlicensing_WithAdditionOperator"],
                    &[
                        "expandedlicensing_subjectExtendableLicense",
                        "expandedlicensing_subjectAddition",
                    ],
                ),
            ];
            let kinds = &kinds[..if is_custom { 2 } else { kinds.len() }];
            let Some((class, properties)) = kinds
                .iter()
                .find_map(|(classes, properties)| Some((class(classes)?, properties)))
            else {
                continue;
            };
            let Some(mut reading) = self.read_once(node) else {
                continue;
            };
            for property in *properties {
                reading.values(property);
            }
            if class == "simplelicensing_LicenseExpression" {
                // The field `licenseListVersion` of the document takes the first version of all expressions.
                let property = "simplelicensing_licenseListVersion";
                let versions = reading.values(property);
                self.wanted(&reading.site, property, versions, |value| {
                    literal(value).is_some()
                });
                self.custom_licenses_of_expression(&mut reading);
            }
            self.creation_of_document(&mut reading);
            self.finish(&reading, class);
        }
    }

    /// The conversion to SPDX 3 makes an entry for each `LicenseRef-` and `DocumentRef-` operand. Any other entry is a loss.
    fn custom_licenses_of_expression(&mut self, reading: &mut Reading<'g>) {
        let context = self.context;
        let expressions = reading.node.texts("simplelicensing_licenseExpression");
        let used: HashSet<&str> = expressions
            .into_iter()
            .flat_map(crate::spdx2_to_spdx3::operands)
            .collect();
        let property = "simplelicensing_customIdToUri";
        for value in reading.values(property) {
            let Some(mut entry) = self.child(&reading.site, property, "DictionaryEntry", value)
            else {
                continue;
            };
            let mut only = |property| match entry.values(property) {
                [value] => literal(value),
                _ => None,
            };
            let (key, target) = (only("key"), only("value"));
            self.finish(&entry, "DictionaryEntry");
            let is_made = key.zip(target).is_some_and(|(key, target)| {
                let expected = if key.starts_with("LicenseRef-") {
                    Some(format!("{}{key}", context.namespace))
                } else {
                    key.split_once(':')
                        .filter(|(_, license)| {
                            license.starts_with("LicenseRef-") && !license.contains(':')
                        })
                        .and_then(|(document, license)| {
                            Some(format!(
                                "{}{license}",
                                context.external_document(document)?.base
                            ))
                        })
                };
                used.contains(key) && expected.as_deref() == Some(target)
            });
            if !is_made {
                self.lose_value(&reading.site, property, value);
            }
        }
    }

    pub fn custom_license(&mut self, node: &'g Node, id: &str) -> ExtractedLicensingInfo {
        let mut reading = self.read_node(node);
        let license = ExtractedLicensingInfo {
            id: id.to_owned(),
            extracted_text: self.text(&mut reading, "simplelicensing_licenseText"),
            name: self.text(&mut reading, "name"),
            comment: self.text(&mut reading, "comment"),
            see_alsos: self.texts(&mut reading, "expandedlicensing_seeAlso"),
        };
        self.creation_of_document(&mut reading);
        self.finish(&reading, "expandedlicensing_CustomLicense");
        license
    }

    pub fn package(
        &mut self,
        node: &'g Node,
        id: &str,
        around: Around<'g>,
        contains_file: bool,
    ) -> Package {
        let mut r = self.read_node(node);
        let mut package = Package {
            id: id.to_owned(),
            name: self
                .text_if(&mut r, "name", |name| !name.is_empty())
                .unwrap_or_default(),
            version_info: self.text(&mut r, "software_packageVersion"),
            supplier: self.supplier(&mut r, "suppliedBy"),
            originator: self.supplier(&mut r, "originatedBy"),
            download_location: self.url(&mut r, "software_downloadLocation"),
            homepage: self.url(&mut r, "software_homePage"),
            source_info: self.text(&mut r, "software_sourceInfo"),
            copyright_text: self.text(&mut r, "software_copyrightText"),
            summary: self.text(&mut r, "summary"),
            description: self.text(&mut r, "description"),
            comment: self.text(&mut r, "comment"),
            attribution_texts: self.texts(&mut r, "software_attributionText"),
            primary_purpose: self.first_valid(&mut r, "software_primaryPurpose", |value| {
                let purpose = member_or_value("software_SoftwarePurpose", value);
                let (name, _) = mapping::PURPOSES
                    .iter()
                    .find(|(_, spdx3)| *spdx3 == purpose)?;
                Some((*name).to_owned())
            }),
            release_date: self.text(&mut r, "releaseTime"),
            built_date: self.text(&mut r, "builtTime"),
            valid_until_date: self.text(&mut r, "validUntilTime"),
            checksums: self.checksums(&mut r, Owner::Package, id),
            verification_code: self.verification_code(&mut r),
            external_refs: self.external_refs(&mut r),
            annotations: around.annotations,
            license_info_from_files: around.license_info,
            ..Package::default()
        };
        self.creation_of_document(&mut r);
        self.finish(&r, "software_Package");
        package.license_concluded = self.one_license(around.licensed.concluded);
        package.license_declared = self.one_license(around.licensed.declared);
        self.distribution_file(node, &mut package);
        if package.verification_code.is_none()
            && !contains_file
            && package.license_info_from_files.is_empty()
        {
            package.files_analyzed = Some(false);
            let reason =
                "The package has no verification code and contains no file that the output holds.";
            self.synthesize(field(Owner::Package, id, "filesAnalyzed"), "false", reason);
        }
        package
    }

    fn distribution_file(&mut self, node: &'g Node, package: &mut Package) {
        let context = self.context;
        let Some(found) = context.distribution_files.get(&node.subject) else {
            return;
        };
        package.file_name = Some(found.name.to_owned());
        let Some(file) = context.node(found.file) else {
            return;
        };
        let mut reading = self.read_node(file);
        reading.values("name");
        reading.values("software_fileKind");
        let hashes = reading.values("verifiedUsing");
        self.creation_of_document(&mut reading);
        self.finish(&reading, "software_File");
        for hash in hashes {
            if context.is_a(hash, &["Hash"]) {
                self.visit(hash);
            }
            let value = context.node(hash).and_then(|node| node.text("hashValue"));
            let (Some(checksum), Some(value)) = (checksum_of(&context.nodes, hash), value) else {
                self.lose_value(&Site::of(node), "verifiedUsing", hash);
                continue;
            };
            if checksum.value != value {
                self.lose_value(&reading.site, "verifiedUsing", hash);
                self.synthesize(
                    field(Owner::Package, &package.id, "checksums"),
                    checksum.value,
                    IN_LOWERCASE,
                );
            }
        }
        package.checksums.extend(checksums_of(&context.nodes, file));
        sort_checksums(&mut package.checksums);
    }

    fn file_types(&mut self, reading: &mut Reading<'g>) -> Vec<String> {
        let mut types = Vec::new();
        for property in [
            "software_primaryPurpose",
            "software_additionalPurpose",
            "contentType",
        ] {
            for value in reading.values(property) {
                let purpose = member_or_value("software_SoftwarePurpose", value);
                let is_type = |target: &FileTarget| match target {
                    FileTarget::Purpose(name) => property != "contentType" && *name == purpose,
                    FileTarget::ContentType(name) => {
                        property == "contentType" && literal(value) == Some(name)
                    }
                };
                match mapping::FILE_TYPES
                    .iter()
                    .find(|(_, target)| is_type(target))
                {
                    Some((name, _)) => types.push((*name).to_owned()),
                    None => self.lose_value(&reading.site, property, value),
                }
            }
        }
        sorted(types)
    }

    fn contributors(&mut self, reading: &mut Reading<'g>) -> Vec<String> {
        let mut contributors = Vec::new();
        for value in reading.values("originatedBy") {
            let info = self.actor_info(value);
            let Some((info, text)) = info.and_then(|info| Some((info, info.contributor()?))) else {
                self.lose_value(&reading.site, "originatedBy", value);
                continue;
            };
            self.actor(value, true);
            contributors.push(text);
            if info.kind != Some(ActorKind::Person) {
                self.lose_value(&reading.site, "originatedBy", value);
            }
            if let Some(actor) = self
                .context
                .node(value)
                .filter(|_| info.is_contributor_misread())
                && let Some(name) = actor.first("name")
            {
                self.lose_value(&Site::of(actor), "name", name);
            }
        }
        sorted(contributors)
    }

    pub fn file(&mut self, node: &'g Node, id: &str, around: Around<'g>) -> File {
        let mut r = self.read_node(node);
        let mut file = File {
            id: id.to_owned(),
            name: self
                .text_if(&mut r, "name", |name| !name.is_empty())
                .unwrap_or_default(),
            types: self.file_types(&mut r),
            checksums: self.checksums(&mut r, Owner::File, id),
            copyright_text: self.text(&mut r, "software_copyrightText"),
            comment: self.text(&mut r, "comment"),
            attribution_texts: self.texts(&mut r, "software_attributionText"),
            contributors: self.contributors(&mut r),
            annotations: around.annotations,
            ..File::default()
        };
        let kinds = r.values("software_fileKind");
        self.wanted(&r.site, "software_fileKind", kinds, |kind| {
            member_or_value("software_FileKindType", kind) == "file"
        });
        self.creation_of_document(&mut r);
        self.finish(&r, "software_File");
        file.license_concluded = self.one_license(around.licensed.concluded);
        file.license_info_in_files = self.all_licenses(around.licensed.declared);
        file
    }

    /// The numbers of a range. A value that gives no range is a loss.
    fn range(
        &mut self,
        site: &Site,
        property: &str,
        value: &'g Term,
    ) -> Option<(&'g str, &'g str)> {
        let child = self.child(site, property, "PositiveIntegerRange", value)?;
        self.range_ends(child);
        let ends = range(&self.context.nodes, value);
        if ends.is_none() {
            self.lose_value(site, property, value);
        }
        ends
    }

    pub fn snippet(&mut self, node: &'g Node, id: &str, around: Around<'g>) -> Snippet {
        let file = node
            .first("software_snippetFromFile")
            .and_then(|file| self.context.ids.get(file));
        let mut r = self.read_node(node);
        self.only(&mut r, "software_snippetFromFile");
        let mut ranges = Vec::new();
        for property in RANGES {
            for value in r.values(property) {
                let Some((start, end)) = self.range(&r.site, property, value) else {
                    continue;
                };
                let pointer = |number: &str| {
                    let number = Natural::from_text(number);
                    let (offset, line_number) = if property == RANGES[0] {
                        (number, None)
                    } else {
                        (None, number)
                    };
                    Pointer {
                        reference: file.cloned(),
                        offset,
                        line_number,
                    }
                };
                ranges.push(Range {
                    start: pointer(start),
                    end: pointer(end),
                });
            }
        }
        let mut snippet = Snippet {
            id: id.to_owned(),
            from_file: file.cloned().unwrap_or_default(),
            ranges,
            name: self.text(&mut r, "name"),
            copyright_text: self.text(&mut r, "software_copyrightText"),
            comment: self.text(&mut r, "comment"),
            attribution_texts: self.texts(&mut r, "software_attributionText"),
            annotations: around.annotations,
            ..Snippet::default()
        };
        self.creation_of_document(&mut r);
        self.finish(&r, "software_Snippet");
        snippet.license_concluded = self.one_license(around.licensed.concluded);
        snippet.license_info_in_snippets = self.all_licenses(around.licensed.declared);
        snippet
    }

    /// A snippet without the file or a range that SPDX 2.3 requires is one loss.
    pub fn unwritten_snippet(&mut self, node: &'g Node) {
        self.visit_with_parts(node);
        for property in RANGES {
            for value in node.values(property) {
                if range(&self.context.nodes, value).is_none() {
                    self.range(&Site::of(node), property, value);
                }
            }
        }
        let file = node
            .first("software_snippetFromFile")
            .and_then(|file| self.context.written.get(file));
        if file != Some(&Written::File) {
            self.lose_node(&node.subject, "no software_snippetFromFile");
        }
        if !has_range(&self.context.nodes, node) {
            self.lose_node(&node.subject, "no software_byteRange");
        }
    }
}

fn known_ref(is_target: impl Fn(&ReferenceTarget) -> bool) -> Option<(&'static str, &'static str)> {
    let (kind, category, _) = mapping::EXTERNAL_REFERENCES
        .iter()
        .find(|(_, _, target)| is_target(target))?;
    Some((category, kind))
}
