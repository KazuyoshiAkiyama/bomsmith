use std::collections::{BTreeSet, HashSet};

use sha2::{Digest, Sha256};

use super::TypeWithoutPurpose;
use super::read::{NESTED_COMPONENTS, Placed, Plan, Relationship, WithObject, custom_license_id};
use crate::cdx_to_spdx3::input::{bom_link, is_uuid_urn, items, percent_encode};
use crate::cdx_to_spdx3::licenses::is_one_id;
use crate::cdx_to_spdx3::relationships::{states_relationship, vex_status};
use crate::cdx_to_spdx3::{
    CONTAINED_BY, KEPT_TYPE, SUPPLIER_TEXT, SYFT_CPE, cpe_type, is_media_type, is_security_txt,
    is_written_email, purl_uses_group,
};
use crate::mapping::{is_blank, type_and_comment_in};
use crate::spdx2_to_spdx3::identifiers::Actor;
use crate::spdx3_to_spdx2::context::{SharedExpression, read_license};
use crate::spdx3_to_spdx2::nodes::{Node, key, sorted};
use bomsmith_fmt_cdx::tables::{self, VexStatus};
use bomsmith_fmt_cdx::{Component, Document, Metadata, Vulnerability};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{Json, Number, Object};
use bomsmith_model::record::Value;
use bomsmith_model::vocabulary::{iri, member};

/// SPDX 3 does not hold the order of these, and their names depend on their places.
const KEYS_WITH_ELEMENTS: [&str; 4] = ["component", "components", "services", "vulnerabilities"];
/// Black Duck reads its own identifiers from properties with these names.
const BLACK_DUCK_IDS: [&str; 3] = [
    "BlackDuck-Component",
    "BlackDuck-ComponentVersion",
    "BlackDuck-ComponentOrigin",
];
const METADATA: &str = "metadata.";
const DEPENDENCY: &str = "dependency.";
const COMPLETENESS: [(&str, &str); 3] = [
    ("complete", "complete"),
    ("incomplete", "incomplete"),
    ("noAssertion", "unknown"),
];

fn object(fields: impl IntoIterator<Item = (&'static str, Option<Json>)>) -> Json {
    Json::Object(fields_of(fields))
}

fn fields_of(fields: impl IntoIterator<Item = (&'static str, Option<Json>)>) -> Object {
    let fields = fields.into_iter();
    fields
        .filter_map(|(key, value)| Some((key.to_owned(), value?)))
        .collect()
}

fn some_text(text: &str) -> Option<Json> {
    Some(text.into())
}

fn list(items: impl IntoIterator<Item = Json>) -> Option<Json> {
    let items: Vec<Json> = items.into_iter().collect();
    (!items.is_empty()).then_some(Json::Array(items))
}

fn texts(texts: &[String]) -> Json {
    Json::Array(texts.iter().map(|text| text.as_str().into()).collect())
}

fn with_kept<'a, R: Value>(
    mut fields: Object,
    required: &[&str],
    kept: impl Iterator<Item = (&'a str, &'a Json)>,
) -> Object {
    let mut kept = kept.peekable();
    if kept.peek().is_none() {
        return fields;
    }
    let reads = |fields: &Object| R::from_json(&Json::Object(fields.clone())).is_ok();
    let with_elements = KEYS_WITH_ELEMENTS.map(|key| (key, fields.contains_key(key)));
    let mut unreadable: BTreeSet<String> = BTreeSet::new();
    if !reads(&fields) {
        unreadable.extend(fields.keys().cloned());
    }
    for (key, value) in kept {
        if with_elements.contains(&(key, true)) {
            continue;
        }
        let is_empty_list = value.as_array().is_some_and(<[Json]>::is_empty);
        if is_empty_list && fields.contains_key(key) {
            continue;
        }
        let change = |fields: &mut Object| match value {
            Json::Null => drop(fields.remove(key)),
            value => drop(fields.insert(key.to_owned(), value.clone())),
        };
        let keys = required.iter().copied();
        let keys = keys.chain(unreadable.iter().map(String::as_str));
        let mut checked: Object = keys
            .filter_map(|key| fields.get_key_value(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        change(&mut checked);
        let is_change_read = reads(&checked);
        if is_change_read || is_empty_list {
            change(&mut fields);
            if is_change_read {
                unreadable.clear();
            } else {
                unreadable.insert(key.to_owned());
            }
        }
    }
    fields
}

pub(super) struct Agent<'g> {
    pub name: Option<String>,
    pub email: Option<&'g str>,
}

impl Agent<'_> {
    fn name_as_json(&self) -> Option<Json> {
        self.name.as_deref().and_then(some_text)
    }
}

fn contact(agent: &Agent) -> Json {
    object([
        ("name", agent.name_as_json()),
        ("email", agent.email.map(Json::from)),
    ])
}

fn organization(agent: &Agent) -> Json {
    object([("name", agent.name_as_json())])
}

/// SPDX 2.3 clause 6.8 writes a tool as `name-version`.
fn tool(agent: &Agent) -> Json {
    let whole = agent.name.as_deref().unwrap_or_default();
    let parts = whole.rsplit_once('-').filter(|(name, version)| {
        let version = version.strip_prefix('v').unwrap_or(version);
        !name.is_empty() && version.starts_with(|c: char| c.is_ascii_digit())
    });
    let (name, version) = match parts {
        Some((name, version)) => (name, Some(version)),
        None => (whole, None),
    };
    object([
        ("type", some_text("application")),
        ("name", some_text(name)),
        ("version", version.map(Json::from)),
    ])
}

fn hash(hash: &Node) -> Option<Json> {
    let algorithm = only_member(hash, "algorithm", "HashAlgorithm")?;
    let name = tables::name_of(tables::HASHES, &&*algorithm)?;
    Some(object([
        ("alg", some_text(name)),
        ("content", some_text(hash.text("hashValue")?)),
    ]))
}

fn only_member(node: &Node, property: &str, enumeration: &str) -> Option<String> {
    match node.only(property)? {
        Term::Iri(iri) => member(enumeration, iri).map(str::to_owned),
        _ => None,
    }
}

fn escape_url(url: &str) -> String {
    let escaped = url.chars().map(|c| {
        if c <= ' ' || c == '\u{7f}' {
            percent_encode(c.encode_utf8(&mut [0; 4]))
        } else {
            c.to_string()
        }
    });
    escaped.collect()
}

fn reference_type(kind: Option<&str>, url: &str) -> &'static str {
    let kind = kind.filter(|kind| *kind != "other");
    let kind = kind.filter(|kind| *kind != "securityPolicy" || is_security_txt(url));
    kind.and_then(|kind| tables::name_of(tables::REFERENCES, &kind))
        .unwrap_or("other")
}

#[derive(PartialEq)]
struct Reference<'g> {
    kind: &'static str,
    url: &'g str,
    comment: Option<&'g str>,
}

impl<'g> Reference<'g> {
    fn new(kind: &'static str, url: &'g str, comment: Option<&'g str>) -> Reference<'g> {
        let plain = Reference { kind, url, comment };
        let Some(comment) = comment.filter(|_| kind == "other") else {
            return plain;
        };
        let (first, rest) = match comment.split_once(' ') {
            Some((first, rest)) => (first, Some(rest)),
            None => (comment, None),
        };
        let kept = first
            .strip_prefix(KEPT_TYPE)
            .and_then(|name| tables::REFERENCES.iter().find(|(key, _)| *key == name));
        kept.map_or(plain, |(kind, _)| Reference {
            kind,
            url,
            comment: rest,
        })
    }

    fn to_json(&self) -> Json {
        object([
            ("url", Some(Json::Text(escape_url(self.url)))),
            ("type", some_text(self.kind)),
            ("comment", self.comment.map(Json::from)),
        ])
    }
}

fn property(name: &str, value: Option<&str>) -> Json {
    object([("name", some_text(name)), ("value", value.map(Json::from))])
}

pub(super) struct WrittenLicense<'g> {
    pub expression: SharedExpression,
    custom: Option<&'g Node>,
}

impl WrittenLicense<'_> {
    fn is_list_entry(&self) -> bool {
        let id = &self.expression;
        self.custom.is_some()
            || (is_one_id(id) && !id.contains('+') && !id.starts_with("LicenseRef-"))
    }

    fn to_json(&self, acknowledgement: Option<&str>) -> Json {
        let acknowledgement = ("acknowledgement", acknowledgement.map(Json::from));
        if let Some(custom) = self.custom {
            let content = custom
                .text("simplelicensing_licenseText")
                .filter(|text| !text.is_empty());
            let content = content.map(|content| object([("content", some_text(content))]));
            let name = custom.text("name").unwrap_or(&self.expression);
            let license = object([
                ("name", some_text(name)),
                ("text", content),
                acknowledgement,
            ]);
            object([("license", Some(license))])
        } else if self.is_list_entry() {
            let license = object([("id", some_text(&self.expression)), acknowledgement]);
            object([("license", Some(license))])
        } else {
            object([("expression", some_text(&self.expression)), acknowledgement])
        }
    }
}

struct Dependencies<'g> {
    from: &'g Term,
    bom_ref: String,
    depends_on: Vec<String>,
    completeness: Option<&'static str>,
}

#[derive(Default)]
struct Statement<'g> {
    status: Option<VexStatus>,
    justification: Option<&'static str>,
    detail: Option<&'g str>,
}

impl<'g> Statement<'g> {
    fn new(r: &Relationship<'g>) -> Option<Statement<'g>> {
        let status = VexStatus::ALL
            .into_iter()
            .find(|status| r.node.is_a(&[status.class()]))?;
        let justification = only_member(
            r.node,
            "security_justificationType",
            "security_VexJustificationType",
        );
        let justification = justification
            .filter(|_| status == VexStatus::NotAffected)
            .and_then(|kind| tables::name_of(tables::JUSTIFICATIONS, &Some(&*kind)));
        let details = [
            "security_impactStatement",
            "security_actionStatement",
            "security_statusNotes",
        ];
        Some(Statement {
            status: Some(status),
            justification,
            detail: details
                .into_iter()
                .find_map(|property| r.node.text(property)),
        })
    }

    fn key(&self) -> String {
        let class = self.status.map(|status| iri(status.class()));
        let has_detail = if self.detail.is_some() { "1" } else { "0" };
        [
            class.as_deref().unwrap_or_default(),
            self.justification.unwrap_or_default(),
            has_detail,
            self.detail.unwrap_or_default(),
        ]
        .join("\0")
    }

    fn analysis(&self) -> Option<Json> {
        self.status.map(|status| {
            object([
                ("state", some_text(status.general_state())),
                ("justification", self.justification.map(Json::from)),
                ("detail", self.detail.map(Json::from)),
            ])
        })
    }
}

type Statements<'g> = Vec<(Statement<'g>, Vec<String>)>;

fn affects(refs: &[String]) -> Option<Json> {
    list(
        refs.iter()
            .map(|bom_ref| object([("ref", some_text(bom_ref))])),
    )
}

fn hashed_uuid(text: &str) -> String {
    let hash: String = Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let (a, b, c, d, e) = (
        &hash[..8],
        &hash[8..12],
        &hash[13..16],
        &hash[17..20],
        &hash[20..32],
    );
    format!("urn:uuid:{a}-{b}-8{c}-8{d}-{e}")
}

impl<'g> Plan<'g> {
    pub(crate) fn agent(&self, node: &'g Node) -> Option<Agent<'g>> {
        let name = node.text("name");
        let mut identifiers = self.source.nodes_at(node, "externalIdentifier");
        let email = identifiers.find_map(|identifier| {
            let kind = only_member(
                identifier,
                "externalIdentifierType",
                "ExternalIdentifierType",
            );
            identifier
                .text("identifier")
                .filter(|_| kind.as_deref() == Some("email"))
        });
        let (name, email) = match (name, email) {
            (Some(name), Some(email)) if !is_written_email(email) => {
                (Some(format!("{name} ({email})")), None)
            }
            (name, email) => (
                name.map(str::to_owned),
                email.filter(|email| is_written_email(email)),
            ),
        };
        let written = self.source.entries(node).iter().find_map(|(entry, text)| {
            let text = text.as_ref().filter(|_| entry == SUPPLIER_TEXT)?;
            let actor = Actor::from_contributor(text);
            let is_of_agent =
                name.as_deref() == Some(&*actor.name) && email == actor.email.as_deref();
            is_of_agent.then(|| text.clone())
        });
        let name = written.or(name);
        (name.is_some() || email.is_some()).then_some(Agent { name, email })
    }

    fn agents(&self, node: &'g Node, property: &str, class: &str) -> Vec<Agent<'g>> {
        let agents = self.source.nodes_at(node, property);
        agents
            .filter(|agent| agent.is_a(&[class]))
            .filter_map(|agent| self.agent(agent))
            .filter(|agent| class == "Person" || agent.name.is_some())
            .collect()
    }

    fn name_of_agent(&self, node: &'g Node, property: &str) -> Option<Json> {
        self.agents(node, property, "Agent").first()?.name_as_json()
    }

    fn organization(&self, node: &'g Node, property: &str) -> Option<Json> {
        self.agents(node, property, "Organization")
            .first()
            .map(organization)
    }

    fn persons(&self, node: &'g Node, property: &str) -> Option<Json> {
        list(self.agents(node, property, "Person").iter().map(contact))
    }

    fn external_references(&self, node: &'g Node) -> Option<Json> {
        let references = self.source.nodes_at(node, "externalRef");
        let listed: Vec<Reference> = references
            .flat_map(|reference| {
                let kind = only_member(reference, "externalRefType", "ExternalRefType");
                let comment = reference.text("comment");
                let of_url =
                    move |url| Reference::new(reference_type(kind.as_deref(), url), url, comment);
                reference.texts("locator").into_iter().map(of_url)
            })
            .collect();
        let of_property = [
            ("website", "software_homePage"),
            ("distribution", "software_downloadLocation"),
        ]
        .into_iter()
        .filter_map(|(kind, property)| {
            let url = node.text(property)?;
            let same = listed
                .iter()
                .find(|listed| listed.kind == kind && listed.url == url);
            let comment = same.and_then(|same| same.comment);
            Some(Reference { kind, url, comment })
        });
        let first: Vec<Reference> = of_property.collect();
        let rest = listed.iter().filter(|listed| !first.contains(listed));
        list(first.iter().chain(rest).map(Reference::to_json))
    }

    fn own_properties(&self, node: &'g Node) -> Vec<(&str, Option<&str>)> {
        let entries = self.source.entries(node).iter();
        let entries = entries.map(|(name, value)| (name.as_str(), value.as_deref()));
        entries
            .filter(|(name, _)| !name.starts_with("bomsmith:"))
            .collect()
    }

    /// The first CPE decides which vulnerabilities a scanner finds, so these keep the order of the input.
    fn cpes_in_input_order(&self, node: &'g Node) -> Vec<&'g str> {
        let properties = self.source.graph.nodes.get(&node.subject);
        let identifiers = properties
            .and_then(|properties| properties.get(&iri("externalIdentifier")))
            .map(|objects| objects.in_insertion_order());
        let identifiers = identifiers.into_iter().flatten();
        let cpe = |identifier: &Term| {
            let identifier = *self.source.node_of.get(identifier)?;
            let kind = only_member(
                identifier,
                "externalIdentifierType",
                "ExternalIdentifierType",
            );
            let text = identifier.text("identifier")?;
            (cpe_type(text)? == kind?).then_some(text)
        };
        identifiers.filter_map(cpe).collect()
    }

    fn black_duck_ids(&self, node: &'g Node) -> Vec<(&'g str, Option<&'g str>)> {
        let references = self.source.nodes_at(node, "externalRef");
        references
            .flat_map(|reference| {
                let kind = only_member(reference, "externalRefType", "ExternalRefType");
                let (name, _) = type_and_comment_in(reference.text("comment"));
                let is_id = kind.as_deref() == Some("other") && BLACK_DUCK_IDS.contains(&name);
                let ids = is_id.then(|| reference.texts("locator"));
                let ids = ids.into_iter().flatten();
                ids.map(move |id| (name, Some(id)))
            })
            .collect()
    }

    fn content_identifiers(&self, node: &'g Node, kind: &str) -> Option<Json> {
        let identifiers = self.source.nodes_at(node, "software_contentIdentifier");
        list(identifiers.filter_map(|identifier| {
            let of_node = only_member(
                identifier,
                "software_contentIdentifierType",
                "software_ContentIdentifierType",
            );
            let value = identifier.text("software_contentIdentifierValue")?;
            (of_node.as_deref() == Some(kind)).then(|| value.into())
        }))
    }

    pub(crate) fn license_of(&self, license: &Term) -> Option<WrittenLicense<'g>> {
        let of_custom = |custom| WrittenLicense {
            expression: SharedExpression::new(&custom_license_id(custom)),
            custom: Some(custom),
        };
        let is_custom = |node: &&Node| node.is_a(&["expandedlicensing_CustomLicense"]);
        let node = *self.source.node_of.get(license)?;
        if is_custom(&node) {
            return Some(of_custom(node));
        }
        let license = read_license(
            &self.source.node_of,
            &self.license_ids,
            &mut self.known_licenses.borrow_mut(),
            license,
        )?;
        let expression = license.expression;
        if ["NOASSERTION", "NONE"].contains(&&*expression) {
            return None;
        }
        let mut entries = self.source.nodes_at(node, "simplelicensing_customIdToUri");
        let custom = entries
            .find(|entry| entry.text("key") == Some(&expression))
            .and_then(|entry| {
                self.source
                    .node_of
                    .get(&Term::Iri(entry.text("value")?.into()))
            })
            .copied()
            .filter(is_custom);
        Some(custom.map_or(
            WrittenLicense {
                expression,
                custom: None,
            },
            of_custom,
        ))
    }

    fn licenses(&self, node: &Node) -> Option<Json> {
        let of_kind = |(kind, acknowledgement)| {
            let relationships = self.relationships_from(&node.subject, kind);
            let licenses = relationships.into_iter().flat_map(|r| r.to);
            licenses.filter_map(move |license| Some((self.license_of(license)?, acknowledgement)))
        };
        let kinds = [
            ("hasDeclaredLicense", "declared"),
            ("hasConcludedLicense", "concluded"),
        ];
        let mut licenses: Vec<_> = kinds.into_iter().flat_map(of_kind).collect();
        if self.spec_version == "1.6"
            && let Some((first, _)) = licenses.first()
        {
            if first.is_list_entry() {
                licenses.retain(|(license, _)| license.is_list_entry());
            } else {
                licenses.truncate(1);
            }
        }
        let mut seen = HashSet::new();
        let licenses = licenses
            .iter()
            .map(|(license, by)| license.to_json(Some(by)));
        list(licenses.filter(|license| seen.insert(license.to_string())))
    }

    fn name_without_group<'a>(&self, node: &'a Node, name: &'a str) -> &'a str {
        let kept = |name| self.source.kept_value(node, name).and_then(Json::as_text);
        let purl = kept("purl").or_else(|| node.text("software_packageUrl"));
        let group = kept("group").filter(|group| !group.is_empty());
        let group = group.filter(|_| purl.is_some_and(purl_uses_group));
        let rest = group.and_then(|group| name.strip_prefix(group)?.strip_prefix('/'));
        rest.unwrap_or(name)
    }

    fn component(&self, placed: &Placed<'g>, depth: usize) -> Json {
        let node = placed.node;
        let children = self
            .children
            .get(&node.subject)
            .filter(|_| depth < NESTED_COMPONENTS);
        let children = children.into_iter().flatten();
        let children = children.map(|child| self.component(&self.placed[*child], depth + 1));

        let mut properties = self.own_properties(node);
        let cpes = self.cpes_in_input_order(node);
        let mut unmarked = cpes
            .into_iter()
            .filter(|cpe| !properties.contains(&(SYFT_CPE, Some(cpe))));
        let cpe = unmarked.next();
        let more: Vec<&str> = unmarked
            .filter(|cpe| cpe_type(cpe) == Some("cpe23"))
            .collect();
        properties.extend(more.into_iter().map(|cpe| (SYFT_CPE, Some(cpe))));
        for id in self.black_duck_ids(node) {
            if !properties.contains(&id) {
                properties.push(id);
            }
        }
        let root = self
            .root
            .filter(|_| self.placed_in_root.contains(&node.subject));
        let root = root.and_then(|root| self.ref_to(&self.placed[root].node.subject));
        properties.extend(root.iter().map(|root| (CONTAINED_BY, Some(root.as_str()))));

        let media_type = node
            .text("contentType")
            .filter(|_| node.is_a(&["software_File"]));
        let media_type = media_type
            .and_then(|text| text.split(';').next())
            .map(|text| text.trim_matches([' ', '\t', '\r', '\n']));
        let iri = key(&node.subject);
        let name = node
            .text("name")
            .map_or(&*iri, |name| self.name_without_group(node, name));
        let text = |property| node.text(property).map(Json::from);
        let hashes = self.source.nodes_at(node, "verifiedUsing").filter_map(hash);
        let fields = fields_of([
            ("type", some_text(self.component_type(node))),
            ("bom-ref", placed.bom_ref.as_deref().map(Json::from)),
            ("name", some_text(name)),
            (
                "mime-type",
                media_type
                    .filter(|text| is_media_type(text))
                    .map(Json::from),
            ),
            ("supplier", self.organization(node, "suppliedBy")),
            ("manufacturer", self.organization(node, "originatedBy")),
            ("authors", self.persons(node, "originatedBy")),
            ("author", self.name_of_agent(node, "originatedBy")),
            ("publisher", self.name_of_agent(node, "suppliedBy")),
            ("version", text("software_packageVersion")),
            ("description", text("description")),
            ("hashes", list(hashes)),
            ("licenses", self.licenses(node)),
            ("copyright", text("software_copyrightText")),
            ("cpe", cpe.map(Json::from)),
            ("purl", text("software_packageUrl")),
            ("omniborId", self.content_identifiers(node, "gitoid")),
            ("swhid", self.content_identifiers(node, "swhid")),
            ("externalReferences", self.external_references(node)),
            ("components", list(children)),
            (
                "properties",
                list(
                    properties
                        .iter()
                        .map(|(name, value)| property(name, *value)),
                ),
            ),
        ]);
        let kept = self.source.kept(node).iter();
        let kept = kept.filter(|(name, _)| !name.starts_with(DEPENDENCY));
        let states_copyright = node.text("software_copyrightText") != Some("NOASSERTION");
        let kept = kept.filter(|(name, value)| {
            !(states_copyright && name == "copyright" && value.as_text().is_some_and(is_blank))
        });
        let kept = kept.map(|(name, value)| (name.as_str(), value));
        Json::Object(with_kept::<Component>(fields, &["type", "name"], kept))
    }

    fn component_type(&self, node: &Node) -> &'static str {
        if node.is_a(&["software_File"]) {
            return "file";
        }
        let purpose = only_member(node, "software_primaryPurpose", "software_SoftwarePurpose");
        let mut types = tables::COMPONENT_TYPES.iter();
        let of_purpose = types.find(|(name, of_type)| {
            *name != "cryptographic-asset" && of_type.is_some() && *of_type == purpose.as_deref()
        });
        let is_root = self
            .root
            .is_some_and(|root| self.placed[root].node.subject == node.subject);
        let is_library = self.without_purpose == TypeWithoutPurpose::Library
            && !is_root
            && node.is_a(&["software_Package"])
            && node.first("software_primaryPurpose").is_none()
            && node.first("software_additionalPurpose").is_none()
            && node
                .text("software_packageUrl")
                .is_some_and(|url| !is_blank(url));
        let other = if is_library { "library" } else { "application" };
        of_purpose.map_or(other, |(name, _)| name)
    }

    fn dependencies_of(&self, from: &'g Term) -> Option<Dependencies<'g>> {
        let relationships = self.relationships_from(from, "dependsOn");
        if relationships.is_empty() {
            return None;
        }
        let bom_ref = self.ref_to(from)?;
        let none = Term::Iri(iri("NoneElement"));
        let targets = relationships
            .iter()
            .flat_map(|r| r.to)
            .filter(|to| **to != none);
        let targets: Vec<&Term> = targets.collect();
        let written: Vec<String> = targets.iter().filter_map(|to| self.ref_to(to)).collect();
        let is_unconditional = relationships.iter().all(|r| {
            r.node.is_a(&["Relationship"])
                && r.node.first("startTime").is_none()
                && r.node.first("endTime").is_none()
        });
        if written.is_empty() && !(targets.is_empty() && is_unconditional) {
            return None;
        }
        let stated = relationships[0].node.values("completeness");
        let is_shared = is_unconditional
            && !targets.is_empty()
            && written.len() == targets.len()
            && relationships
                .iter()
                .all(|r| r.node.values("completeness") == stated);
        let stated = only_member(
            relationships[0].node,
            "completeness",
            "RelationshipCompleteness",
        );
        let completeness = stated.filter(|_| is_shared).and_then(|stated| {
            COMPLETENESS
                .iter()
                .find(|(name, _)| *name == stated)
                .map(|(name, _)| *name)
        });
        Some(Dependencies {
            from,
            bom_ref,
            depends_on: sorted(written),
            completeness,
        })
    }

    fn dependency(&self, dependencies: &Dependencies<'g>) -> Json {
        let node = self.source.node_of.get(dependencies.from);
        let kept = |name| node.and_then(|node| self.source.kept_value(node, name));
        let depends_on = &dependencies.depends_on;
        let is_absent = depends_on.is_empty() && kept("dependency.dependsOn").is_some();
        object([
            ("ref", some_text(&dependencies.bom_ref)),
            ("dependsOn", (!is_absent).then(|| texts(depends_on))),
            ("provides", kept("dependency.provides").cloned()),
        ])
    }

    fn statements_about(&self, vulnerability: &Node) -> Statements<'g> {
        let subject = &vulnerability.subject;
        let associated = self.to.get(subject).into_iter().flatten();
        let associated = associated
            .filter(|r| r.is("hasAssociatedVulnerability"))
            .filter_map(|r| Some((Statement::default(), vec![self.ref_to(r.from)?])));
        let vex = self
            .from
            .get(subject)
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let targets = r.to.iter().filter_map(|to| self.ref_to(to)).collect();
                Some((Statement::new(r)?, targets))
            });
        let mut all: Vec<(String, _)> = associated
            .chain(vex)
            .map(|statement| (statement.0.key(), statement))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let mut statements: Statements = Vec::new();
        let mut last = None;
        for (key, (statement, targets)) in all {
            match statements
                .last_mut()
                .filter(|_| last.as_ref() == Some(&key))
            {
                Some((_, of_statement)) => of_statement.extend(targets),
                None => statements.push((statement, targets)),
            }
            last = Some(key);
        }
        let in_order = statements
            .into_iter()
            .map(|(statement, refs)| (statement, sorted(refs)));
        in_order.filter(|(_, refs)| !refs.is_empty()).collect()
    }

    fn vulnerability_without_object(&self, node: &'g Node) -> Vec<Object> {
        let identifiers = self.source.nodes_at(node, "externalIdentifier");
        let listed: Vec<(bool, &str, Option<&str>)> = identifiers
            .filter_map(|identifier| {
                let kind = only_member(
                    identifier,
                    "externalIdentifierType",
                    "ExternalIdentifierType",
                );
                let id = identifier.text("identifier")?;
                Some((
                    kind.as_deref() == Some("cve"),
                    id,
                    identifier.text("identifierLocator"),
                ))
            })
            .collect();
        let (id, url) = match node.text("name") {
            Some(name) => {
                let same = listed.iter().find(|(_, id, _)| *id == name);
                (Some(name), same.and_then(|(_, _, url)| *url))
            }
            None => {
                let first = listed
                    .iter()
                    .find(|(is_cve, _, _)| *is_cve)
                    .or(listed.first());
                (
                    first.map(|(_, id, _)| *id),
                    first.and_then(|(_, _, url)| *url),
                )
            }
        };
        let source = url.map(|url| object([("url", some_text(url))]));
        let identified = fields_of([("id", id.map(Json::from)), ("source", source)]);
        let mut about = fields_of([
            ("bom-ref", self.ref_to(&node.subject).map(Json::Text)),
            ("description", node.text("description").map(Json::from)),
            (
                "published",
                node.text("security_publishedTime").map(Json::from),
            ),
            (
                "updated",
                node.text("security_modifiedTime").map(Json::from),
            ),
        ]);
        about.extend(identified.clone());
        let statements = self.statements_about(node);
        if statements.is_empty() {
            return vec![about];
        }
        let with_statement = |(place, (statement, refs)): (usize, &(Statement, Vec<String>))| {
            let mut fields = if place == 0 {
                about.clone()
            } else {
                identified.clone()
            };
            fields.extend(fields_of([
                ("analysis", statement.analysis()),
                ("affects", affects(refs)),
            ]));
            fields
        };
        statements.iter().enumerate().map(with_statement).collect()
    }

    fn with_stated_targets(&self, node: &'g Node, fields: &Object) -> Object {
        let Ok(vulnerability) = Vulnerability::from_json(&Json::Object(fields.clone())) else {
            return fields.clone();
        };
        let names = |bom_ref: &String| {
            std::iter::once(bom_ref.clone())
                .chain(bom_link(bom_ref))
                .collect::<Vec<_>>()
        };
        let statements = self.statements_about(node);
        let stated: HashSet<&String> = statements.iter().flat_map(|(_, refs)| refs).collect();
        let affected = vulnerability.affects.as_deref().unwrap_or_default();
        let is_removed = |affected: &bomsmith_fmt_cdx::Affected| {
            states_relationship(&vulnerability, affected)
                && self.element_refs.contains(&affected.reference)
                && !names(&affected.reference)
                    .iter()
                    .any(|name| stated.contains(name))
        };
        let of_input = affected.iter().zip(items(fields, "affects"));
        let mut kept: Vec<Json> = of_input
            .filter(|(affected, _)| !is_removed(affected))
            .map(|(_, json)| json.clone())
            .collect();
        let known: HashSet<String> = affected
            .iter()
            .flat_map(|affected| names(&affected.reference))
            .collect();
        let status = vex_status(&vulnerability);
        let of_status = statements
            .iter()
            .filter(|(statement, _)| statement.status == status);
        let new = of_status
            .flat_map(|(_, refs)| refs)
            .filter(|name| !known.contains(*name));
        let count = kept.len();
        kept.extend(new.map(|name| object([("ref", some_text(name))])));
        let mut fields = fields.clone();
        if count != affected.len() || kept.len() != count {
            fields.insert("affects".to_owned(), Json::Array(kept));
        }
        fields
    }

    pub(crate) fn vulnerability_entries(&self) -> Vec<(&'g Term, Object)> {
        let entries = self
            .vulnerabilities
            .iter()
            .flat_map(|WithObject { node, object }| {
                let entries = match object {
                    Some(object) => vec![self.with_stated_targets(node, object)],
                    None => self.vulnerability_without_object(node),
                };
                entries.into_iter().map(|fields| (&node.subject, fields))
            });
        entries.collect()
    }

    fn annotator(&self, annotation: &'g Node) -> Option<Json> {
        if let Some(kept) = self.source.kept_value(annotation, "annotator") {
            return Some(kept.clone());
        }
        let info = self.source.nodes_at(annotation, "creationInfo").next()?;
        let of_class = |class, key, write: fn(&Agent) -> Json| {
            let agents = self.agents(info, "createdBy", class);
            let agent = agents.iter().find(|agent| agent.name.is_some())?;
            Some(object([(key, Some(write(agent)))]))
        };
        of_class("Organization", "organization", organization)
            .or_else(|| of_class("Person", "individual", contact))
            .or_else(|| of_class("SoftwareAgent", "component", tool))
    }

    fn annotations(&self) -> Option<Json> {
        let nodes = self
            .source
            .nodes
            .iter()
            .filter(|node| node.is_a(&["Annotation"]));
        let parts = nodes.filter_map(|node| {
            let bom_ref = self.ref_to(node.first("subject")?)?;
            let info = self.source.nodes_at(node, "creationInfo").next()?;
            let annotation = object([
                ("annotator", Some(self.annotator(node)?)),
                ("timestamp", some_text(info.text("created")?)),
                ("text", some_text(node.text("statement")?)),
            ]);
            Some((annotation.to_string(), bom_ref, annotation))
        });
        let mut parts: Vec<(String, String, Json)> = parts.collect();
        parts.sort_by_cached_key(|(annotation, bom_ref, _)| format!("{annotation}\0{bom_ref}"));
        let same = parts.chunk_by(|a, b| a.0 == b.0);
        list(same.map(|same| {
            let subjects: BTreeSet<&str> = same.iter().map(|(_, bom_ref, _)| &**bom_ref).collect();
            let subjects = Json::Array(subjects.into_iter().map(Json::from).collect());
            let mut annotation = same[0].2.as_object().cloned().unwrap_or_default();
            annotation.insert("subjects".to_owned(), subjects);
            Json::Object(annotation)
        }))
    }

    fn metadata(&self) -> Object {
        let creation = self.creation();
        let types = [
            "analyzed", "build", "deployed", "design", "runtime", "source",
        ];
        let sbom = self.source.sbom;
        let has_type = |kind: &&str| {
            let value = format!("software_SbomType/{kind}");
            sbom.is_some_and(|sbom| sbom.has("software_sbomType", &value))
        };
        let lifecycle = |kind| match tables::name_of(tables::PHASES, &Some(kind)) {
            Some(phase) => object([("phase", some_text(phase))]),
            None => object([("name", some_text(kind))]),
        };
        let tools = creation.map(|creation| self.agents(creation, "createdUsing", "Tool"));
        let tools = list(tools.iter().flatten().map(tool));
        let root = self.root.map(|root| self.component(&self.placed[root], 0));
        let document = self.source.document;
        let mut licenses = document
            .into_iter()
            .flat_map(|document| document.values("dataLicense"));
        let license = licenses.find_map(|license| self.license_of(license));
        let fields = fields_of([
            (
                "timestamp",
                creation.and_then(|c| c.text("created")).map(Json::from),
            ),
            (
                "lifecycles",
                list(types.into_iter().filter(has_type).map(lifecycle)),
            ),
            (
                "tools",
                tools.map(|tools| object([("components", Some(tools))])),
            ),
            (
                "authors",
                creation.and_then(|creation| self.persons(creation, "createdBy")),
            ),
            ("component", root),
            (
                "manufacturer",
                creation.and_then(|c| self.organization(c, "createdBy")),
            ),
            (
                "licenses",
                list(license.map(|license| license.to_json(None))),
            ),
        ]);
        let kept = document.map_or(&[][..], |document| self.source.kept(document));
        let kept = kept
            .iter()
            .filter_map(|(name, value)| Some((name.strip_prefix(METADATA)?, value)));
        with_kept::<Metadata>(fields, &[], kept)
    }

    fn serial_number(&self) -> String {
        let namespace = &self.source.namespace;
        if let Some(uuid) = namespace.strip_suffix('#').filter(|uuid| is_uuid_urn(uuid)) {
            return uuid.to_owned();
        }
        let element = self.source.document.or(self.source.sbom);
        hashed_uuid(&element.map_or(namespace.into(), |element| key(&element.subject)))
    }

    pub(crate) fn document(&self, vulnerabilities: &[(&Term, Object)]) -> Object {
        let document = self.source.document;
        let metadata = self.metadata();
        let components = self
            .components
            .iter()
            .map(|component| self.component(&self.placed[*component], 0));
        let mut dependencies: Vec<Dependencies> = self
            .from
            .keys()
            .filter_map(|from| self.dependencies_of(from))
            .collect();
        dependencies.sort_by(|a, b| (&a.bom_ref, a.from).cmp(&(&b.bom_ref, b.from)));
        let compositions = COMPLETENESS.iter().filter_map(|(completeness, aggregate)| {
            let refs = dependencies
                .iter()
                .filter(|d| d.completeness == Some(*completeness));
            let refs = list(refs.map(|dependencies| dependencies.bom_ref.as_str().into()))?;
            Some(object([
                ("aggregate", some_text(aggregate)),
                ("dependencies", Some(refs)),
            ]))
        });
        let services = self
            .services
            .iter()
            .filter_map(|service| service.object.clone());
        let vulnerabilities = vulnerabilities.iter().map(|(_, fields)| fields.clone());
        let properties = document.map_or_else(Vec::new, |document| self.own_properties(document));
        let fields = fields_of([
            ("bomFormat", some_text("CycloneDX")),
            ("specVersion", some_text(self.spec_version)),
            ("serialNumber", Some(Json::Text(self.serial_number()))),
            ("version", Some(Json::Number(Number::from_count(1)))),
            (
                "metadata",
                (!metadata.is_empty()).then_some(Json::Object(metadata)),
            ),
            ("components", list(components)),
            (
                "dependencies",
                list(dependencies.iter().map(|d| self.dependency(d))),
            ),
            ("compositions", list(compositions)),
            ("services", list(services.map(Json::Object))),
            ("vulnerabilities", list(vulnerabilities.map(Json::Object))),
            ("annotations", self.annotations()),
            (
                "externalReferences",
                document.and_then(|d| self.external_references(d)),
            ),
            (
                "properties",
                list(
                    properties
                        .iter()
                        .map(|(name, value)| property(name, *value)),
                ),
            ),
        ]);
        let kept = document.map_or(&[][..], |document| self.source.kept(document));
        let is_of_document = |name: &str| {
            !name.starts_with(METADATA) && !["bomFormat", "specVersion"].contains(&name)
        };
        let kept = kept.iter().filter(|(name, _)| is_of_document(name));
        let kept = kept.map(|(name, value)| (name.as_str(), value));
        with_kept::<Document>(fields, &["bomFormat", "specVersion"], kept)
    }
}
