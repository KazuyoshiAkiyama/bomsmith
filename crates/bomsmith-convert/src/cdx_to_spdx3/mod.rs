//! Converts CycloneDX 1.6 to SPDX 3.0.1 by sections 1 to 4 of `docs/development/mapping/spdx3-cdx16.md`.
//!
//! A key of the document, of `metadata`, or of a component that the elements do not hold exactly stays as JSON in an extension.

pub(crate) mod input;
pub(crate) mod licenses;
pub(crate) mod relationships;
mod time;

use std::collections::HashSet;

use crate::mapping::is_blank;
use crate::spdx2_to_spdx3::identifiers::Actor;
use bomsmith_fmt_cdx::tables::{self, REFERENCES};
use bomsmith_fmt_cdx::{
    Contact, ExternalReference, Hash, Lifecycle, Organization, Property, Tools,
};
use bomsmith_model::graph::{Graph, Term, rdf_type, xsd};
use bomsmith_model::json::{Json, Object};
use bomsmith_model::record::Value;
use bomsmith_model::vocabulary::iri;
use input::{Component, Input, ROOT_COMPONENT, is_uuid_urn, text};

pub(crate) const KEPT: &str = "bomsmith:cdx:";
pub(crate) const KEPT_TYPE: &str = "cdx:";
pub(crate) const SYFT_CPE: &str = "syft:cpe23";
pub(crate) const CONTAINED_BY: &str = "bomsmith:cdx-contained-by";
pub(crate) const NESTED_IN_METADATA: &str = "bomsmith:cdx-nested-in-metadata";
pub(crate) const SUPPLIER_TEXT: &str = "bomsmith:cdx-supplier-text";
pub(crate) const ROOTS: &str = "bomsmith:cdx-roots";
pub use input::{digest, percent_encode};
pub use time::{of_unix_seconds, to_utc};
const BOMSMITH: &str = "bomsmith";

pub(crate) fn creation_info() -> Term {
    Term::Blank("creationinfo".into())
}

fn node(iri: &str) -> Term {
    Term::Iri(iri.into())
}

fn blank(kind: &str, parts: &[&str]) -> Term {
    Term::Blank(format!("{kind}-{}", digest(parts)).into())
}

fn full(short: &str) -> String {
    iri(short).to_string()
}

fn read_as<T: Value>(json: &Json) -> Option<T> {
    T::from_json(json).ok()
}

fn only_keys(json: &Json, keys: &[&str]) -> bool {
    let is_held = |object: &Object| object.keys().all(|key| keys.contains(&key.as_str()));
    match json {
        Json::Object(object) => is_held(object),
        Json::Array(items) => items.iter().filter_map(Json::as_object).all(is_held),
        _ => true,
    }
}

fn is_identified(contact: &Contact) -> bool {
    contact.name.is_some() || contact.email.as_deref().is_some_and(is_written_email)
}

pub(crate) fn is_written_email(text: &str) -> bool {
    let is_refused = |c| matches!(c, ' ' | '\t' | '\r' | '\n' | '<' | '>' | ',');
    text.split_once('@').is_some_and(|(user, host)| {
        !user.is_empty() && !host.is_empty() && !host.contains('@') && !text.contains(is_refused)
    })
}

fn organization_name(json: &Json) -> Option<String> {
    read_as::<Organization>(json)?.name
}

pub(crate) fn agent_iri(
    input: &Input,
    class: &str,
    name: Option<&str>,
    email: Option<&str>,
) -> String {
    let class = iri(class);
    let kind = name.map_or("agent without a name", |_| "agent");
    let parts = [kind, &*class].into_iter().chain(name).chain(email);
    input.generated(&parts.collect::<Vec<_>>())
}

fn tool_names(tools: &Json) -> Vec<String> {
    let with_version = |name: &str, version: &Option<String>| {
        (!is_blank(name)).then(|| match version {
            Some(version) => format!("{name}-{version}"),
            None => name.to_owned(),
        })
    };
    match read_as::<Tools>(tools) {
        Some(Tools::Array(tools)) => tools
            .iter()
            .filter_map(|tool| with_version(tool.name.as_ref()?, &tool.version))
            .collect(),
        Some(Tools::Object(tools)) => tools
            .components
            .unwrap_or_default()
            .iter()
            .filter_map(|component| with_version(&component.name, &component.version))
            .collect(),
        None => Vec::new(),
    }
}

pub(crate) fn cpe_type(text: &str) -> Option<&'static str> {
    if text.starts_with("cpe:2.3:") {
        Some("cpe23")
    } else if text.starts_with("cpe:/") {
        Some("cpe22")
    } else {
        None
    }
}

fn has_syft_cpe(component: &Component, cpe: &str) -> bool {
    let properties = component
        .fields
        .get("properties")
        .and_then(read_as::<Vec<Property>>);
    properties
        .unwrap_or_default()
        .iter()
        .any(|property| property.name == SYFT_CPE && property.value.as_deref() == Some(cpe))
}

pub(crate) fn is_security_txt(url: &str) -> bool {
    url.split(['?', '#'])
        .next()
        .is_some_and(|path| path.ends_with("/security.txt"))
}

pub(crate) fn is_media_type(text: &str) -> bool {
    let is_name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'+' | b'.'))
    };
    text.split_once('/')
        .is_some_and(|(kind, name)| is_name(kind) && is_name(name))
}

pub(crate) fn purl_uses_group(purl: &str) -> bool {
    purl.starts_with("pkg:npm/") || purl.starts_with("pkg:composer/")
}

fn component_name(component: &Component, name: &str) -> String {
    match (
        text(component.fields, "purl"),
        text(component.fields, "group"),
    ) {
        (Some(purl), Some(group)) if purl_uses_group(purl) && !group.is_empty() => {
            format!("{group}/{name}")
        }
        _ => name.to_owned(),
    }
}

fn sbom_type(lifecycle: &Lifecycle) -> Option<&'static str> {
    match (&lifecycle.phase, lifecycle.name.as_deref()) {
        (Some(phase), _) => tables::lookup(tables::PHASES, phase).flatten(),
        (None, Some("runtime")) => Some("runtime"),
        _ => None,
    }
}

struct Converter<'a> {
    input: &'a Input<'a>,
    time_of_run: Option<&'a str>,
    document: Term,
    sbom: Term,
    graph: Graph,
    added: usize,
}

/// `input_name` gives the namespace of a document that has no UUID.
pub fn convert(fields: &Object, input_name: &str, time_of_run: Option<&str>) -> Graph {
    let base = input::namespace_base(fields, input_name);
    convert_input(&Input::new(fields, base), time_of_run)
}

pub(crate) fn reconvert(input: &Input, time_of_run: Option<&str>) -> Graph {
    convert_input(input, time_of_run)
}

fn convert_input(input: &Input, time_of_run: Option<&str>) -> Graph {
    let mut converter = Converter {
        input,
        time_of_run,
        document: node(&input.document()),
        sbom: node(&input.sbom()),
        graph: Graph::default(),
        added: 0,
    };
    converter.structure();
    let document = input.document();
    for (key, value) in input.fields {
        let is_held = match (key.as_str(), value) {
            ("bomFormat", value) => value.as_text() == Some("CycloneDX"),
            ("serialNumber", Json::Text(serial)) => {
                is_uuid_urn(serial) && input.base.strip_suffix('#') == Some(serial)
            }
            ("metadata", Json::Object(_)) => true,
            _ => false,
        };
        if !is_held {
            converter.keep_unless(&document, key, value, |c| c.document_field(key, value));
        }
    }
    for (key, value) in input.metadata().into_iter().flatten() {
        let name = format!("metadata.{key}");
        converter.keep_unless(&document, &name, value, |c| c.metadata_field(key, value));
    }
    for component in &input.components {
        for (key, value) in component.fields {
            let is_held = key == "bom-ref"
                && component.is_named_by_ref
                && value.as_text().is_some_and(|reference| {
                    component.iri == input.local(&percent_encode(reference))
                });
            if !is_held {
                converter.keep_unless(&component.iri, key, value, |c| {
                    c.component_field(component, key, value)
                });
            }
        }
    }
    converter.graph
}

impl<'a> Converter<'a> {
    fn add(&mut self, subject: &Term, predicate: &str, object: Term) {
        self.added += 1;
        self.graph.insert(subject, &iri(predicate), object);
    }

    fn is_a(&mut self, subject: &Term, class: &str) {
        self.added += 1;
        self.graph
            .insert(subject, &rdf_type(), Term::Iri(iri(class)));
    }

    fn typed(&mut self, subject: &Term, predicate: &str, text: &str, datatype: &str) {
        let datatype = xsd(datatype);
        self.add(
            subject,
            predicate,
            Term::Literal {
                text: text.into(),
                datatype,
            },
        );
    }

    fn text(&mut self, subject: &Term, predicate: &str, text: &str) {
        self.typed(subject, predicate, text, "string");
    }

    fn optional_text(&mut self, subject: &Term, predicate: &str, text: Option<&str>) {
        if let Some(text) = text {
            self.text(subject, predicate, text);
        }
    }

    fn link(&mut self, subject: &Term, predicate: &str, object: &str) {
        self.add(subject, predicate, node(object));
    }

    fn value(&mut self, subject: &Term, predicate: &str, value: &str) {
        self.add(subject, predicate, Term::Iri(iri(value)));
    }

    fn part(&mut self, subject: &Term, predicate: &str, part: &Term, class: &str) {
        self.add(subject, predicate, part.clone());
        self.is_a(part, class);
    }

    fn element_with(&mut self, element: &str, class: &str, info: Term) -> Term {
        let node = node(element);
        self.is_a(&node, class);
        self.add(&node, "creationInfo", info);
        self.link(&self.document.clone(), "element", element);
        node
    }

    fn element(&mut self, element: &str, class: &str) -> Term {
        self.element_with(element, class, creation_info())
    }

    fn entry(&mut self, element: &str, name: &str, value: Option<&str>) {
        let extension = blank("extension", &[element]);
        let parts: Vec<&str> = [element, name].into_iter().chain(value).collect();
        let entry = blank("extprop", &parts);
        self.part(
            &node(element),
            "extension",
            &extension,
            "extension_CdxPropertiesExtension",
        );
        self.part(
            &extension,
            "extension_cdxProperty",
            &entry,
            "extension_CdxPropertyEntry",
        );
        self.text(&entry, "extension_cdxPropName", name);
        self.optional_text(&entry, "extension_cdxPropValue", value);
    }

    fn keep(&mut self, element: &str, name: &str, value: &Json) {
        self.entry(element, &format!("{KEPT}{name}"), Some(&value.to_string()));
    }

    fn keep_unless(
        &mut self,
        element: &str,
        name: &str,
        value: &Json,
        rule: impl FnOnce(&mut Self) -> bool,
    ) {
        let before = self.added;
        let holds_value = rule(self);
        if !holds_value || self.added == before {
            self.keep(element, name, value);
        }
    }

    fn agent(&mut self, class: &str, name: Option<&str>, email: Option<&str>) -> String {
        let agent = agent_iri(self.input, class, name, email);
        self.add_agent(&agent, class, name, email);
        agent
    }

    fn add_agent(&mut self, agent: &str, class: &str, name: Option<&str>, email: Option<&str>) {
        let element = self.element(agent, class);
        self.optional_text(&element, "name", name);
        if let Some(email) = email {
            let identifier = blank("extid", &[agent, email]);
            self.part(
                &element,
                "externalIdentifier",
                &identifier,
                "ExternalIdentifier",
            );
            self.value(
                &identifier,
                "externalIdentifierType",
                "ExternalIdentifierType/email",
            );
            self.text(&identifier, "identifier", email);
        }
    }

    fn link_agent(
        &mut self,
        subject: &Term,
        predicate: &str,
        class: &str,
        name: &str,
        email: Option<&str>,
    ) {
        let agent = self.agent(class, Some(name), email);
        self.link(subject, predicate, &agent);
    }

    fn link_supplier(&mut self, subject: &Term, class: &str, text: &str) {
        let Actor { name, email, .. } = Actor::from_contributor(text);
        let agent = agent_iri(self.input, class, Some(text), email.as_deref());
        self.add_agent(&agent, class, Some(&name), email.as_deref());
        if email.is_some() {
            self.entry(&agent, SUPPLIER_TEXT, Some(text));
        }
        self.link(subject, "suppliedBy", &agent);
    }

    fn persons(&mut self, subject: &Term, predicate: &str, contacts: &Json) -> bool {
        let persons = read_as::<Vec<Contact>>(contacts).unwrap_or_default();
        for Contact { name, email, .. } in persons.iter().filter(|person| is_identified(person)) {
            let agent = self.agent("Person", name.as_deref(), email.as_deref());
            self.link(subject, predicate, &agent);
        }
        only_keys(contacts, &["name", "email"]) && persons.iter().all(is_identified)
    }

    fn organization(&mut self, subject: &Term, predicate: &str, organization: &Json) -> bool {
        if let Some(name) = organization_name(organization) {
            self.link_agent(subject, predicate, "Organization", &name, None);
        }
        only_keys(organization, &["name"])
    }

    fn has_creator(&self) -> bool {
        let authors = self.input.metadata_field("authors");
        let authors = authors
            .and_then(read_as::<Vec<Contact>>)
            .unwrap_or_default();
        authors.iter().any(is_identified)
            || self
                .input
                .metadata_field("manufacturer")
                .and_then(organization_name)
                .is_some()
    }

    fn structure(&mut self) {
        let input = self.input;
        let (document, info) = (self.document.clone(), creation_info());
        self.is_a(&document, "SpdxDocument");
        self.add(&document, "creationInfo", info.clone());
        self.link(&document, "rootElement", &input.sbom());
        self.element(&input.sbom(), "software_Sbom");
        self.is_a(&info, "CreationInfo");
        self.text(&info, "specVersion", "3.0.1");
        for component in &input.components {
            let class = if component.is_file() {
                "software_File"
            } else {
                "software_Package"
            };
            self.element(&component.iri, class);
        }
        let document = input.document();
        if !input.fields.contains_key("serialNumber") {
            self.keep(&document, "serialNumber", &Json::Null);
        }
        if input.metadata_field("timestamp").is_none() {
            self.created(&info, None);
        }
        let has_tool = input
            .metadata_field("tools")
            .is_some_and(|tools| !tool_names(tools).is_empty());
        if !self.has_creator() && !has_tool {
            self.link_agent(&info, "createdBy", "SoftwareAgent", BOMSMITH, None);
            if input.metadata_field("authors").is_none() {
                self.keep(&document, "metadata.authors", &Json::Null);
            }
        }
    }

    fn created(&mut self, info: &Term, time: Option<&str>) {
        if let Some(time) = time.or(self.time_of_run) {
            self.typed(info, "created", time, "dateTimeStamp");
        }
    }

    fn document_field(&mut self, key: &str, value: &Json) -> bool {
        let input = self.input;
        match key {
            "components" => {
                let top_level = input
                    .components
                    .iter()
                    .filter(|component| component.is_top_level);
                let elements: Vec<&str> =
                    top_level.map(|component| component.iri.as_str()).collect();
                if elements.is_empty() {
                    return false;
                }
                for element in &elements {
                    self.link(&self.sbom.clone(), "element", element);
                }
                self.roots_without_component(&elements);
                true
            }
            "dependencies" => self.dependencies(value),
            "services" => self.services(),
            "vulnerabilities" => self.vulnerabilities(),
            "annotations" => self.annotations(value),
            "externalReferences" => self.external_references(&input.document(), false, value),
            "properties" => self.properties(&input.document(), value, None),
            _ => false,
        }
    }

    fn roots_without_component(&mut self, elements: &[&str]) {
        if self.input.metadata_field("component").is_some() {
            return;
        }
        for element in elements {
            self.link(&self.sbom.clone(), "rootElement", element);
        }
        self.entry(&self.input.document(), ROOTS, Some("true"));
    }

    fn metadata_field(&mut self, key: &str, value: &Json) -> bool {
        let info = creation_info();
        match key {
            "timestamp" => {
                let Some(text) = value.as_text() else {
                    return false;
                };
                let time = time::to_utc(text);
                self.created(&info, time.as_deref());
                time.is_some_and(|time| time == text)
            }
            "authors" => self.persons(&info, "createdBy", value),
            "manufacturer" => {
                self.organization(&info, "createdBy", value);
                false
            }
            "tools" => {
                let has_creator = self.has_creator();
                for name in tool_names(value) {
                    self.link_agent(&info, "createdUsing", "Tool", &name, None);
                    if !has_creator {
                        self.link_agent(&info, "createdBy", "SoftwareAgent", &name, None);
                    }
                }
                false
            }
            "lifecycles" => {
                let lifecycles = read_as::<Vec<Lifecycle>>(value).unwrap_or_default();
                let types: Vec<_> = lifecycles.iter().map(sbom_type).collect();
                for kind in types.iter().flatten() {
                    let value = format!("software_SbomType/{kind}");
                    self.value(&self.sbom.clone(), "software_sbomType", &value);
                }
                types.iter().all(Option::is_some)
                    && (only_keys(value, &["phase"]) || only_keys(value, &["name"]))
            }
            "component" => match self.input.iri_of_pointer.get(ROOT_COMPONENT) {
                Some(root) => {
                    self.link(&self.sbom.clone(), "rootElement", root);
                    true
                }
                None => false,
            },
            "licenses" => self.data_license(value),
            _ => false,
        }
    }

    fn component_field(&mut self, component: &Component, key: &str, value: &Json) -> bool {
        let element = node(&component.iri);
        let is_file = component.is_file();
        match key {
            "supplier" if !value_is_unnamed(value) => {
                let name = organization_name(value).unwrap_or_default();
                self.link_supplier(&element, "Organization", &name);
                return only_keys(value, &["name"]);
            }
            "manufacturer" if !value_is_unnamed(value) => {
                return self.organization(&element, "originatedBy", value);
            }
            "authors" => return self.persons(&element, "originatedBy", value),
            "swid" => {
                let tag = value.get("tagId").and_then(Json::as_text);
                if let Some(tag) = tag.filter(|tag| !is_blank(tag)) {
                    self.identifier(&component.iri, "swid", tag, None);
                }
                return false;
            }
            "hashes" => return self.hashes(&component.iri, value),
            "licenses" => return self.licenses(&component.iri, value),
            "omniborId" => return self.content_identifiers(&component.iri, "gitoid", value),
            "swhid" => return self.content_identifiers(&component.iri, "swhid", value),
            "externalReferences" => {
                return self.external_references(&component.iri, !is_file, value);
            }
            "properties" => return self.properties(&component.iri, value, Some(component)),
            "components" => {
                if component.children.is_empty() {
                    return false;
                }
                let children: Vec<&str> = component.children.iter().map(String::as_str).collect();
                self.relationship(&component.iri, "contains", &children, None, "Relationship");
                if component.is_in_metadata {
                    self.entry(&component.iri, NESTED_IN_METADATA, Some("true"));
                }
                return true;
            }
            _ => {}
        }
        let Some(text) = value.as_text() else {
            return false;
        };
        match key {
            "type" => match tables::lookup(tables::COMPONENT_TYPES, text) {
                None => return false,
                Some(None) => {
                    self.value(&element, "software_fileKind", "software_FileKindType/file");
                }
                Some(Some(purpose)) => {
                    let purpose = format!("software_SoftwarePurpose/{purpose}");
                    self.value(&element, "software_primaryPurpose", &purpose);
                    return text != "cryptographic-asset";
                }
            },
            "name" => self.text(&element, "name", &component_name(component, text)),
            "version" if !is_file => self.text(&element, "software_packageVersion", text),
            "description" => self.text(&element, "description", text),
            "author" if !is_blank(text) => {
                self.link_agent(&element, "originatedBy", "Agent", text, None);
            }
            // SPDX 3.0.1 allows one `suppliedBy`.
            "publisher" if !is_blank(text) => {
                let supplier = component.fields.get("supplier");
                if supplier.is_some_and(|supplier| !value_is_unnamed(supplier)) {
                    return false;
                }
                self.link_supplier(&element, "Agent", text);
            }
            "copyright" if is_blank(text) => {
                self.text(&element, "software_copyrightText", "NOASSERTION");
                return false;
            }
            "copyright" => self.text(&element, "software_copyrightText", text),
            "purl" if !is_file => self.typed(&element, "software_packageUrl", text, "anyURI"),
            "mime-type" if is_file && is_media_type(text) => {
                self.text(&element, "contentType", text);
            }
            "cpe" => {
                let Some(kind) = cpe_type(text) else {
                    return false;
                };
                self.identifier(&component.iri, kind, text, None);
                return !has_syft_cpe(component, text);
            }
            _ => return false,
        }
        true
    }

    fn hashes(&mut self, element: &str, value: &Json) -> bool {
        let hashes = read_as::<Vec<Hash>>(value).unwrap_or_default();
        let mut are_known = true;
        for Hash { alg, content } in &hashes {
            let algorithm = tables::lookup(tables::HASHES, alg);
            are_known &= algorithm.is_some();
            let hash = blank("hash", &[element, alg, content]);
            self.part(&node(element), "verifiedUsing", &hash, "Hash");
            let algorithm = format!("HashAlgorithm/{}", algorithm.unwrap_or("other"));
            self.value(&hash, "algorithm", &algorithm);
            self.text(&hash, "hashValue", content);
        }
        are_known && only_keys(value, &["alg", "content"])
    }

    fn content_identifiers(&mut self, element: &str, kind: &str, value: &Json) -> bool {
        let kind = format!("software_ContentIdentifierType/{kind}");
        for id in read_as::<Vec<String>>(value).unwrap_or_default() {
            let identifier = blank("contentid", &[element, &iri(&kind), &id]);
            let class = "software_ContentIdentifier";
            self.part(
                &node(element),
                "software_contentIdentifier",
                &identifier,
                class,
            );
            self.value(&identifier, "software_contentIdentifierType", &kind);
            self.typed(
                &identifier,
                "software_contentIdentifierValue",
                &id,
                "anyURI",
            );
        }
        true
    }

    fn identifier(&mut self, element: &str, kind: &str, value: &str, locator: Option<&str>) {
        let kind = format!("ExternalIdentifierType/{kind}");
        let identifier = blank("extid", &[element, &iri(&kind), value]);
        self.part(
            &node(element),
            "externalIdentifier",
            &identifier,
            "ExternalIdentifier",
        );
        self.value(&identifier, "externalIdentifierType", &kind);
        self.text(&identifier, "identifier", value);
        if let Some(locator) = locator {
            self.typed(&identifier, "identifierLocator", locator, "anyURI");
        }
    }

    fn external_references(&mut self, element: &str, is_package: bool, value: &Json) -> bool {
        let Some(references) = read_as::<Vec<ExternalReference>>(value) else {
            return false;
        };
        let owner = node(element);
        let mut are_held = only_keys(value, &["url", "type", "comment"]);
        for ExternalReference {
            url, kind, comment, ..
        } in &references
        {
            let target = tables::lookup(REFERENCES, kind).unwrap_or("other");
            are_held &= target != "other" && (kind != "rfc-9116" || is_security_txt(url));
            let parts: Vec<&str> = [element, kind, url]
                .into_iter()
                .chain(comment.as_deref())
                .collect();
            let reference = blank("extref", &parts);
            self.part(&owner, "externalRef", &reference, "ExternalRef");
            self.value(
                &reference,
                "externalRefType",
                &format!("ExternalRefType/{target}"),
            );
            self.typed(&reference, "locator", url, "string");
            let comment = if target == "other" && kind != "other" {
                let rest = comment.as_ref().map(|comment| format!(" {comment}"));
                Some(format!("{KEPT_TYPE}{kind}{}", rest.unwrap_or_default()))
            } else {
                comment.clone()
            };
            self.optional_text(&reference, "comment", comment.as_deref());
        }
        if is_package {
            for (kind, property) in [
                ("website", "software_homePage"),
                ("distribution", "software_downloadLocation"),
            ] {
                if let Some(first) = references
                    .iter()
                    .find(|reference| reference.kind == kind && !is_blank(&reference.url))
                {
                    self.typed(&owner, property, &first.url, "anyURI");
                }
            }
        }
        are_held
    }

    fn container(&self, component: Option<&Component>, property: &Property) -> Option<String> {
        let value = property.value.as_deref()?;
        let root = self
            .input
            .metadata_field("component")?
            .get("bom-ref")?
            .as_text()?;
        let is_statement =
            component?.is_top_level && property.name == CONTAINED_BY && value == root;
        is_statement.then(|| self.input.iri_of_pointer.get(ROOT_COMPONENT).cloned())?
    }

    fn properties(&mut self, element: &str, value: &Json, owner: Option<&Component>) -> bool {
        let properties = read_as::<Vec<Property>>(value).unwrap_or_default();
        let with_container: Vec<_> = properties
            .iter()
            .map(|property| (property, self.container(owner, property)))
            .collect();
        let is_reserved = |(property, container): &(&Property, Option<String>)| {
            property.name.starts_with("bomsmith:") && container.is_none()
        };
        if !only_keys(value, &["name", "value"]) || with_container.iter().any(is_reserved) {
            return false;
        }
        for (Property { name, value }, container) in with_container {
            if let Some(container) = container {
                self.relationship(&container, "contains", &[element], None, "Relationship");
                continue;
            }
            self.entry(element, name, value.as_deref());
            if let (true, Some(cpe)) = (name == SYFT_CPE, value)
                && let Some(kind) = cpe_type(cpe)
            {
                self.identifier(element, kind, cpe, None);
            }
        }
        true
    }
}

fn value_is_unnamed(organization: &Json) -> bool {
    organization_name(organization).is_none_or(|name| is_blank(&name))
}

fn repeated(texts: impl IntoIterator<Item = String>) -> HashSet<String> {
    let mut seen = HashSet::new();
    texts
        .into_iter()
        .filter(|text| !seen.insert(text.clone()))
        .collect()
}
