use std::collections::BTreeMap;

use bomsmith_compare::document::{is_a, objects, types};
use bomsmith_compare::{cyclonedx_vulnerability, is_vex_document};
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::json::Json;
use bomsmith_model::vocabulary::{member, short};

use crate::claims::text;
use crate::{Note, Report};

const CYCLONEDX_FIELDS_IN_SPDX3: [&str; 3] = ["bom-ref", "id", "description"];

pub(crate) struct WrittenOfVulnerability<'s> {
    pub properties: &'s [&'s str],
    pub of_identifier: &'s [&'s str],
}

pub(crate) struct Source<'g> {
    pub graph: &'g Graph,
    pub loss_pattern: &'static str,
    pub report: Report,
}

impl<'g> Source<'g> {
    pub fn lose(&mut self, node: &Term, detail: String) {
        self.report.losses.push(Note {
            pattern: self.loss_pattern,
            location: key(node).into_owned(),
            detail,
        });
    }

    pub fn lose_other_properties(
        &mut self,
        node: &Term,
        properties: &Properties,
        written: &[&str],
    ) {
        for (property, values) in properties {
            let property = short(property);
            if !written.contains(&&*property) {
                for value in values.iter() {
                    let name = property.trim_start_matches("security_");
                    let below = self
                        .graph
                        .nodes
                        .get(value)
                        .filter(|_| property == "externalRef");
                    let locator = below.and_then(|of| text(of, "locator"));
                    let value = locator.unwrap_or_else(|| key(value).into_owned());
                    self.lose(node, format!("{name}: {value}"));
                }
            }
        }
    }

    pub fn lose_rest_of_vulnerability(
        &mut self,
        node: &Term,
        written: &WrittenOfVulnerability,
        texts: &str,
    ) {
        let Some(properties) = self.graph.nodes.get(node) else {
            return;
        };
        self.lose_other_properties(node, properties, written.properties);
        self.lose_extensions(node, properties);
        let identifiers = self.below(properties, "externalIdentifier").into_iter();
        for identifier in &identifiers.cloned().collect::<Vec<_>>() {
            let kind = text(identifier, "externalIdentifierType");
            let kind = kind.as_deref();
            let kind = kind.and_then(|kind| member("ExternalIdentifierType", kind));
            let mut of_identifier = vec!["type", "externalIdentifierType"];
            if kind.is_some_and(|kind| ["cve", "securityOther"].contains(&kind)) {
                of_identifier.push("identifier");
                of_identifier.extend(written.of_identifier);
            }
            self.lose_other_properties(node, identifier, &of_identifier);
        }
        let entries = self.extension_entries(properties);
        let fields = entries.into_iter().filter_map(cyclonedx_vulnerability);
        let mut lost = Vec::new();
        for (name, value) in fields.flat_map(IntoIterator::into_iter) {
            match (&*name, &value) {
                ("analysis", Json::Object(analysis)) => {
                    let values = analysis.iter().filter(|(name, value)| {
                        !["state", "justification"].contains(&name.as_str())
                            && !are_texts_in(value, texts)
                    });
                    lost.extend(values.map(|(name, value)| format!("analysis/{name}: {value}")));
                }
                ("affects", Json::Array(affects)) => {
                    let versions = affects
                        .iter()
                        .filter_map(|affected| affected.get("versions"));
                    lost.extend(versions.map(|versions| format!("affects/versions: {versions}")));
                }
                (name, _) if CYCLONEDX_FIELDS_IN_SPDX3.contains(&name) => {}
                (name, value) => lost.push(format!("{name}: {value}")),
            }
        }
        for detail in lost {
            self.lose(node, detail);
        }
    }

    pub fn below(&self, properties: &'g Properties, property: &str) -> Vec<&'g Properties> {
        let nodes = objects(properties, property);
        nodes
            .filter_map(|node| self.graph.nodes.get(node))
            .collect()
    }

    pub fn extension_entries(&self, properties: &'g Properties) -> Vec<&'g Properties> {
        let extensions = self.below(properties, "extension").into_iter();
        extensions
            .flat_map(|extension| self.below(extension, "extension_cdxProperty"))
            .collect()
    }

    pub fn lose_extensions(&mut self, node: &Term, properties: &'g Properties) {
        let mut lost = Vec::new();
        for extension in self.below(properties, "extension") {
            if !is_a(extension, "extension_CdxPropertiesExtension") {
                let classes = types(extension).map(|class| short(&key(class)));
                lost.extend(classes.map(|class| format!("extension: {class}")));
            }
        }
        for entry in self.extension_entries(properties) {
            let name = text(entry, "extension_cdxPropName").unwrap_or_default();
            if !name.starts_with("bomsmith:") {
                let value = text(entry, "extension_cdxPropValue").unwrap_or_default();
                lost.push(format!("extension: {name}: {value}"));
            }
        }
        for detail in lost {
            self.lose(node, detail);
        }
    }

    pub fn kept_values(&self, properties: &'g Properties, prefix: &str) -> Vec<(String, String)> {
        let entries = self.extension_entries(properties).into_iter();
        let kept = entries.filter_map(|entry| {
            let name = text(entry, "extension_cdxPropName")?;
            let name = name.strip_prefix(prefix)?.to_owned();
            Some((name, text(entry, "extension_cdxPropValue")?))
        });
        kept.collect()
    }

    pub fn kept(&self, properties: &'g Properties, prefix: &str) -> BTreeMap<String, String> {
        self.kept_values(properties, prefix).into_iter().collect()
    }

    pub fn identifiers(&self, properties: &'g Properties, wanted: &str) -> Vec<String> {
        let identifiers = self.below(properties, "externalIdentifier").into_iter();
        let identifiers = identifiers.filter(|of| {
            let kind = text(of, "externalIdentifierType");
            kind.is_some_and(|kind| member("ExternalIdentifierType", &kind) == Some(wanted))
        });
        identifiers
            .filter_map(|of| text(of, "identifier"))
            .collect()
    }

    pub fn purl(&self, properties: &'g Properties) -> Option<String> {
        let own = text(properties, "software_packageUrl");
        own.or_else(|| {
            self.identifiers(properties, "packageUrl")
                .into_iter()
                .next()
        })
    }

    pub fn vex_document(&self) -> Option<&'g Properties> {
        let documents = self.graph.nodes.values();
        let mut documents = documents.filter(|of| is_a(of, "SpdxDocument"));
        let document = documents.next().filter(|_| documents.next().is_none());
        document.filter(|_| is_vex_document(self.graph))
    }

    pub fn agent(&self, node: &Term) -> String {
        let iri = || key(node).into_owned();
        let Some(properties) = self.graph.nodes.get(node) else {
            return iri();
        };
        let is_email = |of: &&&Properties| {
            let kind = text(of, "externalIdentifierType");
            kind.is_some_and(|kind| kind.ends_with("/email"))
        };
        let identifiers = self.below(properties, "externalIdentifier");
        let email = identifiers.iter().find(is_email);
        let email = email.and_then(|of| text(of, "identifier"));
        match (text(properties, "name"), email) {
            (Some(name), Some(email)) => format!("{name} <{email}>"),
            (Some(name), None) => name,
            (None, Some(email)) => format!("<{email}>"),
            (None, None) => iri(),
        }
    }
}

fn are_texts_in(value: &Json, texts: &str) -> bool {
    match value {
        Json::Array(values) => values.iter().all(|value| are_texts_in(value, texts)),
        value => value.as_text().is_some_and(|text| texts.contains(text)),
    }
}
