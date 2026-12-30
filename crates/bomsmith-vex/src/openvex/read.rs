use std::collections::{BTreeMap, HashMap, HashSet};

use bomsmith_check::syntax::{is_cpe_22, is_cpe_23, is_package_url};
use bomsmith_compare::name_and_version;
use bomsmith_convert::cdx_to_spdx3::{digest, to_utc};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::{Value, unread_keys};

use super::{
    CONTEXT, Component, Document, HASHES, JUSTIFICATIONS, KEPT, STATUSES, Statement, Vulnerability,
};
use crate::elements::{Elements, Source, is_iri};
use crate::{Note, Read, Report};

fn found<'t>(table: &[(&str, &'t str)], name: &str) -> Option<&'t str> {
    let mut rows = table.iter();
    rows.find(|(openvex, _)| *openvex == name).map(|row| row.1)
}

fn time(text: &str, field: &str) -> Result<String, String> {
    to_utc(text).ok_or_else(|| format!("{field}: {text:?} is no time of RFC 3339"))
}

const HASH: &str = "hash ";

struct Claimed {
    iri: String,
    is_new: bool,
}

type Facts = BTreeMap<String, String>;

struct Known {
    iri: String,
    facts: Facts,
}

struct Reader {
    elements: Elements,
    timestamp: String,
    owner_of_iri: HashMap<String, String>,
    components: HashMap<String, Vec<Known>>,
    vulnerability_of_name: HashMap<String, String>,
    aliases: HashSet<(String, String)>,
    descriptions: HashMap<String, String>,
    losses: Vec<Note>,
    warnings: Vec<Note>,
}

pub fn read(bytes: &[u8], time_of_run: &str) -> Result<Read, String> {
    let json = json::parse(bytes)?;
    let document = Document::from_json(&json)?;
    let context = document.context.as_deref().unwrap_or_default();
    if !context.starts_with(CONTEXT) {
        return Err(format!(
            "@context {context:?} is not the one of OpenVEX 0.2"
        ));
    }
    let name = document.id.as_deref().ok_or("the document has no @id")?;
    let timestamp = document.timestamp.as_deref();
    let timestamp = timestamp.ok_or("the document has no timestamp")?;
    let timestamp = time(timestamp, "timestamp")?;
    if document.statements.is_empty() {
        return Err("the document has no statement".to_owned());
    }
    let mut warnings = Vec::new();
    let can_have_parts = is_iri(name) && !name.contains('#');
    let base = if can_have_parts {
        name.to_owned()
    } else {
        warnings.push(Note {
            pattern: "openvex/document-id",
            location: "/@id".to_owned(),
            detail: format!(
                "{name}: the elements need an IRI without a fragment, so they have a generated one"
            ),
        });
        let text = json.to_string();
        format!("urn:bomsmith:openvex:{}", digest(&[text.as_str()]))
    };
    let elements = Elements::new(&Source {
        document_id: name,
        base,
        author: document.author.as_deref(),
        tooling: document.tooling.as_deref(),
        time: &timestamp,
        time_of_run,
    });
    let own_names = elements.names().map(|name| (name, "bomsmith".to_owned()));
    let owner_of_iri = own_names.collect();
    let mut reader = Reader {
        elements,
        timestamp,
        owner_of_iri,
        components: HashMap::new(),
        vulnerability_of_name: HashMap::new(),
        aliases: HashSet::new(),
        descriptions: HashMap::new(),
        losses: Vec::new(),
        warnings,
    };
    let kept = [
        ("role", document.role.clone()),
        ("last_updated", document.last_updated.clone()),
        ("version", document.version.as_ref().map(plain)),
    ];
    let of_document = reader.elements.document();
    reader.keep(&of_document, kept);
    reader.report_unread(&json, &document.to_json(), "");
    for (place, json) in document.statements.iter().enumerate() {
        let location = format!("/statements/{place}");
        let at = |e: String| format!("{location}: {e}");
        let statement = Statement::from_json(json).map_err(at)?;
        reader.report_unread(json, &statement.to_json(), &location);
        reader
            .statement(&statement, place + 1, &location)
            .map_err(at)?;
    }
    Ok(Read {
        graph: reader.elements.finish(),
        report: Report {
            statement_count: document.statements.len(),
            losses: reader.losses,
            warnings: reader.warnings,
        },
    })
}

fn plain(json: &Json) -> String {
    json.as_text()
        .map_or_else(|| json.to_string(), str::to_owned)
}

impl Reader {
    fn report_unread(&mut self, json: &Json, read: &Json, location: &str) {
        let mut unread = Vec::new();
        unread_keys(json, read, location, &mut unread);
        for (location, _, value) in unread {
            self.losses.push(Note {
                pattern: "openvex-to-spdx3/unknown-field",
                location,
                detail: value.to_string(),
            });
        }
    }

    fn warn(&mut self, pattern: &'static str, location: &str, detail: String) {
        self.warnings.push(Note {
            pattern,
            location: location.to_owned(),
            detail,
        });
    }

    fn keep<const N: usize>(&mut self, node: &Term, values: [(&str, Option<String>); N]) {
        let present = values
            .into_iter()
            .filter_map(|(name, value)| Some((format!("{KEPT}{name}"), value?)));
        self.elements
            .keep_as_extension(node, &present.collect::<Vec<_>>());
    }

    fn claim_iri(&mut self, wanted: String, owner: &str, location: &str) -> Claimed {
        let known = self.owner_of_iri.get(&wanted);
        if known.is_none_or(|known| known == owner) {
            let is_new = known.is_none();
            self.owner_of_iri.insert(wanted.clone(), owner.to_owned());
            return Claimed {
                iri: wanted,
                is_new,
            };
        }
        let iri = self.elements.local(&format!("other-{}", digest(&[owner])));
        let is_new = self
            .owner_of_iri
            .insert(iri.clone(), owner.to_owned())
            .is_none();
        if is_new {
            let detail =
                format!("{wanted}: this IRI already stands for something else in the document");
            self.warn("openvex/id-used-twice", location, detail);
        }
        Claimed { iri, is_new }
    }

    fn statement(
        &mut self,
        statement: &Statement,
        number: usize,
        location: &str,
    ) -> Result<(), String> {
        let status = statement.status.as_deref().ok_or("no status")?;
        let (_, class, kind) = STATUSES
            .iter()
            .find(|(openvex, ..)| *openvex == status)
            .ok_or_else(|| format!("the status {status:?} is unknown"))?;
        if statement.products.is_empty() {
            return Err("no product".to_owned());
        }
        let vulnerability = statement.vulnerability.as_ref();
        let vulnerability = vulnerability.ok_or("no vulnerability")?;
        let vulnerability = self.vulnerability(vulnerability, location)?;

        let mut parts: Vec<(Option<String>, Vec<String>)> = Vec::new();
        let mut place_of_part = HashMap::new();
        for (place, product) in statement.products.iter().enumerate() {
            let location = format!("{location}/products/{place}");
            let name = self.component(product, &location)?;
            let mut of_product = Vec::new();
            for (place, part) in product.subcomponents.iter().enumerate() {
                let location = format!("{location}/subcomponents/{place}");
                of_product.push(Some(self.component(part, &location)?));
                for (place, nested) in part.subcomponents.iter().enumerate() {
                    self.losses.push(Note {
                        pattern: "openvex-to-spdx3/unknown-field",
                        location: format!("{location}/subcomponents/{place}"),
                        detail: nested.to_json().to_string(),
                    });
                }
            }
            if of_product.is_empty() {
                of_product.push(None);
            }
            for part in of_product {
                let place = *place_of_part.entry(part.clone()).or_insert_with(|| {
                    parts.push((part, Vec::new()));
                    parts.len() - 1
                });
                parts[place].1.push(name.clone());
            }
        }

        let own = statement.id.as_ref().filter(|id| is_iri(id));
        if let Some(id) = statement.id.as_ref().filter(|_| own.is_none()) {
            let detail = format!("{id}: this is no IRI, so the statement has a generated one");
            self.warn("openvex/statement-id", location, detail);
        }
        let wanted = own.cloned();
        let wanted = wanted.unwrap_or_else(|| self.elements.local(&format!("statement-{number}")));
        let is_split = parts.len() > 1;
        for (place, (part, products)) in parts.iter().enumerate() {
            let (wanted, owner) = if is_split {
                let number = place + 1;
                (
                    format!("{wanted}-{number}"),
                    format!("{location}, part {number}"),
                )
            } else {
                (wanted.clone(), location.to_owned())
            };
            let name = self.claim_iri(wanted, &owner, location).iri;
            let node = self.elements.statement(&name, class);
            self.elements.link(&node, "from", &vulnerability);
            let kind = format!("RelationshipType/{kind}");
            self.elements.value(&node, "relationshipType", &kind);
            for product in products {
                self.elements.link(&node, "to", product);
            }
            if let Some(part) = part {
                self.elements.link(&node, "security_assessedElement", part);
            }
            self.values(&node, statement, status, location)?;
        }
        Ok(())
    }

    fn values(
        &mut self,
        node: &Term,
        statement: &Statement,
        status: &str,
        location: &str,
    ) -> Result<(), String> {
        let published = match &statement.timestamp {
            Some(text) => time(text, "timestamp")?,
            None => self.timestamp.clone(),
        };
        let elements = &mut self.elements;
        elements.typed(node, "security_publishedTime", &published, "dateTimeStamp");
        if let Some(text) = &statement.last_updated {
            let updated = time(text, "last_updated")?;
            elements.typed(node, "security_modifiedTime", &updated, "dateTimeStamp");
        }
        if let Some(version) = &statement.version {
            elements.text(node, "security_vexVersion", &plain(version));
        }
        if let Some(notes) = &statement.status_notes {
            elements.text(node, "security_statusNotes", notes);
        }
        if let Some(supplier) = &statement.supplier {
            let wanted = elements.local(&format!("supplier-{}", digest(&[supplier.as_str()])));
            let Claimed { iri, is_new } =
                self.claim_iri(wanted, &format!("supplier {supplier}"), location);
            if is_new {
                self.elements.agent(&iri, supplier);
            }
            self.elements.link(node, "suppliedBy", &iri);
        }
        let elements = &mut self.elements;
        let justification = statement.justification.as_deref();
        let justification = justification
            .map(|name| {
                let found = found(&JUSTIFICATIONS, name);
                found.ok_or_else(|| format!("the justification {name:?} is unknown"))
            })
            .transpose()?;
        let mut kept = Vec::new();
        if status == "not_affected" {
            if justification.is_none() && statement.impact_statement.is_none() {
                let needed = "a justification or an impact_statement";
                return Err(format!("the status {status:?} needs {needed}"));
            }
            if let Some(justification) = justification {
                let value = format!("security_VexJustificationType/{justification}");
                elements.value(node, "security_justificationType", &value);
            }
            if let Some(impact) = &statement.impact_statement {
                elements.text(node, "security_impactStatement", impact);
            }
        } else {
            kept.push(("justification", &statement.justification));
            kept.push(("impact_statement", &statement.impact_statement));
        }
        if status == "affected" {
            let action = statement.action_statement.as_deref();
            let action = action.ok_or("the status \"affected\" needs an action_statement")?;
            elements.text(node, "security_actionStatement", action);
            if let Some(text) = &statement.action_statement_timestamp {
                let time = time(text, "action_statement_timestamp")?;
                elements.typed(node, "security_actionStatementTime", &time, "dateTimeStamp");
            }
        } else {
            kept.push(("action_statement", &statement.action_statement));
            let time = &statement.action_statement_timestamp;
            kept.push(("action_statement_timestamp", time));
        }
        let kept = kept
            .into_iter()
            .filter_map(|(name, value)| Some((format!("{KEPT}{name}"), value.clone()?)));
        elements.keep_as_extension(node, &kept.collect::<Vec<_>>());
        Ok(())
    }

    fn vulnerability(
        &mut self,
        vulnerability: &Vulnerability,
        location: &str,
    ) -> Result<String, String> {
        let location = format!("{location}/vulnerability");
        let name = vulnerability.name.as_deref();
        let name = name.ok_or("the vulnerability has no name")?;
        let own = vulnerability.id.as_ref().filter(|id| is_iri(id));
        if let Some(id) = vulnerability.id.as_ref().filter(|_| own.is_none()) {
            let detail = format!("{id}: this is no IRI, so the vulnerability has a generated one");
            self.warn("openvex/vulnerability-id", &location, detail);
        }
        let wanted = match (own, self.vulnerability_of_name.get(name)) {
            (Some(own), _) => own.clone(),
            (None, Some(known)) => known.clone(),
            (None, None) => self
                .elements
                .local(&format!("vulnerability-{}", digest(&[name]))),
        };
        let iri = self
            .claim_iri(wanted, &format!("vulnerability {name}"), &location)
            .iri;
        let known = self.vulnerability_of_name.entry(name.to_owned());
        known.or_insert_with(|| iri.clone());
        let node = self.elements.element(&iri, "security_Vulnerability");
        self.elements.text(&node, "name", name);
        for identifier in [name]
            .into_iter()
            .chain(vulnerability.aliases.iter().map(String::as_str))
        {
            if self.aliases.insert((iri.clone(), identifier.to_owned())) {
                let is_cve = identifier.starts_with("CVE-");
                let kind = if is_cve { "cve" } else { "securityOther" };
                self.elements.identifier(&node, kind, identifier);
            }
        }
        if let Some(description) = &vulnerability.description {
            let first = self.descriptions.entry(iri.clone());
            if first.or_insert_with(|| description.clone()) == description {
                self.elements.text(&node, "description", description);
            } else {
                self.losses.push(Note {
                    pattern: "openvex-to-spdx3/second-description",
                    location: format!("{location}/description"),
                    detail: description.clone(),
                });
            }
        }
        Ok(iri)
    }

    fn facts(&mut self, component: &Component, location: &str) -> Result<Facts, String> {
        let identifiers = component.identifiers.clone().unwrap_or_default();
        let mut facts = Facts::new();
        let id = component.id.as_deref();
        if let Some(id) = id.filter(|id| !is_iri(id)) {
            let detail = format!("{id}: this is no IRI, so the component has a generated one");
            self.warn("openvex/component-id", location, detail);
        }
        for (kind, value, is_valid) in [
            ("purl", identifiers.purl, is_package_url as fn(&str) -> bool),
            ("cpe23", identifiers.cpe23, is_cpe_23),
            ("cpe22", identifiers.cpe22, is_cpe_22),
        ] {
            let Some(value) = value else { continue };
            if is_valid(&value) {
                facts.insert(kind.to_owned(), value);
            } else {
                let detail = format!("{value}: this is no valid {kind}");
                self.warn("openvex/invalid-identifier", location, detail);
                facts.insert(format!("{KEPT}{kind}"), value);
            }
        }
        if let Some(id) = id.filter(|id| is_package_url(id)) {
            facts
                .entry("purl".to_owned())
                .or_insert_with(|| id.to_owned());
        }
        if let Some(id) = id
            && (is_package_url(id) || !is_iri(id))
            && facts.get("purl").is_none_or(|purl| purl != id)
        {
            facts.insert(format!("{KEPT}@id"), id.to_owned());
        }
        let Some(hashes) = &component.hashes else {
            return Ok(facts);
        };
        let hashes = hashes.as_object().ok_or("hashes: expected an object")?;
        let mut kept = Object::default();
        for (algorithm, value) in hashes {
            let text = value.as_text();
            let text = text.ok_or_else(|| format!("hashes: {algorithm}: expected a string"))?;
            if let Some(known) = found(&HASHES, algorithm) {
                facts.insert(format!("{HASH}{known}"), text.to_owned());
            } else {
                let detail = format!("{algorithm}: SPDX 3 does not have this algorithm");
                self.warn("openvex/unsupported-hash", location, detail);
                kept.insert(algorithm.clone(), value.clone());
            }
        }
        if kept.iter().next().is_some() {
            facts.insert(format!("{KEPT}hashes"), Json::Object(kept).to_string());
        }
        Ok(facts)
    }

    fn component(&mut self, component: &Component, location: &str) -> Result<String, String> {
        if component.id.is_none() && component.identifiers.is_none() {
            return Err(format!(
                "{location}: the component has no @id and no identifier"
            ));
        }
        let mut facts = self.facts(component, location)?;
        let id = component.id.as_deref();
        let own = id.filter(|id| is_iri(id) && !is_package_url(id));
        let content = format!("component {own:?} {facts:?}");
        let key = own.or(facts.get("purl").map(String::as_str));
        let key = key.unwrap_or(&content).to_owned();
        let known = self.components.entry(key.clone()).or_default();
        let agrees = |of: &&mut Known| {
            let mut facts = facts.iter();
            facts.all(|(name, value)| of.facts.get(name).is_none_or(|known| known == value))
        };
        if let Some(known) = known.iter_mut().find(agrees) {
            let named = |facts: &Facts| -> Vec<(String, String)> {
                let facts = facts.iter().filter(|(name, _)| !name.starts_with(KEPT));
                facts
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect()
            };
            if named(&known.facts) != named(&facts) {
                let detail = format!(
                    "{key}: another statement names this component with other identifiers or hashes, and the element has all of them"
                );
                self.warnings.push(Note {
                    pattern: "openvex/joined-component",
                    location: location.to_owned(),
                    detail,
                });
            }
            facts.retain(|name, _| !known.facts.contains_key(name));
            let is_unwritten = known.facts.is_empty();
            known.facts.extend(facts.clone());
            let iri = known.iri.clone();
            self.write_component(&iri, &facts, is_unwritten);
            return Ok(iri);
        }
        let generated = || format!("component-{}", digest(&[content.as_str()]));
        let wanted = own.map_or_else(|| self.elements.local(&generated()), str::to_owned);
        let iri = self.claim_iri(wanted, &content, location).iri;
        if let Some(own) = own.filter(|own| *own != iri) {
            facts.insert(format!("{KEPT}@id"), own.to_owned());
        }
        self.write_component(&iri, &facts, true);
        let known = self.components.entry(key).or_default();
        known.push(Known {
            iri: iri.clone(),
            facts,
        });
        Ok(iri)
    }

    fn write_component(&mut self, iri: &str, facts: &Facts, is_new: bool) {
        if facts.is_empty() {
            self.elements.refer_to_external(iri);
            return;
        }
        let node = if is_new {
            self.elements.element(iri, "software_Package")
        } else {
            Term::Iri(iri.into())
        };
        let purl = facts.get("purl");
        if let Some(purl) = purl {
            self.elements
                .typed(&node, "software_packageUrl", purl, "anyURI");
        }
        let kept_id = facts.get(&format!("{KEPT}@id"));
        let named = purl.and_then(|purl| name_and_version(purl));
        if let Some((name, version)) = named {
            self.elements.text(&node, "name", &name);
            if let Some(version) = version {
                self.elements
                    .text(&node, "software_packageVersion", &version);
            }
        } else if let Some(id) = kept_id.filter(|_| is_new) {
            self.elements.text(&node, "name", id);
        }
        for kind in ["cpe23", "cpe22"] {
            if let Some(cpe) = facts.get(kind) {
                self.elements.identifier(&node, kind, cpe);
            }
        }
        for (name, value) in facts {
            if let Some(algorithm) = name.strip_prefix(HASH) {
                self.elements.hash(&node, algorithm, value);
            }
        }
        let kept = facts.iter().filter(|(name, _)| name.starts_with(KEPT));
        let kept = kept.map(|(name, value)| (name.clone(), value.clone()));
        self.elements
            .keep_as_extension(&node, &kept.collect::<Vec<_>>());
    }
}
