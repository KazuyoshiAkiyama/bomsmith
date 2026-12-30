//! Reads OpenVEX 0.2 by sections 1 to 4 of `docs/development/mapping/spdx3-openvex.md`.

use std::collections::{HashMap, HashSet};

use bomsmith_convert::cdx_to_spdx3::{digest, to_utc};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::{Field, Record, Value, records, unread_keys};

use crate::elements::{Elements, Source, is_iri};
use crate::purl::name_and_version;
use crate::{Note, Read};

const KEPT: &str = "bomsmith:openvex:";
const CONTEXT: &str = "https://openvex.dev/ns/v0.2.";

const STATUSES: [(&str, &str, &str); 4] = [
    (
        "not_affected",
        "security_VexNotAffectedVulnAssessmentRelationship",
        "doesNotAffect",
    ),
    (
        "affected",
        "security_VexAffectedVulnAssessmentRelationship",
        "affects",
    ),
    (
        "fixed",
        "security_VexFixedVulnAssessmentRelationship",
        "fixedIn",
    ),
    (
        "under_investigation",
        "security_VexUnderInvestigationVulnAssessmentRelationship",
        "underInvestigationFor",
    ),
];

const JUSTIFICATIONS: [(&str, &str); 5] = [
    ("component_not_present", "componentNotPresent"),
    ("vulnerable_code_not_present", "vulnerableCodeNotPresent"),
    (
        "vulnerable_code_not_in_execute_path",
        "vulnerableCodeNotInExecutePath",
    ),
    (
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "vulnerableCodeCannotBeControlledByAdversary",
    ),
    (
        "inline_mitigations_already_exist",
        "inlineMitigationsAlreadyExist",
    ),
];

const HASHES: [(&str, &str); 11] = [
    ("md5", "md5"),
    ("sha1", "sha1"),
    ("sha-256", "sha256"),
    ("sha-384", "sha384"),
    ("sha-512", "sha512"),
    ("sha3-224", "sha3_224"),
    ("sha3-256", "sha3_256"),
    ("sha3-384", "sha3_384"),
    ("sha3-512", "sha3_512"),
    ("blake2b-256", "blake2b256"),
    ("blake2b-512", "blake2b512"),
];

records! {
    Document {
        context: Option<String> = "@context",
        id: Option<String> = "@id",
        author: Option<String> = "author",
        role: Option<String> = "role",
        timestamp: Option<String> = "timestamp",
        last_updated: Option<String> = "last_updated",
        version: Option<Json> = "version",
        tooling: Option<String> = "tooling",
        statements: Vec<Json> = "statements",
    }

    Statement {
        id: Option<String> = "@id",
        version: Option<Json> = "version",
        vulnerability: Option<Vulnerability> = "vulnerability",
        timestamp: Option<String> = "timestamp",
        last_updated: Option<String> = "last_updated",
        products: Vec<Component> = "products",
        status: Option<String> = "status",
        supplier: Option<String> = "supplier",
        status_notes: Option<String> = "status_notes",
        justification: Option<String> = "justification",
        impact_statement: Option<String> = "impact_statement",
        action_statement: Option<String> = "action_statement",
        action_statement_timestamp: Option<String> = "action_statement_timestamp",
    }

    Vulnerability {
        id: Option<String> = "@id",
        name: Option<String> = "name",
        description: Option<String> = "description",
        aliases: Vec<String> = "aliases",
    }

    Component {
        id: Option<String> = "@id",
        identifiers: Option<Identifiers> = "identifiers",
        hashes: Option<Json> = "hashes",
        subcomponents: Vec<Component> = "subcomponents",
    }

    Identifiers {
        purl: Option<String> = "purl",
        cpe23: Option<String> = "cpe23",
        cpe22: Option<String> = "cpe22",
    }
}

fn found<'t>(table: &[(&str, &'t str)], name: &str) -> Option<&'t str> {
    let mut rows = table.iter();
    rows.find(|(openvex, _)| *openvex == name).map(|row| row.1)
}

fn time(text: &str, field: &str) -> Result<String, String> {
    to_utc(text).ok_or_else(|| format!("{field}: {text:?} is no time of RFC 3339"))
}

fn is_package_url(text: &str) -> bool {
    text.starts_with("pkg:")
}

struct Reader {
    elements: Elements,
    timestamp: String,
    /// The IRIs in use, with the content that each one stands for.
    used: HashMap<String, String>,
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
        name,
        base,
        author: document.author.as_deref(),
        tooling: document.tooling.as_deref(),
        time: &timestamp,
        time_of_run,
    });
    let mut reader = Reader {
        elements,
        timestamp,
        used: HashMap::new(),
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
        statements: document.statements.len(),
        losses: reader.losses,
        warnings: reader.warnings,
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
        self.elements.keep(node, &present.collect::<Vec<_>>());
    }

    /// The IRI for this content: the wanted one, or a generated one when other content has it.
    fn iri_for(&mut self, wanted: String, content: &str, location: &str) -> String {
        let owner = self.used.entry(wanted.clone());
        if owner.or_insert_with(|| content.to_owned()) == content {
            return wanted;
        }
        let detail =
            format!("{wanted}: this IRI already stands for something else in the document");
        self.warn("openvex/id-used-twice", location, detail);
        let generated = self
            .elements
            .local(&format!("other-{}", digest(&[content])));
        self.used.insert(generated.clone(), content.to_owned());
        generated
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

        let mut products_of_part: Vec<(Option<String>, Vec<String>)> = Vec::new();
        for (place, product) in statement.products.iter().enumerate() {
            let location = format!("{location}/products/{place}");
            let name = self.component(product, &location)?;
            let mut parts = Vec::new();
            for (place, part) in product.subcomponents.iter().enumerate() {
                let location = format!("{location}/subcomponents/{place}");
                parts.push(Some(self.component(part, &location)?));
            }
            if parts.is_empty() {
                parts.push(None);
            }
            for part in parts {
                let mut entries = products_of_part.iter_mut();
                match entries.find(|(of, _)| *of == part) {
                    Some((_, products)) => products.push(name.clone()),
                    None => products_of_part.push((part, vec![name.clone()])),
                }
            }
        }

        let own = statement.id.as_ref().filter(|id| is_iri(id));
        if let Some(id) = statement.id.as_ref().filter(|_| own.is_none()) {
            let detail = format!("{id}: this is no IRI, so the statement has a generated one");
            self.warn("openvex/statement-id", location, detail);
        }
        let wanted = own.cloned();
        let wanted = wanted.unwrap_or_else(|| self.elements.local(&format!("statement-{number}")));
        let name = self.iri_for(wanted, location, location);
        let is_split = products_of_part.len() > 1;
        for (place, (part, products)) in products_of_part.iter().enumerate() {
            let name = if is_split {
                self.iri_for(format!("{name}-{}", place + 1), location, location)
            } else {
                name.clone()
            };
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
            self.values(&node, statement, status)?;
        }
        Ok(())
    }

    fn values(&mut self, node: &Term, statement: &Statement, status: &str) -> Result<(), String> {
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
            let name = elements.local(&format!("supplier-{}", digest(&[supplier.as_str()])));
            if !self.used.contains_key(&name) {
                elements.agent(&name, supplier);
                self.used.insert(name.clone(), supplier.clone());
            }
            elements.link(node, "suppliedBy", &name);
        }
        let justification = statement.justification.as_deref();
        let justification = justification
            .map(|name| {
                let found = found(&JUSTIFICATIONS, name);
                found.ok_or_else(|| format!("the justification {name:?} is unknown"))
            })
            .transpose()?;
        let mut kept = Vec::new();
        if status == "not_affected" {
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
            if let Some(action) = &statement.action_statement {
                elements.text(node, "security_actionStatement", action);
            }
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
        elements.keep(node, &kept.collect::<Vec<_>>());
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
        let iri = self.iri_for(wanted, &format!("vulnerability {name}"), &location);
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

    fn component(&mut self, component: &Component, location: &str) -> Result<String, String> {
        let identifiers = component.identifiers.clone().unwrap_or_default();
        let of_identifiers = [&identifiers.purl, &identifiers.cpe23, &identifiers.cpe22];
        let has_identifier = of_identifiers.iter().any(|value| value.is_some());
        let id = component.id.as_deref();
        let own = id.filter(|id| is_iri(id) && !is_package_url(id));
        if id.is_none() && !has_identifier {
            return Err(format!(
                "{location}: the component has no @id and no identifier"
            ));
        }
        if let Some(own) = own
            && !has_identifier
            && component.hashes.is_none()
        {
            self.elements.refer_to_external(own);
            return Ok(own.to_owned());
        }
        let content = Component {
            subcomponents: Vec::new(),
            ..component.clone()
        };
        let content = content.to_json().to_string();
        let generated = || format!("component-{}", digest(&[content.as_str()]));
        let wanted = own.map_or_else(|| self.elements.local(&generated()), str::to_owned);
        let is_new = !self.used.contains_key(&wanted);
        let iri = self.iri_for(wanted.clone(), &content, location);
        if !is_new && iri == wanted {
            return Ok(iri);
        }
        let node = self.elements.element(&iri, "software_Package");
        let purl_of_id = id.filter(|id| is_package_url(id));
        let purl = identifiers.purl.as_deref().or(purl_of_id);
        if let Some(purl) = purl {
            self.elements
                .typed(&node, "software_packageUrl", purl, "anyURI");
        }
        if let Some((name, version)) = purl.and_then(name_and_version) {
            self.elements.text(&node, "name", &name);
            if let Some(version) = version {
                self.elements
                    .text(&node, "software_packageVersion", &version);
            }
        }
        for (kind, cpe) in [("cpe23", &identifiers.cpe23), ("cpe22", &identifiers.cpe22)] {
            if let Some(cpe) = cpe {
                self.elements.identifier(&node, kind, cpe);
            }
        }
        if let Some(id) = id.filter(|id| !is_iri(id)) {
            let detail = format!("{id}: this is no IRI, so the component has a generated one");
            self.warn("openvex/component-id", location, detail);
            if purl.is_none() {
                self.elements.text(&node, "name", id);
            }
        }
        let is_written_elsewhere = |id: &&str| own.is_some() || purl == Some(*id);
        let other_id = id.filter(|id| !is_written_elsewhere(id));
        self.keep(&node, [("@id", other_id.map(str::to_owned))]);
        self.hashes(&node, component.hashes.as_ref(), location)?;
        Ok(iri)
    }

    fn hashes(&mut self, node: &Term, hashes: Option<&Json>, location: &str) -> Result<(), String> {
        let Some(hashes) = hashes else { return Ok(()) };
        let hashes = hashes.as_object().ok_or("hashes: expected an object")?;
        let mut kept = Object::default();
        for (algorithm, value) in hashes {
            let text = value.as_text();
            let text = text.ok_or_else(|| format!("hashes: {algorithm}: expected a string"))?;
            if let Some(known) = found(&HASHES, algorithm) {
                self.elements.hash(node, known, text);
            } else {
                let detail = format!("{algorithm}: SPDX 3 does not have this algorithm");
                self.warn("openvex/unsupported-hash", location, detail);
                kept.insert(algorithm.clone(), value.clone());
            }
        }
        let kept = kept
            .iter()
            .next()
            .map(|_| Json::Object(kept.clone()).to_string());
        self.keep(node, [("hashes", kept)]);
        Ok(())
    }
}
