use std::collections::{BTreeMap, BTreeSet};

use bomsmith_compare::document::{is_a, objects, types};
use bomsmith_compare::vulnerability_names;
use bomsmith_convert::cdx_to_spdx3::digest;
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::json::{self, Json, Number, Object};
use bomsmith_model::record::Value;
use bomsmith_model::vocabulary::{member, short};

use super::{
    Component, Document, HASHES, Identifiers, JUSTIFICATIONS, KEPT, STATUSES, Statement,
    Vulnerability,
};
use crate::claims::text;
use crate::csaf::{KEPT as CSAF, only_in_kept_value};
use crate::elements::BOMSMITH;
use crate::extract::lost_dependents;
use crate::source::{Source, WrittenOfVulnerability};
use crate::{Note, Report, Written};

const LOSS: &str = "spdx3-to-openvex/unsupported";

const WRITTEN_OF_STATEMENT: [&str; 16] = [
    "type",
    "creationInfo",
    "extension",
    "from",
    "to",
    "relationshipType",
    "security_assessedElement",
    "security_publishedTime",
    "security_modifiedTime",
    "security_vexVersion",
    "security_statusNotes",
    "security_justificationType",
    "security_impactStatement",
    "security_actionStatement",
    "security_actionStatementTime",
    "suppliedBy",
];

const WRITTEN_OF_VULNERABILITY: [&str; 6] = [
    "type",
    "creationInfo",
    "extension",
    "name",
    "description",
    "externalIdentifier",
];

struct Writer<'g> {
    source: Source<'g>,
    statement_texts_by_vulnerability: BTreeMap<Term, String>,
    without_purl: BTreeMap<String, String>,
}

fn openvex_name<'t>(table: &[(&'t str, &str)], spdx3: &str) -> Option<&'t str> {
    let row = table.iter().find(|(_, name)| *name == spdx3);
    row.map(|(openvex, _)| *openvex)
}

pub(crate) fn status_of(properties: &Properties) -> Option<&'static str> {
    let mut statuses = STATUSES.iter();
    let status = statuses.find(|(_, class, _)| is_a(properties, class));
    status.map(|(status, ..)| *status)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    OfSource,
    New,
}

pub fn write(graph: &Graph, identity: Identity) -> Result<Written, String> {
    let mut writer = Writer {
        source: Source {
            graph,
            loss_pattern: LOSS,
            report: Report::default(),
        },
        statement_texts_by_vulnerability: BTreeMap::new(),
        without_purl: BTreeMap::new(),
    };
    let mut statements = Vec::new();
    let mut infos = BTreeSet::new();
    let mut vulnerabilities = BTreeSet::new();
    for (node, properties) in &graph.nodes {
        let Some(status) = status_of(properties) else {
            continue;
        };
        if text(properties, "security_withdrawnTime").is_some() {
            writer
                .source
                .lose(node, "the statement was withdrawn".to_owned());
            continue;
        }
        let statement = writer.statement(node, properties, status)?;
        infos.extend(objects(properties, "creationInfo").cloned());
        vulnerabilities.extend(objects(properties, "from").cloned());
        statements.push((statement.timestamp.clone(), node, statement));
    }
    if statements.is_empty() {
        return Err("no VEX statement is in the document".to_owned());
    }
    writer.lose_others(&vulnerabilities);
    writer
        .source
        .report
        .losses
        .extend(lost_dependents(graph, LOSS));
    statements.sort_unstable_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let contents: Vec<_> = statements
        .iter()
        .map(|(.., statement)| statement.to_json().to_string())
        .collect();
    let generated = uuid_v8(&digest(&contents));
    let document = writer.document(&infos, generated, identity);
    let document = Document {
        statements: statements.iter().map(|(.., of)| of.to_json()).collect(),
        ..document
    };
    writer.source.report.statement_count = statements.len();
    for (product, cpes) in &writer.without_purl {
        writer.source.report.warnings.push(Note {
            pattern: "spdx3-to-openvex/no-purl",
            location: product.clone(),
            detail: if cpes.is_empty() {
                "a scanner cannot match this product, because it has no Package URL".to_owned()
            } else {
                format!("the product has no Package URL. Its CPE is {cpes}")
            },
        });
    }
    let order = ["@context", "@id", "author", "role", "timestamp"];
    Ok(Written {
        text: document.to_json().pretty(&order),
        report: writer.source.report,
    })
}

fn uuid_v8(seed: &str) -> String {
    let hex = digest(&["a", seed]) + &digest(&["b", seed]);
    let (a, b, c, d, e) = (
        &hex[..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..],
    );
    format!("urn:uuid:{a}-{b}-8{c}-8{d}-{e}")
}

impl<'g> Writer<'g> {
    fn lose_others(&mut self, written: &BTreeSet<Term>) {
        for (node, properties) in &self.source.graph.nodes {
            for (name, value) in self.source.kept_values(properties, CSAF) {
                for detail in only_in_kept_value(&name, &value) {
                    self.source.lose(node, format!("{CSAF}{name}: {detail}"));
                }
            }
            let class = types(properties).map(|class| short(&key(class)));
            let Some(class) = class
                .into_iter()
                .find(|class| class.starts_with("security_"))
            else {
                continue;
            };
            if class == "security_Vulnerability" {
                if written.contains(node) {
                    let texts = self.statement_texts_by_vulnerability.get(node);
                    let texts = texts.cloned().unwrap_or_default();
                    let written = WrittenOfVulnerability {
                        properties: &WRITTEN_OF_VULNERABILITY,
                        of_identifier: &[],
                    };
                    self.source
                        .lose_rest_of_vulnerability(node, &written, &texts);
                } else {
                    let name = &vulnerability_names(self.source.graph, node)[0];
                    self.source
                        .lose(node, format!("{name}: no VEX statement is about it"));
                }
            } else if status_of(properties).is_none() {
                let class = class.trim_start_matches("security_").to_owned();
                self.source.lose(node, class);
            }
        }
    }

    fn document(
        &mut self,
        infos: &BTreeSet<Term>,
        generated: String,
        identity: Identity,
    ) -> Document {
        let mut authors = Vec::new();
        let mut tools = Vec::new();
        let mut created = None;
        let is_bomsmith = |name: &String| name == BOMSMITH;
        for info in infos
            .iter()
            .filter_map(|info| self.source.graph.nodes.get(info))
        {
            created = created.max(text(info, "created"));
            for (property, names) in [("createdBy", &mut authors), ("createdUsing", &mut tools)] {
                for name in objects(info, property).map(|node| self.source.agent(node)) {
                    if !is_bomsmith(&name) && !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
        }
        if authors.len() > 1 {
            self.source.report.warnings.push(Note {
                pattern: "spdx3-to-openvex/several-authors",
                location: "/author".to_owned(),
                detail: "the statements have several authors, and OpenVEX has one place for all"
                    .to_owned(),
            });
        }
        let source = self.source.vex_document();
        let source = source.filter(|_| identity == Identity::OfSource);
        let locator = source.and_then(|document| {
            let references = self.source.below(document, "externalRef");
            let is_vex = |of: &&&Properties| {
                let kind = text(of, "externalRefType");
                kind.is_some_and(|kind| kind.ends_with("vulnerabilityExploitabilityAssessment"))
            };
            text(references.iter().find(is_vex)?, "locator")
        });
        let mut kept = source
            .map(|of| self.source.kept(of, KEPT))
            .unwrap_or_default();
        let version = kept.remove("version").and_then(|text| natural(&text));
        Document {
            context: Some("https://openvex.dev/ns/v0.2.0".to_owned()),
            id: Some(locator.unwrap_or(generated)),
            author: Some(match authors.is_empty() {
                true => "NOASSERTION".to_owned(),
                false => authors.join(", "),
            }),
            role: kept.remove("role"),
            timestamp: created,
            last_updated: kept.remove("last_updated"),
            version: Some(version.unwrap_or_else(|| Json::Number(Number::from_count(1)))),
            tooling: (!tools.is_empty()).then(|| tools.join(", ")),
            statements: Vec::new(),
        }
    }

    fn statement(
        &mut self,
        node: &Term,
        properties: &'g Properties,
        status: &str,
    ) -> Result<Statement, String> {
        self.source
            .lose_other_properties(node, properties, &WRITTEN_OF_STATEMENT);
        self.source.lose_extensions(node, properties);
        let version = text(properties, "security_vexVersion");
        let natural_version = version.as_deref().and_then(natural);
        if let Some(version) = version.filter(|_| natural_version.is_none()) {
            self.source.lose(node, format!("vexVersion: {version}"));
        }
        let created = self.source.below(properties, "creationInfo");
        let created = created.first().and_then(|info| text(info, "created"));
        let justification = text(properties, "security_justificationType");
        let justification = justification.and_then(|iri| {
            let name = member("security_VexJustificationType", &iri)?;
            openvex_name(&JUSTIFICATIONS, name)
        });
        let mut kept = self.source.kept(properties, KEPT);
        let mut value = |property, name| text(properties, property).or_else(|| kept.remove(name));
        let statement = Statement {
            id: matches!(node, Term::Iri(_)).then(|| key(node).into_owned()),
            version: natural_version,
            timestamp: text(properties, "security_publishedTime").or(created),
            last_updated: text(properties, "security_modifiedTime"),
            status: Some(status.to_owned()),
            status_notes: text(properties, "security_statusNotes"),
            impact_statement: value("security_impactStatement", "impact_statement"),
            action_statement: value("security_actionStatement", "action_statement"),
            action_statement_timestamp: value(
                "security_actionStatementTime",
                "action_statement_timestamp",
            ),
            justification: justification
                .map(str::to_owned)
                .or_else(|| kept.remove("justification")),
            supplier: objects(properties, "suppliedBy")
                .next()
                .map(|agent| self.source.agent(agent)),
            vulnerability: None,
            products: Vec::new(),
        };
        let has_reason = statement.justification.is_some() || statement.impact_statement.is_some();
        let missing = match status {
            "not_affected" if !has_reason => Some("a justification or an impact statement"),
            "affected" if statement.action_statement.is_none() => Some("an action statement"),
            _ => None,
        };
        if let Some(missing) = missing {
            self.source.report.warnings.push(Note {
                pattern: "spdx3-to-openvex/missing-reason",
                location: key(node).into_owned(),
                detail: format!("OpenVEX requires {missing} for the status {status}"),
            });
        }
        let vulnerability = objects(properties, "from").next();
        let vulnerability = vulnerability
            .ok_or_else(|| format!("{}: the statement has no vulnerability", key(node)))?;
        let texts = self
            .statement_texts_by_vulnerability
            .entry(vulnerability.clone())
            .or_default();
        for text in [
            &statement.impact_statement,
            &statement.action_statement,
            &statement.status_notes,
        ]
        .into_iter()
        .flatten()
        {
            texts.push_str(text);
            texts.push('\n');
        }
        let part = objects(properties, "security_assessedElement").next();
        let mut products = Vec::new();
        for product in objects(properties, "to") {
            let mut component = self.component(product);
            if component
                .identifiers
                .as_ref()
                .is_none_or(|of| of.purl.is_none())
            {
                let of = component.identifiers.as_ref();
                let cpe = of.and_then(|of| of.cpe23.clone().or(of.cpe22.clone()));
                let product = key(product).into_owned();
                self.without_purl.insert(product, cpe.unwrap_or_default());
            }
            let part = part.filter(|part| *part != product);
            component.subcomponents = part.map(|part| self.component(part)).into_iter().collect();
            if !products.contains(&component) {
                products.push(component);
            }
        }
        if products.is_empty() {
            return Err(format!("{}: the statement has no product", key(node)));
        }
        Ok(Statement {
            vulnerability: Some(self.vulnerability(vulnerability)),
            products,
            ..statement
        })
    }

    fn vulnerability(&self, node: &Term) -> Vulnerability {
        let id = matches!(node, Term::Iri(_)).then(|| key(node).into_owned());
        let Some(properties) = self.source.graph.nodes.get(node) else {
            return Vulnerability {
                name: id.clone(),
                id,
                ..Vulnerability::default()
            };
        };
        let mut names = Vec::new();
        for wanted in ["cve", "securityOther"] {
            names.extend(self.source.identifiers(properties, wanted));
        }
        let name = text(properties, "name").or_else(|| names.first().cloned());
        let name = name.or_else(|| id.clone());
        let mut aliases: Vec<String> = Vec::new();
        for alias in names {
            if name.as_ref() != Some(&alias) && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
        Vulnerability {
            id,
            name,
            description: text(properties, "description"),
            aliases,
        }
    }

    fn component(&self, node: &Term) -> Component {
        let own = key(node).into_owned();
        let Some(properties) = self.source.graph.nodes.get(node) else {
            return Component {
                id: Some(own),
                ..Component::default()
            };
        };
        let mut kept = self.source.kept(properties, KEPT);
        let identifier = |wanted: &str| {
            let found = self.source.identifiers(properties, wanted);
            found.into_iter().next()
        };
        let purl = self.source.purl(properties).or_else(|| kept.remove("purl"));
        let identifiers = Identifiers {
            purl,
            cpe23: identifier("cpe23").or_else(|| kept.remove("cpe23")),
            cpe22: identifier("cpe22").or_else(|| kept.remove("cpe22")),
        };
        let mut hashes = Object::default();
        if let Some(kept) = kept.remove("hashes") {
            let kept = json::parse(kept.as_bytes()).ok();
            hashes.extend(
                kept.iter()
                    .filter_map(Json::as_object)
                    .flat_map(Object::clone),
            );
        }
        for hash in self.source.below(properties, "verifiedUsing") {
            let algorithm = text(hash, "algorithm");
            let algorithm = algorithm
                .as_deref()
                .and_then(|of| member("HashAlgorithm", of));
            let algorithm = algorithm.and_then(|name| openvex_name(&HASHES, name));
            if let Some((algorithm, value)) = algorithm.zip(text(hash, "hashValue")) {
                hashes.insert(algorithm.to_owned(), value.as_str().into());
            }
        }
        Component {
            id: Some(
                kept.remove("@id")
                    .or_else(|| identifiers.purl.clone())
                    .unwrap_or(own),
            ),
            identifiers: (identifiers != Identifiers::default()).then_some(identifiers),
            hashes: (hashes.iter().next().is_some()).then_some(Json::Object(hashes)),
            subcomponents: Vec::new(),
        }
    }
}

fn natural(text: &str) -> Option<Json> {
    let is_natural = !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit());
    (is_natural && !text.is_empty()).then(|| Json::Number(Number::from_json(text)))
}
