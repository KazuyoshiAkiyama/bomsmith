use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_convert::cdx_to_spdx3::{digest, percent_encode};
use bomsmith_model::graph::Term;
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::{Value, unread_keys};

use super::products::{Products, Target, keep};
use super::{CATEGORY, LISTS_BY_PRECEDENCE, Remark, Tree, VERSION, Vulnerability, category};
use crate::elements::{Elements, Source, is_iri};
use crate::openvex::{JUSTIFICATIONS, STATUSES};
use crate::{Note, Read, Report, found, time};

const WRITTEN_FOR_EACH_PRODUCT: [&str; 3] = ["product_status", "flags", "scores"];
pub(super) const SEVERITIES: [(&str, &str); 5] = [
    ("NONE", "none"),
    ("LOW", "low"),
    ("MEDIUM", "medium"),
    ("HIGH", "high"),
    ("CRITICAL", "critical"),
];
const WRITTEN_OF_CVSS: [&str; 4] = ["version", "vectorString", "baseScore", "baseSeverity"];
/// The fields of the CVSS schemas, with the name of the metric in the vector.
const METRICS: [(&str, &str); 28] = [
    ("accessComplexity", "AC"),
    ("accessVector", "AV"),
    ("attackComplexity", "AC"),
    ("attackVector", "AV"),
    ("authentication", "Au"),
    ("availabilityImpact", "A"),
    ("availabilityRequirement", "AR"),
    ("collateralDamagePotential", "CDP"),
    ("confidentialityImpact", "C"),
    ("confidentialityRequirement", "CR"),
    ("exploitCodeMaturity", "E"),
    ("exploitability", "E"),
    ("integrityImpact", "I"),
    ("integrityRequirement", "IR"),
    ("modifiedAttackComplexity", "MAC"),
    ("modifiedAttackVector", "MAV"),
    ("modifiedAvailabilityImpact", "MA"),
    ("modifiedConfidentialityImpact", "MC"),
    ("modifiedIntegrityImpact", "MI"),
    ("modifiedPrivilegesRequired", "MPR"),
    ("modifiedScope", "MS"),
    ("modifiedUserInteraction", "MUI"),
    ("privilegesRequired", "PR"),
    ("remediationLevel", "RL"),
    ("reportConfidence", "RC"),
    ("scope", "S"),
    ("targetDistribution", "TD"),
    ("userInteraction", "UI"),
];

struct Reader {
    elements: Elements,
    version: Option<String>,
    published: String,
    updated: String,
    names: HashSet<String>,
    report: Report,
}

#[derive(Default)]
struct Reasons<'v> {
    justifications: HashMap<&'v str, &'static str>,
    impacts: HashMap<&'v str, Vec<&'v Remark>>,
    remediations: HashMap<&'v str, Vec<&'v Remark>>,
}

/// The file name that section 5.1 of CSAF 2.0 derives from `tracking.id`.
pub(super) fn file_name(tracking_id: &str) -> String {
    let mut name = String::new();
    for c in tracking_id.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || "+-".contains(c) {
            name.push(c);
        } else if !name.ends_with('_') {
            name.push('_');
        }
    }
    name + ".json"
}

fn text_at<'j>(json: &'j Json, path: &[&str]) -> Option<&'j str> {
    let mut path = path.iter();
    path.try_fold(json, |json, field| json.get(field))?
        .as_text()
}

/// The abbreviations of the values begin with the first letter of the value.
fn is_in_vector(field: &str, value: &Json, vector: &str) -> bool {
    let value = value.as_text().unwrap_or_default();
    if value == "NOT_DEFINED" {
        return true;
    }
    let mut metrics = vector.split('/').filter_map(|part| part.split_once(':'));
    let metric = found(&METRICS, field);
    let of_vector = metrics.find(|(name, _)| Some(*name) == metric);
    of_vector.is_some_and(|(_, of_vector)| of_vector.chars().next() == value.chars().next())
}

fn self_reference(document: &Json) -> Option<&str> {
    let references = document.get("references")?.as_array()?;
    let of_self = |of: &&Json| text_at(of, &["category"]) == Some("self");
    text_at(references.iter().find(of_self)?, &["url"])
}

pub fn read(bytes: &[u8], time_of_run: &str) -> Result<Read, String> {
    let json = json::parse(bytes)?;
    let document = json.get("document").ok_or("no /document")?;
    let category = category(&json).ok_or("no /document/category")?;
    if category != CATEGORY {
        return Err(format!("the category {category:?} is not {CATEGORY}"));
    }
    let version = text_at(document, &["csaf_version"]).unwrap_or_default();
    if version != VERSION {
        return Err(format!("the csaf_version {version:?} is not {VERSION}"));
    }
    let time_of = |field: &str| {
        let text = text_at(document, &["tracking", field]);
        text.map(|text| time(text, field)).transpose()
    };
    let first = time_of("initial_release_date")?;
    let last = time_of("current_release_date")?;
    let missing = "no /document/tracking/current_release_date";
    let updated = last.or(first.clone()).ok_or(missing)?;
    let published = first.unwrap_or_else(|| updated.clone());

    let namespace = text_at(document, &["publisher", "namespace"]);
    let namespace = namespace.filter(|of| is_iri(of) && !of.contains(['#', '?']));
    let id = text_at(document, &["tracking", "id"]);
    let base = namespace.zip(id).map_or_else(
        || format!("urn:bomsmith:csaf:{}", digest(&[json.to_string().as_str()])),
        |(namespace, id)| {
            let namespace = namespace.trim_end_matches('/');
            format!("{namespace}/csaf/{}/{}", digest(&[id]), file_name(id))
        },
    );
    let engine = ["tracking", "generator", "engine"];
    let engine = ["name", "version"].map(|field| {
        let path = [engine[0], engine[1], engine[2], field];
        text_at(document, &path)
    });
    let engine: Vec<&str> = engine.into_iter().flatten().collect();
    let engine = (!engine.is_empty()).then(|| engine.join(" "));
    let mut elements = Elements::new(&Source {
        document_id: self_reference(document).unwrap_or(&base),
        base: base.clone(),
        author: text_at(document, &["publisher", "name"]).map(|name| ("Organization", name)),
        tooling: engine.as_deref(),
        time: &updated,
        time_of_run,
    });
    let node = elements.document();
    if let Some(title) = text_at(document, &["title"]) {
        elements.text(&node, "name", title);
    }

    let tree = json.get("product_tree");
    let read_tree = tree.map(Tree::from_json).transpose();
    let read_tree = read_tree.map_err(|e| format!("/product_tree: {e}"))?;
    let read_tree = read_tree.unwrap_or_default();
    let mut kept = vec![("document".to_owned(), document.to_string())];
    let groups = tree.and_then(|tree| tree.get("product_groups"));
    kept.extend(groups.map(|groups| ("product_groups".to_owned(), groups.to_string())));
    keep(&node, kept, &mut elements);
    let mut products = Products::read(&read_tree, &mut elements)?;
    let warnings = std::mem::take(&mut products.warnings);
    let losses = std::mem::take(&mut products.losses);
    let mut reader = Reader {
        elements,
        version: text_at(document, &["tracking", "version"]).map(str::to_owned),
        published,
        updated,
        names: HashSet::new(),
        report: Report {
            warnings,
            losses,
            ..Report::default()
        },
    };
    let mut unread = Vec::new();
    if let Some(tree) = tree {
        unread_keys(tree, &read_tree.to_json(), "/product_tree", &mut unread);
    }
    if let Some(top) = json.as_object() {
        let known = ["document", "product_tree", "vulnerabilities"];
        let others = top.iter().filter(|(key, _)| !known.contains(&key.as_str()));
        unread.extend(others.map(|(key, value)| (format!("/{key}"), key.as_str(), value)));
    }
    for (location, _, value) in unread {
        reader.lose("csaf-to-spdx3/unknown-field", location, value.to_string());
    }
    let vulnerabilities = json.get("vulnerabilities");
    let vulnerabilities = vulnerabilities.map(|of| of.as_array().ok_or("expected an array"));
    let vulnerabilities = vulnerabilities.transpose();
    let vulnerabilities = vulnerabilities.map_err(|e| format!("/vulnerabilities: {e}"))?;
    for (place, json) in vulnerabilities.into_iter().flatten().enumerate() {
        let location = format!("/vulnerabilities/{place}");
        let vulnerability =
            Vulnerability::from_json(json).map_err(|e| format!("{location}: {e}"))?;
        reader.vulnerability(json, &vulnerability, &products, place + 1, &location)?;
    }
    if reader.report.statement_count == 0 {
        return Err("the document has no product in a product_status".to_owned());
    }
    Ok(Read {
        graph: reader.elements.finish(),
        report: reader.report,
    })
}

impl Reader {
    fn lose(&mut self, pattern: &'static str, location: String, detail: String) {
        self.report.losses.push(Note {
            pattern,
            location,
            detail,
        });
    }

    fn vulnerability(
        &mut self,
        json: &Json,
        vulnerability: &Vulnerability,
        products: &Products,
        number: usize,
        location: &str,
    ) -> Result<(), String> {
        let first_id = vulnerability.ids.iter().find_map(|id| id.text.as_ref());
        let name = vulnerability.cve.as_ref().or(first_id);
        let name = name.or(vulnerability.title.as_ref());
        let name = name.ok_or_else(|| format!("{location}: no cve, no ids, and no title"))?;
        let mut iri = self
            .elements
            .local(&format!("vulnerability-{}", percent_encode(name)));
        while !self.names.insert(iri.clone()) {
            iri = format!("{iri}-{number}");
        }
        let node = self.elements.element(&iri, "security_Vulnerability");
        self.elements.text(&node, "name", name);
        self.write_vulnerability(&node, vulnerability, location)?;

        let mut kept = json.as_object().cloned().unwrap_or_default();
        for field in WRITTEN_FOR_EACH_PRODUCT {
            kept.remove(field);
        }
        if let Some(threats) = json.get("threats").and_then(Json::as_array) {
            let others = threats.iter();
            let others = others.filter(|of| text_at(of, &["category"]) != Some("impact"));
            let others: Vec<Json> = others.cloned().collect();
            kept.remove("threats");
            if !others.is_empty() {
                kept.insert("threats".to_owned(), Json::Array(others));
            }
        }
        let mut unread = Vec::new();
        unread_keys(json, &vulnerability.to_json(), location, &mut unread);
        for (place, _, value) in unread {
            let field = place[location.len()..].trim_start_matches('/');
            let field = field.split('/').next().unwrap_or_default();
            if kept.get(field).is_none() || is_impact(json, field, &place, location) {
                self.lose("csaf-to-spdx3/unknown-field", place, value.to_string());
            }
        }
        let kept = Json::Object(kept).to_string();
        let kept = vec![("vulnerability".to_owned(), kept)];
        keep(&node, kept, &mut self.elements);

        self.statements(vulnerability, products, &iri, number, location)?;
        self.scores(vulnerability, products, &iri, number, location)
    }

    fn write_vulnerability(
        &mut self,
        node: &Term,
        vulnerability: &Vulnerability,
        location: &str,
    ) -> Result<(), String> {
        let elements = &mut self.elements;
        if let Some(cve) = &vulnerability.cve {
            elements.identifier(node, "cve", cve);
        }
        for id in &vulnerability.ids {
            let Some(text) = &id.text else { continue };
            if vulnerability.cve.as_ref() == Some(text) {
                continue;
            }
            let is_cve = text.starts_with("CVE-");
            let kind = if is_cve { "cve" } else { "securityOther" };
            let part = elements.identifier(node, kind, text);
            if let Some(system) = &id.system_name {
                elements.text(&part, "issuingAuthority", system);
            }
        }
        for field in ["description", "summary"] {
            let mut notes = vulnerability.notes.iter();
            let note = notes.find(|note| note.category.as_deref() == Some(field));
            if let Some(text) = note.and_then(|note| note.text.as_ref()) {
                elements.text(node, field, text);
            }
        }
        if let Some(date) = &vulnerability.release_date {
            let date = time(date, "release_date").map_err(|e| format!("{location}: {e}"))?;
            elements.typed(node, "security_publishedTime", &date, "dateTimeStamp");
        }
        for reference in &vulnerability.references {
            let Some(url) = &reference.url else { continue };
            let part = elements.part(node, "externalRef", "ExternalRef");
            let kind = match reference.category.as_deref() {
                Some("self") => "ExternalRefType/securityAdvisory",
                _ => "ExternalRefType/securityOther",
            };
            elements.value(&part, "externalRefType", kind);
            elements.text(&part, "locator", url);
            if let Some(summary) = &reference.summary {
                elements.text(&part, "comment", summary);
            }
        }
        Ok(())
    }

    fn reasons_and_losses<'v>(
        &mut self,
        vulnerability: &'v Vulnerability,
        products: &'v Products,
        statuses: &BTreeMap<&str, BTreeSet<&str>>,
        location: &str,
    ) -> Result<Reasons<'v>, String> {
        let mut reasons = Reasons::default();
        let none = BTreeSet::new();
        let of_status = |status: &str| statuses.get(status).unwrap_or(&none);
        let (not_affected, affected) = (of_status("not_affected"), of_status("affected"));
        for (place, flag) in vulnerability.flags.iter().enumerate() {
            let location = format!("{location}/flags/{place}");
            let label = flag.label.as_deref().unwrap_or_default();
            let justification = found(&JUSTIFICATIONS, label)
                .ok_or_else(|| format!("{location}: the label {label:?} is unknown"))?;
            let ids = products.expanded(&flag.product_ids, &flag.group_ids, &location)?;
            self.lose_unused("flag", label, &ids, not_affected, &location);
            if let Some(date) = &flag.date {
                self.lose("csaf-to-spdx3/date-of-flag", location.clone(), date.clone());
            }
            for id in ids {
                let first = *reasons.justifications.entry(id).or_insert(justification);
                if first != justification {
                    let detail = format!("{id}: {label}: another flag is for the same product");
                    self.lose("csaf-to-spdx3/second-flag", location.clone(), detail);
                }
            }
        }
        let mut places: Vec<(String, &Remark)> = Vec::new();
        for (place, threat) in vulnerability.threats.iter().enumerate() {
            let location = format!("{location}/threats/{place}");
            let ids = products.expanded(&threat.product_ids, &threat.group_ids, &location)?;
            if threat.category.as_deref() != Some("impact") {
                continue;
            }
            let details = threat.details.as_deref().unwrap_or_default();
            self.lose_unused("impact", details, &ids, not_affected, &location);
            for id in ids {
                reasons.impacts.entry(id).or_default().push(threat);
            }
            places.push((location, threat));
        }
        for (location, threat) in places {
            let Some(date) = &threat.date else { continue };
            let at = |e| format!("{location}: {e}");
            let own = Some(time(date, "date").map_err(at)?);
            let mut of_products = Vec::new();
            for (id, impacts) in &reasons.impacts {
                if impacts.iter().any(|of| std::ptr::eq(*of, threat)) && latest(impacts)? != own {
                    of_products.push(*id);
                }
            }
            of_products.sort_unstable();
            if !of_products.is_empty() {
                let detail = format!("{date}: a later impact is for {}", of_products.join(", "));
                self.lose("csaf-to-spdx3/date-of-impact", location, detail);
            }
        }
        for (place, remediation) in vulnerability.remediations.iter().enumerate() {
            let location = format!("{location}/remediations/{place}");
            let (ids, groups) = (&remediation.product_ids, &remediation.group_ids);
            for id in products.expanded(ids, groups, &location)? {
                if affected.contains(id) {
                    let of_product = reasons.remediations.entry(id).or_default();
                    of_product.push(remediation);
                }
            }
        }
        Ok(reasons)
    }

    fn lose_unused(
        &mut self,
        kind: &str,
        text: &str,
        ids: &[&str],
        used: &BTreeSet<&str>,
        location: &str,
    ) {
        let unused: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| !used.contains(id))
            .collect();
        let detail = if ids.is_empty() {
            format!("{kind} {text:?}: it names no product")
        } else if !unused.is_empty() {
            let unused = unused.join(", ");
            format!("{kind} {text:?}: these products are not in known_not_affected: {unused}")
        } else {
            return;
        };
        self.lose("csaf-to-spdx3/unused-reason", location.to_owned(), detail);
    }

    fn statements(
        &mut self,
        vulnerability: &Vulnerability,
        products: &Products,
        iri: &str,
        number: usize,
        location: &str,
    ) -> Result<(), String> {
        let location = format!("{location}/product_status");
        let mut lists: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        if let Some(status) = &vulnerability.product_status {
            let status = status.as_object();
            let status = status.ok_or_else(|| format!("{location}: expected an object"))?;
            for (list, ids) in status {
                if found(&LISTS_BY_PRECEDENCE, list).is_none() {
                    return Err(format!("{location}/{list}: the list is unknown"));
                }
                let expected = || format!("{location}/{list}: expected an array");
                let ids = ids.as_array().ok_or_else(expected)?.iter();
                let ids = ids.map(|id| id.as_text().ok_or("expected a product id"));
                let ids = ids.collect::<Result<Vec<&str>, _>>();
                lists.insert(list, ids.map_err(|e| format!("{location}/{list}: {e}"))?);
            }
        }
        let mut of_status: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (list, ids) in &lists {
            let status = found(&LISTS_BY_PRECEDENCE, list).unwrap_or_default();
            of_status.entry(status).or_default().extend(ids);
        }
        let place = location.trim_end_matches("/product_status");
        let reasons = self.reasons_and_losses(vulnerability, products, &of_status, place)?;
        for (list, status) in LISTS_BY_PRECEDENCE {
            for id in lists.remove(list).unwrap_or_default() {
                let location = format!("{location}/{list}");
                let target = products.target(id, &location)?;
                if of_status
                    .get_mut(status)
                    .is_some_and(|left| left.remove(id))
                {
                    let name = format!("statement-{number}-{list}-{}", percent_encode(id));
                    let node = self.statement(&name, status, iri, target);
                    if ![
                        "known_not_affected",
                        "known_affected",
                        "fixed",
                        "under_investigation",
                    ]
                    .contains(&list)
                    {
                        let notes = format!("CSAF product status: {list}");
                        self.elements.text(&node, "security_statusNotes", &notes);
                    }
                    self.write_reasons(&node, id, status, &reasons, &location)?;
                } else {
                    let detail = format!("{id}: an earlier list gives it the same status");
                    self.lose("csaf-to-spdx3/second-list", location, detail);
                }
            }
        }
        Ok(())
    }

    fn statement(
        &mut self,
        name: &str,
        status: &str,
        vulnerability: &str,
        target: &Target,
    ) -> Term {
        self.report.statement_count += 1;
        let row = STATUSES.iter().find(|(openvex, ..)| *openvex == status);
        let (_, class, kind) = row.copied().unwrap_or_default();
        let elements = &mut self.elements;
        let node = elements.statement(&elements.local(name), class);
        write_ends(elements, &node, kind, vulnerability, target);
        for (property, time) in [
            ("security_publishedTime", &self.published),
            ("security_modifiedTime", &self.updated),
        ] {
            elements.typed(&node, property, time, "dateTimeStamp");
        }
        if let Some(version) = &self.version {
            elements.text(&node, "security_vexVersion", version);
        }
        node
    }

    fn write_reasons(
        &mut self,
        node: &Term,
        id: &str,
        status: &str,
        reasons: &Reasons,
        location: &str,
    ) -> Result<(), String> {
        let at = |e: String| format!("{location}: {id:?}: {e}");
        let elements = &mut self.elements;
        let mut write = |of: &[&Remark], text: &str, time: &str, lines: Vec<String>| {
            elements.text(node, text, &lines.join("\n"));
            if let Some(date) = latest(of).map_err(at)? {
                elements.typed(node, time, &date, "dateTimeStamp");
            }
            Ok::<_, String>(())
        };
        let details = |of: &Remark| of.details.clone().unwrap_or_default();
        match status {
            "not_affected" => {
                let impacts = reasons.impacts.get(id);
                if let Some(impacts) = impacts {
                    let lines = impacts.iter().map(|of| details(of)).collect();
                    let time = "security_impactStatementTime";
                    write(impacts, "security_impactStatement", time, lines)?;
                }
                match reasons.justifications.get(id) {
                    Some(justification) => {
                        let value = format!("security_VexJustificationType/{justification}");
                        elements.value(node, "security_justificationType", &value);
                    }
                    None if impacts.is_none() => {
                        let needed = "a flag or a threat with the category impact";
                        return Err(at(format!("a product that is not affected needs {needed}")));
                    }
                    None => {}
                }
            }
            "affected" => {
                let remediations = reasons.remediations.get(id);
                let needed = "an affected product needs a remediation";
                let remediations = remediations.ok_or_else(|| at(needed.to_owned()))?;
                let line = |of: &&Remark| {
                    let category = of.category.as_deref().unwrap_or_default();
                    format!("{category}: {}", details(of))
                };
                let lines = remediations.iter().map(line).collect();
                let time = "security_actionStatementTime";
                write(remediations, "security_actionStatement", time, lines)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn scores(
        &mut self,
        vulnerability: &Vulnerability,
        products: &Products,
        iri: &str,
        number: usize,
        location: &str,
    ) -> Result<(), String> {
        for (place, score) in vulnerability.scores.iter().enumerate() {
            let location = format!("{location}/scores/{place}");
            if score.products.is_empty() {
                let detail = "a score that names no product".to_owned();
                self.lose("csaf-to-spdx3/unused-score", location, detail);
                continue;
            }
            let of_versions = [("cvss_v2", &score.cvss_v2), ("cvss_v3", &score.cvss_v3)];
            for (field, cvss) in of_versions {
                let Some(cvss) = cvss else { continue };
                let location = format!("{location}/{field}");
                let base_score = cvss.get("baseScore");
                let base_score = base_score.filter(|score| matches!(score, Json::Number(_)));
                let expected = || format!("{location}: expected a number as baseScore");
                let base_score = base_score.ok_or_else(expected)?.to_string();
                let vector = text_at(cvss, &["vectorString"]);
                let vector = vector.ok_or_else(|| format!("{location}: no vectorString"))?;
                let severity = text_at(cvss, &["baseSeverity"]);
                let severity = severity.and_then(|severity| found(&SEVERITIES, severity));
                let class = match field {
                    "cvss_v2" => "security_CvssV2VulnAssessmentRelationship",
                    _ if severity.is_none() => {
                        return Err(format!("{location}: no baseSeverity of CVSS 3"));
                    }
                    _ => "security_CvssV3VulnAssessmentRelationship",
                };
                for (name, value) in cvss.as_object().into_iter().flat_map(Object::iter) {
                    let is_written = WRITTEN_OF_CVSS.contains(&name.as_str())
                        || is_in_vector(name, value, vector);
                    if !is_written {
                        let location = format!("{location}/{name}");
                        self.lose("csaf-to-spdx3/unsupported", location, value.to_string());
                    }
                }
                for id in &score.products {
                    let target = products.target(id, &location)?;
                    let elements = &mut self.elements;
                    let name = format!("score-{number}-{place}-{field}-{}", percent_encode(id));
                    let node = elements.element(&elements.local(&name), class);
                    write_ends(elements, &node, "hasAssessmentFor", iri, target);
                    elements.typed(&node, "security_score", &base_score, "decimal");
                    elements.text(&node, "security_vectorString", vector);
                    if let Some(severity) = severity.filter(|_| field == "cvss_v3") {
                        let severity = format!("security_CvssSeverityType/{severity}");
                        elements.value(&node, "security_severity", &severity);
                    }
                }
            }
        }
        Ok(())
    }
}

fn is_impact(vulnerability: &Json, field: &str, place: &str, location: &str) -> bool {
    let index = place[location.len()..].split('/').nth(2);
    let index = index.and_then(|index| index.parse::<usize>().ok());
    let entry = vulnerability.get(field).and_then(Json::as_array);
    let entry = entry
        .zip(index)
        .and_then(|(entries, index)| entries.get(index));
    field == "threats" && entry.is_some_and(|of| text_at(of, &["category"]) == Some("impact"))
}

fn write_ends(
    elements: &mut Elements,
    node: &Term,
    kind: &str,
    vulnerability: &str,
    target: &Target,
) {
    elements.link(node, "from", vulnerability);
    let kind = format!("RelationshipType/{kind}");
    elements.value(node, "relationshipType", &kind);
    elements.link(node, "to", &target.component);
    if let Some(part) = &target.part {
        elements.link(node, "security_assessedElement", part);
    }
}

fn latest(remarks: &[&Remark]) -> Result<Option<String>, String> {
    let dates = remarks.iter().filter_map(|of| of.date.as_ref());
    let dates = dates.map(|date| time(date, "date"));
    Ok(dates.collect::<Result<Vec<_>, _>>()?.into_iter().max())
}
