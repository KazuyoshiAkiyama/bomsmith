use std::collections::{BTreeMap, BTreeSet, HashSet};

use bomsmith_compare::document::{is_a, objects, types};
use bomsmith_compare::{Sbom, one_line, vulnerability_names};
use bomsmith_model::graph::{Graph, Iri, Properties, Term, key};
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::Value;
use bomsmith_model::vocabulary::{member, short};

use super::read::{SEVERITIES, file_name};
use super::request::{CsafRequest, FIELDS, NOTE, Question, SUMMARY, TRACKING_ID, at_path, text_at};
use super::tree::{Pair, ProductIds};
use super::{CATEGORY, KEPT, LISTS_BY_PRECEDENCE, Remark, VERSION};
use crate::claims::{Claim, Claims, claims, text};
use crate::elements::{BOMSMITH, is_iri};
use crate::extract::lost_dependents;
use crate::merge::{Decision, decide};
use crate::openvex::{Identity, JUSTIFICATIONS, KEPT as OPENVEX, status_of};
use crate::source::{Source, WrittenOfVulnerability};
use crate::{AuthorPolicy, Note, Report, Written, time};

const LOSS: &str = "spdx3-to-csaf/unsupported";
const LIST_IN_NOTES: &str = "CSAF product status: ";
const REMEDIATIONS: [&str; 5] = [
    "mitigation",
    "no_fix_planned",
    "none_available",
    "vendor_fix",
    "workaround",
];
const CVSS: [(&str, &str); 2] = [
    ("security_CvssV2VulnAssessmentRelationship", "cvss_v2"),
    ("security_CvssV3VulnAssessmentRelationship", "cvss_v3"),
];
const EXPLOIT: &str = "security_ExploitCatalogVulnAssessmentRelationship";
const TEXTS_OF_STATEMENT: [&str; 2] = ["security_impactStatement", "security_actionStatement"];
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
    "security_impactStatementTime",
    "security_actionStatement",
    "security_actionStatementTime",
];
const WRITTEN_OF_VULNERABILITY: [&str; 9] = [
    "type",
    "creationInfo",
    "extension",
    "name",
    "description",
    "summary",
    "externalIdentifier",
    "externalRef",
    "security_publishedTime",
];

const WRITTEN_OF_REFERENCE: [&str; 4] = ["type", "externalRefType", "locator", "comment"];
const WRITTEN_OF_ASSESSMENT: [&str; 13] = [
    "type",
    "creationInfo",
    "extension",
    "from",
    "to",
    "relationshipType",
    "security_assessedElement",
    "security_score",
    "security_severity",
    "security_vectorString",
    "security_catalogType",
    "security_exploited",
    "security_locator",
];

pub enum CsafOutcome {
    Written { written: Written, file_name: String },
    Absent(Vec<Question>),
}

/// Category, details, and date of a remediation.
type Action = (String, String, Option<String>);
type IdsBy<K> = BTreeMap<K, BTreeSet<String>>;

struct Writer<'g, 'r> {
    source: Source<'g>,
    claims: Claims,
    /// The graph is one CSAF document, so the kept product ids are unambiguous.
    has_own_ids: bool,
    node_of_shared: BTreeMap<usize, Term>,
    ids: ProductIds,
    groups: BTreeMap<String, Vec<String>>,
    assessments_of: BTreeMap<Term, Vec<Term>>,
    request: &'r CsafRequest,
    without_note: Vec<String>,
    without_reason: Vec<String>,
}

fn object(entries: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    let entries = entries.into_iter();
    Json::Object(
        entries
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn set_path(object: &mut Object, path: &[&str], value: Json) {
    match path {
        [] => {}
        [field] => drop(object.insert((*field).to_owned(), value)),
        [field, rest @ ..] => {
            let below = object.get(*field).and_then(Json::as_object);
            let mut below = below.cloned().unwrap_or_default();
            set_path(&mut below, rest, value);
            object.insert((*field).to_owned(), Json::Object(below));
        }
    }
}

fn array(ids: impl IntoIterator<Item = String>) -> Json {
    let ids = ids.into_iter();
    Json::Array(ids.map(|id| id.as_str().into()).collect())
}

fn is_cve(name: &str) -> bool {
    let mut parts = name.split('-');
    let is_number = |part: Option<&str>, is_long: fn(usize) -> bool| {
        part.is_some_and(|part| is_long(part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
    };
    parts.next() == Some("CVE")
        && is_number(parts.next(), |length| length == 4)
        && is_number(parts.next(), |length| length >= 4)
        && parts.next().is_none()
}

fn next_version(version: &str) -> Option<String> {
    let is_semantic = version.contains('.');
    let major: u64 = version.split('.').next()?.parse().ok()?;
    let next = major.checked_add(1)?;
    Some(if is_semantic {
        format!("{next}.0.0")
    } else {
        next.to_string()
    })
}

fn is_in_actions(entry: &Json, remark: &Remark, actions: &IdsBy<Action>) -> bool {
    let fields = ["category", "details", "date", "product_ids", "group_ids"];
    let mut own = entry.as_object().into_iter().flat_map(Object::keys);
    let category = remark.category.as_deref().unwrap_or_default();
    let mut details = remark.details.as_deref().unwrap_or_default().lines();
    let first = details.next().unwrap_or_default();
    own.all(|field| fields.contains(&field.as_str()))
        && actions
            .keys()
            .any(|(of, line, _)| of == category && line == first)
}

fn openvex_name(spdx3: &str) -> Option<&'static str> {
    let row = JUSTIFICATIONS.iter().find(|(_, name)| *name == spdx3);
    row.map(|(openvex, _)| *openvex)
}

pub fn write(
    graph: &Graph,
    classes: &HashSet<Iri>,
    request: &CsafRequest,
    identity: Identity,
    time_of_run: &str,
) -> Result<CsafOutcome, String> {
    let claims = claims(&[graph], &[Sbom::new(graph, classes)]);
    let counted = counted_claims(&claims)?;
    let mut source = Source {
        graph,
        loss_pattern: LOSS,
        report: Report {
            statement_count: counted.len(),
            ..Report::default()
        },
    };
    for (place, claim) in claims.claims.iter().enumerate() {
        if !counted.contains(&place) {
            let said = format!("{} ({}, {})", claim.status, claim.author(), claim.time);
            let detail = format!("{}: {said}: another claim counts", claims.subject(claim));
            source.lose(&claim.statement, detail);
        }
    }
    let node_of_shared = nodes_of_shared(&claims);
    let mut nodes_of: BTreeMap<Term, Vec<Term>> = BTreeMap::new();
    for (node, place) in claims.place_of_node.iter().flatten() {
        let nodes = nodes_of.entry(node_of_shared[place].clone()).or_default();
        nodes.push(node.clone());
    }
    for nodes in nodes_of.values_mut() {
        nodes.sort();
    }
    let pairs = pairs_in_use(graph, &claims, &counted, &node_of_shared);
    let document = source.vex_document();
    let document = document.filter(|_| identity == Identity::OfSource);
    let kept = document.map(|of| source.kept(of, KEPT)).unwrap_or_default();
    let has_own_ids = kept.contains_key("document");
    let ids = ProductIds::new(pairs, &nodes_of, has_own_ids, &mut source);
    let parsed = |name: &str| json::parse(kept.get(name)?.as_bytes()).ok();
    let groups = parsed("product_groups");
    let groups = groups.iter().filter_map(Json::as_array).flatten();
    let groups = groups.filter_map(|group| {
        let id = group.get("group_id")?.as_text()?.to_owned();
        let of_group = group.get("product_ids")?.as_array()?.iter();
        Some((
            id,
            of_group
                .filter_map(Json::as_text)
                .map(str::to_owned)
                .collect(),
        ))
    });
    let groups = groups.collect();
    let mut assessments_of: BTreeMap<Term, Vec<Term>> = BTreeMap::new();
    for (node, properties) in &graph.nodes {
        if is_a(properties, EXPLOIT) || CVSS.iter().any(|(class, _)| is_a(properties, class)) {
            for vulnerability in objects(properties, "from") {
                let of = assessments_of.entry(vulnerability.clone()).or_default();
                of.push(node.clone());
            }
        }
    }
    let mut writer = Writer {
        assessments_of,
        source,
        claims,
        node_of_shared,
        ids,
        groups,
        request,
        has_own_ids,
        without_note: Vec::new(),
        without_reason: Vec::new(),
    };

    let mut of_vulnerability: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let all = std::mem::take(&mut writer.claims.claims);
    for place in counted {
        let name = all[place].about.vulnerability.as_str();
        of_vulnerability.entry(name).or_default().push(place);
    }
    let mut vulnerabilities = Vec::new();
    let mut names_with_note: BTreeSet<String> = BTreeSet::new();
    let mut nodes_written: BTreeSet<Term> = BTreeSet::new();
    for places in of_vulnerability.into_values() {
        let of_places: Vec<&Claim> = places.iter().map(|place| &all[*place]).collect();
        let nodes = of_places.iter().filter_map(|claim| {
            let statement = graph.nodes.get(&claim.statement)?;
            objects(statement, "from").next().cloned()
        });
        let nodes: BTreeSet<Term> = nodes.collect();
        vulnerabilities.push(writer.vulnerability(&nodes, &of_places, &mut names_with_note)?);
        nodes_written.extend(nodes);
    }
    if !writer.without_reason.is_empty() {
        return Err(format!(
            "CSAF requires a justification or an impact statement for doesNotAffect, and an action statement for affects. Only the author can give them. They are absent here:\n{}",
            writer.without_reason.join("\n")
        ));
    }
    let mut unknown = request
        .notes
        .keys()
        .filter(|name| !names_with_note.contains(*name));
    if let Some(name) = unknown.next() {
        return Err(format!(
            "--note names {name}, and no VEX statement is about it"
        ));
    }
    writer.lose_others(&nodes_written);
    writer.warn_of_statements(&all);

    let kept_document = parsed("document");
    let (document, mut questions) = writer.document(kept_document, time_of_run)?;
    if !writer.without_note.is_empty() {
        questions.push(Question {
            option: NOTE,
            about: format!(
                "the note for each vulnerability without a description ({})",
                writer.without_note.join(", ")
            ),
            suggestion: None,
        });
    }
    if !questions.is_empty() {
        return Ok(CsafOutcome::Absent(questions));
    }
    let id = text_at(&document, &["tracking", "id"]).unwrap_or_default();
    let file_name = file_name(id);
    let json = object([
        ("document", document),
        ("product_tree", writer.ids.tree),
        ("vulnerabilities", Json::Array(vulnerabilities)),
    ]);
    Ok(CsafOutcome::Written {
        written: Written {
            text: json.pretty(&[
                "document",
                "product_tree",
                "vulnerabilities",
                "cve",
                "category",
            ]),
            report: writer.source.report,
        },
        file_name,
    })
}

fn counted_claims(claims: &Claims) -> Result<BTreeSet<usize>, String> {
    let mut counted: BTreeSet<usize> = (0..claims.claims.len()).collect();
    if counted.is_empty() {
        return Err("no VEX statement is in the document".to_owned());
    }
    let mut conflicts = Vec::new();
    for places in claims.groups(None) {
        match decide(claims, &places, &AuthorPolicy::default()) {
            Decision::Decided(lost) => {
                for lost in lost {
                    counted.remove(&lost.claim);
                }
            }
            Decision::Undecided => conflicts.push(claims.conflict(&places, &["this file"])),
        }
    }
    if conflicts.is_empty() {
        return Ok(counted);
    }
    Err(format!(
        "CSAF has one status for each product and vulnerability, and these statements contradict each other. `vex merge` with a policy decides between them:\n{}",
        conflicts.join("\n")
    ))
}

fn nodes_of_shared(claims: &Claims) -> BTreeMap<usize, Term> {
    let mut nodes: BTreeMap<usize, Term> = BTreeMap::new();
    for (node, place) in claims.place_of_node.iter().flatten() {
        let known = nodes.entry(*place).or_insert_with(|| node.clone());
        if node < known {
            *known = node.clone();
        }
    }
    for claim in &claims.claims {
        for place in [Some(claim.about.product), claim.about.part]
            .into_iter()
            .flatten()
        {
            let label = || Term::Iri(claims.shared[place].label.as_str().into());
            nodes.entry(place).or_insert_with(label);
        }
    }
    nodes
}

fn pair_of(about: (usize, Option<usize>), node_of_shared: &BTreeMap<usize, Term>) -> Pair {
    Pair {
        product: node_of_shared[&about.0].clone(),
        part: about.1.map(|part| node_of_shared[&part].clone()),
    }
}

fn pairs_of_element(
    properties: &Properties,
    claims: &Claims,
    node_of_shared: &BTreeMap<usize, Term>,
) -> Vec<Pair> {
    let node = |node: &Term| {
        let shared = claims.place_of_node[0].get(node);
        shared.map_or_else(|| node.clone(), |shared| node_of_shared[shared].clone())
    };
    let part = objects(properties, "security_assessedElement").next();
    let products = objects(properties, "to");
    let pairs = products.map(|product| Pair {
        product: node(product),
        part: part.filter(|part| *part != product).map(node),
    });
    pairs.collect()
}

fn pairs_in_use(
    graph: &Graph,
    claims: &Claims,
    counted: &BTreeSet<usize>,
    node_of_shared: &BTreeMap<usize, Term>,
) -> BTreeSet<Pair> {
    let of_claims = counted.iter().map(|place| &claims.claims[*place]);
    let vulnerabilities: HashSet<&Term> = of_claims
        .clone()
        .filter_map(|claim| objects(graph.nodes.get(&claim.statement)?, "from").next())
        .collect();
    let of_claims = of_claims.map(|claim| (claim.about.product, claim.about.part));
    let mut pairs: BTreeSet<Pair> = of_claims.map(|of| pair_of(of, node_of_shared)).collect();
    let scores = graph.nodes.values();
    let scores = scores.filter(|of| CVSS.iter().any(|(class, _)| is_a(of, class)));
    let scores = scores.filter(|of| objects(of, "from").any(|of| vulnerabilities.contains(of)));
    pairs.extend(scores.flat_map(|of| pairs_of_element(of, claims, node_of_shared)));
    pairs
}

impl<'g> Writer<'g, '_> {
    fn vulnerability(
        &mut self,
        nodes: &BTreeSet<Term>,
        claims: &[&Claim],
        names_with_note: &mut BTreeSet<String>,
    ) -> Result<Json, String> {
        let graph = self.source.graph;
        let elements: Vec<(&Term, &'g Properties)> = nodes
            .iter()
            .filter_map(|node| Some((node, graph.nodes.get(node)?)))
            .collect();
        let mut written = Object::default();
        let mut kept = Vec::new();
        for (node, properties) in &elements {
            for (name, value) in self.source.kept_values(properties, KEPT) {
                let entry = json::parse(value.as_bytes()).ok();
                let entry = entry.filter(|_| name == "vulnerability");
                match entry.and_then(|entry| entry.as_object().cloned()) {
                    Some(entry) if kept.is_empty() => kept.push(entry),
                    Some(entry) if kept[0] == entry => {}
                    _ => self.source.lose(node, format!("{KEPT}{name}: {value}")),
                }
            }
        }
        let mut kept = kept.pop().unwrap_or_default();
        let list = |kept: &mut Object, name: &str| match kept.remove(name) {
            Some(Json::Array(list)) => list,
            _ => Vec::new(),
        };
        let mut notes = list(&mut kept, "notes");
        let kept_references = list(&mut kept, "references");
        let kept_remediations = list(&mut kept, "remediations");
        let kept_threats = list(&mut kept, "threats");
        kept.remove("ids");
        kept.remove("cve");
        kept.remove("release_date");
        written.extend(kept);

        let names = self.write_names(nodes, &elements, &mut written);
        for (property, category) in [("description", "description"), ("summary", "summary")] {
            for (node, properties) in &elements {
                let Some(own) = text(properties, property).filter(|of| !of.is_empty()) else {
                    continue;
                };
                self.note(node, &mut notes, category, &own);
            }
        }
        for name in &names {
            if let Some(note) = self.request.notes.get(&name.to_uppercase()) {
                names_with_note.insert(name.to_uppercase());
                if let Some(node) = nodes.first() {
                    self.note(node, &mut notes, "description", note);
                }
            }
        }
        if notes.is_empty() {
            match self.request.values.get(NOTE) {
                Some(note) => notes.push(object([
                    ("category", "description".into()),
                    ("text", note.as_str().into()),
                ])),
                None => self.without_note.push(names[0].clone()),
            }
        }
        written.insert("notes".to_owned(), Json::Array(notes));
        self.references(&elements, kept_references, &mut written);
        let mut release = elements
            .iter()
            .filter_map(|(_, of)| text(of, "security_publishedTime"));
        if let Some(date) = release.next() {
            written.insert("release_date".to_owned(), date.as_str().into());
        }
        self.statements(claims, kept_remediations, &mut written);
        self.assessments(nodes, kept_threats, &mut written);
        Ok(Json::Object(written))
    }

    fn note(&mut self, node: &Term, notes: &mut Vec<Json>, category: &str, own: &str) {
        let known = notes
            .iter()
            .position(|note| text_at(note, &["category"]) == Some(category));
        let note = object([("category", category.into()), ("text", own.into())]);
        let Some(place) = known else {
            notes.push(note);
            return;
        };
        let before = text_at(&notes[place], &["text"]).unwrap_or_default();
        if before == own {
            return;
        }
        let detail = format!("{category}: {before}: another text is in the output");
        self.source.lose(node, detail);
        let mut note = notes[place].as_object().cloned().unwrap_or_default();
        note.insert("text".to_owned(), own.into());
        notes[place] = Json::Object(note);
    }

    fn write_names(
        &self,
        nodes: &BTreeSet<Term>,
        elements: &[(&Term, &'g Properties)],
        written: &mut Object,
    ) -> Vec<String> {
        let mut identifiers: Vec<(String, Option<String>)> = Vec::new();
        for (_, properties) in elements {
            for identifier in self.source.below(properties, "externalIdentifier") {
                let kind = text(identifier, "externalIdentifierType").unwrap_or_default();
                let kind = member("ExternalIdentifierType", &kind);
                if kind.is_some_and(|kind| ["cve", "securityOther"].contains(&kind))
                    && let Some(name) = text(identifier, "identifier")
                {
                    let identifier = (name, text(identifier, "issuingAuthority"));
                    if !identifiers.contains(&identifier) {
                        identifiers.push(identifier);
                    }
                }
            }
        }
        let own = nodes.iter().filter_map(|node| {
            let names = vulnerability_names(self.source.graph, node);
            names.into_iter().next()
        });
        let own: Vec<String> = own.collect();
        let all = own.iter().chain(identifiers.iter().map(|(name, _)| name));
        let cve = all.clone().find(|name| is_cve(name)).cloned();
        let mut names: Vec<String> = cve.iter().cloned().collect();
        names.extend(all.filter(|name| Some(*name) != cve.as_ref()).cloned());

        let is_identified = cve.is_some() || !identifiers.is_empty();
        for name in own {
            let is_known = |(known, _): &(String, Option<String>)| *known == name;
            if Some(&name) == cve.as_ref() || identifiers.iter().any(is_known) {
                continue;
            }
            if written.get("title").and_then(Json::as_text) == Some(&name) {
                continue;
            }
            if is_identified && !is_cve(&name) && written.get("title").is_none() {
                written.insert("title".to_owned(), name.as_str().into());
            } else {
                identifiers.push((name, None));
            }
        }
        let ids = identifiers
            .iter()
            .filter(|(name, _)| Some(name) != cve.as_ref());
        let ids = ids.map(|(name, system)| {
            let prefix = name.split_once('-').map(|(prefix, _)| prefix);
            let is_system = |of: &&str| of.len() > 1 && of.bytes().all(|b| b.is_ascii_uppercase());
            let system = system
                .as_deref()
                .or(prefix.filter(is_system))
                .unwrap_or("Other");
            object([
                ("system_name", system.into()),
                ("text", name.as_str().into()),
            ])
        });
        let ids: Vec<Json> = ids.collect();
        if let Some(cve) = &cve {
            written.insert("cve".to_owned(), cve.as_str().into());
        }
        if !ids.is_empty() {
            written.insert("ids".to_owned(), Json::Array(ids));
        }
        names
    }

    fn references(
        &mut self,
        elements: &[(&Term, &'g Properties)],
        kept: Vec<Json>,
        written: &mut Object,
    ) {
        let mut references: Vec<Json> = Vec::new();
        for (node, properties) in elements {
            for reference in self.source.below(properties, "externalRef") {
                let summary = text(reference, "comment").filter(|of| !of.is_empty());
                let kind = text(reference, "externalRefType").unwrap_or_default();
                let kind = member("ExternalRefType", &kind).unwrap_or(&kind);
                if !["", "securityAdvisory", "securityOther"].contains(&kind) {
                    self.source.lose(node, format!("externalRefType: {kind}"));
                }
                self.source
                    .lose_other_properties(node, reference, &WRITTEN_OF_REFERENCE);
                for url in objects(reference, "locator").map(|url| key(url).into_owned()) {
                    if !is_iri(&url) {
                        self.source.lose(node, format!("externalRef: {url}"));
                        continue;
                    }
                    let is_same = |of: &&Json| text_at(of, &["url"]) == Some(&url);
                    let mut found: Vec<Json> = kept.iter().filter(is_same).cloned().collect();
                    if found.is_empty() {
                        let summary = summary.as_deref().unwrap_or(&url);
                        found.push(object([
                            ("category", "external".into()),
                            ("summary", summary.into()),
                            ("url", url.as_str().into()),
                        ]));
                    }
                    found.retain(|reference| !references.contains(reference));
                    references.extend(found);
                }
            }
        }
        if !references.is_empty() {
            written.insert("references".to_owned(), Json::Array(references));
        }
    }

    fn statements(&mut self, claims: &[&Claim], kept: Vec<Json>, written: &mut Object) {
        let mut lists: IdsBy<String> = BTreeMap::new();
        let mut flags: IdsBy<&str> = BTreeMap::new();
        let mut impacts: IdsBy<(String, Option<String>)> = BTreeMap::new();
        let mut actions: IdsBy<Action> = BTreeMap::new();
        let mut ids_of_kept: Vec<BTreeSet<String>> = vec![BTreeSet::new(); kept.len()];
        let remarks: Vec<Remark> = kept
            .iter()
            .map(|of| Remark::from_json(of).unwrap_or_default())
            .collect();
        let named: Vec<BTreeSet<String>> =
            remarks.iter().map(|of| self.products_of_kept(of)).collect();
        let mut affected: BTreeSet<String> = BTreeSet::new();
        for claim in claims {
            let Some(properties) = self.source.graph.nodes.get(&claim.statement) else {
                continue;
            };
            let pair = pair_of(
                (claim.about.product, claim.about.part),
                &self.node_of_shared,
            );
            let id = self.ids.id(&pair).to_owned();
            let status = status_of(properties).unwrap_or_default();
            let list = self.list(&claim.statement, properties, status);
            lists.entry(list.to_owned()).or_default().insert(id.clone());
            let justification = text(properties, "security_justificationType");
            let justification = justification
                .and_then(|iri| openvex_name(member("security_VexJustificationType", &iri)?));
            let [impact, action] = TEXTS_OF_STATEMENT
                .map(|name| text(properties, name).filter(|of| !of.trim().is_empty()));
            let subject = self.claims.subject(claim);
            for (name, value, of) in [
                ("impactStatement", &impact, "not_affected"),
                ("actionStatement", &action, "affected"),
            ] {
                if let Some(value) = value.as_ref().filter(|_| status != of) {
                    self.source
                        .lose(&claim.statement, format!("{name}: {value}"));
                }
            }
            match status {
                "not_affected" => {
                    if justification.is_none() && impact.is_none() {
                        self.without_reason.push(subject);
                        continue;
                    }
                    if let Some(label) = justification {
                        flags.entry(label).or_default().insert(id.clone());
                    }
                    if let Some(impact) = impact {
                        let date = text(properties, "security_impactStatementTime");
                        impacts
                            .entry((impact, date))
                            .or_default()
                            .insert(id.clone());
                    }
                }
                "affected" => {
                    affected.insert(id.clone());
                    let Some(action) = action else {
                        self.without_reason.push(subject);
                        continue;
                    };
                    let mut left = format!("\n{action}\n");
                    for (place, remark) in remarks.iter().enumerate() {
                        let category = remark.category.as_deref().unwrap_or_default();
                        let details = remark.details.as_deref().unwrap_or_default();
                        let line = format!("\n{category}: {details}\n");
                        if named[place].contains(&id) && left.contains(&line) {
                            left = left.replacen(&line, "\n", 1);
                            ids_of_kept[place].insert(id.clone());
                        }
                    }
                    let date = text(properties, "security_actionStatementTime");
                    for line in left.lines().filter(|line| !line.trim().is_empty()) {
                        let split = line.split_once(": ");
                        let split = split.filter(|(category, details)| {
                            REMEDIATIONS.contains(category) && !details.is_empty()
                        });
                        let (category, details) = split.unwrap_or(("mitigation", line));
                        let entry = (category.to_owned(), details.to_owned(), date.clone());
                        actions.entry(entry).or_default().insert(id.clone());
                    }
                }
                _ => {}
            }
        }
        let remediations = kept.into_iter().zip(remarks).zip(ids_of_kept);
        let mut remediations: Vec<Json> = remediations
            .zip(named)
            .filter_map(|(((entry, remark), mut ids), named)| {
                ids.extend(named.into_iter().filter(|id| !affected.contains(id)));
                if !self.has_own_ids && is_in_actions(&entry, &remark, &actions) {
                    return None;
                }
                self.rewritten(&entry, &remark, ids, "remediations")
            })
            .collect();
        let dated = |date: Option<String>| date.map(|date| ("date", date.as_str().into()));
        remediations.extend(actions.into_iter().map(|((category, details, date), ids)| {
            let entry = [
                ("category", category.as_str().into()),
                ("details", details.as_str().into()),
                ("product_ids", array(ids)),
            ];
            object(entry.into_iter().chain(dated(date)))
        }));
        let flags = flags
            .into_iter()
            .map(|(label, ids)| object([("label", label.into()), ("product_ids", array(ids))]));
        let threats = impacts.into_iter().map(|((details, date), ids)| {
            let entry = [
                ("category", "impact".into()),
                ("details", details.as_str().into()),
                ("product_ids", array(ids)),
            ];
            object(entry.into_iter().chain(dated(date)))
        });
        let status = lists.into_iter().map(|(list, ids)| (list, array(ids)));
        written.insert("product_status".to_owned(), Json::Object(status.collect()));
        for (name, list) in [
            ("flags", flags.collect()),
            ("remediations", remediations),
            ("threats", threats.collect::<Vec<_>>()),
        ] {
            if !list.is_empty() {
                written.insert(name.to_owned(), Json::Array(list));
            }
        }
    }

    fn list(&mut self, node: &Term, properties: &'g Properties, status: &str) -> &'static str {
        self.source
            .lose_other_properties(node, properties, &WRITTEN_OF_STATEMENT);
        self.source.lose_extensions(node, properties);
        let mut lists = LISTS_BY_PRECEDENCE.iter();
        let notes = text(properties, "security_statusNotes");
        let noted = notes
            .as_deref()
            .and_then(|notes| notes.strip_prefix(LIST_IN_NOTES));
        let noted = lists
            .clone()
            .find(|row| Some(row.0) == noted && row.1 == status);
        if let (Some(notes), None) = (&notes, noted) {
            self.source.lose(node, format!("statusNotes: {notes}"));
        }
        let row = noted.or_else(|| lists.find(|row| row.1 == status));
        row.map_or("under_investigation", |row| row.0)
    }

    fn products_of_kept(&self, remark: &Remark) -> BTreeSet<String> {
        let of_groups = remark
            .group_ids
            .iter()
            .filter_map(|group| self.groups.get(group));
        let ids = remark.product_ids.iter().chain(of_groups.flatten());
        ids.filter_map(|id| self.ids.only_one_that_had(id))
            .cloned()
            .collect()
    }

    fn rewritten(
        &mut self,
        entry: &Json,
        remark: &Remark,
        ids: BTreeSet<String>,
        list: &str,
    ) -> Option<Json> {
        let mut rewritten = entry.as_object().cloned().unwrap_or_default();
        if !remark.product_ids.is_empty() || !remark.group_ids.is_empty() {
            rewritten.remove("product_ids");
            rewritten.remove("group_ids");
            if ids.is_empty() {
                self.source.report.losses.push(Note {
                    pattern: "spdx3-to-csaf/unused-entry",
                    location: format!("{KEPT}vulnerability/{list}"),
                    detail: Json::Object(rewritten).to_string(),
                });
                return None;
            }
            rewritten.insert("product_ids".to_owned(), array(ids));
        }
        Some(Json::Object(rewritten))
    }

    fn assessments(&mut self, nodes: &BTreeSet<Term>, kept: Vec<Json>, written: &mut Object) {
        let mut threats = match written.remove("threats") {
            Some(Json::Array(threats)) => threats,
            _ => Vec::new(),
        };
        for entry in kept {
            let remark = Remark::from_json(&entry).unwrap_or_default();
            let ids = self.products_of_kept(&remark);
            threats.extend(self.rewritten(&entry, &remark, ids, "threats"));
        }
        let mut scores: Vec<(&str, Json, Vec<Json>)> = Vec::new();
        let mut score_of: BTreeMap<(&str, String), Json> = BTreeMap::new();
        let graph = self.source.graph;
        let assessments = nodes.iter().filter_map(|of| self.assessments_of.get(of));
        let assessments: BTreeSet<Term> = assessments.flatten().cloned().collect();
        for node in &assessments {
            let properties = &graph.nodes[node];
            if text(properties, "security_withdrawnTime").is_some() {
                self.source
                    .lose(node, "the assessment was withdrawn".to_owned());
                continue;
            }
            self.source
                .lose_other_properties(node, properties, &WRITTEN_OF_ASSESSMENT);
            self.source.lose_extensions(node, properties);
            let pairs = pairs_of_element(properties, &self.claims, &self.node_of_shared);
            let ids = pairs.iter().filter_map(|pair| self.ids.get(pair).cloned());
            let ids: Vec<String> = ids.collect();
            if is_a(properties, EXPLOIT) {
                let catalog = text(properties, "security_catalogType").unwrap_or_default();
                let catalog = member("security_ExploitCatalogType", &catalog).unwrap_or("other");
                let locator = text(properties, "security_locator").unwrap_or_default();
                let is_exploited = text(properties, "security_exploited");
                let is_exploited = is_exploited.as_deref() == Some("true");
                if ids.is_empty() || !is_exploited {
                    let detail = format!(
                        "ExploitCatalog: {catalog}: {locator}: exploited is {is_exploited}"
                    );
                    self.source.lose(node, detail);
                    continue;
                }
                let details = format!("Listed in the {catalog} exploit catalog: {locator}");
                threats.push(object([
                    ("category", "exploit_status".into()),
                    ("details", details.as_str().into()),
                    ("product_ids", array(ids)),
                ]));
                continue;
            }
            let Some((_, field)) = CVSS.iter().find(|(class, _)| is_a(properties, class)) else {
                continue;
            };
            let score = match cvss(properties, field) {
                Ok(score) => score,
                Err(detail) => {
                    self.source.lose(node, format!("{field}: {detail}"));
                    continue;
                }
            };
            for id in ids {
                if let Some(known) = score_of.get(&(*field, id.clone())) {
                    if *known != score {
                        let detail = format!("{field}: {score}: {id} has another score");
                        self.source.lose(node, detail);
                    }
                    continue;
                }
                score_of.insert((field, id.clone()), score.clone());
                match scores
                    .iter_mut()
                    .find(|(of, known, _)| of == field && *known == score)
                {
                    Some((.., ids)) => ids.push(id.as_str().into()),
                    None => scores.push((field, score.clone(), vec![id.as_str().into()])),
                }
            }
        }
        let scores = scores.into_iter().map(|(field, score, ids)| {
            Json::Object(
                [
                    (field.to_owned(), score),
                    ("products".to_owned(), Json::Array(ids)),
                ]
                .into_iter()
                .collect(),
            )
        });
        for (name, list) in [("scores", scores.collect()), ("threats", threats)] {
            if !list.is_empty() {
                written.insert(name.to_owned(), Json::Array(list));
            }
        }
    }

    fn lose_others(&mut self, written: &BTreeSet<Term>) {
        let graph = self.source.graph;
        let mut texts_of: BTreeMap<&Term, String> = BTreeMap::new();
        for properties in graph.nodes.values().filter(|of| status_of(of).is_some()) {
            let texts = TEXTS_OF_STATEMENT.iter();
            let texts: Vec<String> = texts.filter_map(|name| text(properties, name)).collect();
            for vulnerability in objects(properties, "from") {
                let of = texts_of.entry(vulnerability).or_default();
                of.push_str(&(texts.join("\n") + "\n"));
            }
        }
        for (node, properties) in &graph.nodes {
            for (name, value) in self.source.kept_values(properties, OPENVEX) {
                if name != "@id" {
                    self.source.lose(node, format!("{OPENVEX}{name}: {value}"));
                }
            }
            let class = types(properties).map(|class| short(&key(class)));
            let class = class
                .into_iter()
                .find(|class| class.starts_with("security_"));
            let Some(class) = class else { continue };
            let is_written = objects(properties, "from").any(|of| written.contains(of));
            if written.contains(node) {
                let texts = texts_of.get(node).map_or("", String::as_str);
                let written = WrittenOfVulnerability {
                    properties: &WRITTEN_OF_VULNERABILITY,
                    of_identifier: &["issuingAuthority"],
                };
                self.source
                    .lose_rest_of_vulnerability(node, &written, texts);
            } else if class == "security_Vulnerability" {
                let name = &vulnerability_names(graph, node)[0];
                self.source
                    .lose(node, format!("{name}: no VEX statement is about it"));
            } else if status_of(properties).is_some() {
                if text(properties, "security_withdrawnTime").is_some() {
                    self.source
                        .lose(node, "the statement was withdrawn".to_owned());
                }
            } else if !is_written || !(class == EXPLOIT || CVSS.iter().any(|of| of.0 == class)) {
                self.source
                    .lose(node, class.trim_start_matches("security_").to_owned());
            }
        }
        self.source
            .report
            .losses
            .extend(lost_dependents(graph, LOSS));
    }

    fn warn_of_statements(&mut self, claims: &[Claim]) {
        let mut times: BTreeMap<&str, usize> = BTreeMap::new();
        for claim in claims {
            *times.entry(&claim.time).or_default() += 1;
        }
        let times = times
            .iter()
            .map(|(time, count)| format!("{time} ({count})"));
        self.source.report.warnings.push(Note {
            pattern: "spdx3-to-csaf/time-of-statement",
            location: "/document/tracking/current_release_date".to_owned(),
            detail: format!(
                "CSAF has one time for all statements. The times of the statements, with their number: {}",
                times.collect::<Vec<_>>().join(", ")
            ),
        });
    }

    fn document(
        &mut self,
        kept: Option<Json>,
        time_of_run: &str,
    ) -> Result<(Json, Vec<Question>), String> {
        let request = self.request;
        let previous = request.previous.as_ref().or(kept.as_ref());
        let mut document = kept
            .as_ref()
            .and_then(Json::as_object)
            .cloned()
            .unwrap_or_default();
        let value = |path: &[&str]| previous.and_then(|of| at_path(of, path)).cloned();
        for path in [&["publisher"][..], &["tracking"]] {
            if let Some(value) = value(path) {
                set_path(&mut document, path, value);
            }
        }
        let mut questions = Vec::new();
        for (option, path) in FIELDS {
            let given = request
                .values
                .get(option)
                .map(|value| value.as_str().into());
            let before = value(path);
            if option == TRACKING_ID
                && let (Some(given), Some(before)) = (&given, &before)
                && request.previous.is_some()
                && given != before
            {
                return Err(format!(
                    "{option} is {given}, and the --previous document has {before}"
                ));
            }
            match given.or(before) {
                Some(value) => set_path(&mut document, path, value),
                None => questions.push(Question {
                    option,
                    about: path.join("."),
                    suggestion: self.suggestion(option),
                }),
            }
        }
        let summary = request.values.get(SUMMARY);
        if summary.is_none() {
            questions.push(Question {
                option: SUMMARY,
                about: "the summary of this version in tracking.revision_history".to_owned(),
                suggestion: previous.is_none().then(|| "Initial version".to_owned()),
            });
        }

        let history = value(&["tracking", "revision_history"]);
        let mut history = match history {
            Some(Json::Array(history)) => history,
            _ => Vec::new(),
        };
        let version = value(&["tracking", "version"]);
        let version = match version.as_ref().and_then(Json::as_text) {
            None => "1".to_owned(),
            Some(before) => next_version(before).ok_or_else(|| {
                format!("tracking.version of the previous document is {before:?}")
            })?,
        };
        for entry in &history {
            let date = text_at(entry, &["date"]).unwrap_or_default();
            if time(date, "tracking.revision_history.date")?.as_str() > time_of_run {
                return Err(format!(
                    "the previous document has a version of {date}, which is after the time of this run, {time_of_run}"
                ));
            }
        }
        history.push(object([
            ("date", time_of_run.into()),
            ("number", version.as_str().into()),
            ("summary", summary.map_or("", String::as_str).into()),
        ]));
        let first = value(&["tracking", "initial_release_date"]);
        for (path, value) in [
            (&["category"][..], CATEGORY.into()),
            (&["csaf_version"], VERSION.into()),
            (&["tracking", "version"], version.as_str().into()),
            (&["tracking", "revision_history"], Json::Array(history)),
            (
                &["tracking", "initial_release_date"],
                first.unwrap_or_else(|| time_of_run.into()),
            ),
            (&["tracking", "current_release_date"], time_of_run.into()),
            (
                &["tracking", "generator"],
                object([("engine", object([("name", BOMSMITH.into())]))]),
            ),
        ] {
            set_path(&mut document, path, value);
        }
        let document = Json::Object(document);
        self.warn_of_document(&document);
        Ok((document, questions))
    }

    fn warn_of_document(&mut self, document: &Json) {
        let publisher = text_at(document, &["publisher", "name"]);
        let previous = self.request.previous.iter().filter_map(Json::as_object);
        let left_out = previous.flat_map(Object::keys);
        let left_out = left_out.filter(|field| document.get(field.as_str()).is_none());
        let left_out: Vec<String> = left_out.cloned().collect();
        if !left_out.is_empty() {
            self.source.report.warnings.push(Note {
                pattern: "spdx3-to-csaf/previous-field",
                location: "/document".to_owned(),
                detail: format!(
                    "the output does not have these fields of the previous document: {}",
                    left_out.join(", ")
                ),
            });
        }
        let infos = self
            .source
            .graph
            .nodes
            .values()
            .filter(|of| status_of(of).is_some());
        let infos: BTreeSet<&Term> = infos.flat_map(|of| objects(of, "creationInfo")).collect();
        let infos = infos
            .into_iter()
            .filter_map(|info| self.source.graph.nodes.get(info));
        let agents = infos.flat_map(|info| objects(info, "createdBy"));
        let agents: BTreeSet<&Term> = agents.collect();
        let names: BTreeSet<String> = agents.into_iter().map(|of| self.name(of)).collect();
        let others = names.into_iter();
        let others = others.filter(|of| of != BOMSMITH && Some(of.as_str()) != publisher);
        let others: Vec<String> = others.collect();
        if !others.is_empty() && publisher.is_some() {
            self.source.report.warnings.push(Note {
                pattern: "spdx3-to-csaf/authors",
                location: "/document/publisher".to_owned(),
                detail: format!(
                    "CSAF has only the publisher. These are other authors of the statements: {}",
                    others.join(", ")
                ),
            });
        }
    }

    fn name(&self, agent: &Term) -> String {
        let properties = self.source.graph.nodes.get(agent);
        let name = properties.and_then(|of| text(of, "name"));
        name.unwrap_or_else(|| self.source.agent(agent))
    }

    fn suggestion(&self, option: &str) -> Option<String> {
        let documents = self.source.graph.nodes.values();
        let mut documents = documents.filter(|of| is_a(of, "SpdxDocument"));
        let document = documents.next().filter(|_| documents.next().is_none());
        match option {
            "--publisher-category" => Some("vendor".to_owned()),
            "--tracking-status" => Some("final".to_owned()),
            "--title" => text(document?, "name").map(|name| one_line(&name)),
            "--publisher-name" => {
                let info = objects(document?, "creationInfo").next()?;
                let creators = objects(self.source.graph.nodes.get(info)?, "createdBy");
                let mut creators = creators.filter(|agent| {
                    let properties = self.source.graph.nodes.get(agent);
                    properties.is_some_and(|of| is_a(of, "Organization"))
                });
                let creator = creators.next().filter(|_| creators.next().is_none());
                creator.map(|creator| one_line(&self.name(creator)))
            }
            _ => None,
        }
    }
}

fn cvss(properties: &Properties, field: &str) -> Result<Json, String> {
    let score = text(properties, "security_score").unwrap_or_default();
    let vector = text(properties, "security_vectorString").ok_or("no vectorString")?;
    let score = json::parse(score.as_bytes()).ok();
    let score = score.filter(|score| matches!(score, Json::Number(_)));
    let score = score.ok_or_else(|| format!("{vector}: no score"))?;
    if field == "cvss_v2" {
        return Ok(object([
            ("version", "2.0".into()),
            ("vectorString", vector.as_str().into()),
            ("baseScore", score),
        ]));
    }
    let version = ["3.0", "3.1"];
    let mut version = version.into_iter();
    let version = version.find(|of| vector.starts_with(&format!("CVSS:{of}/")));
    let version =
        version.ok_or_else(|| format!("{vector}: the vector names no version of CVSS 3"))?;
    let severity = text(properties, "security_severity").unwrap_or_default();
    let severity = member("security_CvssSeverityType", &severity).unwrap_or_default();
    let severity = SEVERITIES.iter().find(|(_, spdx3)| *spdx3 == severity);
    let (severity, _) = severity.ok_or_else(|| format!("{vector}: no severity"))?;
    Ok(object([
        ("version", version.into()),
        ("vectorString", vector.as_str().into()),
        ("baseScore", score),
        ("baseSeverity", (*severity).into()),
    ]))
}
