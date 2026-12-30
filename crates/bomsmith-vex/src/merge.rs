use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_compare::document::{is_a, objects, remove_with_dependents, types};
use bomsmith_compare::{
    Part, ProductOfStatement, Resolutions, Sbom, Settings, cyclonedx_vulnerability,
    is_vex_document, is_vex_statement, one_line, take_out_products,
};
use bomsmith_model::graph::{Graph, Iri, Properties, Term, key, rdf_type};
use bomsmith_model::json::{self, Json};
use bomsmith_model::vocabulary::{iri, short};

use crate::claims::{Claim, Claims, claims};
use crate::extract::{is_security, lost_dependents};
use crate::policy::{AuthorPolicy, is_by};
use crate::scores::{is_score, keep_one_score_for_each_claim, scores};
use crate::{Note, Read, Report};

pub struct Input {
    pub name: String,
    pub read: Read,
}

pub(crate) struct Lost {
    pub claim: usize,
    reason: &'static str,
}

pub struct Merged {
    pub graph: Option<Graph>,
    claims: Claims,
    lost: Vec<Lost>,
    conflicts: Vec<Vec<usize>>,
    inputs: Vec<(String, Report)>,
    differences: Json,
}

const LOSS: &str = "vex-merge/not-in-a-statement";
const VEX_DOCUMENT: &str = "urn:bomsmith:vex#document";

fn vex_statements(graph: &Graph) -> Vec<Term> {
    let statements = graph.nodes.iter().filter(|(_, of)| is_vex_statement(of));
    statements.map(|(node, _)| node.clone()).collect()
}

fn documents(graph: &Graph) -> Vec<(Term, Properties)> {
    let documents = graph.nodes.iter();
    let documents = documents.filter(|(_, of)| is_a(of, "SpdxDocument"));
    documents
        .map(|(node, of)| (node.clone(), of.clone()))
        .collect()
}

fn reachable_from(
    mut open: Vec<Term>,
    graph: &Graph,
    documents: &[(Term, Properties)],
) -> HashSet<Term> {
    let is_vex = is_vex_document(graph);
    let (import, lists) = (iri("import"), [iri("element"), iri("rootElement")]);
    let mut reachable: HashSet<Term> = HashSet::new();
    for (document, properties) in documents {
        if is_vex {
            reachable.insert(document.clone());
        }
        let is_kept = |name: &Iri| *name == import || (is_vex && !lists.contains(name));
        let kept = properties.iter().filter(|(name, _)| is_kept(name));
        open.extend(kept.flat_map(|(_, of)| of.iter().cloned()));
    }
    while let Some(node) = open.pop() {
        let Some(properties) = graph.nodes.get(&node) else {
            continue;
        };
        if reachable.insert(node) {
            open.extend(properties.values().flat_map(|of| of.iter().cloned()));
        }
    }
    reachable
}

fn losses_without(kept: &HashSet<Term>, graph: &Graph, keeps_scores: bool) -> Vec<Note> {
    let left_out = graph.nodes.iter().filter(|(node, _)| !kept.contains(*node));
    let left_out = left_out.filter(|(_, of)| is_security(of) && !(keeps_scores && is_score(of)));
    let losses = left_out.map(|(node, of)| Note {
        pattern: LOSS,
        location: key(node).into_owned(),
        detail: types(of)
            .chain(objects(of, "name"))
            .map(|term| short(&key(term)))
            .collect::<Vec<_>>()
            .join(" "),
    });
    losses.collect()
}

fn add_vex_document(graph: &mut Graph, documents: &[(Term, Properties)]) {
    let document = Term::Iri(VEX_DOCUMENT.into());
    graph.insert(&document, &rdf_type(), Term::Iri(iri("SpdxDocument")));
    let security = Term::Iri(iri("ProfileIdentifierType/security"));
    graph.insert(&document, &iri("profileConformance"), security);
    for import in documents.iter().flat_map(|(_, of)| objects(of, "import")) {
        graph.insert(&document, &iri("import"), import.clone());
    }
    for statement in vex_statements(graph) {
        graph.insert(&document, &iri("rootElement"), statement);
    }
}

fn turn_into_vex_document(graph: &mut Graph, keeps_scores: bool) -> Vec<Note> {
    let is_vex = is_vex_document(graph);
    let documents = documents(graph);
    let mut kept = reachable_from(vex_statements(graph), graph, &documents);
    let mut losses = losses_without(&kept, graph, keeps_scores);
    if keeps_scores {
        kept.extend(reachable_from(scores(graph), graph, &documents));
    }
    losses.extend(lost_dependents(graph, LOSS));
    losses.extend(withdrawn(graph).into_iter().map(|statement| Note {
        pattern: LOSS,
        location: key(&statement).into_owned(),
        detail: "the statement was withdrawn".to_owned(),
    }));
    graph.nodes.retain(|node, _| kept.contains(node));
    let subjects = &mut graph.subjects_in_insertion_order;
    subjects.retain(|node| kept.contains(node));
    if !is_vex {
        add_vex_document(graph, &documents);
    }
    losses
}

pub(crate) enum Decision {
    Decided(Vec<Lost>),
    Undecided,
}

pub(crate) fn decide(
    Claims { claims, shared, .. }: &Claims,
    places: &[usize],
    policy: &AuthorPolicy,
) -> Decision {
    let mut lost = Vec::new();
    let mut newest: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for place in places {
        let of_author = newest.entry(&claims[*place].authors).or_default();
        of_author.push(*place);
    }
    let mut open = Vec::new();
    for places in newest.into_values() {
        let time = places.iter().map(|place| &claims[*place].time).max();
        let (last, older): (Vec<usize>, Vec<usize>) = places
            .iter()
            .partition(|place| Some(&claims[**place].time) == time);
        lost.extend(older.into_iter().map(|claim| Lost {
            claim,
            reason: "the author has a newer claim",
        }));
        open.extend(last);
    }
    let statuses = |places: &[usize]| -> BTreeSet<&str> {
        let places = places.iter();
        places.map(|place| claims[*place].status.as_str()).collect()
    };
    if statuses(&open).len() > 1 {
        let of_open: Vec<&Claim> = open.iter().map(|place| &claims[*place]).collect();
        let mut authors = policy
            .author_patterns_by_priority(&of_open, shared)
            .into_iter();
        let author = authors.find(|author| of_open.iter().any(|claim| is_by(claim, author)));
        let Some(author) = author else {
            return Decision::Undecided;
        };
        let (preferred, others): (Vec<usize>, Vec<usize>) = open
            .into_iter()
            .partition(|place| is_by(&claims[*place], author));
        if statuses(&preferred).len() > 1 {
            return Decision::Undecided;
        }
        lost.extend(others.into_iter().map(|claim| Lost {
            claim,
            reason: "the policy prefers another author",
        }));
        open = preferred;
    }
    let best = open.iter().copied();
    let best = best.max_by_key(|place| (&claims[*place].time, *place));
    let same = open.into_iter().filter(|place| Some(*place) != best);
    lost.extend(same.map(|claim| Lost {
        claim,
        reason: "another claim has the same status",
    }));
    Decision::Decided(lost)
}

pub(crate) fn withdrawn(graph: &Graph) -> Vec<Term> {
    let is_withdrawn = |node: &Term| {
        let withdrawn = iri("security_withdrawnTime");
        graph.nodes[node].contains_key(&withdrawn)
    };
    let statements = vex_statements(graph).into_iter();
    statements.filter(is_withdrawn).collect()
}

fn ratings(graph: &Graph) -> Vec<(Term, String)> {
    let below = |of: &Properties, property| -> Vec<&Properties> {
        let below = objects(of, property);
        below.filter_map(|node| graph.nodes.get(node)).collect()
    };
    let mut found = Vec::new();
    for (node, properties) in &graph.nodes {
        if is_a(properties, "security_Vulnerability") {
            let extensions = below(properties, "extension").into_iter();
            let entries = extensions.flat_map(|of| below(of, "extension_cdxProperty"));
            let ratings = entries.filter_map(cyclonedx_vulnerability);
            let ratings = ratings.filter_map(|of| Some(of.get("ratings")?.to_string()));
            found.extend(ratings.map(|ratings| (node.clone(), ratings)));
        }
    }
    found
}

fn ratings_without_node(ratings: Vec<(Term, String)>, graph: &Graph) -> Vec<Note> {
    let lost = ratings.into_iter();
    let lost = lost.filter(|(node, _)| !graph.nodes.contains_key(node));
    let losses = lost.map(|(node, ratings)| Note {
        pattern: LOSS,
        location: key(&node).into_owned(),
        detail: format!("ratings: {ratings}"),
    });
    losses.collect()
}

fn withdraw_everywhere(names: &[String], graphs: &mut [Graph], reports: &mut [Report]) {
    let property = iri("security_withdrawnTime");
    let mut withdrawals: HashMap<Term, (usize, Term)> = HashMap::new();
    for (place, graph) in graphs.iter().enumerate() {
        for statement in withdrawn(graph) {
            let time = objects(&graph.nodes[&statement], "security_withdrawnTime").next();
            if let Some(time) = time.filter(|_| matches!(statement, Term::Iri(_))) {
                let withdrawal = (place, time.clone());
                withdrawals.entry(statement).or_insert(withdrawal);
            }
        }
    }
    for (graph, report) in graphs.iter_mut().zip(reports) {
        for statement in vex_statements(graph) {
            let Some((by, time)) = withdrawals.get(&statement) else {
                continue;
            };
            if graph.nodes[&statement].contains_key(&property) {
                continue;
            }
            graph.insert(&statement, &property, time.clone());
            report.losses.push(Note {
                pattern: LOSS,
                location: key(&statement).into_owned(),
                detail: format!("the statement was withdrawn in {}", names[*by]),
            });
        }
    }
}

fn rename_repeated_statements(parts: &mut [Part]) {
    let mut known: HashSet<Term> = HashSet::new();
    for (place, Part { graph, .. }) in parts.iter_mut().enumerate() {
        let statements = vex_statements(graph);
        let mut new_name = HashMap::new();
        for statement in statements {
            let mut name = statement.clone();
            while known.contains(&name) {
                name = Term::Iri(format!("{}-{}", key(&name), place + 1).into());
            }
            known.insert(name.clone());
            if name != statement {
                new_name.insert(statement, name);
            }
        }
        if !new_name.is_empty() {
            *graph = graph.map_terms(|term| new_name.get(term).unwrap_or(term).clone());
        }
    }
}

pub fn merge(
    inputs: Vec<Input>,
    policy: &AuthorPolicy,
    settings: &Settings,
    keeps_scores: bool,
) -> Result<Merged, String> {
    let (mut names, mut graphs, mut reports) = (Vec::new(), Vec::new(), Vec::new());
    for mut input in inputs {
        let ratings = ratings(&input.read.graph);
        let losses = turn_into_vex_document(&mut input.read.graph, keeps_scores);
        input.read.report.losses.extend(losses);
        let losses = ratings_without_node(ratings, &input.read.graph);
        input.read.report.losses.extend(losses);
        names.push(input.name);
        graphs.push(input.read.graph);
        reports.push(input.read.report);
    }
    withdraw_everywhere(&names, &mut graphs, &mut reports);
    let all: Vec<&Graph> = graphs.iter().collect();
    let sboms = all.iter().map(|graph| Sbom::new(graph, settings.classes));
    let claims = claims(&all, &sboms.collect::<Vec<_>>());
    for (place, name) in names.iter().enumerate() {
        let has_claim = claims.claims.iter().any(|claim| claim.input_index == place);
        if !has_claim && withdrawn(&graphs[place]).is_empty() {
            return Err(format!(
                "{name}: no VEX statement that counts is in the document"
            ));
        }
    }
    if claims.claims.is_empty() {
        return Err("every VEX statement of the inputs was withdrawn".to_owned());
    }
    let (mut lost, mut conflicts) = (Vec::new(), Vec::new());
    for places in claims.groups(None) {
        match decide(&claims, &places, policy) {
            Decision::Decided(of_group) => lost.extend(of_group),
            Decision::Undecided => conflicts.push(places),
        }
    }
    if keeps_scores && conflicts.is_empty() {
        let lost: HashSet<usize> = lost.iter().map(|lost: &Lost| lost.claim).collect();
        let counted = (0..claims.claims.len()).filter(|place| !lost.contains(place));
        let counted: Vec<usize> = counted.collect();
        keep_one_score_for_each_claim(&mut graphs, &claims, &counted, &mut reports);
    }
    let mut merged = Merged {
        graph: None,
        lost,
        conflicts,
        inputs: names.iter().cloned().zip(reports).collect(),
        differences: Json::Array(Vec::new()),
        claims,
    };
    if !merged.conflicts.is_empty() {
        return Ok(merged);
    }
    let mut parts = Vec::new();
    for (place, (name, mut graph)) in names.into_iter().zip(graphs).enumerate() {
        let lost = merged
            .lost
            .iter()
            .map(|lost| &merged.claims.claims[lost.claim]);
        let lost = lost.filter(|claim| claim.input_index == place);
        let lost = lost.map(|claim| ProductOfStatement {
            statement: claim.statement.clone(),
            product: claim.product.clone(),
        });
        let ratings = ratings(&graph);
        let mut silent = take_out_products(&mut graph, &lost.collect::<Vec<_>>());
        silent.extend(withdrawn(&graph));
        remove_with_dependents(&mut graph, silent);
        turn_into_vex_document(&mut graph, keeps_scores);
        let losses = &mut merged.inputs[place].1.losses;
        losses.extend(ratings_without_node(ratings, &graph));
        if !vex_statements(&graph).is_empty() {
            parts.push(Part { name, graph });
        }
    }
    rename_repeated_statements(&mut parts);
    let of_parts = bomsmith_compare::merge(parts, &Resolutions::for_decided_vex(), settings)?;
    merged.differences = of_parts.conflicts_json();
    merged.graph = of_parts.graph;
    Ok(merged)
}

impl Merged {
    fn claim(&self, place: usize) -> json::Object {
        let claim = &self.claims.claims[place];
        let mut fields = self.claims.json(claim);
        let input = self.inputs[claim.input_index].0.as_str().into();
        fields.insert("input".to_owned(), input);
        fields
    }

    pub fn report(&self, output_report: Option<&Report>) -> Json {
        let inputs = self.inputs.iter();
        let inputs = inputs.map(|(name, report)| report.of_input(name));
        let lost = self.lost.iter().map(|lost| {
            let mut fields = self.claim(lost.claim);
            fields.insert("reason".to_owned(), lost.reason.into());
            Json::Object(fields)
        });
        let conflicts = self.conflicts.iter().map(|places| {
            let places = places.iter().map(|place| Json::Object(self.claim(*place)));
            Json::Array(places.collect())
        });
        Json::object([
            ("inputs", Json::Array(inputs.collect())),
            ("lost", Json::Array(lost.collect())),
            ("conflicts", Json::Array(conflicts.collect())),
            ("differences", self.differences.clone()),
            ("output", output_report.map_or(Json::Null, Report::to_json)),
        ])
    }

    pub fn summary(&self) -> String {
        let mut out = String::new();
        let names: Vec<&str> = self.inputs.iter().map(|(name, _)| name.as_str()).collect();
        for places in &self.conflicts {
            let line = format!("! {}", self.claims.conflict(places, &names));
            out.push_str(&one_line(&line));
            out.push('\n');
        }
        let open: usize = self.conflicts.iter().map(Vec::len).sum();
        let count = self.claims.claims.len();
        let written = if self.graph.is_some() {
            count - self.lost.len()
        } else {
            0
        };
        out + &format!(
            "claims: read={count} lost={} open={open} written={written}\n",
            self.lost.len()
        )
    }
}
