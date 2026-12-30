use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bomsmith_compare::document::{is_a, objects, remove_with_dependents, retain_objects};
use bomsmith_compare::{is_vex_statement, vulnerability_names};
use bomsmith_model::graph::{Graph, Properties, Term, key};
use bomsmith_model::vocabulary::iri;

use crate::claims::{About, Claims, text};
use crate::csaf::CVSS;
use crate::{Note, Report};

const LOSS: &str = "vex-merge/score";
const VALUES: [&str; 3] = [
    "security_score",
    "security_severity",
    "security_vectorString",
];

struct ScoreOfProduct {
    input_index: usize,
    node: Term,
    product: Term,
    value: [Option<String>; 3],
}

fn class_of(properties: &Properties) -> Option<&'static str> {
    let mut classes = CVSS.iter().map(|(class, _)| *class);
    classes.find(|class| is_a(properties, class))
}

pub(crate) fn is_score(properties: &Properties) -> bool {
    class_of(properties).is_some()
}

pub(crate) fn scores(graph: &Graph) -> Vec<Term> {
    let scores = graph.nodes.iter().filter(|(_, of)| is_score(of));
    scores.map(|(node, _)| node.clone()).collect()
}

/// Leaves one score of each CVSS version for each vulnerability and product of the claims in `counted`.
pub(crate) fn choose_scores(
    graphs: &mut [Graph],
    claims: &Claims,
    counted: &[usize],
    reports: &mut [Report],
) {
    let counted = counted.iter().map(|place| &claims.claims[*place]);
    let input_of: BTreeMap<&About, usize> = counted
        .clone()
        .map(|claim| (&claim.about, claim.input_index))
        .collect();
    let vulnerabilities: HashSet<&str> = counted
        .clone()
        .map(|claim| claim.about.vulnerability.as_str())
        .collect();
    let products: HashSet<(usize, Option<usize>)> = counted
        .map(|claim| (claim.about.product, claim.about.part))
        .collect();

    let mut lost: Vec<(ScoreOfProduct, String)> = Vec::new();
    let mut scores_of: BTreeMap<(&str, About), Vec<ScoreOfProduct>> = BTreeMap::new();
    for (input_index, graph) in graphs.iter().enumerate() {
        for (node, properties) in &graph.nodes {
            let Some(class) = class_of(properties) else {
                continue;
            };
            let is_withdrawn = properties.contains_key(&iri("security_withdrawnTime"));
            let names = objects(properties, "from").flat_map(|of| vulnerability_names(graph, of));
            let vulnerability = claims.identities.of(&names.collect::<Vec<_>>());
            for product in objects(properties, "to") {
                let score = ScoreOfProduct {
                    input_index,
                    node: node.clone(),
                    product: product.clone(),
                    value: VALUES.map(|name| text(properties, name)),
                };
                if is_withdrawn {
                    lost.push((score, "the score was withdrawn".to_owned()));
                    continue;
                }
                let part = objects(properties, "security_assessedElement").next();
                let part = part.filter(|part| *part != product);
                let place = claims.place(input_index, product);
                let of_part = part.map(|part| claims.place(input_index, part));
                let about = match (place, of_part) {
                    (Some(product), None) => Some((product, None)),
                    (Some(product), Some(Some(part))) => Some((product, Some(part))),
                    _ => None,
                };
                let about = about.filter(|about| {
                    products.contains(about) && vulnerabilities.contains(vulnerability.as_str())
                });
                let Some((product, part)) = about else {
                    let detail =
                        "no statement in the output is about its vulnerability and product";
                    lost.push((score, detail.to_owned()));
                    continue;
                };
                let about = About {
                    vulnerability: vulnerability.clone(),
                    product,
                    part,
                };
                scores_of.entry((class, about)).or_default().push(score);
            }
        }
    }
    let mut repeated = Vec::new();
    for ((_, about), mut scores) in scores_of {
        let input = input_of.get(&about);
        scores.sort_by_key(|score| (Some(&score.input_index) == input, score.input_index));
        let Some(best) = scores.pop() else { continue };
        for score in scores {
            if score.value == best.value {
                repeated.push(score);
            } else {
                let shown: Vec<&str> = score.value.iter().flatten().map(String::as_str).collect();
                let detail = format!("{}: another score counts", shown.join(" "));
                lost.push((score, detail));
            }
        }
    }
    let mut removed: BTreeMap<(usize, Term), HashSet<Term>> = BTreeMap::new();
    for (score, detail) in lost {
        reports[score.input_index].losses.push(Note {
            pattern: LOSS,
            location: key(&score.node).into_owned(),
            detail: format!("{}: {detail}", key(&score.product)),
        });
        repeated.push(score);
    }
    for score in repeated {
        let products = removed.entry((score.input_index, score.node)).or_default();
        products.insert(score.product);
    }
    let mut without_product: BTreeMap<usize, Vec<Term>> = BTreeMap::new();
    for ((input_index, node), products) in removed {
        let graph = &mut graphs[input_index];
        retain_objects(graph, &node, "to", |to| !products.contains(to));
        let left = graph.nodes.get(&node);
        if left.is_some_and(|of| objects(of, "to").next().is_none()) {
            without_product.entry(input_index).or_default().push(node);
        }
    }
    for (input_index, nodes) in without_product {
        remove_with_dependents(&mut graphs[input_index], nodes);
    }
}

/// The claim about the vulnerability of a score can come from another input, which has its own element for it.
pub(crate) fn move_scores_to_statements(graph: &mut Graph, claims: &Claims) {
    let mut products_of: BTreeMap<Term, BTreeSet<Term>> = BTreeMap::new();
    for properties in graph.nodes.values().filter(|of| is_vex_statement(of)) {
        for vulnerability in objects(properties, "from") {
            let products = products_of.entry(vulnerability.clone()).or_default();
            products.extend(objects(properties, "to").cloned());
        }
    }
    let mut nodes_of: HashMap<String, Vec<&Term>> = HashMap::new();
    for node in products_of.keys() {
        let identity = claims.identities.of(&vulnerability_names(graph, node));
        nodes_of.entry(identity).or_default().push(node);
    }
    let mut moves = Vec::new();
    for (score, properties) in graph.nodes.iter().filter(|(_, of)| is_score(of)) {
        let Some(from) = objects(properties, "from").next() else {
            continue;
        };
        if products_of.contains_key(from) {
            continue;
        }
        let identity = claims.identities.of(&vulnerability_names(graph, from));
        let nodes = nodes_of.get(&identity).into_iter().flatten();
        let is_about = |node: &Term| {
            objects(properties, "to").any(|product| products_of[node].contains(product))
        };
        if let Some(node) = nodes.max_by_key(|node| is_about(node)) {
            moves.push((score.clone(), from.clone(), (*node).clone()));
        }
    }
    let unused: HashSet<Term> = moves.iter().map(|(_, from, _)| from.clone()).collect();
    for (score, _, to) in moves {
        retain_objects(graph, &score, "from", |_| false);
        graph.insert(&score, &iri("from"), to);
    }
    remove_with_dependents(graph, unused.into_iter().collect());
}
