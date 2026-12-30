use std::collections::BTreeMap;

use bomsmith_compare::document::{is_a, objects, remove_with_dependents};
use bomsmith_compare::vulnerability_names;
use bomsmith_model::graph::{Graph, Iri, Properties, Term, key};
use bomsmith_model::vocabulary::{iri, short};

use crate::claims::{About, Claim, Claims, text};
use crate::csaf::CVSS;
use crate::{Note, Report};

const LOSS: &str = "vex-merge/score";
const VALUES: [&str; 3] = [
    "security_score",
    "security_severity",
    "security_vectorString",
];

const OF_VOCABULARY: [&str; 4] = [
    "type",
    "relationshipType",
    "completeness",
    "security_severity",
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

fn shown_value(properties: &Properties, name: &str) -> Option<String> {
    let value = text(properties, name)?;
    let number = value.parse::<f64>().ok();
    Some(number.map_or(value, |number| number.to_string()))
}

fn score_for(
    claim: &Claim,
    score: &ScoreOfProduct,
    graphs: &[Graph],
) -> (Vec<(Iri, Term)>, Vec<Note>) {
    let mut entries = Vec::new();
    let mut losses = Vec::new();
    let is_of_input = score.input_index == claim.input_index;
    let of_score = graphs[score.input_index].nodes.get(&score.node);
    for (property, objects) in of_score.into_iter().flatten() {
        let name = short(property);
        if ["from", "to", "security_assessedElement", "creationInfo"].contains(&&*name) {
            continue;
        }
        let is_literal = |of: &Term| matches!(of, Term::Literal { .. });
        let is_value = OF_VOCABULARY.contains(&&*name) || objects.iter().all(is_literal);
        if is_of_input || is_value {
            entries.extend(objects.iter().map(|of| (property.clone(), of.clone())));
        } else {
            losses.push(Note {
                pattern: LOSS,
                location: key(&score.node).into_owned(),
                detail: format!("{name}: only the values of the score are in the output"),
            });
        }
    }
    let statement = graphs[claim.input_index].nodes.get(&claim.statement);
    for name in ["from", "security_assessedElement", "creationInfo"] {
        let objects = statement.into_iter().flat_map(|of| objects(of, name));
        entries.extend(objects.map(|of| (iri(name), of.clone())));
    }
    entries.push((iri("to"), claim.product.clone()));
    (entries, losses)
}

pub(crate) fn keep_one_score_for_each_claim(
    graphs: &mut [Graph],
    claims: &Claims,
    counted: &[usize],
    reports: &mut [Report],
) {
    let counted = counted.iter().map(|place| &claims.claims[*place]);
    let claim_about: BTreeMap<&About, &Claim> =
        counted.map(|claim| (&claim.about, claim)).collect();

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
                    value: VALUES.map(|name| shown_value(properties, name)),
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
                let about = about.map(|(product, part)| About {
                    vulnerability: vulnerability.clone(),
                    product,
                    part,
                });
                let Some(about) = about.filter(|about| claim_about.contains_key(about)) else {
                    let detail =
                        "no statement in the output is about its vulnerability and product";
                    lost.push((score, detail.to_owned()));
                    continue;
                };
                scores_of.entry((class, about)).or_default().push(score);
            }
        }
    }
    let mut added = Vec::new();
    for ((_, about), mut scores) in scores_of {
        let Some(claim) = claim_about.get(&about) else {
            continue;
        };
        scores.sort_by_key(|score| (score.input_index == claim.input_index, score.input_index));
        let Some(best) = scores.pop() else { continue };
        for score in scores.into_iter().filter(|score| score.value != best.value) {
            let shown: Vec<&str> = score.value.iter().flatten().map(String::as_str).collect();
            let detail = format!("{}: another score counts", shown.join(" "));
            lost.push((score, detail));
        }
        let mut name = Term::Iri(format!("{}-{}", key(&best.node), added.len() + 1).into());
        while graphs.iter().any(|graph| graph.nodes.contains_key(&name)) {
            name = Term::Iri(format!("{}-score", key(&name)).into());
        }
        let (entries, losses) = score_for(claim, &best, graphs);
        reports[best.input_index].losses.extend(losses);
        added.push((claim.input_index, name, entries));
    }
    for (score, detail) in lost {
        reports[score.input_index].losses.push(Note {
            pattern: LOSS,
            location: key(&score.node).into_owned(),
            detail: format!("{}: {detail}", key(&score.product)),
        });
    }
    for graph in graphs.iter_mut() {
        remove_with_dependents(graph, scores(graph));
    }
    for (input_index, node, mut entries) in added {
        graphs[input_index].insert_and_drain(&node, &mut entries);
    }
}
