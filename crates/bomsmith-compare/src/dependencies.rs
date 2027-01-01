use std::collections::{BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::{Graph, Objects, Properties, Term, key};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::component::NO_ASSERTIONS;
use crate::document::{objects, remove_with_dependents, retain_objects};

const NONE: [&str; 2] = ["NoneElement", "IndividualElement/NoneElement"];
const WITHOUT_OTHER_CONTENT: [&str; 6] = [
    "type",
    "creationInfo",
    "from",
    "relationshipType",
    "scope",
    "to",
];

struct Dependencies {
    node: Term,
    from: Term,
    scope: Option<Term>,
    none: Vec<Term>,
    is_complete: bool,
    can_lose_repeated_targets: bool,
    targets: Vec<Term>,
}

#[derive(Default)]
pub struct Corrected {
    pub contradicted_none: BTreeSet<Term>,
    pub contradicted_complete: BTreeSet<Term>,
}

pub(crate) fn is_none(target: &Term) -> bool {
    NONE.contains(&&*short(&key(target)))
}

fn read(graph: &Graph) -> Vec<Dependencies> {
    let is_dependency = |of: &Properties| {
        objects(of, "relationshipType")
            .any(|kind| member("RelationshipType", &key(kind)) == Some("dependsOn"))
            && objects(of, "startTime").next().is_none()
            && objects(of, "endTime").next().is_none()
    };
    let nodes = graph.subjects_in_insertion_order.iter();
    let found = nodes.filter_map(|node| Some((node, graph.nodes.get(node)?)));
    let found: Vec<(&Term, &Properties)> = found.filter(|(_, of)| is_dependency(of)).collect();
    let own: HashSet<&Term> = found.iter().map(|(node, _)| *node).collect();
    let others = graph.nodes.values().flat_map(Properties::iter);
    let referenced: HashSet<&Term> = others
        .flat_map(|(_, objects)| objects.iter())
        .filter(|object| own.contains(object))
        .collect();
    let read = found.into_iter().filter_map(|(node, of)| {
        let to = of.get(&iri("to")).map(Objects::in_insertion_order);
        let to = to.unwrap_or_default().into_iter().cloned();
        let (none, targets) = to.partition(is_none);
        Some(Dependencies {
            node: node.clone(),
            from: objects(of, "from").next()?.clone(),
            scope: objects(of, "scope").next().cloned(),
            none,
            is_complete: objects(of, "completeness")
                .any(|value| member("RelationshipCompleteness", &key(value)) == Some("complete")),
            can_lose_repeated_targets: !referenced.contains(node)
                && of
                    .iter()
                    .all(|(property, _)| WITHOUT_OTHER_CONTENT.contains(&&*short(property))),
            targets,
        })
    });
    read.collect()
}

fn is_known(target: &Term) -> bool {
    !NO_ASSERTIONS.contains(&&*short(&key(target)))
}

fn can_contradict(a: &Dependencies, b: &Dependencies) -> bool {
    a.scope.is_none() || b.scope.is_none() || a.scope == b.scope
}

pub fn reconcile_dependencies(graph: &mut Graph) -> Corrected {
    let all = read(graph);
    let mut by_source: HashMap<&Term, Vec<&Dependencies>> = HashMap::new();
    for one in &all {
        by_source.entry(&one.from).or_default().push(one);
    }
    let mut corrected = Corrected::default();
    let (mut unwanted, mut removed, mut weakened) = (Vec::new(), Vec::new(), Vec::new());
    for (from, mut group) in by_source {
        if group.len() < 2 {
            continue;
        }
        for one in &group {
            let others = group.iter().filter(|other| can_contradict(one, other));
            let others = others.flat_map(|other| &other.targets);
            let mut others = others.filter(|target| is_known(target));
            if !one.none.is_empty() && others.clone().next().is_some() {
                corrected.contradicted_none.insert(from.clone());
                if one.targets.is_empty() {
                    removed.push(one.node.clone());
                } else {
                    unwanted.push((&one.node, one.none.iter().collect()));
                }
            }
            if one.is_complete && !one.targets.is_empty() {
                let own: HashSet<&Term> = one.targets.iter().collect();
                if others.any(|target| !own.contains(target)) {
                    corrected.contradicted_complete.insert(from.clone());
                    weakened.push(&one.node);
                }
            }
        }
        group.sort_by_key(|one| one.can_lose_repeated_targets);
        let mut stated: HashSet<(&Option<Term>, &Term)> = HashSet::new();
        for one in group {
            let of_one = one.targets.iter();
            let repeated: HashSet<&Term> = of_one
                .filter(|target| !stated.insert((&one.scope, target)))
                .collect();
            if !one.can_lose_repeated_targets || repeated.is_empty() || !one.none.is_empty() {
                continue;
            }
            if repeated.len() == one.targets.len() {
                removed.push(one.node.clone());
            } else {
                unwanted.push((&one.node, repeated));
            }
        }
    }
    for (node, unwanted) in unwanted {
        retain_objects(graph, node, "to", |target| !unwanted.contains(target));
    }
    for node in weakened {
        retain_objects(graph, node, "completeness", |_| false);
        let unknown = format!("{}/noAssertion", iri("RelationshipCompleteness"));
        let unknown = Term::Iri(unknown.into());
        graph.insert(node, &iri("completeness"), unknown);
    }
    if !removed.is_empty() {
        remove_with_dependents(graph, removed);
    }
    corrected
}
