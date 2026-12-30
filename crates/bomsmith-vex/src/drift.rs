use std::collections::{BTreeSet, HashMap, HashSet};

use bomsmith_compare::document::{is_a, objects};
use bomsmith_compare::{
    Component, Found, Inventory, Sbom, is_vex_statement, one_line, vulnerability_names,
};
use bomsmith_model::diagnostic::{Diagnostic, Outcome, Severity, Subject};
use bomsmith_model::graph::{Graph, Iri, Term, key};
use bomsmith_model::vocabulary::member;

use crate::claims::{About, Claim, Claims, claims, text, without_bom_link};
use crate::merge::{Decision, decide};
use crate::policy::AuthorPolicy;

pub struct DriftInputs<'a> {
    pub vex: (&'a str, &'a Graph),
    pub sbom: &'a Graph,
    pub approved: Option<&'a Graph>,
    pub detected: &'a [Graph],
}

const VEX: usize = 0;
const SBOM: usize = 1;
const FIRST_DETECTED: usize = 2;

struct Named {
    shared: usize,
    places: Vec<usize>,
}

struct Detection {
    vulnerability: String,
    name: String,
    node: Term,
    label: String,
    component: Option<Named>,
    product: Option<Named>,
}

impl Named {
    fn is(&self, shared: usize, places: Option<&Vec<usize>>) -> bool {
        let is_at = |places: &Vec<usize>| self.places.iter().any(|place| places.contains(place));
        self.shared == shared || places.is_some_and(is_at)
    }
}

struct Findings(Vec<Diagnostic>);

impl Findings {
    fn add(&mut self, severity: Severity, rule: &str, focus: Option<&Term>, message: &str) {
        self.0.push(Diagnostic {
            rule: format!("vex-drift/{rule}"),
            severity,
            component: "vex-drift".to_owned(),
            subject: Subject {
                focus: focus.map(|node| key(node).into_owned()),
                ..Subject::default()
            },
            path: Vec::new(),
            value: None,
            message: one_line(message),
        });
    }
}

struct Places<'s> {
    sboms: &'s [Sbom],
    inventories: HashMap<usize, Inventory<'s>>,
    components: Vec<HashMap<usize, Vec<usize>>>,
    dependencies: HashMap<Vec<usize>, BTreeSet<usize>>,
}

impl<'s> Places<'s> {
    fn new(sboms: &'s [Sbom], claims: &Claims, with_inventory: &[usize]) -> Places<'s> {
        let components = sboms.iter().zip(&claims.place_of_node).map(|(sbom, of)| {
            let mut components: HashMap<usize, Vec<usize>> = HashMap::new();
            for (place, component) in sbom.components.iter().enumerate() {
                let shared = of[&component.node];
                components.entry(shared).or_default().push(place);
            }
            components
        });
        let inventories = with_inventory.iter();
        let inventories = inventories.map(|input| (*input, Inventory::new(&sboms[*input])));
        Places {
            sboms,
            inventories: inventories.collect(),
            components: components.collect(),
            dependencies: HashMap::new(),
        }
    }

    fn component(&self, input: usize, shared: usize) -> Option<&'s Component> {
        let inputs = [input].into_iter().chain(0..self.sboms.len());
        let mut found = inputs.filter_map(|input| {
            let place = self.components[input].get(&shared)?.first()?;
            Some(&self.sboms[input].components[*place])
        });
        found.next()
    }

    fn find(&self, target_sbom: usize, naming_input: usize, shared: usize) -> Found {
        let same = self.components[target_sbom].get(&shared);
        let same = same.cloned().unwrap_or_default();
        let wanted = self.component(naming_input, shared);
        match wanted.map_or(Found::Gone, |of| self.inventories[&target_sbom].find(of)) {
            Found::Here(mut places) => {
                places.extend(same);
                places.sort_unstable();
                places.dedup();
                Found::Here(places)
            }
            _ if !same.is_empty() => Found::Here(same),
            other => other,
        }
    }

    fn need(&mut self, places: &[usize], detected: &[usize]) -> bool {
        let inventory = &self.inventories[&SBOM];
        let dependencies = self
            .dependencies
            .entry(places.to_vec())
            .or_insert_with(|| inventory.with_dependencies(places));
        detected.iter().any(|place| dependencies.contains(place))
    }
}

fn detections(graph: &Graph, input: usize, claims: &Claims, places: &Places) -> Vec<Detection> {
    let mut found = Vec::new();
    let named = |shared: usize| Named {
        shared,
        places: match places.find(SBOM, input, shared) {
            Found::Here(places) => places,
            _ => Vec::new(),
        },
    };
    let superseded: HashSet<usize> = claims
        .groups(Some(input))
        .iter()
        .filter_map(
            |group| match decide(claims, group, &AuthorPolicy::default()) {
                Decision::Decided(lost) => Some(lost.into_iter().map(|lost| lost.claim)),
                Decision::Undecided => None,
            },
        )
        .flatten()
        .collect();
    let mut settled = HashSet::new();
    for (place, claim) in claims.claims.iter().enumerate() {
        if claim.input_index != input || superseded.contains(&place) {
            continue;
        }
        let About {
            vulnerability,
            product,
            part,
        } = &claim.about;
        let shared = part.unwrap_or(*product);
        if ["affects", "underInvestigationFor"].contains(&claim.status.as_str()) {
            found.push(Detection {
                vulnerability: vulnerability.clone(),
                name: claim.vulnerability_names[0].clone(),
                node: claim.product.clone(),
                label: claims.shared[shared].label.clone(),
                component: Some(named(shared)),
                product: part.map(|_| named(*product)),
            });
        } else {
            settled.insert((vulnerability, shared));
        }
    }
    let mut associated: HashSet<&Term> = HashSet::new();
    for properties in graph.nodes.values() {
        if is_vex_statement(properties) {
            associated.extend(objects(properties, "from"));
            continue;
        }
        let kind = text(properties, "relationshipType");
        let kind = kind
            .as_deref()
            .and_then(|kind| member("RelationshipType", kind));
        if kind != Some("hasAssociatedVulnerability") {
            continue;
        }
        for vulnerability in objects(properties, "to") {
            associated.insert(vulnerability);
            let names = vulnerability_names(graph, vulnerability);
            let vulnerability = claims.identities.of(&names);
            for node in objects(properties, "from") {
                let target = without_bom_link(node);
                let of_node = |input: usize| claims.place_of_node[input].get(&target).copied();
                let mut inputs = [input, SBOM].into_iter().chain(0..places.sboms.len());
                let shared = inputs.find_map(of_node);
                if shared.is_some_and(|shared| settled.contains(&(&vulnerability, shared))) {
                    continue;
                }
                let label = shared.map(|shared| claims.shared[shared].label.clone());
                found.push(Detection {
                    vulnerability: vulnerability.clone(),
                    name: names[0].clone(),
                    node: node.clone(),
                    label: label.unwrap_or_else(|| key(node).into_owned()),
                    component: shared.map(named),
                    product: None,
                });
            }
        }
    }
    let vulnerabilities = graph.nodes.iter();
    let vulnerabilities = vulnerabilities.filter(|(_, of)| is_a(of, "security_Vulnerability"));
    for (node, _) in vulnerabilities.filter(|(node, _)| !associated.contains(node)) {
        let names = vulnerability_names(graph, node);
        found.push(Detection {
            vulnerability: claims.identities.of(&names),
            name: names[0].clone(),
            node: node.clone(),
            label: "a component that the scan does not name".to_owned(),
            component: None,
            product: None,
        });
    }
    found
}

fn is_about(
    detection: &Detection,
    about: &About,
    places_in_sbom: &HashMap<usize, Vec<usize>>,
    places: &mut Places,
) -> bool {
    let Some(component) = &detection.component else {
        return false;
    };
    let is = |named: &Named, shared: usize| named.is(shared, places_in_sbom.get(&shared));
    let product = detection.product.as_ref();
    let is_product = product.is_some_and(|product| is(product, about.product));
    if !places_in_sbom.contains_key(&about.product) {
        return is_product || component.shared == about.product;
    }
    if let Some(part) = about.part {
        let is_other_product = product.is_some() && !is_product;
        return !is_other_product && (is(component, part) || is(component, about.product));
    }
    is_product
        || is(component, about.product)
        || places.need(&places_in_sbom[&about.product], &component.places)
}

pub fn drift(
    inputs: &DriftInputs,
    policy: &AuthorPolicy,
    classes: &HashSet<Iri>,
) -> Result<Outcome, String> {
    let (name, vex) = inputs.vex;
    let detected = inputs.detected.iter();
    let graphs = [vex, inputs.sbom].into_iter().chain(detected);
    let graphs: Vec<&Graph> = graphs.chain(inputs.approved).collect();
    let sboms = graphs.iter().map(|graph| Sbom::new(graph, classes));
    let sboms: Vec<Sbom> = sboms.collect();
    let claims = claims(&graphs, &sboms);
    let groups = claims.groups(Some(VEX));
    if groups.is_empty() {
        return Err(format!(
            "{name}: no VEX statement that counts is in the document"
        ));
    }
    let approved = inputs.approved.map(|_| graphs.len() - 1);
    let with_inventory: Vec<usize> = [SBOM].into_iter().chain(approved).collect();
    let mut places = Places::new(&sboms, &claims, &with_inventory);
    let of_input = |place: usize| (graphs[place], place);
    let detected = (FIRST_DETECTED..FIRST_DETECTED + inputs.detected.len()).map(of_input);
    let detections = detected.flat_map(|(graph, input)| detections(graph, input, &claims, &places));
    let mut detections: Vec<Detection> = detections.collect();
    let mut known = HashSet::new();
    detections.retain(|of| {
        let shared = |named: &Option<Named>| named.as_ref().map(|named| named.shared);
        let node = of.component.is_none().then(|| of.node.clone());
        let name = of.vulnerability.clone();
        known.insert((name, shared(&of.component), shared(&of.product), node))
    });

    let mut findings = Findings(Vec::new());
    let mut is_covered = vec![false; detections.len()];
    let mut by_vulnerability: HashMap<&str, Vec<usize>> = HashMap::new();
    for (place, detection) in detections.iter().enumerate() {
        let of_one = by_vulnerability.entry(&detection.vulnerability);
        of_one.or_default().push(place);
    }
    let mut changes_of: HashMap<(usize, Vec<usize>), Vec<String>> = HashMap::new();
    for group in groups {
        let lost: HashSet<usize> = match decide(&claims, &group, policy) {
            Decision::Decided(lost) => lost.into_iter().map(|lost| lost.claim).collect(),
            Decision::Undecided => {
                let message = claims.conflict(&group, &[name]);
                let at = &claims.claims[group[0]].statement;
                findings.add(Severity::Violation, "conflict", Some(at), &message);
                HashSet::new()
            }
        };
        let is_decided = group.len() == lost.len() + 1;
        let left = group.iter().find(|place| !lost.contains(place));
        let Some(claim) = left.map(|place| &claims.claims[*place]) else {
            continue;
        };
        let named = [Some(claim.about.product), claim.about.part];
        let named: Vec<usize> = named.into_iter().flatten().collect();
        let mut places_in_sbom: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut is_in_another_version = false;
        for shared in &named {
            let (severity, rule, message) = match places.find(SBOM, VEX, *shared) {
                Found::Here(found) => {
                    places_in_sbom.insert(*shared, found);
                    continue;
                }
                Found::OtherVersion(others) => {
                    is_in_another_version = true;
                    let claimed = &claims.shared[*shared].label;
                    let label =
                        |place: &usize| places.inventories[&SBOM].label_unlike(*place, claimed);
                    let others: BTreeSet<String> = others.iter().map(label).collect();
                    let others = Vec::from_iter(others).join(", ");
                    let message = format!("the SBOM has only {others}");
                    (Severity::Violation, "version-changed", message)
                }
                Found::Gone => {
                    let label = &claims.shared[*shared].label;
                    let message = format!("the SBOM does not have {label}");
                    (Severity::Warning, "product-gone", message)
                }
            };
            let message = format!("{}: {} ({message})", claims.subject(claim), claim.status);
            findings.add(severity, rule, Some(&claim.statement), &message);
        }
        let of_vulnerability = by_vulnerability.get(claim.about.vulnerability.as_str());
        let mut still_detected = BTreeSet::new();
        for place in of_vulnerability.into_iter().flatten() {
            let detection = &detections[*place];
            if is_about(detection, &claim.about, &places_in_sbom, &mut places) {
                is_covered[*place] = true;
                still_detected.insert(detection.label.as_str());
            }
        }
        if is_decided && claim.status == "fixedIn" && !still_detected.is_empty() {
            let at = Vec::from_iter(still_detected).join(", ");
            let message = format!(
                "{}: fixedIn (a scanner finds it in {at})",
                claims.subject(claim)
            );
            findings.add(
                Severity::Violation,
                "fixed-but-detected",
                Some(&claim.statement),
                &message,
            );
        }
        let has_basis = is_decided
            && claim.status == "doesNotAffect"
            && places_in_sbom.contains_key(&claim.about.product)
            && !is_in_another_version;
        let Some(approved) = approved.filter(|_| has_basis) else {
            continue;
        };
        let changes = basis(
            claim,
            &places_in_sbom,
            approved,
            &claims,
            &places,
            &mut changes_of,
        );
        if !changes.is_empty() {
            let message = format!(
                "{}: doesNotAffect ({})",
                claims.subject(claim),
                Vec::from_iter(changes).join("; ")
            );
            findings.add(
                Severity::Violation,
                "basis-changed",
                Some(&claim.statement),
                &message,
            );
        }
    }
    for (detection, _) in detections.iter().zip(is_covered).filter(|(_, is)| !is) {
        let message = format!("{}: {} has no claim", detection.label, detection.name);
        findings.add(
            Severity::Warning,
            "undecided",
            Some(&detection.node),
            &message,
        );
    }
    let absent = [
        (inputs.approved.is_none(), "--approved", "basis-changed"),
        (
            inputs.detected.is_empty(),
            "--detected",
            "fixed-but-detected and undecided",
        ),
    ];
    for (_, option, rules) in absent.into_iter().filter(|(is_absent, ..)| *is_absent) {
        let message = format!("without {option}, bomsmith does not check {rules}");
        findings.add(Severity::Info, "not-checked", None, &message);
    }
    Ok(Outcome {
        id: "vex-drift",
        diagnostics: findings.0,
    })
}

fn basis(
    claim: &Claim,
    places_in_sbom: &HashMap<usize, Vec<usize>>,
    approved: usize,
    claims: &Claims,
    places: &Places,
    known: &mut HashMap<(usize, Vec<usize>), Vec<String>>,
) -> BTreeSet<String> {
    let mut changes = BTreeSet::new();
    for (shared, places_in_sbom) in places_in_sbom {
        let of_component = known
            .entry((*shared, places_in_sbom.clone()))
            .or_insert_with(|| {
                let Found::Here(before) = places.find(approved, claim.input_index, *shared) else {
                    let label = &claims.shared[*shared].label;
                    return vec![format!("the approved SBOM does not have {label}")];
                };
                let inventories = &places.inventories;
                inventories[&SBOM].changes_of_dependencies_by_package(
                    places_in_sbom,
                    &inventories[&approved],
                    &before,
                )
            });
        changes.extend(of_component.iter().cloned());
    }
    changes
}
