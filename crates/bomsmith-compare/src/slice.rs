use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, Term, key, rdf_type};
use bomsmith_model::json::{Json, Number};
use bomsmith_model::vocabulary::{iri, member, short};

use crate::component::{Component, Field, NO_ASSERTIONS, Sbom};
use crate::diff::label;
use crate::document::{
    Content, NewDocument, Rest, document_ids, is_a, literal, objects, remove_unused_nodes,
};
use crate::drift::fits_with_wildcard;
use crate::identity::package_of;
use crate::merge::Settings;
use crate::text::{canonical_purl, digest};
use crate::vex::cyclonedx_vulnerability;

/// How `slice` treats a relationship type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// `to` is a part of `from`, or `from` needs it.
    Part,
    /// `to` comes from `from`.
    Origin,
    /// `to` tells something about `from`, so its own parts are no parts of `from`.
    About,
    /// `to` is a file that has `from` in it, and can have other packages too.
    Package,
    /// `to` is a product of its own, so only `--type` follows it.
    Requested,
    /// Between builds, `to` is a part of `from`. Otherwise `to` is another product that comes from `from`.
    Ancestor,
    /// The reverse of `Ancestor`.
    Descendant,
}

/// The scopes apply to a relationship that has none of its own. Without them, `slice` always follows it.
const TYPES: [(&str, Role, &[&str]); 33] = [
    ("ancestorOf", Role::Ancestor, &[]),
    ("contains", Role::Part, &[]),
    ("copiedTo", Role::Origin, &[]),
    ("dependsOn", Role::Part, &[]),
    ("descendantOf", Role::Descendant, &[]),
    ("expandsTo", Role::Part, &[]),
    ("generates", Role::Origin, &["build"]),
    ("hasAddedFile", Role::Part, &[]),
    ("hasDataFile", Role::Part, &[]),
    ("hasDependencyManifest", Role::About, &[]),
    ("hasDistributionArtifact", Role::Package, &[]),
    ("hasDocumentation", Role::About, &[]),
    ("hasDynamicLink", Role::Part, &[]),
    ("hasEvidence", Role::About, &[]),
    ("hasExample", Role::About, &[]),
    ("hasHost", Role::Requested, &["build"]),
    ("hasInput", Role::Part, &["build"]),
    ("hasMetadata", Role::About, &[]),
    ("hasOptionalComponent", Role::Part, &[]),
    ("hasOptionalDependency", Role::Part, &[]),
    ("hasOutput", Role::Origin, &["build"]),
    ("hasPrerequisite", Role::Part, &[]),
    ("hasProvidedDependency", Role::Part, &[]),
    ("hasRequirement", Role::About, &[]),
    ("hasSpecification", Role::About, &[]),
    ("hasStaticLink", Role::Part, &[]),
    ("hasTest", Role::Part, &["test"]),
    ("hasTestCase", Role::Part, &["test"]),
    ("packagedBy", Role::Origin, &[]),
    ("patchedBy", Role::Part, &[]),
    ("testedOn", Role::Requested, &["test"]),
    ("trainedOn", Role::Part, &[]),
    ("usesTool", Role::Part, &NOT_RUNTIME),
];
/// `from` is a vulnerability, and `to` has the statement about it.
const ASSESSMENTS: [&str; 5] = [
    "affects",
    "doesNotAffect",
    "fixedIn",
    "hasAssessmentFor",
    "underInvestigationFor",
];
/// `to` can be a component here, but no part.
const NOT_FOLLOWED: [&str; 8] = [
    "amendedBy",
    "configures",
    "describes",
    "hasDeletedFile",
    "hasVariant",
    "modifiedBy",
    "other",
    "serializedInArtifact",
];
/// `from` is a vulnerability.
const OF_VULNERABILITIES: [&str; 7] = [
    "coordinatedBy",
    "exploitCreatedBy",
    "fixedBy",
    "foundBy",
    "publishedBy",
    "reportedBy",
    "republishedBy",
];
const KINDS: [(&str, &[&str]); 4] = [
    (
        "packages",
        &["software_Package", "ai_AIPackage", "dataset_DatasetPackage"],
    ),
    ("files", &["software_File"]),
    ("snippets", &["software_Snippet"]),
    ("builds", &["build_Build"]),
];
/// The JSON of these names other components by a `bom-ref` of the input.
const WITH_BOM_REFS: [&str; 1] = ["compositions"];
const SCOPES: [&str; 6] = ["build", "design", "development", "other", "runtime", "test"];
const NOT_RUNTIME: [&str; 5] = ["build", "design", "development", "other", "test"];
const DEVELOPMENT: &[&str] = &["development"];
const COLLECTIONS: [&str; 5] = [
    "SpdxDocument",
    "software_Sbom",
    "Bom",
    "Bundle",
    "ElementCollection",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// What the chosen components are made of.
    Down,
    /// What uses the chosen components.
    Up,
}

#[derive(Debug)]
pub struct Choice<'s> {
    /// A name, a name with a version, a Package URL, or an IRI. A `*` at the end stands for any rest.
    pub roots: Vec<&'s str>,
    pub direction: Direction,
    pub depth: Option<usize>,
    /// The relationship types to follow. When empty, every type in `TYPES` is followed, except `Role::Requested`.
    pub types: Vec<&'s str>,
    /// The scopes to follow. `TYPES` has the scopes of a relationship without one.
    pub scopes: Vec<&'s str>,
    pub drops_references: bool,
}

pub struct Slice {
    pub graph: Graph,
    roots: Vec<String>,
    read: usize,
    read_by_kind: [usize; KINDS.len()],
    written_by_kind: [usize; KINDS.len()],
    relationships_left_out: BTreeMap<String, usize>,
    references: usize,
    dropped_references: usize,
    shortened: usize,
    left_out: BTreeSet<String>,
    roots_without_parts: Vec<String>,
    not_reached: usize,
    inputs_without_purpose: usize,
    development_in_use: Vec<String>,
}

struct Edge<'g> {
    from: &'g Term,
    kind: &'g str,
    scope: Option<&'g str>,
    to: Vec<&'g Term>,
}

fn edge(properties: &Properties) -> Option<Edge<'_>> {
    let value = |property: &str, of: &str| {
        objects(properties, property).find_map(|value| match value {
            Term::Iri(value) => member(of, value),
            _ => None,
        })
    };
    Some(Edge {
        from: objects(properties, "from").next()?,
        kind: value("relationshipType", "RelationshipType")?,
        scope: value("scope", "LifecycleScopeType"),
        to: objects(properties, "to").collect(),
    })
}

/// Which ends of a relationship are parts of the other end.
#[derive(Default)]
struct Ends {
    to: Option<Pass>,
    from: Option<Pass>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    Through,
    /// The part is taken, and its own parts are not.
    Stop,
}

impl Edge<'_> {
    fn scopes(&self) -> &[&str] {
        match &self.scope {
            Some(scope) => std::slice::from_ref(scope),
            None => TYPES
                .iter()
                .find(|(kind, ..)| *kind == self.kind)
                .map_or(&[], |(.., scopes)| scopes),
        }
    }
}

impl Choice<'_> {
    fn takes_type(&self, kind: &str) -> bool {
        self.types.is_empty() || self.types.contains(&kind)
    }

    fn takes(&self, scopes: &[&str]) -> bool {
        self.scopes.is_empty()
            || scopes.is_empty()
            || scopes.iter().any(|scope| self.scopes.contains(scope))
    }

    /// The scope `build` of an input or output tells when the build ran.
    fn crosses_builds(&self, edge: &Edge) -> bool {
        edge.scopes() == ["build"]
            && ["hasInput", "hasOutput"].contains(&edge.kind)
            && self.scopes.contains(&"runtime")
            && !self.scopes.contains(&"build")
    }

    fn ends(&self, graph: &Graph, edge: &Edge) -> Ends {
        let to = |pass| Ends {
            to: Some(pass),
            from: None,
        };
        let from = Ends {
            to: None,
            from: Some(Pass::Through),
        };
        let Some((_, role, _)) = TYPES.iter().find(|(kind, ..)| *kind == edge.kind) else {
            return Ends::default();
        };
        let is_requested = self.types.contains(&edge.kind);
        match role {
            Role::Part => to(Pass::Through),
            Role::Origin => from,
            Role::About => to(Pass::Stop),
            Role::Package => Ends {
                to: Some(Pass::Stop),
                ..from
            },
            Role::Requested if is_requested => to(Pass::Through),
            Role::Requested => Ends::default(),
            Role::Ancestor | Role::Descendant => {
                let is_build = |node: &&Term| {
                    let properties = graph.nodes.get(*node);
                    properties.is_some_and(|of| is_a(of, "build_Build"))
                };
                let is_of_builds = is_build(&edge.from) || edge.to.iter().any(is_build);
                if !is_of_builds && !is_requested {
                    Ends::default()
                } else if (*role == Role::Ancestor) == is_of_builds {
                    to(Pass::Through)
                } else {
                    from
                }
            }
        }
    }

    fn next<'g>(&self, graph: &'g Graph) -> HashMap<&'g Term, Vec<(&'g Term, Pass)>> {
        let edges: Vec<Edge> = graph.nodes.values().filter_map(edge).collect();
        let is_content = |node: &Term| has_purpose(graph, node, &["archive", "install"]);
        let inputs = edges.iter().filter(|edge| edge.kind == "hasInput");
        let with_content = inputs.filter(|edge| edge.to.iter().any(|to| is_content(to)));
        let with_content: HashSet<&Term> = with_content.map(|edge| edge.from).collect();
        let mut next: HashMap<&Term, Vec<(&Term, Pass)>> = HashMap::new();
        for edge in edges {
            if !self.takes_type(edge.kind) || is_no_element(edge.from) {
                continue;
            }
            let ends = self.ends(graph, &edge);
            let takes_scope = self.takes(edge.scopes());
            let crosses = !takes_scope && self.crosses_builds(&edge);
            for to in edge.to.iter().filter(|to| !is_no_element(to)) {
                let has_content = match edge.kind {
                    "hasInput" => is_content(to),
                    _ => with_content.contains(edge.from),
                };
                if !takes_scope && !(crosses && has_content) {
                    continue;
                }
                for (pass, whole, part) in [(ends.to, edge.from, *to), (ends.from, *to, edge.from)]
                {
                    let Some(pass) = pass else {
                        continue;
                    };
                    let (start, end) = match self.direction {
                        Direction::Down => (whole, part),
                        Direction::Up => (part, whole),
                    };
                    next.entry(start).or_default().push((end, pass));
                }
            }
        }
        next
    }
}

/// `NoneElement` and `NoAssertionElement` are values that state something, and no components.
fn is_no_element(node: &Term) -> bool {
    ["NoneElement", "NoAssertionElement"].contains(&&*short(&key(node)))
}

fn has_purpose(graph: &Graph, node: &Term, purposes: &[&str]) -> bool {
    let properties = graph.nodes.get(node);
    let values = properties.map(|of| objects(of, "software_primaryPurpose"));
    values.into_iter().flatten().any(|value| match value {
        Term::Iri(value) => member("software_SoftwarePurpose", value)
            .is_some_and(|purpose| purposes.contains(&purpose)),
        _ => false,
    })
}

fn scopes_of_cyclonedx_marks(graph: &Graph, node: &Term) -> Option<&'static [&'static str]> {
    let below = |node: &Term, property: &str| -> Vec<Term> {
        let properties = graph.nodes.get(node);
        let found = properties.map(|of| objects(of, property).cloned().collect());
        found.unwrap_or_default()
    };
    let entries = below(node, "extension").into_iter();
    let entries = entries.flat_map(|of| below(&of, "extension_cdxProperty"));
    let has = |entry: &Term, name: &str, value: &str| {
        let is = |property, text| below(entry, property).iter().any(|of| key(of) == text);
        is("extension_cdxPropName", name) && is("extension_cdxPropValue", value)
    };
    let mut is_excluded = false;
    for entry in entries {
        if has(&entry, "cdx:npm:package:development", "true") {
            return Some(DEVELOPMENT);
        }
        is_excluded |= has(&entry, "bomsmith:cdx:scope", "\"excluded\"");
    }
    is_excluded.then_some(&NOT_RUNTIME)
}

struct Parts<'g> {
    parts: HashSet<&'g Term>,
    collections: HashSet<&'g Term>,
    /// Relationships and annotations. They stay only with what they are about.
    statements: HashSet<&'g Term>,
    snippets: HashMap<&'g Term, Vec<&'g Term>>,
}

struct Slicer<'g> {
    graph: &'g Graph,
    choice: &'g Choice<'g>,
    parts: Parts<'g>,
    chosen: HashSet<&'g Term>,
    /// The chosen elements whose parts belong to the slice too.
    passed: HashSet<&'g Term>,
    attached: HashSet<&'g Term>,
    rejected_development_in_use: HashSet<&'g Term>,
    near_enough_for_inputs: HashSet<&'g Term>,
}

/// The components that `pattern` names. The IRI names an element of any class.
fn find<'g>(graph: &'g Graph, components: &[Component], pattern: &str) -> Vec<&'g Term> {
    let node = Term::Iri(pattern.into());
    if let Some((node, _)) = graph.nodes.get_key_value(&node) {
        return vec![node];
    }
    let is_purl = pattern.starts_with("pkg:");
    let purl = canonical_purl(pattern);
    let fits_component = |component: &&Component| {
        if is_purl {
            return component.all(Field::PackageUrl).any(|value| {
                let without_qualifiers = value.compared.split(['?', '#']).next();
                let forms = [&*value.compared, package_of(&value.compared)];
                let mut forms = forms.into_iter().chain(without_qualifiers);
                forms.any(|form| fits_with_wildcard(&purl, Some(form)))
            });
        }
        fits_with_wildcard(pattern, component.shown(Field::Name))
            || fits_with_wildcard(pattern, Some(&label(component)))
            || fits_with_wildcard(pattern, Some(&key(&component.node)))
    };
    let found = components.iter().filter(fits_component);
    found
        .filter_map(|component| Some(graph.nodes.get_key_value(&component.node)?.0))
        .collect()
}

pub fn slice(graph: &Graph, choice: &Choice, settings: &Settings) -> Result<Slice, String> {
    let ids: Vec<String> = document_ids(graph).collect();
    let namespace = match settings.namespace {
        Some(namespace) => namespace.to_owned(),
        None => {
            let choice = format!("{}\n{choice:?}", ids.join("\n"));
            format!("urn:bomsmith:slice:{}#", &digest(&choice)[..32])
        }
    };
    let new = NewDocument::new(&namespace);
    let rest = new.take_out("s-", graph, false);
    let graph = &rest.graph;
    let components = Sbom::new(graph, settings.classes).components;
    let types = TYPES.map(|(kind, ..)| kind);
    let mut parts = Parts {
        parts: Sbom::component_nodes(graph).collect(),
        collections: HashSet::from([&new.document, &new.sbom]),
        statements: HashSet::new(),
        snippets: HashMap::new(),
    };
    let mut left_out_of_input = rest.left_out.clone();
    let texts = rest.texts.iter();
    left_out_of_input.extend(texts.map(|(_, property, _)| property.clone()));
    for (node, properties) in &graph.nodes {
        if is_a(properties, "build_Build") {
            parts.parts.insert(node);
        }
        if COLLECTIONS.iter().any(|class| is_a(properties, class)) {
            parts.collections.insert(node);
        }
        if let Some(file) = objects(properties, "software_snippetFromFile").next() {
            parts.snippets.entry(file).or_default().push(node);
        }
        if let Some(subject) = objects(properties, "subject").next() {
            parts.statements.insert(node);
            if [&new.document, &new.sbom].contains(&subject) {
                left_out_of_input.insert("annotation of the document".to_owned());
            }
        }
        if let Some(edge) = edge(properties) {
            parts.statements.insert(node);
            let is_external = |node: &&Term| {
                let is_in_input =
                    graph.nodes.contains_key(*node) || [&new.document, &new.sbom].contains(node);
                !is_in_input && !is_no_element(node)
            };
            let is_assessment = ASSESSMENTS.contains(&edge.kind);
            if !is_assessment && !OF_VULNERABILITIES.contains(&edge.kind) {
                parts.parts.extend(Some(edge.from).filter(is_external));
            }
            let is_of_components = types.contains(&edge.kind) || NOT_FOLLOWED.contains(&edge.kind);
            if is_assessment || is_of_components {
                parts.parts.extend(edge.to.into_iter().filter(is_external));
            }
        }
    }
    for (option, names, known) in [
        ("--type", &choice.types, &types[..]),
        ("--scope", &choice.scopes, &SCOPES[..]),
    ] {
        if let Some(name) = names.iter().find(|name| !known.contains(*name)) {
            return Err(format!(
                "{option} {name} is not one of {}",
                known.join(", ")
            ));
        }
    }
    let (mut roots, mut is_root) = (Vec::new(), HashSet::new());
    for pattern in &choice.roots {
        let found = find(graph, &components, pattern);
        if found.is_empty() {
            return Err(format!("no component fits {pattern}"));
        }
        if let Some(other) = found.iter().find(|node| !parts.parts.contains(**node)) {
            return Err(format!("{} is no component", key(other)));
        }
        for node in found {
            if is_root.insert(node) {
                roots.push(node);
            }
        }
    }
    let of_document = rest.of_document.iter().filter_map(|(_, value)| {
        let (node, _) = graph.nodes.get_key_value(value)?;
        matches!(node, Term::Iri(_)).then_some(node)
    });
    let mut slicer = Slicer {
        graph,
        choice,
        parts,
        chosen: HashSet::new(),
        passed: HashSet::new(),
        attached: of_document.collect(),
        rejected_development_in_use: HashSet::new(),
        near_enough_for_inputs: HashSet::new(),
    };
    let of_input = Vec::from_iter(objects_in(&rest.of_sbom, "rootElement"));
    let of_collections = graph
        .nodes
        .values()
        .flat_map(|of| objects(of, "rootElement"));
    let all_of_input = Vec::from_iter(of_input.iter().copied().chain(of_collections));
    slicer.follow(&roots, &all_of_input);
    let inputs_without_purpose = slicer.inputs_without_purpose();
    let mut out = loop {
        let mut parts = slicer.parts.parts.iter();
        let is_cut = parts.any(|part| !slicer.chosen.contains(part));
        slicer.attach();
        let mut out = Out {
            graph: Graph::default(),
            references: BTreeSet::new(),
            dropped_references: 0,
            shortened: 0,
            drops_references: choice.drops_references,
            left_out: left_out_of_input.clone(),
            is_cut,
        };
        slicer.write(&mut out);
        if !slicer.add_defining_artifacts(&rest, &out.graph) {
            break out;
        }
    };
    let relationships_left_out = slicer.relationships_left_out(&out.graph);
    let labels = components
        .iter()
        .map(|component| (&component.node, label(component)));
    let labels: HashMap<&Term, String> = labels.collect();
    let shown_of = |node: &&Term| {
        let label = labels.get(*node).cloned();
        label.unwrap_or_else(|| key(node).into_owned())
    };
    let shown: Vec<String> = roots.iter().map(&shown_of).collect();
    let stated = elements_with_stated_parts(graph, choice);
    let not_reached = count_not_reached(graph, &components, &all_of_input);
    let without_parts = roots.iter().zip(&shown);
    let without_parts = without_parts
        .filter(|(root, _)| choice.direction == Direction::Down && !stated.contains(**root));
    let roots_without_parts = without_parts.map(|(_, shown)| shown.clone()).collect();
    let in_use = slicer.rejected_development_in_use.iter();
    let in_use = in_use.filter(|node| !slicer.chosen.contains(**node));
    let mut development_in_use: Vec<String> = in_use.map(&shown_of).collect();
    development_in_use.sort();
    let tops: Vec<&Term> = match choice.direction {
        Direction::Down => roots,
        Direction::Up => {
            let is_chosen = |node: &&Term| slicer.chosen.contains(node);
            let mut tops = Vec::from_iter(of_input.into_iter().filter(is_chosen));
            if tops.is_empty() {
                tops.extend(all_of_input.into_iter().filter(is_chosen));
            }
            if tops.is_empty() { roots } else { tops }
        }
    };
    for top in tops {
        out.graph
            .insert(&new.sbom, &iri("rootElement"), top.clone());
    }
    for (property, value) in &rest.of_sbom {
        if short(property) != "rootElement" {
            out.graph.insert(&new.sbom, property, value.clone());
        }
    }
    slicer.write_document(&mut out, &new, &rest);
    let comment = "A part of a larger SBOM. Components and relationships are left out.";
    if out.is_cut {
        out.graph
            .insert(&new.document, &iri("comment"), literal(comment, "string"));
    }
    let name = settings
        .name
        .map_or_else(|| shown.join(", "), str::to_owned);
    new.write(&name, settings.time, Content::Sbom, &mut out.graph);
    remove_unused_nodes(&mut out.graph);
    let mut left_out = out.left_out;
    if slicer.parts.collections.len() > 2 {
        left_out.insert("collections".to_owned());
    }
    Ok(Slice {
        graph: out.graph,
        roots: shown,
        read: components.len(),
        read_by_kind: count_by_kind(graph, graph.nodes.keys()),
        written_by_kind: count_by_kind(graph, slicer.chosen.iter().copied()),
        relationships_left_out,
        references: out.references.len(),
        dropped_references: out.dropped_references,
        shortened: out.shortened,
        left_out,
        roots_without_parts,
        not_reached,
        inputs_without_purpose,
        development_in_use,
    })
}

fn elements_with_stated_parts<'g>(graph: &'g Graph, choice: &Choice) -> HashSet<&'g Term> {
    let mut stated = HashSet::new();
    for edge in graph.nodes.values().filter_map(edge) {
        let is_unknown = |node: &&Term| NO_ASSERTIONS.contains(&&*short(&key(node)));
        if is_unknown(&edge.from) || edge.to.iter().all(is_unknown) {
            continue;
        }
        let ends = choice.ends(graph, &edge);
        if ends.to == Some(Pass::Through) {
            stated.insert(edge.from);
        }
        if ends.from.is_some() {
            stated.extend(edge.to);
        }
    }
    stated
}

fn count_not_reached(graph: &Graph, components: &[Component], roots: &[&Term]) -> usize {
    let everything = Choice {
        roots: Vec::new(),
        direction: Direction::Down,
        depth: None,
        types: Vec::new(),
        scopes: Vec::new(),
        drops_references: false,
    };
    let next = everything.next(graph);
    let mut reached: HashSet<&Term> = roots.iter().copied().collect();
    let mut passed = reached.clone();
    let mut open = roots.to_vec();
    while let Some(node) = open.pop() {
        for (end, pass) in next.get(node).into_iter().flatten() {
            reached.insert(end);
            if *pass == Pass::Through && passed.insert(end) {
                open.push(end);
            }
        }
    }
    let not_reached = components
        .iter()
        .filter(|component| !reached.contains(&component.node));
    not_reached.count()
}

fn count_by_kind<'g>(graph: &Graph, nodes: impl Iterator<Item = &'g Term>) -> [usize; KINDS.len()] {
    let mut counts = [0; KINDS.len()];
    for properties in nodes.filter_map(|node| graph.nodes.get(node)) {
        let is_one = |(_, classes): &(&str, &[&str])| {
            let mut classes = classes.iter();
            classes.any(|class| is_a(properties, class))
        };
        if let Some(place) = KINDS.iter().position(is_one) {
            counts[place] += 1;
        }
    }
    counts
}

fn objects_in<'p>(pairs: &'p [(Iri, Term)], property: &str) -> impl Iterator<Item = &'p Term> {
    let property = iri(property);
    let pairs = pairs.iter().filter(move |(of, _)| *of == property);
    pairs.map(|(_, value)| value)
}

struct Out {
    graph: Graph,
    references: BTreeSet<Term>,
    dropped_references: usize,
    shortened: usize,
    drops_references: bool,
    left_out: BTreeSet<String>,
    is_cut: bool,
}

impl Out {
    fn refer(&mut self, node: &Term) -> bool {
        if self.drops_references {
            self.dropped_references += 1;
        } else {
            self.references.insert(node.clone());
        }
        !self.drops_references
    }
}

impl<'g> Slicer<'g> {
    fn follow(&mut self, roots: &[&'g Term], roots_of_input: &[&Term]) {
        let choice = self.choice;
        let next = choice.next(self.graph);
        let mut open: VecDeque<(&'g Term, usize)> = roots.iter().map(|root| (*root, 0)).collect();
        self.chosen.extend(roots);
        for node in open.clone() {
            self.add_file_of_snippet(node.0);
        }
        while let Some((node, depth)) = open.pop_front() {
            if !self.passed.insert(node) {
                continue;
            }
            for member in self.same_file(node) {
                self.chosen.insert(member);
                open.push_front((member, depth));
            }
            if choice.depth.is_none_or(|most| depth + 2 <= most) {
                self.near_enough_for_inputs.insert(node);
            }
            if choice.depth.is_some_and(|most| depth >= most) {
                continue;
            }
            for (end, pass) in next.get(node).into_iter().flatten() {
                let stops = *pass == Pass::Stop;
                if stops && choice.direction == Direction::Up && depth > 0 {
                    continue;
                }
                let is_dropped = choice.drops_references && !self.graph.nodes.contains_key(*end);
                let mark = scopes_of_cyclonedx_marks(self.graph, end)
                    .filter(|scopes| !choice.takes(scopes));
                if mark == Some(DEVELOPMENT)
                    && choice.direction == Direction::Down
                    && !roots_of_input.contains(&node)
                {
                    self.rejected_development_in_use.insert(end);
                }
                if is_dropped || mark.is_some() || !self.parts.parts.contains(end) {
                    continue;
                }
                if self.chosen.insert(end) {
                    self.add_file_of_snippet(end);
                }
                let goes_on = !stops || choice.direction == Direction::Up;
                if goes_on && !self.passed.contains(end) {
                    open.push_back((end, depth + 1));
                }
            }
        }
    }

    fn inputs_without_purpose(&self) -> usize {
        let choice = self.choice;
        let follows_builds = ["hasInput", "hasOutput"]
            .iter()
            .all(|kind| choice.takes_type(kind));
        if choice.direction == Direction::Up || !follows_builds {
            return 0;
        }
        let edges = || {
            let edges = self.graph.nodes.values().filter_map(edge);
            edges.filter(|edge| !choice.takes(edge.scopes()) && choice.crosses_builds(edge))
        };
        let outputs = edges().filter(|edge| edge.kind == "hasOutput");
        let outputs = outputs.filter(|edge| {
            let mut to = edge.to.iter();
            to.any(|to| self.near_enough_for_inputs.contains(*to))
        });
        let builds: HashSet<&Term> = outputs.map(|edge| edge.from).collect();
        let inputs = edges().filter(|edge| edge.kind == "hasInput" && builds.contains(edge.from));
        let has_no_purpose = |node: &&Term| {
            let properties = self.graph.nodes.get(*node);
            let mut purposes = properties
                .into_iter()
                .flat_map(|of| objects(of, "software_primaryPurpose"));
            !self.chosen.contains(*node) && purposes.next().is_none()
        };
        let inputs = inputs.flat_map(|edge| edge.to).filter(has_no_purpose);
        inputs.collect::<HashSet<_>>().len()
    }

    /// A snippet is a part of its file, and no relationship says so.
    fn same_file(&self, node: &Term) -> Vec<&'g Term> {
        match self.choice.direction {
            Direction::Down => self.parts.snippets.get(node).cloned().unwrap_or_default(),
            Direction::Up => {
                let properties = self.graph.nodes.get(node);
                let file = properties.and_then(|of| objects(of, "software_snippetFromFile").next());
                Vec::from_iter(file)
            }
        }
    }

    /// An `ExternalMap` can name the file of this input that has the other element.
    fn add_defining_artifacts(&mut self, rest: &Rest, out: &Graph) -> bool {
        let named: HashSet<&Term> = out.objects().map(|(_, object)| object).collect();
        let count = self.chosen.len();
        for import in objects_in(&rest.of_document, "import") {
            let Some(import) = self.graph.nodes.get(import) else {
                continue;
            };
            let id = objects(import, "externalSpdxId").next();
            let is_named = id.is_some_and(|id| {
                let id = Term::Iri(key(id).as_ref().into());
                self.chosen.contains(&id) || named.contains(&id)
            });
            let artifacts = objects(import, "definingArtifact").filter(|_| is_named);
            let artifacts =
                artifacts.filter_map(|artifact| self.graph.nodes.get_key_value(artifact));
            self.chosen.extend(artifacts.map(|(artifact, _)| artifact));
        }
        self.chosen.len() > count
    }

    /// The relationships that name a chosen component and are not in the output.
    fn relationships_left_out(&self, out: &Graph) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for (node, properties) in &self.graph.nodes {
            let Some(edge) = edge(properties).filter(|_| !out.nodes.contains_key(node)) else {
                continue;
            };
            // The root elements of the new document say the same.
            let is_of_document = self.parts.collections.contains(edge.from)
                && !self.graph.nodes.contains_key(edge.from);
            if is_of_document && edge.kind == "describes" {
                continue;
            }
            let assessed = objects(properties, "security_assessedElement");
            let mut ends = edge.to.into_iter().chain([edge.from]).chain(assessed);
            if ends.any(|end| self.chosen.contains(end)) {
                *counts.entry(edge.kind.to_owned()).or_default() += 1;
            }
        }
        counts
    }

    /// SPDX 3 requires the file of a snippet.
    fn add_file_of_snippet(&mut self, node: &Term) {
        let properties = self.graph.nodes.get(node);
        let file = properties.and_then(|of| objects(of, "software_snippetFromFile").next());
        self.chosen.extend(file);
    }

    fn is_outside(&self, node: &Term) -> bool {
        self.parts.collections.contains(node)
            || (self.parts.parts.contains(node) && !self.chosen.contains(node))
            || (self.parts.statements.contains(node) && !self.attached.contains(node))
    }

    fn is_kept(&self, node: &Term) -> bool {
        self.chosen.contains(node) || self.attached.contains(node)
    }

    fn attach(&mut self) {
        let mut open: Vec<&'g Term> = self.chosen.union(&self.attached).copied().collect();
        loop {
            while let Some(node) = open.pop() {
                let Some(properties) = self.graph.nodes.get(node) else {
                    continue;
                };
                for object in properties.iter().flat_map(|(_, objects)| objects.iter()) {
                    let external = Some(object).filter(|of| matches!(of, Term::Iri(_)));
                    let object = match object {
                        Term::Literal { text, .. } => &Term::Iri(text.as_ref().into()),
                        object => object,
                    };
                    let object = match (self.graph.nodes.get_key_value(object), external) {
                        (Some((object, _)), _) => object,
                        (None, Some(external)) if !is_no_element(external) => external,
                        _ => continue,
                    };
                    if !self.parts.parts.contains(object)
                        && !self.parts.collections.contains(object)
                        && !self.parts.statements.contains(object)
                        && self.attached.insert(object)
                    {
                        open.push(object);
                    }
                }
            }
            for (node, properties) in &self.graph.nodes {
                if !self.attached.contains(node) && self.belongs(properties) {
                    self.attached.insert(node);
                    open.push(node);
                }
            }
            if open.is_empty() {
                return;
            }
        }
    }

    fn belongs(&self, properties: &Properties) -> bool {
        if let Some(subject) = objects(properties, "subject").next() {
            return self.is_kept(subject);
        }
        let Some(edge) = edge(properties) else {
            return false;
        };
        if self.loses_assessed_element(properties) {
            return false;
        }
        let keeps_cut_parts = !self.choice.drops_references && self.cut_parts(&edge) > 0;
        if self.is_outside(edge.from) {
            return keeps_cut_parts;
        }
        let names_part = edge.to.iter().any(|to| self.chosen.contains(*to));
        let has_rest = edge.to.iter().any(|to| !self.is_outside(to));
        names_part || (self.is_kept(edge.from) && (has_rest || keeps_cut_parts))
    }

    /// How many elements of `edge` an option cut off from a chosen component.
    fn cut_parts(&self, edge: &Edge) -> usize {
        let is_cut = |node: &&Term| self.parts.parts.contains(*node) && self.is_outside(node);
        let ends = self.choice.ends(self.graph, edge);
        if self.is_outside(edge.from) {
            let mut to = edge.to.iter();
            let has_part = ends.from.is_some() && to.any(|to| self.passed.contains(*to));
            return usize::from(has_part && is_cut(&edge.from));
        }
        if ends.to.is_none() || !self.passed.contains(edge.from) {
            return 0;
        }
        edge.to.iter().copied().filter(is_cut).count()
    }

    fn assessed_element_outside<'p>(&self, properties: &'p Properties) -> Option<&'p Term> {
        let element = objects(properties, "security_assessedElement").next();
        element.filter(|element| !self.chosen.contains(element))
    }

    /// Without the part that it assesses, a statement would be about the whole product.
    fn loses_assessed_element(&self, properties: &Properties) -> bool {
        self.choice.drops_references && self.assessed_element_outside(properties).is_some()
    }

    fn write(&self, out: &mut Out) {
        for node in &self.graph.subjects_in_insertion_order {
            let Some((node, properties)) = self.graph.nodes.get_key_value(node) else {
                continue;
            };
            if self.loses_assessed_element(properties) {
                let names_part = objects(properties, "to").any(|to| self.chosen.contains(to));
                out.dropped_references += usize::from(names_part);
                continue;
            }
            let edge = edge(properties);
            if matches!(node, Term::Blank(_)) || !self.is_kept(node) {
                if self.choice.drops_references {
                    out.dropped_references += edge.map_or(0, |edge| self.cut_parts(&edge));
                }
                continue;
            }
            match edge {
                Some(edge) => self.write_relationship(node, properties, &edge, out),
                None => self.write_properties(node, properties, out),
            }
        }
    }

    fn write_relationship(&self, node: &Term, properties: &Properties, edge: &Edge, out: &mut Out) {
        if self.is_outside(edge.from) {
            out.refer(edge.from);
        }
        let ends = self.choice.ends(self.graph, edge);
        let names_parts = self.passed.contains(edge.from) && ends.to.is_some();
        let mut kept = Vec::new();
        for to in &edge.to {
            let is_part = self.parts.parts.contains(to);
            if !self.is_outside(to) || (is_part && names_parts && out.refer(to)) {
                kept.push((*to).clone());
            }
        }
        let is_shorter = kept.len() < edge.to.len();
        let outside = self.assessed_element_outside(properties);
        let own = properties.iter().filter(|(property, _)| {
            let property = short(property);
            property != "to"
                && property != "from"
                && !(is_shorter && property == "completeness")
                && !(outside.is_some() && property == "security_assessedElement")
        });
        let own: Vec<(&Iri, &Objects)> = own.collect();
        if let Some(element) = outside {
            if self.graph.nodes.contains_key(element) {
                out.refer(element);
            }
            let property = iri("security_assessedElement");
            out.graph.insert(node, &property, element.clone());
        }
        out.graph.insert(node, &iri("from"), edge.from.clone());
        for to in kept {
            out.graph.insert(node, &iri("to"), to);
        }
        self.write_properties(node, own, out);
        if is_shorter {
            out.shortened += 1;
            let incomplete = Term::Iri(iri("RelationshipCompleteness/incomplete"));
            out.graph.insert(node, &iri("completeness"), incomplete);
        }
    }

    fn write_properties<'p>(
        &self,
        node: &Term,
        properties: impl IntoIterator<Item = (&'p Iri, &'p Objects)>,
        out: &mut Out,
    ) {
        for (property, objects) in properties {
            for object in objects.in_insertion_order() {
                if self.is_outside(object) {
                    out.dropped_references += usize::from(self.parts.parts.contains(object));
                    continue;
                }
                let nested = match object {
                    Term::Blank(_) => self.graph.nodes.get(object),
                    _ => None,
                };
                if let Some(mut fields) = nested.and_then(cyclonedx_vulnerability) {
                    fields.remove("affects");
                    if out.is_cut && fields.remove("tools").is_some() {
                        out.left_out
                            .insert("cyclonedx.vulnerability.tools".to_owned());
                    }
                    let json = Json::Object(fields).to_string();
                    let value = iri("extension_cdxPropValue");
                    for (of, objects) in nested.into_iter().flatten() {
                        for of_entry in objects.iter().filter(|_| *of != value) {
                            out.graph.insert(object, of, of_entry.clone());
                        }
                    }
                    out.graph.insert(object, &value, literal(&json, "string"));
                    out.graph.insert(node, property, object.clone());
                    continue;
                }
                let left_out_entry = nested.and_then(|of| left_out_entry(of, out.is_cut));
                if let Some(name) = left_out_entry {
                    out.left_out.insert(name);
                    continue;
                }
                let is_new = !out.graph.nodes.contains_key(object);
                if let Some(nested) = nested.filter(|_| is_new) {
                    self.write_properties(object, nested, out);
                    let written = out.graph.nodes.get(object);
                    if written.is_none_or(|written| written.iter().count() < 2)
                        && nested.iter().count() > 1
                    {
                        out.graph.nodes.remove(object);
                        continue;
                    }
                }
                out.graph.insert(node, property, object.clone());
            }
        }
    }

    fn write_document(&self, out: &mut Out, new: &NewDocument, rest: &Rest) {
        let named: HashSet<&str> = (out.graph.objects())
            .filter_map(|(_, object)| match object {
                Term::Iri(iri) => Some(&**iri),
                _ => None,
            })
            .collect();
        let is_named = |import: &Term| {
            let import = self.graph.nodes.get(import)?;
            let id = objects(import, "externalSpdxId").next()?;
            named.contains(&*key(id)).then_some(())
        };
        let is_used = |map: &Term| {
            let map = self.graph.nodes.get(map)?;
            let namespace = key(objects(map, "namespace").next()?);
            let mut names = named.iter();
            names
                .any(|name| name.starts_with(&*namespace))
                .then_some(())
        };
        let mut kept = Vec::new();
        for (property, value) in &rest.of_document {
            let is_kept = match &*short(property) {
                "import" => is_named(value).is_some(),
                "namespaceMap" => is_used(value).is_some(),
                "dataLicense" => true,
                _ if !out.is_cut => true,
                other => {
                    out.left_out.insert(other.to_owned());
                    false
                }
            };
            if is_kept {
                kept.push((property, value));
            }
        }
        for (property, value) in &kept {
            let value = *value;
            let value = Objects::One(value.clone());
            self.write_properties(&new.document, [(*property, &value)], out);
        }
        for profile in &rest.profiles {
            out.graph
                .insert(&new.document, &iri("profileConformance"), profile.clone());
        }
        let known = kept.iter().filter_map(|(property, value)| {
            let import = self.graph.nodes.get(*value)?;
            let id = objects(import, "externalSpdxId").next()?;
            (**property == iri("import")).then(|| key(id).into_owned())
        });
        let known: HashSet<String> = known.collect();
        for (place, node) in std::mem::take(&mut out.references).iter().enumerate() {
            out.references.insert(node.clone());
            if known.contains(&*key(node)) {
                continue;
            }
            let import = Term::Blank(format!("cut{place}").into());
            let id = literal(&key(node), "anyURI");
            out.graph
                .insert(&import, &rdf_type(), Term::Iri(iri("ExternalMap")));
            out.graph.insert(&import, &iri("externalSpdxId"), id);
            out.graph.insert(&new.document, &iri("import"), import);
        }
    }
}

fn left_out_entry(properties: &Properties, is_cut: bool) -> Option<String> {
    let text = |property| Some(key(objects(properties, property).next()?));
    let name = text("extension_cdxPropName").filter(|name| name.starts_with("bomsmith:"))?;
    let of_cyclonedx = name.strip_prefix("bomsmith:cdx:");
    if !is_cut && of_cyclonedx.is_none_or(|name| !WITH_BOM_REFS.contains(&name)) {
        return None;
    }
    let value = text("extension_cdxPropValue").unwrap_or_default();
    match of_cyclonedx {
        Some("nestedService") => Some("cyclonedx.nestedService".to_owned()),
        Some(_) if !value.starts_with(['{', '[']) => None,
        Some(of_cyclonedx) => Some(format!("cyclonedx.{of_cyclonedx}")),
        None => Some(name.trim_start_matches("bomsmith:").replace(':', ".")),
    }
}

fn some_of<'s>(names: impl IntoIterator<Item = &'s String>) -> String {
    let names = Vec::from_iter(names);
    let first: Vec<&str> = names.iter().take(3).map(|name| name.as_str()).collect();
    match names.len() - first.len() {
        0 => first.join(", "),
        count => format!("{}, and {count} more", first.join(", ")),
    }
}

impl Slice {
    pub fn summary(&self) -> String {
        let mut info = String::new();
        if !self.roots_without_parts.is_empty() {
            info = format!(
                "info: the input does not state the parts or dependencies of {}. No root of the input reaches {} of its {} components\n",
                some_of(&self.roots_without_parts),
                self.not_reached,
                self.read
            );
        }
        if !self.development_in_use.is_empty() {
            info += &format!(
                "info: --scope left out components that have the mark of a development dependency, but that a component in the output depends on: {}\n",
                some_of(&self.development_in_use)
            );
        }
        if self.inputs_without_purpose > 0 {
            info += &format!(
                "info: --scope runtime left out inputs of builds that have no primary purpose: {}\n",
                self.inputs_without_purpose
            );
        }
        let counts = self.read_by_kind.iter().zip(self.written_by_kind);
        for ((kind, _), (read, written)) in KINDS.iter().zip(counts).filter(|(_, of)| *of.0 > 0) {
            info += &format!("{kind}: read={read} written={written}\n");
        }
        let left_out: usize = self.relationships_left_out.values().sum();
        format!(
            "{info}relationships of these elements that are left out: {left_out}\nreferences to other components: kept={} dropped={}\nrelationships with fewer elements: {}\n",
            self.references, self.dropped_references, self.shortened
        )
    }

    pub fn report(&self) -> String {
        let count = |count: usize| Json::Number(Number::from_count(count));
        let texts = |texts: Vec<&str>| Json::Array(texts.into_iter().map(Json::from).collect());
        let by_kind = |counts: [usize; KINDS.len()]| {
            let pairs = KINDS.iter().zip(counts);
            let pairs = pairs.map(|((kind, _), of)| ((*kind).to_owned(), count(of)));
            Json::Object(pairs.collect())
        };
        let left_out = self.relationships_left_out.iter();
        let left_out = left_out.map(|(kind, of)| (kind.clone(), count(*of)));
        let without_parts = self.roots_without_parts.iter().map(String::as_str);
        let report = Json::object([
            ("rootsWithoutParts", texts(without_parts.collect())),
            ("componentsNotReached", count(self.not_reached)),
            (
                "developmentInUse",
                texts(self.development_in_use.iter().map(String::as_str).collect()),
            ),
            (
                "buildInputsWithoutPurpose",
                count(self.inputs_without_purpose),
            ),
            (
                "roots",
                texts(self.roots.iter().map(String::as_str).collect()),
            ),
            ("componentsRead", by_kind(self.read_by_kind)),
            ("componentsWritten", by_kind(self.written_by_kind)),
            ("relationshipsLeftOut", Json::Object(left_out.collect())),
            ("referencesKept", count(self.references)),
            ("referencesDropped", count(self.dropped_references)),
            ("relationshipsShortened", count(self.shortened)),
            (
                "leftOut",
                texts(self.left_out.iter().map(String::as_str).collect()),
            ),
        ]);
        report.pretty(&[
            "roots",
            "rootsWithoutParts",
            "componentsRead",
            "componentsWritten",
            "componentsNotReached",
            "buildInputsWithoutPurpose",
            "developmentInUse",
            "referencesKept",
            "referencesDropped",
            "relationshipsShortened",
            "relationshipsLeftOut",
            "leftOut",
        ])
    }
}
