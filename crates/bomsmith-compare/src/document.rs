use std::collections::{BTreeSet, HashMap, HashSet};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, key, rdf_type, xsd};
use bomsmith_model::vocabulary::{iri, short};

use crate::text::digest;
use crate::vex::is_vex_statement;

const BOMSMITH: &str = "bomsmith";
const CREATION_INFO: &str = "creationinfo";
pub const NO_SBOM: &str = "Made by bomsmith from a VEX document. This is not an SBOM. \
     It lists only the products that the VEX statements name, and their dependencies are unknown.";

pub fn objects<'g>(properties: &'g Properties, property: &str) -> impl Iterator<Item = &'g Term> {
    let objects = properties.get(&iri(property));
    objects.into_iter().flat_map(Objects::iter)
}

pub fn types(properties: &Properties) -> impl Iterator<Item = &Term> {
    let types = properties.get(RDF_TYPE);
    types.into_iter().flat_map(Objects::iter)
}

pub fn is_a(properties: &Properties, class: &str) -> bool {
    types(properties).any(|of| *of == Term::Iri(iri(class)))
}

pub fn literal(text: &str, datatype: &str) -> Term {
    Term::Literal {
        text: text.into(),
        datatype: xsd(datatype),
    }
}

pub struct Rest {
    pub graph: Graph,
    pub of_document: Vec<(Iri, Term)>,
    pub of_sbom: Vec<(Iri, Term)>,
    pub left_out: BTreeSet<String>,
    /// Texts of the document and the SBOM about the input: the node, the property, and the text.
    pub texts: Vec<(Term, String, String)>,
    pub names: Vec<String>,
    pub profiles: BTreeSet<Term>,
    pub has_only_vex: bool,
}

pub fn document_ids(graph: &Graph) -> impl Iterator<Item = String> {
    let nodes = graph.nodes.iter();
    let documents = nodes.filter(|(_, properties)| is_a(properties, "SpdxDocument"));
    documents.map(|(node, _)| key(node).into_owned())
}

pub fn is_vex_document(graph: &Graph) -> bool {
    let documents = graph.nodes.values().filter(|of| is_a(of, "SpdxDocument"));
    let mut roots = documents
        .flat_map(|document| objects(document, "rootElement"))
        .peekable();
    let is_statement = |root: &Term| {
        let root = graph.nodes.get(root);
        root.is_some_and(is_vex_statement)
    };
    roots.peek().is_some() && roots.all(is_statement)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    Sbom,
    OnlyVex,
}

pub struct NewDocument {
    pub document: Term,
    pub sbom: Term,
    agent: Term,
    tool: Term,
}

impl NewDocument {
    pub fn new(namespace: &str) -> NewDocument {
        let node = |name: &str| Term::Iri(format!("{namespace}SPDXRef-{name}").into());
        NewDocument {
            document: node("DOCUMENT"),
            sbom: node("Sbom"),
            agent: node("Actor-SoftwareAgent-bomsmith"),
            tool: node("Actor-Tool-bomsmith"),
        }
    }

    pub fn is_whole(&self, term: &Term) -> bool {
        *term == self.document || *term == self.sbom
    }

    /// `all_roots` is for a document with several root elements: each `software_Sbom` of them then becomes the new one.
    pub fn take_out(&self, prefix: &str, graph: &Graph, all_roots: bool) -> Rest {
        let is_document = |(_, properties): &(&Term, &Properties)| is_a(properties, "SpdxDocument");
        let documents: Vec<&Term> = graph
            .nodes
            .iter()
            .filter(is_document)
            .map(|n| n.0)
            .collect();
        let mut sboms = Vec::new();
        for document in &documents {
            let roots: Vec<&Term> = objects(&graph.nodes[*document], "rootElement").collect();
            if roots.len() > 1 && !all_roots {
                continue;
            }
            let roots = roots.into_iter();
            let roots = roots.filter_map(|root| graph.nodes.get_key_value(root));
            let roots = roots.filter(|(_, properties)| is_a(properties, "software_Sbom"));
            sboms.extend(roots.map(|(root, _)| root));
        }
        if documents.is_empty() {
            let is_sbom =
                |(_, properties): &(&Term, &Properties)| is_a(properties, "software_Sbom");
            sboms.extend(graph.nodes.iter().filter(is_sbom).map(|n| n.0));
        }
        let new = |term: &Term| match term {
            Term::Blank(label) => Term::Blank(format!("{prefix}{label}").into()),
            term if documents.contains(&term) => self.document.clone(),
            term if sboms.contains(&term) => self.sbom.clone(),
            term => term.clone(),
        };
        let mut rest = Rest {
            graph: graph.map_terms(new),
            of_document: Vec::new(),
            of_sbom: Vec::new(),
            left_out: BTreeSet::new(),
            texts: Vec::new(),
            names: Vec::new(),
            profiles: BTreeSet::new(),
            has_only_vex: is_vex_document(graph),
        };
        let kept_of_both = [
            "import",
            "namespaceMap",
            "externalIdentifier",
            "externalRef",
            "extension",
            "dataLicense",
        ];
        for (node, is_document) in [(&self.document, true), (&self.sbom, false)] {
            let Some(properties) = rest.graph.nodes.remove(node) else {
                continue;
            };
            for (property, objects) in &properties {
                let short = short(property);
                let is_root = short == "rootElement";
                let to = match &*short {
                    "type" | "element" => continue,
                    "rootElement" if rest.has_only_vex => continue,
                    "creationInfo" => {
                        let infos = objects.iter().filter_map(|info| rest.graph.nodes.get(info));
                        let comments = infos.flat_map(|info| self::objects(info, "comment"));
                        let comments = comments.map(|of| key(of).into_owned());
                        let comments = comments.map(|of| (node.clone(), short.clone(), of));
                        rest.texts.extend(comments);
                        continue;
                    }
                    "name" if is_document => {
                        let names = objects.iter().map(|name| key(name).into_owned());
                        rest.names.extend(names);
                        continue;
                    }
                    "profileConformance" if is_document => {
                        rest.profiles.extend(objects.iter().cloned());
                        continue;
                    }
                    "comment" | "description" | "summary" | "name" => {
                        let texts = objects.iter().map(|of| key(of).into_owned());
                        rest.texts
                            .extend(texts.map(|text| (node.clone(), short.clone(), text)));
                        continue;
                    }
                    "software_sbomType" | "rootElement" => &mut rest.of_sbom,
                    property if kept_of_both.contains(&property) => &mut rest.of_document,
                    _ => {
                        rest.left_out.insert(short);
                        continue;
                    }
                };
                for object in objects.in_insertion_order() {
                    if !(is_root && *object == self.sbom) {
                        to.push((property.clone(), object.clone()));
                    }
                }
            }
        }
        // https://spdx.github.io/spdx-spec/v3.0.1/model/Core/Classes/ElementCollection/
        if !rest.has_only_vex {
            let core = Term::Iri(iri("ProfileIdentifierType/core"));
            rest.profiles.insert(core);
        }
        rest
    }

    /// An annotation by bomsmith. `write` adds its creation information.
    pub fn annotate(&self, subject: &Term, statement: &str, out: &mut Graph) {
        let id = key(&self.document).replace(
            "SPDXRef-DOCUMENT",
            &format!("SPDXRef-Annotation-{}", &digest(statement)[..16]),
        );
        let node = Term::Iri(id.into());
        out.insert(&node, &rdf_type(), Term::Iri(iri("Annotation")));
        let other = Term::Iri(iri("AnnotationType/other"));
        out.insert(&node, &iri("annotationType"), other);
        out.insert(&node, &iri("subject"), subject.clone());
        out.insert(&node, &iri("statement"), literal(statement, "string"));
        let info = Term::Blank(CREATION_INFO.into());
        out.insert(&node, &iri("creationInfo"), info);
    }

    fn remove_known_imports(&self, out: &mut Graph) {
        let property = iri("import");
        let imports: Vec<Term> = out
            .nodes
            .get(&self.document)
            .into_iter()
            .flat_map(|document| objects(document, "import"))
            .cloned()
            .collect();
        let is_known = |import: &Term| {
            let id = out.nodes.get(import)?;
            let id = Term::Iri(key(objects(id, "externalSpdxId").next()?).as_ref().into());
            out.nodes.contains_key(&id).then_some(())
        };
        let (known, external): (Vec<Term>, Vec<Term>) = imports
            .into_iter()
            .partition(|import| is_known(import).is_some());
        if known.is_empty() {
            return;
        }
        if let Some(document) = out.nodes.get_mut(&self.document) {
            document.remove(&property);
        }
        known
            .iter()
            .for_each(|import| drop(out.nodes.remove(import)));
        for import in external {
            out.insert(&self.document, &property, import);
        }
    }

    pub fn write(&self, name: &str, time: &str, content: Content, out: &mut Graph) {
        let roots: Vec<Term> = match content {
            Content::Sbom => vec![self.sbom.clone()],
            Content::OnlyVex => {
                out.nodes.remove(&self.sbom);
                let statements = out.nodes.iter().filter(|(_, of)| is_vex_statement(of));
                statements.map(|(node, _)| node.clone()).collect()
            }
        };
        let info = Term::Blank(CREATION_INFO.into());
        let (agent, tool) = (self.agent.clone(), self.tool.clone());
        let class = |name: &str| Term::Iri(iri(name));
        let string = |text: &str| literal(text, "string");
        let mut add = |node: &Term, property: &str, value: Term| {
            out.insert(node, &iri(property), value);
        };
        add(&info, "created", literal(time, "dateTimeStamp"));
        add(&info, "createdBy", agent.clone());
        add(&info, "createdUsing", tool.clone());
        add(&info, "specVersion", string("3.0.1"));
        if !name.is_empty() {
            add(&self.document, "name", string(name));
        }
        for root in roots {
            add(&self.document, "rootElement", root);
        }
        if content == Content::OnlyVex {
            add(&self.document, "comment", string(NO_SBOM));
        }
        let creators = [(&agent, "SoftwareAgent"), (&tool, "Tool")];
        let creators = creators
            .into_iter()
            .filter(|(node, _)| !out.nodes.contains_key(*node));
        let creators: Vec<(&Term, &str)> = creators.collect();
        for (node, _) in &creators {
            out.insert(node, &iri("name"), string(BOMSMITH));
        }
        let types = [(&info, "CreationInfo"), (&self.document, "SpdxDocument")];
        let sbom = (content == Content::Sbom).then_some((&self.sbom, "software_Sbom"));
        for (node, name) in types.into_iter().chain(sbom).chain(creators) {
            out.insert(node, &rdf_type(), class(name));
            if *node != info {
                out.insert(node, &iri("creationInfo"), info.clone());
            }
        }
        let is_element = |(node, properties): &(&Term, &Properties)| {
            let is_named = matches!(node, Term::Iri(_)) && **node != self.document;
            is_named && properties.get(&iri("creationInfo")).is_some()
        };
        let elements = out.nodes.iter().filter(is_element);
        let elements: Vec<Term> = elements.map(|(node, _)| node.clone()).collect();
        for element in elements {
            out.insert(&self.document, &iri("element"), element);
        }
        self.remove_known_imports(out);
        let nodes = &out.nodes;
        out.subjects_in_insertion_order
            .retain(|node| nodes.contains_key(node));
    }
}

pub fn remove_unused_nodes(graph: &mut Graph) {
    let is_named = |node: &&Term| matches!(node, Term::Iri(_));
    let mut open: Vec<&Term> = graph.nodes.keys().filter(is_named).collect();
    let mut used: HashSet<Term> = HashSet::new();
    while let Some(node) = open.pop() {
        let Some(properties) = graph.nodes.get(node) else {
            continue;
        };
        for object in properties.iter().flat_map(|(_, objects)| objects.iter()) {
            if matches!(object, Term::Blank(_)) && used.insert(object.clone()) {
                open.push(object);
            }
        }
    }
    let is_used = |node: &Term| !matches!(node, Term::Blank(_)) || used.contains(node);
    graph.nodes.retain(|node, _| is_used(node));
    graph.subjects_in_insertion_order.retain(is_used);
}

pub fn retain_objects(
    graph: &mut Graph,
    node: &Term,
    property: &str,
    is_kept: impl Fn(&Term) -> bool,
) {
    let property = iri(property);
    let Some(properties) = graph.nodes.get_mut(node) else {
        return;
    };
    let Some(objects) = properties.remove(&property) else {
        return;
    };
    for object in objects
        .in_insertion_order()
        .into_iter()
        .filter(|object| is_kept(object))
    {
        graph.insert(node, &property, object.clone());
    }
}

pub fn remove_with_dependents(graph: &mut Graph, elements: Vec<Term>) -> HashMap<Term, Properties> {
    let mut removed = HashMap::new();
    let mut open: HashSet<Term> = elements.into_iter().collect();
    while !open.is_empty() {
        for node in &open {
            if let Some(properties) = graph.nodes.remove(node) {
                removed.insert(node.clone(), properties);
            }
        }
        let mut users = Vec::new();
        for (node, properties) in &graph.nodes {
            for (property, objects) in properties {
                if objects.iter().any(|object| open.contains(object)) {
                    users.push((node.clone(), short(property)));
                }
            }
        }
        let mut next = HashSet::new();
        for (node, property) in users {
            retain_objects(graph, &node, &property, |object| !open.contains(object));
            let left = graph.nodes.get(&node);
            let is_empty = left.is_none_or(|left| objects(left, &property).next().is_none());
            if is_empty && ["from", "subject", "to"].contains(&&*property) {
                next.insert(node);
            }
        }
        open = next;
    }
    removed
}
