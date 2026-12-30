use std::collections::BTreeSet;

use bomsmith_model::graph::{Graph, Term, key, rdf_type, xsd};
use bomsmith_model::vocabulary::iri;

pub(crate) const BOMSMITH: &str = "bomsmith";
const NO_SBOM: &str = "Made by bomsmith from a VEX document. This is not an SBOM. \
     It lists only the products that the VEX statements name, and their dependencies are unknown.";

pub(crate) fn is_iri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    let is_refused = |c: char| c.is_whitespace() || c.is_control() || "<>\"{}|\\^`".contains(c);
    is_scheme && !rest.is_empty() && !rest.contains(is_refused)
}

pub(crate) struct Elements {
    base: String,
    graph: Graph,
    document: Term,
    blank_nodes: usize,
    statements: Vec<Term>,
    external: BTreeSet<String>,
}

pub(crate) struct Source<'a> {
    pub document_id: &'a str,
    pub base: String,
    pub author: Option<&'a str>,
    pub tooling: Option<&'a str>,
    pub time: &'a str,
    pub time_of_run: &'a str,
}

fn of_vex_document() -> Term {
    Term::Blank("creationinfo".into())
}

fn of_conversion() -> Term {
    Term::Blank("creationinfo-document".into())
}

impl Elements {
    pub(crate) fn new(source: &Source) -> Elements {
        let document = Term::Iri(format!("{}#document", source.base).into());
        let mut elements = Elements {
            base: source.base.clone(),
            graph: Graph::default(),
            document: document.clone(),
            blank_nodes: 0,
            statements: Vec::new(),
            external: BTreeSet::new(),
        };
        let agent = elements.element(&elements.local("bomsmith"), "SoftwareAgent");
        let tool = elements.element(&elements.local("bomsmith-tool"), "Tool");
        for node in [&agent, &tool] {
            elements.text(node, "name", BOMSMITH);
        }
        let author = source
            .author
            .map(|author| elements.agent(&elements.local("author"), author));
        let tooling = source.tooling.map(|tooling| {
            let tool = elements.element(&elements.local("tooling"), "Tool");
            elements.text(&tool, "name", tooling);
            tool
        });
        let (made, converted) = (of_vex_document(), of_conversion());
        for (info, time) in [(&made, source.time), (&converted, source.time_of_run)] {
            elements.is_a(info, "CreationInfo");
            elements.text(info, "specVersion", "3.0.1");
            elements.typed(info, "created", time, "dateTimeStamp");
            elements.add(info, "createdUsing", tool.clone());
            let author = author.clone().unwrap_or_else(|| agent.clone());
            elements.add(info, "createdBy", author);
        }
        elements.add(&converted, "createdBy", agent);
        if let Some(tooling) = tooling {
            elements.add(&made, "createdUsing", tooling);
        }
        let from = format!(
            "Made by bomsmith from the VEX document {}",
            source.document_id
        );
        elements.text(&made, "comment", &from);

        elements.is_a(&document, "SpdxDocument");
        elements.add(&document, "creationInfo", converted);
        elements.text(&document, "comment", NO_SBOM);
        elements.value(
            &document,
            "profileConformance",
            "ProfileIdentifierType/security",
        );
        let reference = elements.part(&document, "externalRef", "ExternalRef");
        elements.value(
            &reference,
            "externalRefType",
            "ExternalRefType/vulnerabilityExploitabilityAssessment",
        );
        elements.text(&reference, "locator", source.document_id);
        elements
    }

    pub(crate) fn local(&self, name: &str) -> String {
        format!("{}#{name}", self.base)
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = String> {
        let nodes = self.graph.nodes.keys();
        let names = nodes.filter(|node| matches!(node, Term::Iri(_)));
        names.map(|node| key(node).into_owned())
    }

    pub(crate) fn document(&self) -> Term {
        self.document.clone()
    }

    fn add(&mut self, node: &Term, property: &str, value: Term) {
        self.graph.insert(node, &iri(property), value);
    }

    fn is_a(&mut self, node: &Term, class: &str) {
        self.graph.insert(node, &rdf_type(), Term::Iri(iri(class)));
    }

    pub(crate) fn typed(&mut self, node: &Term, property: &str, text: &str, datatype: &str) {
        let datatype = xsd(datatype);
        let text = text.into();
        self.add(node, property, Term::Literal { text, datatype });
    }

    pub(crate) fn text(&mut self, node: &Term, property: &str, text: &str) {
        self.typed(node, property, text, "string");
    }

    pub(crate) fn value(&mut self, node: &Term, property: &str, value: &str) {
        self.add(node, property, Term::Iri(iri(value)));
    }

    pub(crate) fn link(&mut self, node: &Term, property: &str, to: &str) {
        self.add(node, property, Term::Iri(to.into()));
    }

    pub(crate) fn part(&mut self, node: &Term, property: &str, class: &str) -> Term {
        self.blank_nodes += 1;
        let part = Term::Blank(format!("part-{}", self.blank_nodes).into());
        self.add(node, property, part.clone());
        self.is_a(&part, class);
        part
    }

    pub(crate) fn element(&mut self, name: &str, class: &str) -> Term {
        let node = Term::Iri(name.into());
        self.is_a(&node, class);
        self.add(&node, "creationInfo", of_vex_document());
        self.link(&self.document(), "element", name);
        node
    }

    pub(crate) fn statement(&mut self, name: &str, class: &str) -> Term {
        let node = self.element(name, class);
        self.statements.push(node.clone());
        node
    }

    pub(crate) fn agent(&mut self, name: &str, text: &str) -> Term {
        let node = self.element(name, "Agent");
        let parts = text
            .strip_suffix('>')
            .and_then(|text| text.rsplit_once('<'));
        let parts = parts.filter(|(_, email)| email.contains('@'));
        let (name, email) = parts.map_or((text, None), |(name, email)| (name, Some(email)));
        if !name.trim().is_empty() {
            self.text(&node, "name", name.trim());
        }
        if let Some(email) = email {
            self.identifier(&node, "email", email.trim());
        }
        node
    }

    pub(crate) fn identifier(&mut self, node: &Term, kind: &str, identifier: &str) {
        let part = self.part(node, "externalIdentifier", "ExternalIdentifier");
        let kind = format!("ExternalIdentifierType/{kind}");
        self.value(&part, "externalIdentifierType", &kind);
        self.text(&part, "identifier", identifier);
    }

    pub(crate) fn hash(&mut self, node: &Term, algorithm: &str, value: &str) {
        let part = self.part(node, "verifiedUsing", "Hash");
        self.value(&part, "algorithm", &format!("HashAlgorithm/{algorithm}"));
        self.text(&part, "hashValue", value);
    }

    pub(crate) fn keep_as_extension(&mut self, node: &Term, values: &[(String, String)]) {
        if values.is_empty() {
            return;
        }
        let extension = self.part(node, "extension", "extension_CdxPropertiesExtension");
        for (name, value) in values {
            let entry = self.part(
                &extension,
                "extension_cdxProperty",
                "extension_CdxPropertyEntry",
            );
            self.text(&entry, "extension_cdxPropName", name);
            self.text(&entry, "extension_cdxPropValue", value);
        }
    }

    pub(crate) fn refer_to_external(&mut self, name: &str) {
        self.external.insert(name.to_owned());
    }

    pub(crate) fn finish(mut self) -> Graph {
        let document = self.document();
        for statement in std::mem::take(&mut self.statements) {
            self.add(&document, "rootElement", statement);
        }
        for name in std::mem::take(&mut self.external) {
            if !self
                .graph
                .nodes
                .contains_key(&Term::Iri(name.as_str().into()))
            {
                let import = self.part(&document, "import", "ExternalMap");
                self.typed(&import, "externalSpdxId", &name, "anyURI");
            }
        }
        self.graph
    }
}
