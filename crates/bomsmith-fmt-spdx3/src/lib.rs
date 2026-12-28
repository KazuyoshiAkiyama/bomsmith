//! Reads and writes SPDX 3.0.1 JSON-LD. `docs/development/p1/jsonld-contract.md` defines the triples of a document.

use std::collections::{HashMap, HashSet};

use spdx3_rs::{Document, Object as Node, Value};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, XSD, rdf_type, xsd};
use bomsmith_model::json::{self, Json, Number, Object, Skimmed};

pub const CONTEXT_URL: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
pub const KEY_ORDER: [&str; 4] = ["@context", "type", "spdxId", "@id"];
const LEVELS_AROUND_BLANK_NODES: usize = 3;
const LEVELS_OF_A_NODE_IN_AN_ARRAY: usize = 2;
const LEVEL_THAT_STAYS_IN_GRAPH: usize =
    (json::DEPTH - LEVELS_AROUND_BLANK_NODES) / LEVELS_OF_A_NODE_IN_AN_ARRAY;

#[derive(Debug, Clone, PartialEq)]
enum Coercion {
    Vocabulary(Option<String>),
    Id,
    Datatype(Iri),
    None,
}

#[derive(Debug, Clone)]
struct Name {
    iri: Iri,
    coercion: Coercion,
}

/// The names of the SPDX 3.0.1 context file.
pub struct Context {
    names: HashMap<String, Name>,
    of_iri: HashMap<Iri, String>,
}

impl Context {
    pub(crate) fn from_json(file: &Json) -> Result<Context, String> {
        let terms = file
            .get("@context")
            .and_then(Json::as_object)
            .ok_or("the context file has no object `@context`")?;
        let mut names = HashMap::new();
        for (name, definition) in terms {
            let text = |key: &str| definition.get(key).and_then(Json::as_text);
            let definition = match definition {
                Json::Text(iri) => Name {
                    iri: iri.as_str().into(),
                    coercion: Coercion::None,
                },
                Json::Object(_) => Name {
                    iri: text("@id").unwrap_or(name).into(),
                    coercion: match text("@type") {
                        Some("@vocab") => {
                            let vocabulary = definition
                                .get("@context")
                                .and_then(|c| c.get("@vocab"))
                                .and_then(Json::as_text);
                            Coercion::Vocabulary(vocabulary.map(str::to_owned))
                        }
                        Some("@id") => Coercion::Id,
                        Some(datatype) => Coercion::Datatype(datatype.into()),
                        None => Coercion::None,
                    },
                },
                _ => continue,
            };
            names.insert(name.clone(), definition);
        }
        let mut of_iri: HashMap<Iri, String> = HashMap::new();
        for name in terms.keys() {
            if let Some(definition) = names.get(name).filter(|d| !d.iri.starts_with('@')) {
                of_iri
                    .entry(definition.iri.clone())
                    .or_insert_with(|| name.clone());
            }
        }
        Ok(Context { names, of_iri })
    }

    fn coercion(&self, name: &str) -> &Coercion {
        self.names
            .get(name)
            .map_or(&Coercion::None, |definition| &definition.coercion)
    }

    pub fn node(&self, text: &str) -> Term {
        match text.strip_prefix("_:") {
            Some(label) => Term::Blank(label.into()),
            None => Term::Iri(
                self.names
                    .get(text)
                    .map_or_else(|| text.into(), |name| name.iri.clone()),
            ),
        }
    }

    fn name_of<'a>(&'a self, iri: &'a str) -> &'a str {
        self.of_iri.get(iri).map_or(iri, String::as_str)
    }

    fn text_term(&self, coercion: &Coercion, text: &str) -> Term {
        match coercion {
            Coercion::Vocabulary(Some(vocabulary))
                if !self.names.contains_key(text) && !text.contains(':') =>
            {
                Term::Iri(format!("{vocabulary}{text}").into())
            }
            Coercion::Vocabulary(_) | Coercion::Id => self.node(text),
            Coercion::Datatype(datatype) => Term::Literal {
                text: text.into(),
                datatype: datatype.clone(),
            },
            Coercion::None => Term::Literal {
                text: text.into(),
                datatype: xsd("string"),
            },
        }
    }
}

pub fn read(context: &Context, bytes: &[u8]) -> Result<Graph, String> {
    let mut labels = HashSet::new();
    let skimmed = json::skim_sbom(bytes, "@graph", |text| keep_like_new(text, &mut labels));
    let has_graph = match skimmed {
        Skimmed::HasWantedKey => true,
        Skimmed::LacksWantedKey => false,
        Skimmed::NeedsParse => {
            let json = json::parse_sbom(bytes)?;
            collect_labels_like_new(&json, &mut labels);
            json.get("@graph").is_some()
        }
    };
    if !has_graph {
        return Err("the document has no `@graph`".to_owned());
    }
    let document = Document::from_slice(bytes).map_err(|e| e.to_string())?;
    let mut reader = Reader {
        context,
        labels,
        next_label: 0,
        graph: Graph::default(),
    };
    for node in document.nodes() {
        reader.node(node.object())?;
    }
    Ok(reader.graph)
}

const PREFIX_OF_NEW_LABELS: &str = "g";

fn keep_like_new(text: &str, labels: &mut HashSet<String>) {
    if let Some(label) = text.strip_prefix("_:")
        && label.starts_with(PREFIX_OF_NEW_LABELS)
    {
        labels.insert(label.to_owned());
    }
}

fn collect_labels_like_new(json: &Json, labels: &mut HashSet<String>) {
    match json {
        Json::Text(text) => keep_like_new(text, labels),
        Json::Array(items) => items
            .iter()
            .for_each(|item| collect_labels_like_new(item, labels)),
        Json::Object(object) => {
            for (key, value) in object {
                keep_like_new(key, labels);
                collect_labels_like_new(value, labels);
            }
        }
        _ => {}
    }
}

struct Reader<'a> {
    context: &'a Context,
    labels: HashSet<String>,
    next_label: usize,
    graph: Graph,
}

impl Reader<'_> {
    fn new_blank(&mut self) -> Term {
        loop {
            let label = format!("{PREFIX_OF_NEW_LABELS}{}", self.next_label);
            self.next_label += 1;
            if !self.labels.contains(label.as_str()) {
                return Term::Blank(label.into());
            }
        }
    }

    fn node(&mut self, node: Node<'_>) -> Result<Term, String> {
        let text = |key| node.text(key).map(|text| self.context.node(&text.to_str()));
        let subject = match text("spdxId").or_else(|| text("@id")) {
            Some(subject) => subject,
            None => self.new_blank(),
        };
        let mut fields_in_key_order: Vec<_> = node
            .iter()
            .filter(|(key, _)| !matches!(*key, "spdxId" | "@id"))
            .collect();
        fields_in_key_order.sort_unstable_by_key(|(key, _)| *key);
        let mut entries = Vec::new();
        for (key, value) in fields_in_key_order {
            let items: Vec<Value<'_>> = match value {
                Value::Array(items) => items.iter().collect(),
                value => vec![value],
            };
            if matches!(key, "type" | "@type") {
                let predicate = rdf_type();
                for class in items.iter().filter_map(|item| item.as_text()) {
                    entries.push((predicate.clone(), self.context.node(&class.to_str())));
                }
                continue;
            }
            let definition = self.context.names.get(key);
            let unknown: Iri;
            let (iri, coercion) = match definition {
                Some(name) => (&name.iri, &name.coercion),
                None => {
                    unknown = key.into();
                    (&unknown, &Coercion::None)
                }
            };
            for item in items {
                let is_nested_node = matches!(item, Value::Object(_));
                if is_nested_node {
                    self.graph.insert_and_drain(&subject, &mut entries);
                }
                let object = self.object(iri, coercion, item)?;
                entries.push((iri.clone(), object));
            }
        }
        self.graph.insert_and_drain(&subject, &mut entries);
        Ok(subject)
    }

    fn object(&mut self, iri: &str, coercion: &Coercion, value: Value<'_>) -> Result<Term, String> {
        let literal = |text: String, datatype: &str| {
            let datatype = if let Coercion::Datatype(datatype) = coercion {
                datatype.clone()
            } else {
                xsd(datatype)
            };
            Ok(Term::Literal {
                text: text.into(),
                datatype,
            })
        };
        match value {
            Value::Object(node) => self.node(node),
            Value::Text(text) => Ok(self.context.text_term(coercion, &text.to_str())),
            Value::Bool(b) => literal(b.to_string(), "boolean"),
            Value::Number(number) => {
                let number = Number::from_json(number.as_str());
                literal(
                    number.canonical(),
                    if number.is_integer() {
                        "integer"
                    } else {
                        "decimal"
                    },
                )
            }
            _ => Err(format!("unsupported value for {iri}")),
        }
    }
}

/// What the official JSON Schema asks of the JSON and the context does not say.
struct Forms {
    /// The properties that hold an array also for one value.
    lists: HashSet<Iri>,
    /// The classes whose identifier is `@id`, not `spdxId`.
    not_elements: HashSet<Iri>,
}

impl Forms {
    fn from_model(model: &Json) -> Forms {
        let iris = |key: &str| {
            let iris = model.get(key).and_then(Json::as_array).unwrap_or_default();
            iris.iter()
                .filter_map(|iri| Some(iri.as_text()?.into()))
                .collect()
        };
        Forms {
            lists: iris("lists"),
            not_elements: iris("notElements"),
        }
    }
}

fn classes(model: &Json) -> HashSet<Iri> {
    let classes = model
        .get("classes")
        .and_then(Json::as_array)
        .unwrap_or_default()
        .iter();
    classes
        .filter_map(|class| Some(class.get("iri")?.as_text()?.into()))
        .collect()
}

const MODEL: &[u8] = include_bytes!("../spdx3-model.json");

pub struct Model {
    pub context: Context,
    pub classes: HashSet<Iri>,
    forms: Forms,
}

impl Model {
    pub fn with_context(file: &Json) -> Result<Model, String> {
        let model = json::parse(MODEL)?;
        Ok(Model {
            context: Context::from_json(file)?,
            classes: classes(&model),
            forms: Forms::from_model(&model),
        })
    }

    /// Whether SPDX 3 allows only one value of the property.
    pub fn has_one_value(&self, property: &str) -> bool {
        !self.forms.lists.contains(property)
    }

    pub fn write(&self, graph: &Graph) -> Json {
        write(&self.context, &self.forms, graph)
    }

    /// The text that `pretty` gives for the result of `write`. It holds the JSON of one node at a time.
    pub fn write_text(&self, graph: &Graph) -> String {
        let mut text = format!("{{\n  \"@context\": \"{CONTEXT_URL}\",\n  \"@graph\": [");
        let mut end = "]\n}\n";
        for (i, node) in Writer::new(&self.context, &self.forms, graph)
            .nodes()
            .enumerate()
        {
            text.push_str(if i == 0 { "\n    " } else { ",\n    " });
            node.write_pretty(&KEY_ORDER, 2, &mut text);
            end = "\n  ]\n}\n";
        }
        text.push_str(end);
        text
    }
}

/// The written form of `docs/loss-list.md`, section "The JSON form".
fn write(context: &Context, forms: &Forms, graph: &Graph) -> Json {
    let nodes = Writer::new(context, forms, graph).nodes().collect();
    Json::Object(Object::from([
        ("@context".to_owned(), Json::Text(CONTEXT_URL.to_owned())),
        ("@graph".to_owned(), Json::Array(nodes)),
    ]))
}

fn nested_nodes(graph: &Graph) -> HashSet<&Term> {
    let mut holders: HashMap<&Term, usize> = HashMap::new();
    let mut types = HashSet::new();
    for (predicate, object) in graph
        .objects()
        .filter(|(_, object)| matches!(object, Term::Blank(_)))
    {
        *holders.entry(object).or_default() += 1;
        if &**predicate == RDF_TYPE {
            types.insert(object);
        }
    }
    let is_held_once = |node: &Term| {
        matches!(node, Term::Blank(_)) && holders.get(node) == Some(&1) && !types.contains(node)
    };
    let mut nested = HashSet::new();
    let mut holders_first = Vec::new();
    let mut open: Vec<&Term> = graph
        .nodes
        .keys()
        .filter(|node| !is_held_once(node))
        .collect();
    while let Some(node) = open.pop() {
        for object in graph
            .nodes
            .get(node)
            .into_iter()
            .flat_map(|properties| properties.values().flat_map(Objects::iter))
        {
            if is_held_once(object) && nested.insert(object) {
                holders_first.push(object);
                open.push(object);
            }
        }
    }
    let mut levels: HashMap<&Term, usize> = HashMap::new();
    for node in holders_first.into_iter().rev() {
        let properties = graph.nodes.get(node).into_iter();
        let objects = properties.flat_map(|properties| properties.values().flat_map(Objects::iter));
        let inner = objects.filter_map(|object| levels.get(object));
        let level = 1 + inner.max().copied().unwrap_or_default();
        if level < LEVEL_THAT_STAYS_IN_GRAPH {
            levels.insert(node, level);
        } else {
            nested.remove(node);
        }
    }
    nested
}

struct Writer<'a> {
    context: &'a Context,
    forms: &'a Forms,
    graph: &'a Graph,
    nested: HashSet<&'a Term>,
}

impl<'a> Writer<'a> {
    fn new(context: &'a Context, forms: &'a Forms, graph: &'a Graph) -> Self {
        Writer {
            context,
            forms,
            graph,
            nested: nested_nodes(graph),
        }
    }

    fn nodes(&self) -> impl Iterator<Item = Json> {
        self.graph.nodes.iter().filter_map(|(node, properties)| {
            let is_not_element = |class: &Term| match class {
                Term::Iri(class) => self.forms.not_elements.contains(class),
                _ => false,
            };
            let mut classes = properties.get(RDF_TYPE).into_iter().flat_map(Objects::iter);
            let (key, id) = match node {
                Term::Iri(iri) if classes.any(is_not_element) => ("@id", str::to_owned(iri)),
                Term::Iri(iri) => ("spdxId", str::to_owned(iri)),
                Term::Blank(label) if !self.nested.contains(node) => ("@id", format!("_:{label}")),
                _ => return None,
            };
            let mut object = self.fields(properties);
            object.insert(key.to_owned(), Json::Text(id));
            Some(Json::Object(object))
        })
    }

    fn fields(&self, properties: &Properties) -> Object {
        let mut fields = Object::new();
        for (predicate, objects) in properties {
            if &**predicate == RDF_TYPE {
                let classes = objects.iter().map(|class| {
                    Json::Text(match class {
                        Term::Iri(iri) => self.context.name_of(iri).to_owned(),
                        Term::Blank(label) => format!("_:{label}"),
                        Term::Literal { text, .. } => text.to_string(),
                    })
                });
                fields.insert("type".to_owned(), packed(false, classes.collect()));
                continue;
            }
            let name = self.context.name_of(predicate);
            let coercion = self.context.coercion(name);
            let is_list = self.forms.lists.contains(&**predicate) || !objects.is_one();
            let values = objects.iter().map(|object| self.value(coercion, object));
            fields.insert(name.to_owned(), packed(is_list, values.collect()));
        }
        fields
    }

    fn value(&self, coercion: &Coercion, object: &Term) -> Json {
        let is_reference = matches!(coercion, Coercion::Vocabulary(_) | Coercion::Id);
        let holding =
            |key: &str, id: String| Json::Object(Object::from([(key.to_owned(), Json::Text(id))]));
        match object {
            Term::Literal { text, datatype } => literal(coercion, text, datatype),
            Term::Iri(iri) if is_reference => Json::Text(self.reference(coercion, iri).to_owned()),
            Term::Iri(iri) => holding("spdxId", str::to_owned(iri)),
            Term::Blank(_) if self.nested.contains(object) => {
                let none = Properties::new();
                Json::Object(self.fields(self.graph.nodes.get(object).unwrap_or(&none)))
            }
            Term::Blank(label) if is_reference => Json::Text(format!("_:{label}")),
            Term::Blank(label) => holding("@id", format!("_:{label}")),
        }
    }

    fn reference<'b>(&'b self, coercion: &Coercion, iri: &'b str) -> &'b str {
        if let Coercion::Vocabulary(Some(vocabulary)) = coercion
            && let Some(rest) = iri.strip_prefix(vocabulary.as_str())
            && !rest.is_empty()
            && !rest.contains(':')
            && !self.context.names.contains_key(rest)
        {
            return rest;
        }
        self.context.name_of(iri)
    }
}

fn packed(is_list: bool, mut values: Vec<Json>) -> Json {
    if !is_list && values.len() == 1 {
        return values.remove(0);
    }
    values.sort_by_cached_key(Json::to_string);
    Json::Array(values)
}

fn literal(coercion: &Coercion, text: &str, datatype: &str) -> Json {
    let number = |is_wanted: fn(&Number) -> bool| match json::parse(text.as_bytes()) {
        Ok(Json::Number(number)) if number.canonical() == text && is_wanted(&number) => {
            Some(Json::Number(number))
        }
        _ => None,
    };
    let read = match datatype.strip_prefix(XSD) {
        Some("integer" | "nonNegativeInteger" | "positiveInteger") => number(Number::is_integer),
        Some("boolean") if text == "true" || text == "false" => Some(Json::Bool(text == "true")),
        Some("decimal") if !matches!(coercion, Coercion::Datatype(_)) => {
            number(|n| !n.is_integer())
        }
        _ => None,
    };
    read.unwrap_or_else(|| Json::Text(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Result<Context, String> {
        Context::from_json(&json::parse(include_bytes!(
            "../../../spec-sources/spdx-context.jsonld"
        ))?)
    }

    fn read_text(text: &str) -> Result<Graph, String> {
        read(&context()?, text.as_bytes())
    }

    fn written(text: &str) -> Result<String, String> {
        let model = Model {
            context: context()?,
            classes: HashSet::new(),
            forms: Forms::from_model(&Json::Null),
        };
        let graph = read_text(text)?;
        let whole = model.write(&graph).pretty(&KEY_ORDER);
        let by_node = model.write_text(&graph);
        assert_eq!(by_node, whole);
        Ok(by_node)
    }

    #[test]
    fn a_node_with_no_name_gets_a_label_that_the_document_does_not_hold() -> Result<(), String> {
        let graph = read_text(
            r#"{"note":"_:g0","@graph":[{"spdxId":"urn:a","b":{"x":1},"a":{"x":2},"_:g2":"c"}]}"#,
        )?;
        let labels: Vec<_> = graph
            .nodes
            .keys()
            .filter(|node| matches!(node, Term::Blank(_)))
            .cloned()
            .collect();
        assert_eq!(labels, [Term::Blank("g1".into()), Term::Blank("g3".into())]);
        let two = Term::Literal {
            text: "2".into(),
            datatype: xsd("integer"),
        };
        assert_eq!(graph.nodes[&labels[0]].get("x"), Some(&Objects::One(two)));
        Ok(())
    }

    #[test]
    fn a_written_document_has_at_most_the_levels_that_can_be_read() -> Result<(), String> {
        let chain = |nodes: usize| {
            let nodes: Vec<_> = (0..nodes)
                .map(|i| format!(r#"{{"@id":"_:b{i}","x":{{"@id":"_:b{}"}}}}"#, i + 1))
                .collect();
            format!(r#"{{"@graph":[{}]}}"#, nodes.join(","))
        };
        for length in [28, 29, 30, 31, 59, 60, 61, 62, 100_000] {
            let text = written(&chain(length))?;
            assert_eq!(read_text(&text)?.nodes.len(), length);
            let labels = text.matches("\"@id\": \"_:").count();
            assert_eq!(labels, 1 + 2 * (length / 30), "{length}");
        }
        Ok(())
    }

    #[test]
    fn a_document_without_nodes_is_written_with_an_empty_list() -> Result<(), String> {
        let text = written(r#"{"@graph":[]}"#)?;
        assert!(text.ends_with("  \"@graph\": []\n}\n"), "{text}");
        Ok(())
    }

    #[test]
    fn nodes_that_hold_each_other_in_a_ring_are_written_side_by_side() -> Result<(), String> {
        let ring =
            r#"{"@graph":[{"@id":"_:a","x":{"@id":"_:b"}},{"@id":"_:b","x":{"@id":"_:a"}}]}"#;
        assert_eq!(read_text(&written(ring)?)?, read_text(ring)?);
        Ok(())
    }

    #[test]
    fn the_forms_of_every_profile() -> Result<(), String> {
        let forms = Forms::from_model(&json::parse(MODEL)?);
        let term = |name: &str| format!("https://spdx.org/rdf/3.0.1/terms/{name}");
        for list in ["Core/to", "Build/parameter", "AI/trainingEnergyConsumption"] {
            assert!(forms.lists.contains(&*term(list)), "{list}");
        }
        for one in ["Core/from", "Core/name"] {
            assert!(!forms.lists.contains(&*term(one)), "{one}");
        }
        assert!(forms.not_elements.contains(&*term("Core/CreationInfo")));
        assert!(!forms.not_elements.contains(&*term("Build/Build")));
        Ok(())
    }

    #[test]
    fn a_name_with_no_id_in_the_context_file_is_its_own_iri() -> Result<(), String> {
        let context = Context::from_json(&json::parse(br#"{"@context":{"p":{"@type":"@id"}}}"#)?)?;
        assert_eq!(context.node("p"), Term::Iri("p".into()));
        Ok(())
    }

    #[test]
    fn a_decimal_literal_with_the_text_of_an_integer_stays_a_text() -> Result<(), String> {
        let decimal = format!("{XSD}decimal");
        assert_eq!(
            literal(&Coercion::None, "1", &decimal),
            Json::Text("1".to_owned())
        );
        assert_eq!(literal(&Coercion::None, "1.5", &decimal).to_string(), "1.5");
        Ok(())
    }
}
