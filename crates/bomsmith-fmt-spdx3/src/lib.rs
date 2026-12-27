//! Reads and writes SPDX 3.0.1 JSON-LD. `docs/p1/jsonld-contract.md` defines the triples of a document.

use std::collections::{HashMap, HashSet};

use spdx3_rs::{Document, Object as Node, Value};

use bomsmith_model::graph::{Graph, Iri, Objects, Properties, RDF_TYPE, Term, XSD, rdf_type, xsd};
use bomsmith_model::json::{self, Json, Number, Object};

pub const CONTEXT_URL: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
pub const KEY_ORDER: [&str; 4] = ["@context", "type", "spdxId", "@id"];
/// The document and `@graph` are the levels above a node.
const LEVEL_OF_A_NODE: usize = 3;
const SEE_ALSO: &str = "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/seeAlso";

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

    fn property(&self, name: &str) -> Name {
        self.names.get(name).cloned().unwrap_or_else(|| Name {
            iri: name.into(),
            coercion: Coercion::None,
        })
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
    let json = json::parse_sbom(bytes)?;
    if json.get("@graph").is_none() {
        return Err("the document has no `@graph`".to_owned());
    }
    let mut labels = HashSet::new();
    collect_labels_like_new(&json, &mut labels);
    drop(json);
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

fn collect_labels_like_new(json: &Json, labels: &mut HashSet<String>) {
    let label = |text: &str| {
        text.strip_prefix("_:")
            .filter(|label| label.starts_with(PREFIX_OF_NEW_LABELS))
            .map(str::to_owned)
    };
    match json {
        Json::Text(text) => labels.extend(label(text)),
        Json::Array(items) => items
            .iter()
            .for_each(|item| collect_labels_like_new(item, labels)),
        Json::Object(object) => {
            for (key, value) in object {
                labels.extend(label(key));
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
        for (key, value) in fields_in_key_order {
            let items: Vec<Value<'_>> = match value {
                Value::Array(items) => items.iter().collect(),
                value => vec![value],
            };
            if matches!(key, "type" | "@type") {
                let predicate = rdf_type();
                for class in items.iter().filter_map(|item| item.as_text()) {
                    self.graph
                        .insert(&subject, &predicate, self.context.node(&class.to_str()));
                }
                continue;
            }
            let name = self.context.property(key);
            for item in items {
                let object = self.object(&name, item)?;
                self.graph.insert(&subject, &name.iri, object);
            }
        }
        Ok(subject)
    }

    fn object(&mut self, name: &Name, value: Value<'_>) -> Result<Term, String> {
        let literal = |text: String, datatype: &str| {
            let datatype = if let Coercion::Datatype(datatype) = &name.coercion {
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
            Value::Text(text) => Ok(self.context.text_term(&name.coercion, &text.to_str())),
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
            _ => Err(format!("unsupported value for {}", name.iri)),
        }
    }
}

/// The properties that hold an array also for one value.
struct Lists(HashSet<String>);

impl Lists {
    fn from_model(model: &Json) -> Lists {
        let classes = model
            .get("classes")
            .and_then(Json::as_array)
            .unwrap_or_default()
            .iter();
        let shapes = classes
            .filter_map(|class| class.get("shapes")?.as_array())
            .flatten();
        let one = Json::Number(Number::from_json("1"));
        let of_model = shapes
            .filter(|shape| shape.get("maxCount") != Some(&one))
            .filter_map(|shape| shape.get("path")?.as_text());
        Lists(of_model.chain([SEE_ALSO]).map(str::to_owned).collect())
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

const MODEL: &[u8] = include_bytes!("../../../schema/spdx3-model.json");

pub struct Model {
    pub context: Context,
    pub classes: HashSet<Iri>,
    lists: Lists,
}

impl Model {
    pub fn with_context(file: &Json) -> Result<Model, String> {
        let model = json::parse(MODEL)?;
        Ok(Model {
            context: Context::from_json(file)?,
            classes: classes(&model),
            lists: Lists::from_model(&model),
        })
    }

    /// Fails when the document has more levels than [`json::parse_sbom`] reads.
    pub fn write(&self, graph: &Graph) -> Result<Json, String> {
        write(&self.context, &self.lists, graph)
    }

    /// The text that `pretty` gives for the result of `write`. It holds the JSON of one node at a time.
    pub fn write_text(&self, graph: &Graph) -> Result<String, String> {
        let mut text = format!("{{\n  \"@context\": \"{CONTEXT_URL}\",\n  \"@graph\": [");
        let mut end = "]\n}\n";
        for (i, node) in Writer::new(&self.context, &self.lists, graph)
            .nodes()
            .enumerate()
        {
            text.push_str(if i == 0 { "\n    " } else { ",\n    " });
            node?.write_pretty(&KEY_ORDER, 2, &mut text);
            end = "\n  ]\n}\n";
        }
        text.push_str(end);
        Ok(text)
    }
}

/// The written form of `docs/loss-list.md`, section "The JSON form".
fn write(context: &Context, lists: &Lists, graph: &Graph) -> Result<Json, String> {
    let nodes = Writer::new(context, lists, graph)
        .nodes()
        .collect::<Result<_, _>>()?;
    Ok(Json::Object(Object::from([
        ("@context".to_owned(), Json::Text(CONTEXT_URL.to_owned())),
        ("@graph".to_owned(), Json::Array(nodes)),
    ])))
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
    let is_held_once = |node: &Term| holders.get(node) == Some(&1) && !types.contains(node);
    let mut nested = HashSet::new();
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
                open.push(object);
            }
        }
    }
    nested
}

struct Writer<'a> {
    context: &'a Context,
    lists: &'a Lists,
    graph: &'a Graph,
    nested: HashSet<&'a Term>,
}

impl<'a> Writer<'a> {
    fn new(context: &'a Context, lists: &'a Lists, graph: &'a Graph) -> Self {
        Writer {
            context,
            lists,
            graph,
            nested: nested_nodes(graph),
        }
    }

    fn nodes(&self) -> impl Iterator<Item = Result<Json, String>> {
        self.graph.nodes.iter().filter_map(|(node, properties)| {
            let (key, id) = match node {
                Term::Iri(iri) => ("spdxId", iri.to_string()),
                Term::Blank(label) if !self.nested.contains(node) => ("@id", format!("_:{label}")),
                _ => return None,
            };
            Some(self.fields(properties, LEVEL_OF_A_NODE).map(|mut object| {
                object.insert(key.to_owned(), Json::Text(id));
                Json::Object(object)
            }))
        })
    }

    fn fields(&self, properties: &Properties, object_level: usize) -> Result<Object, String> {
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
            let coercion = self.context.property(name).coercion;
            let is_list = self.lists.0.contains(&**predicate) || !objects.is_one();
            let level = if is_list {
                within_depth(object_level + 1)?
            } else {
                object_level
            } + 1;
            let values: Result<_, String> = objects
                .iter()
                .map(|object| self.value(&coercion, object, level))
                .collect();
            fields.insert(name.to_owned(), packed(is_list, values?));
        }
        Ok(fields)
    }

    fn value(&self, coercion: &Coercion, object: &Term, level: usize) -> Result<Json, String> {
        let is_reference = matches!(coercion, Coercion::Vocabulary(_) | Coercion::Id);
        let holding = |key: &str, id: String| {
            within_depth(level)?;
            Ok(Json::Object(Object::from([(
                key.to_owned(),
                Json::Text(id),
            )])))
        };
        match object {
            Term::Literal { text, datatype } => Ok(literal(coercion, text, datatype)),
            Term::Iri(iri) if is_reference => {
                Ok(Json::Text(self.reference(coercion, iri).to_owned()))
            }
            Term::Iri(iri) => holding("spdxId", iri.to_string()),
            Term::Blank(_) if self.nested.contains(object) => {
                let none = Properties::new();
                self.fields(
                    self.graph.nodes.get(object).unwrap_or(&none),
                    within_depth(level)?,
                )
                .map(Json::Object)
            }
            Term::Blank(label) if is_reference => Ok(Json::Text(format!("_:{label}"))),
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

fn within_depth(level: usize) -> Result<usize, String> {
    if level > json::DEPTH {
        Err(format!(
            "the written document has more than {} levels",
            json::DEPTH
        ))
    } else {
        Ok(level)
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
            lists: Lists::from_model(&Json::Null),
        };
        let graph = read_text(text)?;
        let whole = model.write(&graph).map(|json| json.pretty(&KEY_ORDER));
        let by_node = model.write_text(&graph);
        assert_eq!(by_node, whole);
        by_node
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
        let longest = written(&chain(61))?;
        assert_eq!(read_text(&longest)?.nodes.len(), 61);
        assert!(written(&chain(62)).is_err());
        let ended_by = |last: &str| {
            format!(
                "{},{{\"@id\":\"_:b60\",\"y\":{last}}}]}}",
                chain(61).trim_end_matches("]}")
            )
        };
        assert!(written(&ended_by(r#"{"spdxId":"urn:a"}"#)).is_ok());
        assert!(written(&ended_by(r#"["a","b"]"#)).is_ok());
        assert!(written(&ended_by(r#"[{"spdxId":"urn:a"},{"spdxId":"urn:b"}]"#)).is_err());
        assert!(written(&ended_by(r#"{"y":["a","b"]}"#)).is_err());
        assert!(written(&chain(100_000)).is_err());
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
    fn a_property_is_a_list_when_one_class_allows_many_values() -> Result<(), String> {
        let model = r#"{"classes":[{"shapes":[{"path":"urn:p","maxCount":null}]},{"shapes":[{"path":"urn:p","maxCount":1},{"path":"urn:q","maxCount":1}]}]}"#;
        let lists = Lists::from_model(&json::parse(model.as_bytes())?);
        assert!(lists.0.contains("urn:p") && !lists.0.contains("urn:q"));
        Ok(())
    }

    #[test]
    fn a_name_with_no_id_in_the_context_file_is_its_own_iri() -> Result<(), String> {
        let context = Context::from_json(&json::parse(br#"{"@context":{"p":{"@type":"@id"}}}"#)?)?;
        assert_eq!(context.property("p").iri, "p".into());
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
