use std::collections::HashSet;

use super::entries;
use super::facts::{Format, Place, Value, Written};
use super::file::File;
use super::kinds::OTHER_FORM;
use super::written_form::{Names, align_nodes, labels_of, with_labels, written_form_of_labeled};
use super::{Content, Direction};
use crate::cdx_to_spdx3::{
    self,
    input::{Input, is_hex, namespace_base},
};
use crate::spdx3_to_cdx::{self, TypeWithoutPurpose};
use crate::spdx3_to_spdx2::ScopedDependency;
use crate::{package_url, spdx2_to_spdx3, spdx3_to_spdx2};
use bomsmith_fmt_cdx::json_of;
use bomsmith_fmt_spdx2::document::{Document, Value as _};
use bomsmith_fmt_spdx3::{self as spdx3, Model};
use bomsmith_model::graph::{Graph, Objects, RDF_TYPE, Term, key};
use bomsmith_model::json::{self, Json};
use bomsmith_model::vocabulary::iri;

fn first_time(graph: &Graph) -> Option<&str> {
    let created = iri("created");
    let mut times = graph.nodes.values().filter_map(|node| node.get(&created));
    times.find_map(|times| match Objects::iter(times).next()? {
        Term::Literal { text, .. } => Some(&**text),
        _ => None,
    })
}

/// The conversion derives a name from the position of a component with no `bom-ref`. After `restore`, this name can belong to another component.
fn with_new_derived_names(graph: &Graph) -> Graph {
    graph.map_terms(|term| match term {
        Term::Iri(id) if derived_name(id).is_some() => Term::Iri(format!("{id}{NEW_NAME}").into()),
        term => term.clone(),
    })
}

fn of_each_option(graph: &Graph) -> impl Iterator<Item = Graph> {
    [false, true].into_iter().flat_map(move |is_repeated| {
        let mut graph = graph.clone();
        if is_repeated {
            package_url::repeat_as_identifier(&mut graph);
        }
        let renamed = with_new_derived_names(&graph);
        [graph, renamed]
    })
}

fn converted_again(
    file: &File,
    model: &Model,
    edited: &Content,
    restored: &str,
) -> Result<Vec<Content>, String> {
    let read = || spdx3::read(&model.context, restored.as_bytes());
    Ok(match file.direction {
        Direction::Spdx2ToSpdx3 => {
            let document = Document::from_sbom(&json::parse_sbom(restored.as_bytes())?)?;
            vec![Content::Graph(spdx2_to_spdx3::convert(&document).graph)]
        }
        Direction::CycloneDxToSpdx3 => {
            let Json::Object(fields) = json_of(restored.as_bytes())? else {
                return Err("not an object".to_owned());
            };
            let time = match edited {
                Content::Graph(graph) => first_time(graph),
                Content::Json(_) => None,
            };
            let id = &file.output.document_id;
            let base = id.strip_suffix("SPDXRef-DOCUMENT").unwrap_or_default();
            let base = match base.starts_with("urn:uuid:") {
                true => namespace_base(&fields, ""),
                false => base.to_owned(),
            };
            let input = Input::new(&fields, base);
            vec![Content::Graph(cdx_to_spdx3::reconvert(&input, time))]
        }
        Direction::Spdx3ToSpdx2 => {
            let graph = read()?;
            let convert = |scoped_dependency| {
                let conversion = spdx3_to_spdx2::convert(&graph, &model.classes, scoped_dependency);
                Content::Json(conversion.document.to_json())
            };
            [ScopedDependency::DependsOn, ScopedDependency::OfScope]
                .map(convert)
                .into()
        }
        Direction::Spdx3ToCycloneDx => {
            let graph = read()?;
            let types = [TypeWithoutPurpose::Application, TypeWithoutPurpose::Library];
            let convert = |of_type| {
                let conversion = spdx3_to_cdx::convert(&graph, &model.classes, of_type)?;
                Ok(Content::Json(json::parse(conversion.output.as_bytes())?))
            };
            types
                .into_iter()
                .map(convert)
                .collect::<Result<_, String>>()?
        }
    })
}

const NEW_NAME: char = '~';

/// The part before the digits of an identifier that a conversion derives from other values.
fn derived_name(id: &str) -> Option<&str> {
    let (name, digits) = id.trim_end_matches(NEW_NAME).rsplit_once('-')?;
    (matches!(digits.len(), 8 | 16) && is_hex(digits)).then_some(name)
}

fn is_rename((edited, again): &&(String, String)) -> bool {
    let has_other_name = derived_name(edited).is_none_or(|name| derived_name(again) != Some(name));
    !edited.starts_with("_:") && has_other_name
}

fn lost_edit(element: &str, field: &str, value: Option<Json>, restored: Option<Json>) -> Json {
    let location = Json::object([("element", element.into()), ("field", field.into())]);
    let values = [("value", value), ("restored", restored)];
    let values = values
        .into_iter()
        .filter_map(|(key, value)| Some((key, value?)));
    let members = [("location", location)].into_iter().chain(values);
    Json::Object(
        members
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn json_of_written(written: &Written) -> Json {
    match &written.fact.value {
        Value::Element(id) => (&**id).into(),
        Value::CanonicalText(_) => written.json.clone(),
    }
}

fn differences(
    format: &Format,
    edited: Json,
    again: Json,
    is_left_out: impl Fn(&Place, &Json) -> bool,
) -> Vec<Json> {
    let (edited, again) = (format.normal(edited), format.normal(again));
    let losses = entries::losses(format, &edited, &again, |_, _, _, _| {
        (String::new(), String::new())
    });
    let edits = losses.entries.iter().filter_map(|entry| {
        let (value, restored) = (entry.original.as_ref(), entry.converted.as_ref());
        let is_left_out = is_left_out(&entry.place, value.or(restored)?.json);
        let values = (value.map(json_of_written), restored.map(json_of_written));
        (entry.kind != OTHER_FORM.name && !is_left_out).then(|| {
            lost_edit(
                &entry.place.element,
                &entry.place.field(),
                values.0,
                values.1,
            )
        })
    });
    edits.collect()
}

fn differences_of_graphs(
    format: &Format,
    model: &Model,
    edited: &Graph,
    again: Graph,
) -> Vec<Json> {
    let labeled = with_labels(edited, &labels_of(edited));
    let (renamed, again) = align_nodes(&Names::new(), edited, &labeled, again);
    let renames = renamed.iter().filter(is_rename);
    let renames = renames.map(|(edited, again)| {
        let again = again.trim_end_matches(NEW_NAME);
        lost_edit(
            edited,
            "/spdxId",
            Some(edited.as_str().into()),
            Some(again.into()),
        )
    });
    let written = |graph| written_form_of_labeled(model, graph);
    let collections =
        ["SpdxDocument", "Bom", "Bundle", "software_Sbom"].map(|class| Term::Iri(iri(class)));
    let collections = edited.nodes.iter().filter(|(_, node)| {
        let classes = node.get(RDF_TYPE).into_iter().flat_map(Objects::iter);
        classes.into_iter().any(|class| collections.contains(class))
    });
    let collections: HashSet<String> = collections
        .map(|(node, _)| key(node).into_owned())
        .collect();
    let values = differences(format, written(&labeled), written(&again), |place, _| {
        &*place.path == "/element" && collections.contains(&*place.element)
    });
    renames.chain(values).collect()
}

pub(super) fn lost_edits(
    file: &File,
    model: &Model,
    output: &[u8],
    restored: &str,
) -> Result<Vec<Json>, String> {
    let (edited, unread) = match file.direction {
        Direction::Spdx2ToSpdx3 | Direction::CycloneDxToSpdx3 => {
            let graph = spdx3::read(&model.context, output)?;
            let (unread, surrogates) = spdx3_to_cdx::unread_input(&model.context, &graph, output)?;
            (Content::Graph(graph), [unread, surrogates].concat())
        }
        Direction::Spdx3ToSpdx2 | Direction::Spdx3ToCycloneDx => {
            let json = match file.direction {
                Direction::Spdx3ToSpdx2 => json::parse_sbom(output)?,
                _ => json_of(output)?,
            };
            let surrogates = json::lone_surrogates(&String::from_utf8_lossy(output), &json);
            (Content::Json(json), surrogates)
        }
    };
    let format = file.direction.target();
    let mut fewest: Option<Vec<Json>> = None;
    for again in converted_again(file, model, &edited, restored)? {
        let of_options: Box<dyn Iterator<Item = Vec<Json>>> = match (&edited, &again) {
            (Content::Graph(edited), Content::Graph(again)) => Box::new(
                of_each_option(again)
                    .map(|again| differences_of_graphs(format, model, edited, again)),
            ),
            (Content::Json(edited), Content::Json(again)) => Box::new(std::iter::once_with(|| {
                differences(format, edited.clone(), again.clone(), |place, value| {
                    matches!(&*place.path, "/serialNumber" | "/documentNamespace")
                        && value.as_text() == Some(&file.output.document_id)
                })
            })),
            _ => continue,
        };
        for lost in of_options {
            if fewest
                .as_ref()
                .is_none_or(|fewest| lost.len() < fewest.len())
            {
                fewest = Some(lost);
            }
            if fewest.as_ref().is_some_and(Vec::is_empty) {
                break;
            }
        }
    }
    let unread = unread.into_iter();
    let unread = unread.map(|(pointer, value)| lost_edit("", &pointer, Some(value), None));
    Ok(unread.chain(fewest.unwrap_or_default()).collect())
}
