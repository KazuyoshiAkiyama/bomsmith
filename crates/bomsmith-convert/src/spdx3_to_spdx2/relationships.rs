use std::collections::{HashMap, HashSet};

use super::ScopedDependency;
use super::context::{local_name, member_of};
use super::identifiers::{DOCUMENT_REF, RELATIONSHIPS, Written};
use super::loss_kind::LossKind;
use super::nodes::{Node, is_blank, key, literal, sorted};
use super::read::{Converter, Loss, LostCreators, Site};
use crate::mapping;
use crate::spdx2_to_spdx3::identifiers::{Actor, relationship_row};
use crate::spdx2_to_spdx3::{
    LICENSE_INFO_PREFIX, RETREATED_ANNOTATION, RETREATED_RELATIONSHIP, RETREATED_REVIEW,
    completeness,
};
use bomsmith_fmt_spdx2::document::{Annotation, Relationship, Review, Value};
use bomsmith_model::graph::{Iri, Term, xsd};
use bomsmith_model::json;
use bomsmith_model::vocabulary::{iri, member};

pub(super) struct LicenseUse<'g> {
    pub expression: String,
    pub relationship: &'g Term,
    pub license: &'g Term,
}

#[derive(Default)]
pub(super) struct Licensed<'g> {
    pub concluded: Vec<LicenseUse<'g>>,
    pub declared: Vec<LicenseUse<'g>>,
}

#[derive(Default)]
pub(super) struct Relationships<'g> {
    pub without_retreat: Vec<Relationship>,
    pub with_retreat: Vec<Relationship>,
    pub licensed: HashMap<&'g Term, Licensed<'g>>,
}

impl Relationships<'_> {
    pub fn add(&mut self, added: &[Relationship]) {
        for relationships in [&mut self.without_retreat, &mut self.with_retreat] {
            relationships.extend_from_slice(added);
            sort_relationships(relationships);
        }
    }
}

#[derive(Default)]
pub(super) struct Annotations<'g> {
    pub of_element: HashMap<&'g Term, Vec<Annotation>>,
    pub of_document: Vec<Annotation>,
    pub license_info: HashMap<&'g Term, Vec<String>>,
    pub reviews: Vec<Review>,
}

enum Kind<'g> {
    WrittenAsField,
    License {
        is_concluded: bool,
        element: &'g Term,
    },
    General,
}

#[derive(Default)]
struct Plan {
    written: Vec<Relationship>,
    losses: Vec<(LossKind, String)>,
    generated_ids: Vec<String>,
}

struct Retreated {
    site: Site,
    entry: Term,
    name: String,
    text: String,
}

enum RetreatedNote {
    Review(Review),
    Annotation(Annotation),
}

struct Creator<'g> {
    text: String,
    actor: &'g Term,
    property: &'static str,
}

#[derive(Default)]
pub(super) struct Creation<'g> {
    pub created: Option<String>,
    creators: Vec<Creator<'g>>,
    unwritable: Vec<String>,
    shared_creation_info: Option<&'g Term>,
    pub comment: Option<String>,
}

impl Creation<'_> {
    pub(crate) fn texts(&self) -> Vec<String> {
        sorted(self.creators.iter().map(|creator| creator.text.clone()))
    }

    fn is_by(&self, text: Option<&str>) -> bool {
        let actors: HashSet<_> = self
            .creators
            .iter()
            .map(|creator| Actor::from_text(&creator.text))
            .collect();
        let expected = text
            .and_then(Actor::from_text)
            .map(|actor| HashSet::from([Some(actor)]))
            .unwrap_or_default();
        self.unwritable.is_empty() && actors == expected
    }
}

fn from_canonical_text<T: Value>(text: &str) -> Option<T> {
    let value = T::from_json(&json::parse(text.as_bytes()).ok()?).ok()?;
    (value.to_json().to_string() == text).then_some(value)
}

fn sort_relationships(relationships: &mut Vec<Relationship>) {
    relationships.sort_by_cached_key(|r| {
        [
            &r.element,
            &r.kind,
            &r.related,
            r.comment.as_deref().unwrap_or_default(),
        ]
        .join("\u{1f}")
    });
    relationships.dedup();
}

fn without_scope(entry: Relationship) -> Relationship {
    let is_scoped = relationship_row(&entry.kind)
        .is_some_and(|row| row.spdx3 == "dependsOn" && row.scope.is_some());
    let (rows, _) = mapping::relationship_rows("dependsOn", None);
    match mapping::relationship_from_spdx3(&rows, &entry.related, &entry.element) {
        Some((row, element, related)) if is_scoped => Relationship {
            element: element.to_owned(),
            related: related.to_owned(),
            kind: row.spdx2.to_owned(),
            ..entry
        },
        _ => entry,
    }
}

fn external_id(reference: &str) -> Option<&str> {
    reference
        .split_once(':')
        .filter(|_| reference.starts_with(DOCUMENT_REF))
        .map(|(_, id)| id)
}

impl<'g> Converter<'_, 'g> {
    pub(crate) fn lose_to(&mut self, relationship: &Term, to: &Term) {
        let detail = format!("to {}", self.context.describe(to));
        self.lose(
            LossKind::UnsupportedProperty,
            relationship,
            detail,
            Some(iri("to")),
        );
    }

    fn kind(&self, node: &'g Node) -> Kind<'g> {
        let context = self.context;
        if context.distribution_relationships.contains(&node.subject) {
            return Kind::WrittenAsField;
        }
        if node.values("relationshipType") == [Term::Iri(iri("RelationshipType/contains"))]
            && node.has_only(&["from", "to", "relationshipType", "creationInfo"])
            && let ([file], [snippet]) = (node.values("from"), node.values("to"))
            && context.written.get(snippet) == Some(&Written::Snippet)
            && context
                .node(snippet)
                .and_then(|snippet| snippet.first("software_snippetFromFile"))
                == Some(file)
        {
            return Kind::WrittenAsField;
        }
        let (Some(kind), Some(element)) = (node.first("relationshipType"), node.first("from"))
        else {
            return Kind::General;
        };
        match member("RelationshipType", &key(kind)) {
            Some(kind @ ("hasConcludedLicense" | "hasDeclaredLicense"))
                if context.written.contains_key(element) =>
            {
                Kind::License {
                    is_concluded: kind == "hasConcludedLicense",
                    element,
                }
            }
            _ => Kind::General,
        }
    }

    pub(crate) fn relationships(&mut self) -> Relationships<'g> {
        let mut relationships = Relationships::default();
        let mut groups = Vec::new();
        for node in self
            .context
            .in_order
            .iter()
            .filter(|node| node.is_a(&RELATIONSHIPS))
        {
            match self.kind(node) {
                Kind::WrittenAsField => self.relationship_of_field(node),
                Kind::License {
                    is_concluded,
                    element,
                } => {
                    let uses = self.license_relationship(node);
                    let licensed = relationships.licensed.entry(element).or_default();
                    let of_kind = if is_concluded {
                        &mut licensed.concluded
                    } else {
                        &mut licensed.declared
                    };
                    of_kind.extend(uses);
                }
                Kind::General => groups.push(self.relationship(node)),
            }
        }
        for (made, retreated) in groups.into_iter().rev() {
            relationships
                .with_retreat
                .extend(retreated.unwrap_or_else(|| made.clone()));
            relationships.without_retreat.extend(made);
        }
        sort_relationships(&mut relationships.without_retreat);
        sort_relationships(&mut relationships.with_retreat);
        relationships
    }

    fn relationship_of_field(&mut self, node: &'g Node) {
        let mut reading = self.read_node(node);
        self.only(&mut reading, "from");
        reading.values("to");
        self.only(&mut reading, "relationshipType");
        self.creation_of_document(&mut reading);
        self.finish(&reading, "Relationship");
    }

    fn license_relationship(&mut self, node: &'g Node) -> Vec<LicenseUse<'g>> {
        let mut uses = Vec::new();
        if node.values("to").is_empty() {
            self.lose_node(&node.subject, "no to");
        }
        for license in node.values("to") {
            match self.context.license(license) {
                Some(found) => uses.push(LicenseUse {
                    expression: found.expression.to_string(),
                    relationship: &node.subject,
                    license,
                }),
                None => self.lose_to(&node.subject, license),
            }
        }
        self.relationship_of_field(node);
        uses
    }

    fn plan(&self, node: &'g Node) -> Plan {
        let context = self.context;
        let mut plan = Plan::default();
        let (from, tos, kind) = (
            node.first("from"),
            node.values("to"),
            node.first("relationshipType"),
        );
        let (Some(from), Some(kind), false) = (from, kind, tos.is_empty()) else {
            let missing = [
                ("no from", from.is_none()),
                ("no to", tos.is_empty()),
                ("no relationshipType", kind.is_none()),
            ];
            let missing = missing.into_iter().filter(|(_, is_missing)| *is_missing);
            plan.losses.extend(
                missing.map(|(detail, _)| (LossKind::UnsupportedElement, detail.to_owned())),
            );
            return plan;
        };
        let scope = node.first("scope");
        let scope_name = scope.map(|scope| member_of("LifecycleScopeType", scope).unwrap_or(""));
        let kind_name = member_of("RelationshipType", kind).unwrap_or("");
        let leaves_scope_out =
            kind_name == "dependsOn" && context.scoped_dependency == ScopedDependency::DependsOn;
        let written_scope = scope_name.filter(|_| !leaves_scope_out);
        let (rows, has_no_row) = mapping::relationship_rows(kind_name, written_scope);
        let is_scope_lost = has_no_row || written_scope != scope_name;
        let end = scope
            .map(|scope| format!(" {}", local_name(&key(scope))))
            .unwrap_or_default();
        let no_type = (
            LossKind::RelationshipType,
            format!("{}{end}", local_name(&key(kind))),
        );
        if rows.is_empty() {
            plan.losses.push(no_type);
            return plan;
        }
        if is_scope_lost {
            plan.losses.push((
                LossKind::UnsupportedProperty,
                format!("scope {}", scope.map(key).unwrap_or_default()),
            ));
        }
        let Some((from_id, new_from)) = context.reference(from) else {
            let targets = if tos.len() > 1 {
                format!(" ({} targets)", tos.len())
            } else {
                String::new()
            };
            plan.losses.push((
                LossKind::UnsupportedElement,
                format!("from {}{targets}", context.describe(from)),
            ));
            return plan;
        };
        let comments = node.texts("comment");
        let comments = if comments.is_empty() {
            vec![None]
        } else {
            comments.into_iter().map(Some).collect()
        };
        for to in tos {
            let Some((to_id, new_to)) = context.reference(to) else {
                plan.losses.push((
                    LossKind::UnsupportedElement,
                    format!("to {}", context.describe(to)),
                ));
                continue;
            };
            let Some((row, element, related)) =
                mapping::relationship_from_spdx3(&rows, from_id, to_id)
            else {
                plan.losses.push(no_type.clone());
                continue;
            };
            plan.written
                .extend(comments.iter().map(|comment| Relationship {
                    element: element.to_owned(),
                    related: related.to_owned(),
                    kind: row.spdx2.to_owned(),
                    comment: comment.map(str::to_owned),
                }));
            plan.generated_ids
                .extend(new_from.into_iter().chain(new_to).map(str::to_owned));
        }
        plan
    }

    pub(crate) fn is_written_relationship(&self, node: &'g Node) -> bool {
        node.is_a(&RELATIONSHIPS) && !self.plan(node).written.is_empty()
    }

    fn relationship(&mut self, node: &'g Node) -> (Vec<Relationship>, Option<Vec<Relationship>>) {
        let Plan {
            written,
            losses,
            generated_ids,
        } = self.plan(node);
        let is_scope_lost = losses
            .iter()
            .any(|(_, detail)| detail.starts_with("scope "));
        for (kind, detail) in losses {
            if kind == LossKind::UnsupportedElement && written.is_empty() {
                self.lose_node(&node.subject, detail);
            } else {
                self.lose(kind, &node.subject, detail, None);
            }
        }
        for id in generated_ids {
            self.lose(LossKind::GeneratedIdentifier, &node.subject, id, None);
        }
        let mut reading = self.read_node(node);
        self.only(&mut reading, "from");
        reading.values("to");
        self.only(&mut reading, "relationshipType");
        let scope = self.only(&mut reading, "scope");
        let comments = reading.values("comment");
        self.wanted(&reading.site, "comment", comments, |value| {
            literal(value).is_some()
        });
        let stated_completeness = reading.values("completeness");
        let extensions = reading.values("extension");
        self.creation_of_document(&mut reading);
        if written.is_empty() {
            self.visit_with_parts(node);
            return (written, None);
        }
        self.wanted(
            &reading.site,
            "completeness",
            stated_completeness,
            |value| {
                let value = key(value);
                let stated = member("RelationshipCompleteness", &value);
                stated.is_some() && written.iter().all(|r| completeness(&r.related) == stated)
            },
        );
        let class = if scope.is_some() && !is_scope_lost {
            "LifecycleScopedRelationship"
        } else {
            "Relationship"
        };
        self.finish(&reading, class);
        let retreated = self.retreated_relationships(&reading.site, node, extensions);
        (written, retreated)
    }

    fn retreated(&mut self, site: &Site, extensions: &'g [Term]) -> Vec<Retreated> {
        let mut retreated = Vec::new();
        for value in extensions {
            let Some(mut extension) =
                self.child(site, "extension", "extension_CdxPropertiesExtension", value)
            else {
                continue;
            };
            let before = retreated.len();
            for entry in extension.values("extension_cdxProperty") {
                let property = "extension_cdxProperty";
                let Some(mut r) = self.child(
                    &extension.site,
                    property,
                    "extension_CdxPropertyEntry",
                    entry,
                ) else {
                    continue;
                };
                retreated.push(Retreated {
                    site: extension.site.clone(),
                    entry: entry.clone(),
                    name: self
                        .text(&mut r, "extension_cdxPropName")
                        .unwrap_or_default(),
                    text: self
                        .text(&mut r, "extension_cdxPropValue")
                        .unwrap_or_default(),
                });
                self.finish(&r, "extension_CdxPropertyEntry");
            }
            self.finish(&extension, "extension_CdxPropertiesExtension");
            if retreated.len() == before {
                self.lose_value(site, "extension", value);
            }
        }
        retreated
    }

    fn lose_retreated(&mut self, retreated: &Retreated) {
        self.lose_value(&retreated.site, "extension_cdxProperty", &retreated.entry);
    }

    fn retreated_relationships(
        &mut self,
        site: &Site,
        node: &Node,
        extensions: &'g [Term],
    ) -> Option<Vec<Relationship>> {
        let found = self.retreated(site, extensions);
        let read: Vec<Option<Relationship>> = found
            .iter()
            .map(|r| from_canonical_text(&r.text).filter(|_| r.name == RETREATED_RELATIONSHIP))
            .collect();
        let entries: Vec<Relationship> = read.iter().flatten().cloned().collect();
        let is_same = !entries.is_empty()
            && self.gives_relationship(node, &entries)
            && self.names_ends(node, &entries);
        for (retreated, entry) in found.iter().zip(read) {
            if !is_same || entry.is_none() {
                self.lose_retreated(retreated);
            }
        }
        let entries = entries
            .into_iter()
            .map(|entry| match self.context.scoped_dependency {
                ScopedDependency::DependsOn => without_scope(entry),
                ScopedDependency::OfScope => entry,
            });
        is_same.then(|| entries.collect())
    }

    fn gives_relationship(&self, node: &Node, entries: &[Relationship]) -> bool {
        let mut made: HashMap<&str, HashSet<Term>> = HashMap::new();
        let mut nodes = HashSet::new();
        for entry in entries {
            let Some(entry_node) = relationship_row(&entry.kind)
                .and_then(|row| self.ids_of_spdx3.relationship_node(row, entry))
            else {
                return false;
            };
            let value = |name: String| Term::Iri(iri(&name));
            let row = entry_node.row;
            let mut add = |property, value| made.entry(property).or_default().extend([value]);
            add("from", Term::Iri(entry_node.from.into()));
            add("to", Term::Iri(entry_node.to.into()));
            add(
                "relationshipType",
                value(format!("RelationshipType/{}", row.spdx3)),
            );
            if let Some(scope) = row.scope {
                add("scope", value(format!("LifecycleScopeType/{scope}")));
            }
            if let Some(completeness) = completeness(&entry.related) {
                add(
                    "completeness",
                    value(format!("RelationshipCompleteness/{completeness}")),
                );
            }
            if let Some(comment) = &entry.comment {
                add(
                    "comment",
                    Term::Literal {
                        text: comment.as_str().into(),
                        datatype: xsd("string"),
                    },
                );
            }
            nodes.insert(entry_node.iri);
        }
        let has_same_values = |property| {
            let values: HashSet<Term> = node.values(property).iter().cloned().collect();
            values == made.remove(property).unwrap_or_default()
        };
        nodes.len() == 1
            && [
                "from",
                "to",
                "relationshipType",
                "scope",
                "completeness",
                "comment",
            ]
            .into_iter()
            .all(has_same_values)
    }

    fn names_ends(&self, node: &Node, entries: &[Relationship]) -> bool {
        let ends = node.values("from").iter().chain(node.values("to"));
        let ends: HashSet<&str> = ends
            .filter_map(|end| self.context.reference(end))
            .map(|(id, _)| id)
            .collect();
        let ids: HashSet<&str> = ends
            .iter()
            .map(|end| external_id(end).unwrap_or(end))
            .collect();
        let is_end =
            |id: &str| ends.contains(id) || external_id(id).is_some_and(|id| ids.contains(id));
        entries
            .iter()
            .all(|entry| is_end(&entry.element) && is_end(&entry.related))
    }

    pub(crate) fn creation(
        &mut self,
        site: &Site,
        values: &'g [Term],
        is_of_document: bool,
    ) -> Creation<'g> {
        let context = self.context;
        let nodes = self.wanted(site, "creationInfo", values, |value| {
            context.is_a(value, &["CreationInfo"])
        });
        let mut creation = Creation::default();
        let Some(value) = self.one(site, "creationInfo", nodes) else {
            return creation;
        };
        let Some(mut reading) = self.child(site, "creationInfo", "CreationInfo", value) else {
            return creation;
        };
        creation.created = self.text(&mut reading, "created");
        let can_share = !is_of_document && !is_blank(&site.node);
        creation.shared_creation_info = can_share.then_some(value);
        let blank_creation_info = creation.shared_creation_info.filter(|node| is_blank(node));
        for property in ["createdBy", "createdUsing"] {
            for actor in reading.values(property) {
                if let Some(text) = self.actor_info(actor).and_then(|info| info.text()) {
                    creation.creators.push(Creator {
                        text,
                        actor,
                        property,
                    });
                } else {
                    let detail = format!("{property} {}", context.describe(actor));
                    let first = reading.site.first_property.clone();
                    let first = first.unwrap_or_else(|| iri(property));
                    self.lose_creator(
                        &reading.site.node,
                        first,
                        &detail,
                        blank_creation_info,
                        &creation.unwritable,
                    );
                    creation.unwritable.push(detail);
                }
            }
        }
        let versions = reading.values("specVersion");
        self.wanted(&reading.site, "specVersion", versions, |version| {
            literal(version) == Some("3.0.1")
        });
        if is_of_document {
            creation.comment = self.text(&mut reading, "comment");
        }
        self.finish(&reading, "CreationInfo");
        creation
    }

    fn lose_creator(
        &mut self,
        node: &Term,
        property: Iri,
        detail: &str,
        shared_creation_info: Option<&Term>,
        lost_before: &[String],
    ) {
        let is_shared = shared_creation_info.is_some();
        let has_loss_for_loss_list = is_shared && !lost_before.is_empty();
        if !has_loss_for_loss_list {
            self.state.losses.push(Loss {
                kind: LossKind::UnsupportedProperty,
                node: node.clone(),
                detail: detail.to_owned(),
                property: Some(property),
                unplaced: None,
                is_reported_with_creation_info: is_shared,
            });
        }
    }

    pub(crate) fn creators(&mut self, creation: &Creation<'g>) {
        for creator in creation.creators.iter().rev() {
            self.actor(creator.actor, false);
        }
    }

    pub(crate) fn annotations(&mut self) -> Annotations<'g> {
        let mut annotations = Annotations::default();
        for node in self
            .context
            .in_order
            .iter()
            .filter(|node| node.is_a(&["Annotation"]))
        {
            let start = annotations.reviews.len();
            if !self.license_info(node, &mut annotations) {
                self.annotation(node, &mut annotations);
            }
            annotations.reviews[start..].reverse();
        }
        // Of two equal reviews or annotations, the one of the last node is first.
        annotations.reviews.reverse();
        annotations.reviews.sort_by_cached_key(|r| {
            [
                &r.date,
                r.reviewer.as_deref().unwrap_or_default(),
                r.comment.as_deref().unwrap_or_default(),
            ]
            .join("\u{1f}")
        });
        annotations.reviews.dedup();
        for of_owner in annotations
            .of_element
            .values_mut()
            .chain([&mut annotations.of_document])
        {
            of_owner.reverse();
            of_owner.sort_by_cached_key(|a| {
                [&*a.date, &a.kind, &a.annotator, &a.comment].join("\u{1f}")
            });
            of_owner.dedup();
        }
        annotations
    }

    fn license_info(&mut self, node: &'g Node, annotations: &mut Annotations<'g>) -> bool {
        let context = self.context;
        let values = ["subject", "annotationType", "statement", "creationInfo"]
            .map(|property| node.values(property));
        let [[package], [kind], [statement], [creation]] = values else {
            return false;
        };
        let members: Option<Vec<&str>> = literal(statement)
            .and_then(|text| text.strip_prefix(LICENSE_INFO_PREFIX))
            .map(|list| list.split(", ").collect());
        let is_known = |member: &&str| !member.is_empty() && context.are_documents_known(member);
        let is_of_package = context.written.get(package) == Some(&Written::Package)
            && *kind == Term::Iri(iri("AnnotationType/other"))
            && Some(creation) == context.creation;
        let Some(members) = members.filter(|members| is_of_package && members.iter().all(is_known))
        else {
            return false;
        };
        let mut reading = self.read_node(node);
        for property in ["subject", "annotationType", "statement"] {
            reading.values(property);
        }
        self.creation_of_document(&mut reading);
        self.finish(&reading, "Annotation");
        annotations
            .license_info
            .entry(package)
            .or_default()
            .extend(members.into_iter().map(str::to_owned));
        true
    }

    fn annotation(&mut self, node: &'g Node, annotations: &mut Annotations<'g>) {
        let context = self.context;
        let mark = self.state.mark();
        let mut reading = self.read_node(node);
        let subject = self.only(&mut reading, "subject");
        let kind = self.only(&mut reading, "annotationType");
        let kind = kind.and_then(|value| match member("AnnotationType", &key(value)) {
            Some("review") => Some("REVIEW"),
            Some("other") => Some("OTHER"),
            _ => None,
        });
        let statement = self.text(&mut reading, "statement");
        let creation_values = reading.values("creationInfo");
        let creation = self.creation(&reading.site, creation_values, false);
        let extensions = reading.values("extension");
        let retreated = self.retreated(&reading.site, extensions);
        self.finish(&reading, "Annotation");

        let is_of_document = subject.is_some_and(|subject| context.is_document(subject));
        let notes: Vec<Option<RetreatedNote>> = retreated
            .iter()
            .map(|r| match r.name.as_str() {
                RETREATED_REVIEW => from_canonical_text(&r.text).map(RetreatedNote::Review),
                RETREATED_ANNOTATION => from_canonical_text(&r.text).map(RetreatedNote::Annotation),
                _ => None,
            })
            .collect();
        let is_same = |note: &RetreatedNote| {
            let (date, note_kind, by, comment) = match note {
                RetreatedNote::Review(r) => {
                    (&r.date, "REVIEW", r.reviewer.as_deref(), r.comment.as_ref())
                }
                RetreatedNote::Annotation(a) => (
                    &a.date,
                    a.kind.as_str(),
                    Some(a.annotator.as_str()),
                    Some(&a.comment),
                ),
            };
            kind == Some(note_kind)
                && creation.created.as_ref() == Some(date)
                && creation.is_by(by)
                && comment.is_none_or(|comment| Some(comment) == statement.as_ref())
        };
        let has_statement = |note: &RetreatedNote| match note {
            RetreatedNote::Review(r) => r.comment.is_some(),
            RetreatedNote::Annotation(_) => true,
        };
        let mut known = notes.iter().flatten().peekable();
        if is_of_document
            && known.peek().is_some()
            && known.all(is_same)
            && (statement.is_none() || notes.iter().flatten().any(has_statement))
        {
            for (retreated, note) in retreated.iter().zip(notes) {
                match note {
                    None => self.lose_retreated(retreated),
                    Some(RetreatedNote::Review(review)) => annotations.reviews.push(review),
                    Some(RetreatedNote::Annotation(annotation)) => {
                        annotations.of_document.push(annotation)
                    }
                }
            }
            return self.creators(&creation);
        }

        let owner =
            subject.filter(|subject| is_of_document || context.written.contains_key(subject));
        let first = creation
            .creators
            .iter()
            .map(|creator| &creator.text)
            .min()
            .cloned();
        if let (Some(owner), Some(created), Some(kind), Some(comment), Some(annotator)) =
            (owner, &creation.created, kind, &statement, first)
        {
            let is_lost_at_annotation = creation.shared_creation_info.is_some_and(is_blank);
            let mut lost = creation.unwritable;
            lost.retain(|_| is_lost_at_annotation);
            for creator in &creation.creators {
                if creator.text == annotator {
                    self.actor(creator.actor, false);
                } else {
                    let detail =
                        format!("{} {}", creator.property, context.describe(creator.actor));
                    let property = iri("creationInfo");
                    self.lose_creator(
                        &node.subject,
                        property,
                        &detail,
                        creation.shared_creation_info,
                        &lost,
                    );
                    lost.push(detail);
                }
            }
            if let Some(group) = creation.shared_creation_info.filter(|_| !lost.is_empty()) {
                let groups = &mut self.state.lost_by_creation_info;
                let new = || LostCreators {
                    annotations: Vec::new(),
                    details: sorted(lost),
                };
                let group = groups.entry(group.clone()).or_insert_with(new);
                group.annotations.push(node.subject.clone());
            }
            for retreated in &retreated {
                self.lose_retreated(retreated);
            }
            let annotation = Annotation {
                date: created.clone(),
                kind: kind.to_owned(),
                annotator,
                comment: comment.clone(),
            };
            if is_of_document {
                annotations.of_document.push(annotation);
            } else {
                annotations
                    .of_element
                    .entry(owner)
                    .or_default()
                    .push(annotation);
            }
            return;
        }

        self.state.go_back(&mark);
        self.visit_with_parts(node);
        match subject {
            None => self.lose_node(&node.subject, "no subject"),
            Some(subject) if owner.is_none() => {
                self.lose_node(
                    &node.subject,
                    format!("subject {}", context.describe(subject)),
                );
            }
            Some(_) => {}
        }
        let has_no_creator = creation.creators.is_empty();
        let missing = [
            ("no created", creation.created.is_none()),
            (
                "no createdBy",
                has_no_creator && creation.unwritable.is_empty(),
            ),
            ("no annotationType", kind.is_none()),
            ("no statement", statement.is_none()),
        ];
        for (detail, _) in missing.into_iter().filter(|(_, is_missing)| *is_missing) {
            self.lose_node(&node.subject, detail);
        }
        for detail in creation.unwritable.iter().filter(|_| has_no_creator) {
            self.lose_node(&node.subject, detail);
        }
    }
}
