use std::collections::{HashMap, HashSet};

use crate::mapping::{self, RELATIONSHIPS, RelationshipRow};
use bomsmith_fmt_spdx2::document::{
    Document, ExternalDocumentRef, Package, Relationship, Review, Snippet,
};
use bomsmith_model::vocabulary::iri;

/// FNV-1a with 64 bits (http://www.isthe.com/chongo/tech/comp/fnv/).
#[derive(Clone, Copy)]
pub(crate) struct Fnv(u64);

impl Fnv {
    pub(crate) fn of(text: &str) -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325).then(text)
    }

    pub(crate) fn then(self, text: &str) -> Fnv {
        Fnv(text.bytes().fold(self.0, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        }))
    }

    pub(crate) fn hex(self) -> String {
        format!("{:016x}", self.0)
    }
}

pub(crate) fn hash16(fields: &[&str]) -> String {
    let mut fields = fields.iter();
    let first = Fnv::of(fields.next().unwrap_or(&""));
    fields
        .fold(first, |hash, field| hash.then("\u{1f}").then(field))
        .hex()
}

fn hash8(fields: &[&str]) -> String {
    let mut hash = hash16(fields);
    hash.truncate(8);
    hash
}

pub(crate) fn namespace_base(namespace: &str) -> String {
    let end = if namespace.ends_with(['#', '/']) {
        ""
    } else {
        "#"
    };
    format!("{namespace}{end}")
}

pub(crate) fn without_end_hash(namespace: &str) -> &str {
    namespace.trim_end_matches('#')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ActorKind {
    Person,
    Organization,
    Tool,
    SoftwareAgent,
}

impl ActorKind {
    pub(crate) fn class(self) -> &'static str {
        match self {
            ActorKind::Person => "Person",
            ActorKind::Organization => "Organization",
            ActorKind::Tool => "Tool",
            ActorKind::SoftwareAgent => "SoftwareAgent",
        }
    }

    pub(crate) fn is_agent(self) -> bool {
        self != ActorKind::Tool
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Actor {
    pub(crate) kind: ActorKind,
    pub(crate) name: String,
    pub(crate) email: Option<String>,
}

const BRACKETS: [(char, char); 10] = [
    ('(', ')'),
    ('<', '>'),
    ('[', ']'),
    ('「', '」'),
    ('『', '』'),
    ('【', '】'),
    ('〈', '〉'),
    ('《', '》'),
    ('（', '）'),
    ('＜', '＞'),
];

fn is_email_char(c: char) -> bool {
    c.is_alphanumeric() || ".!#$%&'*+=?^_`{|}~-@".contains(c)
}

pub(crate) fn is_email(text: &str) -> bool {
    let is_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    text.split_once('@').is_some_and(|(user, host)| {
        let top = host.rsplit('.').next().unwrap_or_default();
        !user.is_empty()
            && user.chars().all(is_email_char)
            && host.split('.').all(is_label)
            && !top.chars().all(|c| c.is_ascii_digit())
    })
}

fn split_email(text: &str) -> (&str, Option<&str>) {
    let in_parentheses = text
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once('('));
    let Some((name, email)) =
        in_parentheses.filter(|(_, email)| email.is_empty() || is_email(email))
    else {
        return (text, None);
    };
    (
        name.strip_suffix(' ').unwrap_or(name),
        Some(email).filter(|email| !email.is_empty()),
    )
}

fn without_brackets<'a>(before: &'a str, after: &'a str) -> (&'a str, &'a str) {
    let (mut before, mut after) = (before, after);
    while let Some(inner) = BRACKETS.iter().find_map(|(open, close)| {
        let before = before.trim_end().strip_suffix(*open)?;
        Some((before, after.trim_start().strip_prefix(*close)?))
    }) {
        (before, after) = inner;
    }
    (before, after)
}

fn split_only_email(text: &str) -> Option<(String, &str)> {
    let mut emails = text.split(|c| !is_email_char(c)).filter(|t| is_email(t));
    let email = emails.next().filter(|_| emails.next().is_none())?;
    let (start, end) = text.split_once(email)?;
    let (before, after) = without_brackets(start, end);
    let is_bracketed = before.len() < start.len();
    let is_apart = |c: Option<char>| c.is_none_or(char::is_whitespace);
    let is_word =
        email.is_ascii() && is_apart(start.chars().next_back()) && is_apart(end.chars().next());
    if !is_bracketed && !is_word {
        return None;
    }
    let name = format!("{}{after}", before.trim_end());
    let name = Some(name.trim()).filter(|name| !name.chars().all(|c| c.is_ascii_punctuation()));
    Some((name.unwrap_or(email).to_owned(), email))
}

/// The text of a file contributor, for which SPDX 2.3 gives no form.
pub(crate) fn contributor_text(name: &str, email: Option<&str>) -> String {
    match email {
        Some(email) if email != name => format!("{name} ({email})"),
        _ => name.to_owned(),
    }
}

impl Actor {
    pub(crate) fn from_text(text: &str) -> Option<Actor> {
        let with_email = |kind, rest| {
            let (name, email) = match split_email(rest) {
                (name, None) if name == rest => split_only_email(rest)
                    .map_or((name.to_owned(), None), |(name, email)| (name, Some(email))),
                (name, email) => (name.to_owned(), email),
            };
            Actor {
                kind,
                name,
                email: email.map(str::to_owned),
            }
        };
        if let Some(rest) = text.strip_prefix("Person: ") {
            Some(with_email(ActorKind::Person, rest))
        } else if let Some(rest) = text.strip_prefix("Organization: ") {
            Some(with_email(ActorKind::Organization, rest))
        } else {
            text.strip_prefix("Tool: ").map(|name| Actor {
                kind: ActorKind::Tool,
                name: name.to_owned(),
                email: None,
            })
        }
    }

    pub(crate) fn text(&self) -> String {
        let end = match &self.email {
            Some(email) => format!(" ({email})"),
            None if self.kind == ActorKind::Tool
                || (split_email(&self.name) == (&self.name, None)
                    && split_only_email(&self.name).is_none()) =>
            {
                String::new()
            }
            None => " ()".to_owned(),
        };
        format!("{}: {}{end}", self.kind.class(), self.name)
    }

    pub(crate) fn from_contributor(text: &str) -> Actor {
        let (name, email) = match split_email(text) {
            (name, Some(email)) if !name.is_empty() => (name.to_owned(), Some(email)),
            _ => split_only_email(text)
                .map_or((text.to_owned(), None), |(name, email)| (name, Some(email))),
        };
        Actor {
            kind: ActorKind::Person,
            name,
            email: email.map(str::to_owned),
        }
    }

    pub(crate) fn software_agent(tool: &Actor) -> Actor {
        Actor {
            kind: ActorKind::SoftwareAgent,
            ..tool.clone()
        }
    }

    fn name_and_email(&self) -> (&str, &str) {
        (&self.name, self.email.as_deref().unwrap_or(""))
    }

    fn id(&self) -> String {
        let (name, email) = self.name_and_email();
        format!(
            "SPDXRef-Actor-{}-{}",
            self.kind.class(),
            hash8(&[name, email])
        )
    }
}

/// The actors that a list of creators gives. SPDX 3 needs an agent, so a list with only tools gives a software agent for each.
pub(crate) fn actors_of_creators<'a>(creators: impl IntoIterator<Item = &'a String>) -> Vec<Actor> {
    let actors: Vec<Actor> = creators
        .into_iter()
        .filter_map(|text| Actor::from_text(text))
        .collect();
    let has_agent = actors.iter().any(|actor| actor.kind.is_agent());
    let agents: Vec<Actor> = if has_agent {
        Vec::new()
    } else {
        actors.iter().map(Actor::software_agent).collect()
    };
    actors.into_iter().chain(agents).collect()
}

fn actors_of(document: &Document) -> impl Iterator<Item = Actor> {
    let annotations = document
        .annotations
        .iter()
        .chain(document.packages.iter().flat_map(|p| &p.annotations))
        .chain(document.files.iter().flat_map(|f| &f.annotations));
    let annotators = annotations
        .chain(document.snippets.iter().flat_map(|s| &s.annotations))
        .map(|a| &a.annotator);
    let reviewers = document
        .reviews
        .iter()
        .filter_map(|review| review.reviewer.as_ref());
    let of_packages = document
        .packages
        .iter()
        .flat_map(|p| p.supplier.iter().chain(&p.originator))
        .filter_map(|text| Actor::from_text(text));
    let contributors = document
        .files
        .iter()
        .flat_map(|f| &f.contributors)
        .map(|text| Actor::from_contributor(text));
    let creators = actors_of_creators(&document.creation_info.creators.0);
    creators
        .into_iter()
        .chain(
            annotators
                .chain(reviewers)
                .flat_map(|text| actors_of_creators([text])),
        )
        .chain(of_packages.filter(|actor| actor.kind.is_agent()))
        .chain(contributors)
}

fn input_ids(document: &Document) -> impl Iterator<Item = &str> {
    let packages = document
        .packages
        .iter()
        .flat_map(|p| std::iter::once(&p.id).chain(&p.has_files));
    let snippets = document.snippets.iter().flat_map(|s| [&s.id, &s.from_file]);
    let relationships = document
        .relationships
        .iter()
        .flat_map(|r| [&r.element, &r.related]);
    let files = document.files.iter().map(|f| &f.id);
    std::iter::once(&document.id)
        .chain(&document.describes)
        .chain(packages)
        .chain(files)
        .chain(snippets)
        .chain(relationships)
        .map(String::as_str)
}

/// Actors with the same digits, and an actor whose identifier is one of the input, get `-1`, `-2`, and so on in the
/// order of name and email (G2 of `docs/development/ambiguities.md`).
fn ids_of_actors(document: &Document, input_ids: &HashSet<&str>) -> HashMap<Actor, String> {
    let mut rivals_by_id: HashMap<String, Vec<Actor>> = HashMap::new();
    for actor in actors_of(document).collect::<HashSet<_>>() {
        rivals_by_id.entry(actor.id()).or_default().push(actor);
    }
    let mut ids = HashMap::new();
    for (id, mut rivals) in rivals_by_id {
        rivals.sort_by(|a, b| a.name_and_email().cmp(&b.name_and_email()));
        let same_name = |a: &Actor, b: &Actor| a.name_and_email() == b.name_and_email();
        let is_alone = rivals.chunk_by(same_name).count() == 1;
        let is_free = |id: &String| !input_ids.contains(id.as_str());
        let numbered = (1_usize..).map(|n| format!("{id}-{n}"));
        let plain = is_alone.then(|| id.clone());
        let free_ids = plain.into_iter().chain(numbered).filter(is_free);
        for (actors, id) in rivals.chunk_by(same_name).zip(free_ids) {
            ids.extend(actors.iter().map(|actor| (actor.clone(), id.clone())));
        }
    }
    ids
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reference<'a> {
    Here(String),
    External(String, &'a ExternalDocumentRef),
    Unresolved,
}

impl Reference<'_> {
    pub(crate) fn iri(&self) -> Option<&str> {
        match self {
            Reference::Here(iri) | Reference::External(iri, _) => Some(iri),
            Reference::Unresolved => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct RelationshipNode<'a> {
    pub(crate) row: &'static RelationshipRow,
    pub(crate) element: Reference<'a>,
    pub(crate) related: Reference<'a>,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) iri: String,
}

pub(crate) fn relationship_row(kind: &str) -> Option<&'static RelationshipRow> {
    RELATIONSHIPS.iter().find(|row| row.spdx2 == kind)
}

pub(crate) struct Identifiers<'a> {
    base: String,
    pub(crate) document: String,
    pub(crate) sbom: String,
    input_ids: HashSet<&'a str>,
    packages: HashMap<&'a str, &'a Package>,
    snippets: HashMap<&'a str, &'a Snippet>,
    snippet_files: HashSet<(&'a str, &'a str)>,
    external_documents: HashMap<&'a str, &'a ExternalDocumentRef>,
    shared_bases: HashSet<String>,
    /// For each namespace, the name that the conversion to SPDX 2.3 gives it.
    name_by_namespace: HashMap<&'a str, &'a str>,
    names_with_namespace: HashSet<&'a str>,
    longest_name: usize,
    actors: HashMap<Actor, String>,
    reviews: HashSet<Vec<String>>,
}

impl<'a> Identifiers<'a> {
    pub(crate) fn new(document: &'a Document) -> Identifiers<'a> {
        let base = namespace_base(&document.namespace);
        let input_ids = input_ids(document).collect();
        let actors = ids_of_actors(document, &input_ids);
        let mut packages = HashMap::new();
        for package in &document.packages {
            packages.entry(package.id.as_str()).or_insert(package);
        }
        let mut snippets = HashMap::new();
        for snippet in &document.snippets {
            snippets.entry(snippet.id.as_str()).or_insert(snippet);
        }
        let mut external_documents = HashMap::new();
        let mut bases = HashSet::from([base.clone()]);
        let mut shared_bases = HashSet::new();
        let mut name_by_namespace: HashMap<&str, &str> = HashMap::new();
        for reference in &document.external_document_refs {
            external_documents
                .entry(reference.id.as_str())
                .or_insert(reference);
            let base = namespace_base(&reference.document);
            if !bases.insert(base.clone()) {
                shared_bases.insert(base);
            }
            let namespace = without_end_hash(&reference.document);
            if !namespace.is_empty() {
                let name = name_by_namespace.entry(namespace).or_insert(&reference.id);
                *name = reference.id.as_str().min(name);
            }
        }
        let has_namespace = |r: &&ExternalDocumentRef| !without_end_hash(&r.document).is_empty();
        let (named, unnamed): (Vec<_>, Vec<_>) = document
            .external_document_refs
            .iter()
            .partition(has_namespace);
        let mut names_with_namespace: HashSet<&str> = named.iter().map(|r| r.id.as_str()).collect();
        for reference in unnamed {
            names_with_namespace.remove(reference.id.as_str());
        }
        let longest_name = names_with_namespace
            .iter()
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        let mut ids = Identifiers {
            document: format!("{base}{}", document.id),
            sbom: format!("{base}sbom"),
            base,
            input_ids,
            packages,
            snippets,
            snippet_files: document
                .snippets
                .iter()
                .map(|s| (s.id.as_str(), s.from_file.as_str()))
                .collect(),
            external_documents,
            shared_bases,
            name_by_namespace,
            names_with_namespace,
            longest_name,
            actors,
            reviews: HashSet::new(),
        };
        ids.reviews = document
            .reviews
            .iter()
            .map(|review| ids.review_key(review))
            .collect();
        ids
    }

    pub(crate) fn iri(&self, id: &str) -> String {
        format!("{}{id}", self.base)
    }

    pub(crate) fn package_file(&self, package: &str, file_name: &str) -> String {
        self.iri(&format!("SPDXRef-File-{}", hash16(&[package, file_name])))
    }

    pub(crate) fn package(&self, id: &str) -> Option<&'a Package> {
        self.packages.get(id).copied()
    }

    pub(crate) fn snippet(&self, id: &str) -> Option<&'a Snippet> {
        self.snippets.get(id).copied()
    }

    pub(crate) fn actor(&self, actor: &Actor) -> String {
        match self.actors.get(actor) {
            Some(id) => self.iri(id),
            None => self.iri(&actor.id()),
        }
    }

    pub(crate) fn resolve(&self, reference: &str) -> Reference<'a> {
        match reference {
            "NONE" => return Reference::Here(iri("NoneElement").to_string()),
            "NOASSERTION" => return Reference::Here(iri("NoAssertionElement").to_string()),
            _ => {}
        }
        match reference
            .split_once(':')
            .filter(|_| reference.starts_with("DocumentRef-"))
        {
            None => Reference::Here(self.iri(reference)),
            Some((name, id)) => match self.external_documents.get(name) {
                Some(entry) => {
                    Reference::External(format!("{}{id}", namespace_base(&entry.document)), entry)
                }
                None => Reference::Unresolved,
            },
        }
    }

    pub(crate) fn own_element<'r>(&self, reference: &'r str) -> Option<&'r str> {
        let Reference::External(_, entry) = self.resolve(reference) else {
            return None;
        };
        let (_, id) = reference.split_once(':')?;
        (namespace_base(&entry.document) == self.base && self.input_ids.contains(id)).then_some(id)
    }

    pub(crate) fn reference_that_comes_back(&self, reference: &str) -> String {
        let Reference::External(_, entry) = self.resolve(reference) else {
            return reference.to_owned();
        };
        let Some((_, id)) = reference.split_once(':') else {
            return reference.to_owned();
        };
        if let Some(own) = self.own_element(reference) {
            return own.to_owned();
        }
        let name = self
            .name_by_namespace
            .get(without_end_hash(&entry.document))
            .copied()
            .unwrap_or(&entry.id);
        format!("{name}:{id}")
    }

    pub(crate) fn has_name_with_namespace(&self, operand: &str) -> bool {
        operand
            .match_indices(':')
            .take_while(|(at, _)| *at <= self.longest_name)
            .any(|(at, _)| self.names_with_namespace.contains(&operand[..at]))
    }

    fn shares_namespace(&self, reference: &Reference) -> bool {
        match reference {
            Reference::Here(_) => self.shared_bases.contains(&self.base),
            Reference::External(_, entry) => {
                self.shared_bases.contains(&namespace_base(&entry.document))
            }
            Reference::Unresolved => false,
        }
    }

    pub(crate) fn relationship(
        &self,
        from: &str,
        kind: &str,
        scope: Option<&str>,
        to: &str,
    ) -> String {
        self.iri(&format!(
            "SPDXRef-Relationship-{}",
            hash16(&[from, kind, scope.unwrap_or(""), to])
        ))
    }

    pub(crate) fn relationship_node(
        &self,
        row: &'static RelationshipRow,
        r: &Relationship,
    ) -> Option<RelationshipNode<'a>> {
        let (element, related) = (self.resolve(&r.element), self.resolve(&r.related));
        let (mut from, mut to) = (element.iri()?.to_owned(), related.iri()?.to_owned());
        if row.is_swapped {
            std::mem::swap(&mut from, &mut to);
        }
        let iri = self.relationship(&from, row.spdx3, row.scope, &to);
        Some(RelationshipNode {
            row,
            element,
            related,
            from,
            to,
            iri,
        })
    }

    pub(crate) fn describes_from_document(&self, node: &RelationshipNode) -> bool {
        node.row.spdx3 == "describes" && node.from == self.document && node.to != self.document
    }

    fn comes_back(&self, node: &RelationshipNode, r: &Relationship) -> bool {
        let is_of_snippet = r.kind == "CONTAINS"
            && r.comment.is_none()
            && self
                .snippet_files
                .contains(&(r.related.as_str(), r.element.as_str()));
        let (from, to) = if node.row.is_swapped {
            (&r.related, &r.element)
        } else {
            (&r.element, &r.related)
        };
        let (rows, _) = mapping::relationship_rows(node.row.spdx3, node.row.scope);
        !is_of_snippet
            && mapping::relationship_from_spdx3(&rows, from, to)
                == Some((node.row, r.element.as_str(), r.related.as_str()))
    }

    /// The relationships of SPDX 3 that keep the retreated entries (G49 of `docs/development/ambiguities.md`).
    pub(crate) fn retreated_relationships(
        &self,
        nodes: &[(RelationshipNode, &Relationship)],
    ) -> HashSet<String> {
        let mut has_comment = HashMap::new();
        let mut retreated = HashSet::new();
        for (node, r) in nodes {
            let is_mixed = *has_comment
                .entry(node.iri.as_str())
                .or_insert(r.comment.is_some())
                != r.comment.is_some();
            if is_mixed
                || self.shares_namespace(&node.element)
                || self.shares_namespace(&node.related)
                || !self.comes_back(node, r)
            {
                retreated.insert(node.iri.clone());
            }
        }
        retreated
    }

    pub(crate) fn review_key(&self, review: &Review) -> Vec<String> {
        let text = |text: &Option<String>| text.clone().unwrap_or_default();
        vec![
            self.document.clone(),
            review.date.clone(),
            "REVIEW".to_owned(),
            text(&review.reviewer),
            text(&review.comment),
        ]
    }

    pub(crate) fn is_review(&self, annotation_key: &[String]) -> bool {
        self.reviews.contains(annotation_key)
    }

    pub(crate) fn annotation(&self, key: &[String]) -> String {
        let key: Vec<&str> = key.iter().map(String::as_str).collect();
        self.iri(&format!("SPDXRef-Annotation-{}", hash16(&key)))
    }
}
