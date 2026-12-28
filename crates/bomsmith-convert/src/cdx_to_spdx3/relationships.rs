use std::collections::{HashMap, HashSet};

use super::input::{Input, Service, Target, digest};
use super::{BOMSMITH, Converter, blank, only_keys, organization_name, read_as, repeated, time};
use bomsmith_fmt_cdx::tables::{self, VexStatus};
use bomsmith_fmt_cdx::{
    Affected, Analysis, Annotation, Annotator, Composition, Dependency, Vulnerability,
};
use bomsmith_model::graph::Term;
use bomsmith_model::json::Json;
use bomsmith_model::vocabulary::iri;

pub(crate) fn vex_status(vulnerability: &Vulnerability) -> Option<VexStatus> {
    tables::lookup(
        tables::STATES,
        vulnerability.analysis.as_ref()?.state.as_ref()?,
    )
}

/// CycloneDX 1.6 gives `affected` to a version with no `status`.
fn no_version_is_affected(affected: &Affected) -> bool {
    let versions = affected
        .versions
        .as_ref()
        .and_then(Json::as_array)
        .unwrap_or_default();
    let is_not_affected = |version: &Json| {
        matches!(
            version.get("status").and_then(Json::as_text),
            Some("unaffected" | "unknown")
        )
    };
    !versions.is_empty() && versions.iter().all(is_not_affected)
}

pub(crate) fn states_relationship(vulnerability: &Vulnerability, affected: &Affected) -> bool {
    match vex_status(vulnerability) {
        None | Some(VexStatus::Affected) => !no_version_is_affected(affected),
        Some(_) => true,
    }
}

fn is_cve(id: &str) -> bool {
    let is_number = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    match id.split('-').collect::<Vec<_>>()[..] {
        ["CVE", year, number] => {
            year.len() == 4 && number.len() >= 4 && is_number(year) && is_number(number)
        }
        _ => false,
    }
}

fn non_empty(text: Option<&String>) -> Option<&str> {
    text.map(String::as_str).filter(|text| !text.is_empty())
}

struct AnnotationParts<'a> {
    annotation: &'a Annotation,
    class: &'static str,
    name: &'a str,
    email: Option<&'a str>,
    agent: String,
    created: Option<String>,
    kept_annotator: Option<&'a Json>,
}

impl AnnotationParts<'_> {
    fn annotation_type(&self) -> &'static str {
        let is_reviewed = self
            .annotation
            .text
            .split(|c: char| !c.is_alphanumeric())
            .find(|word| !word.is_empty())
            .is_some_and(|word| word.eq_ignore_ascii_case("reviewed"));
        if is_reviewed && self.class != "SoftwareAgent" {
            "AnnotationType/review"
        } else {
            "AnnotationType/other"
        }
    }

    fn key(&self) -> Vec<String> {
        let created = self.created.clone().unwrap_or_default();
        let kept = self.kept_annotator.map(Json::to_string);
        [self.agent.clone(), created, self.annotation.text.clone()]
            .into_iter()
            .chain(kept)
            .collect()
    }
}

fn annotator_agent<'a>(
    annotator: &'a Annotator,
    json: &Json,
) -> Option<(&'static str, &'a str, Option<&'a str>, bool)> {
    let holds = |key: &str, keys: &[&str]| {
        only_keys(json, &["organization", "individual"])
            && json.get(key).is_some_and(|agent| only_keys(agent, keys))
    };
    match annotator {
        Annotator {
            organization: Some(organization),
            individual: None,
            component: None,
            service: None,
        } => Some((
            "Organization",
            organization.name.as_deref()?,
            None,
            holds("organization", &["name"]),
        )),
        Annotator {
            organization: None,
            individual: Some(person),
            component: None,
            service: None,
        } => Some((
            "Person",
            person.name.as_deref()?,
            person.email.as_deref(),
            holds("individual", &["name", "email"]),
        )),
        Annotator {
            organization: None,
            individual: None,
            component: Some(component),
            service: None,
        } => Some(("SoftwareAgent", &component.name, None, false)),
        Annotator {
            organization: None,
            individual: None,
            component: None,
            service: Some(service),
        } => Some(("SoftwareAgent", &service.name, None, false)),
        _ => None,
    }
}

fn relationship_iri(input: &Input, from: &str, kind: &str, to: &[&str]) -> String {
    let kind = iri(&format!("RelationshipType/{kind}"));
    let parts: Vec<&str> = ["relationship", from, &*kind]
        .into_iter()
        .chain(to.iter().copied())
        .collect();
    input.generated(&parts)
}

impl Converter<'_> {
    pub(super) fn relationship(
        &mut self,
        from: &str,
        kind: &str,
        to: &[&str],
        completeness: Option<&str>,
        class: &str,
    ) -> Term {
        let relationship = self.element(&relationship_iri(self.input, from, kind, to), class);
        self.link(&relationship, "from", from);
        self.value(
            &relationship,
            "relationshipType",
            &format!("RelationshipType/{kind}"),
        );
        for to in to {
            self.link(&relationship, "to", to);
        }
        if let Some(completeness) = completeness {
            let value = format!("RelationshipCompleteness/{completeness}");
            self.value(&relationship, "completeness", &value);
        }
        relationship
    }

    fn declare(&mut self, target: &Target) {
        if target.is_element {
            return;
        }
        let map = blank("extmap", &[&target.iri]);
        self.part(&self.document.clone(), "import", &map, "ExternalMap");
        self.typed(&map, "externalSpdxId", &target.iri, "anyURI");
    }

    fn declared_targets<'r>(
        &mut self,
        references: impl IntoIterator<Item = &'r String>,
    ) -> Vec<String> {
        let targets: Vec<Target> = references
            .into_iter()
            .filter_map(|reference| self.input.target(reference))
            .collect();
        targets.iter().for_each(|target| self.declare(target));
        targets.into_iter().map(|target| target.iri).collect()
    }

    fn completeness_of_refs(&self) -> HashMap<String, &'static str> {
        let compositions = self
            .input
            .fields
            .get("compositions")
            .and_then(read_as::<Vec<Composition>>);
        let mut completeness = HashMap::new();
        for composition in compositions.unwrap_or_default() {
            if let Some(value) = tables::lookup(tables::AGGREGATES, &composition.aggregate) {
                for reference in composition.dependencies.unwrap_or_default() {
                    completeness.entry(reference).or_insert(value);
                }
            }
        }
        completeness
    }

    pub(super) fn dependencies(&mut self, value: &Json) -> bool {
        let Some(dependencies) = read_as::<Vec<Dependency>>(value) else {
            return false;
        };
        let input = self.input;
        let completeness = self.completeness_of_refs();
        let targets = dependencies
            .iter()
            .filter_map(|d| input.target(&d.reference));
        let repeated = repeated(targets.map(|target| target.iri));
        for dependency in &dependencies {
            let stated = completeness.get(&dependency.reference).copied();
            self.dependency(dependency, stated, &repeated);
        }
        let is_held = |dependency: &Dependency| {
            input.target(&dependency.reference).is_some_and(|target| {
                let has_only_targets =
                    dependency.depends_on.is_some() && dependency.provides.is_none();
                target.iri_gives_ref && (target.is_element || has_only_targets)
            }) && dependency
                .depends_on
                .iter()
                .flatten()
                .all(|reference| input.iri_gives_ref(reference))
        };
        repeated.is_empty()
            && only_keys(value, &["ref", "dependsOn", "provides"])
            && dependencies.iter().all(is_held)
    }

    fn dependency(
        &mut self,
        dependency: &Dependency,
        stated: Option<&str>,
        repeated: &HashSet<String>,
    ) {
        let Some(from) = self.input.target(&dependency.reference) else {
            return;
        };
        self.declare(&from);
        let references = dependency.depends_on.as_deref().unwrap_or_default();
        let targets = self.declared_targets(references);
        let is_only_entry = !repeated.contains(&from.iri);
        if references.is_empty() {
            if is_only_entry {
                let none = iri("NoneElement");
                let completeness = stated.or(Some("complete"));
                self.relationship(
                    &from.iri,
                    "dependsOn",
                    &[&none],
                    completeness,
                    "Relationship",
                );
            }
        } else if !targets.is_empty() {
            let stated = stated.filter(|_| is_only_entry && targets.len() == references.len());
            let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
            self.relationship(&from.iri, "dependsOn", &targets, stated, "Relationship");
        }
        if from.is_element {
            if dependency.depends_on.is_none() {
                self.keep(&from.iri, "dependency.dependsOn", &Json::Null);
            }
            if let Some(provides) = &dependency.provides {
                let provides = provides
                    .iter()
                    .map(|reference| Json::from(reference.as_str()));
                self.keep(
                    &from.iri,
                    "dependency.provides",
                    &Json::Array(provides.collect()),
                );
            }
        }
    }

    pub(super) fn services(&mut self) -> bool {
        let services = &self.input.services;
        if services.is_empty() {
            return false;
        }
        services.iter().for_each(|service| self.service(service));
        let top_level = services.iter().filter(|service| !service.is_nested);
        let top_level: Vec<&str> = top_level.map(|service| service.iri.as_str()).collect();
        self.roots_without_component(&top_level);
        true
    }

    fn service(&mut self, service: &Service) {
        let package = self.element(&service.iri, "software_Package");
        self.link(&self.sbom.clone(), "element", &service.iri);
        self.text(&package, "comment", "This package is a CycloneDX service.");
        for (key, property) in [
            ("name", "name"),
            ("version", "software_packageVersion"),
            ("description", "description"),
        ] {
            self.optional_text(&package, property, super::text(service.fields, key));
        }
        if let Some(name) = service.fields.get("provider").and_then(organization_name) {
            self.link_agent(&package, "suppliedBy", "Organization", &name, None);
        }
        if service.is_nested {
            self.entry(&service.iri, "bomsmith:cdx:nestedService", Some("true"));
        } else {
            self.keep(
                &service.iri,
                "service",
                &Json::Object(service.fields.clone()),
            );
        }
    }

    pub(super) fn vulnerabilities(&mut self) -> bool {
        let input = self.input;
        let is_root = input.components.is_empty() && input.services.is_empty();
        for vulnerability in &input.vulnerabilities {
            let element = self.element(&vulnerability.iri, "security_Vulnerability");
            self.link(&self.sbom.clone(), "element", &vulnerability.iri);
            if is_root {
                self.link(&self.sbom.clone(), "rootElement", &vulnerability.iri);
            }
            let json = Json::Object(vulnerability.fields.clone());
            self.keep(&vulnerability.iri, "vulnerability", &json);
            if let Some(vulnerability_record) = read_as::<Vulnerability>(&json) {
                self.vulnerability(&vulnerability.iri, &element, &vulnerability_record);
            }
        }
        true
    }

    fn vulnerability(&mut self, element: &str, node: &Term, vulnerability: &Vulnerability) {
        self.optional_text(node, "name", vulnerability.id.as_deref());
        self.optional_text(node, "description", vulnerability.description.as_deref());
        if let Some(id) = non_empty(vulnerability.id.as_ref()) {
            let kind = if is_cve(id) { "cve" } else { "securityOther" };
            let source = vulnerability.source.as_ref();
            let locator = non_empty(source.and_then(|source| source.url.as_ref()));
            self.identifier(element, kind, id, locator);
        }
        for (property, time) in [
            ("security_publishedTime", &vulnerability.published),
            ("security_modifiedTime", &vulnerability.updated),
        ] {
            if let Some(time) = time.as_deref().and_then(time::to_utc) {
                self.typed(node, property, &time, "dateTimeStamp");
            }
        }
        let affected = vulnerability.affects.iter().flatten();
        let affected = affected.filter(|affected| states_relationship(vulnerability, affected));
        let targets = self.declared_targets(affected.map(|affected| &affected.reference));
        let Some(status) = vex_status(vulnerability) else {
            let kind = "hasAssociatedVulnerability";
            for target in &targets {
                self.relationship(target, kind, &[element], None, "Relationship");
            }
            return;
        };
        if targets.is_empty() {
            return;
        }
        let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
        let relationship = self.relationship(
            element,
            status.relationship(),
            &targets,
            None,
            status.class(),
        );
        if let Some(analysis) = &vulnerability.analysis {
            self.vex_statement(&relationship, status, analysis);
        }
    }

    fn vex_statement(&mut self, relationship: &Term, status: VexStatus, analysis: &Analysis) {
        let detail = non_empty(analysis.detail.as_ref());
        let state = || {
            format!(
                "CycloneDX analysis state: {}",
                analysis.state.as_deref().unwrap_or_default()
            )
        };
        match status {
            VexStatus::Affected => {
                let response = analysis
                    .response
                    .as_ref()
                    .filter(|response| !response.is_empty());
                let response =
                    response.map(|response| format!("CycloneDX response: {}", response.join(", ")));
                let statement = detail.map(str::to_owned).or(response).unwrap_or_else(state);
                self.text(relationship, "security_actionStatement", &statement);
            }
            VexStatus::NotAffected => {
                let justification = analysis.justification.as_deref();
                let mapped = justification
                    .and_then(|name| tables::lookup(tables::JUSTIFICATIONS, name).flatten());
                if let Some(mapped) = mapped {
                    let value = format!("security_VexJustificationType/{mapped}");
                    self.value(relationship, "security_justificationType", &value);
                }
                let unmapped = justification
                    .filter(|_| mapped.is_none())
                    .map(|name| format!("CycloneDX justification: {name}"));
                let texts: Vec<String> = detail
                    .map(str::to_owned)
                    .into_iter()
                    .chain(unmapped)
                    .collect();
                if !texts.is_empty() {
                    self.text(relationship, "security_impactStatement", &texts.join("\n"));
                } else if mapped.is_none() {
                    self.text(relationship, "security_impactStatement", &state());
                }
            }
            VexStatus::Fixed | VexStatus::UnderInvestigation => {}
        }
    }

    pub(super) fn annotations(&mut self, value: &Json) -> bool {
        let Some(annotations) = read_as::<Vec<Annotation>>(value) else {
            return false;
        };
        let raw = value.as_array().unwrap_or_default();
        let parts: Vec<_> = annotations
            .iter()
            .zip(raw)
            .map(|(a, raw)| self.annotation_parts(a, raw))
            .collect();
        parts.iter().for_each(|parts| self.annotation(parts));
        let is_held = |parts: &AnnotationParts| {
            let Annotation {
                subjects,
                timestamp,
                ..
            } = parts.annotation;
            parts.created.as_ref() == Some(timestamp)
                && !subjects.0.is_empty()
                && subjects
                    .0
                    .iter()
                    .all(|subject| self.input.iri_gives_ref(subject))
        };
        only_keys(value, &["subjects", "annotator", "timestamp", "text"])
            && repeated(parts.iter().map(|parts| digest(&parts.key()))).is_empty()
            && parts.iter().all(is_held)
    }

    fn annotation_parts<'a>(
        &self,
        annotation: &'a Annotation,
        raw: &'a Json,
    ) -> AnnotationParts<'a> {
        let annotator = raw.get("annotator").unwrap_or(&Json::Null);
        let agent = annotator_agent(&annotation.annotator, annotator);
        let (class, name, email, is_held) =
            agent.unwrap_or(("SoftwareAgent", BOMSMITH, None, false));
        AnnotationParts {
            annotation,
            class,
            name,
            email,
            agent: super::agent_iri(self.input, class, Some(name), email),
            created: time::to_utc(&annotation.timestamp),
            kept_annotator: (!is_held).then_some(annotator),
        }
    }

    fn annotation(&mut self, parts: &AnnotationParts) {
        let created = parts.created.as_deref().or(self.time_of_run);
        let info = blank("creationinfo", &[created.unwrap_or_default(), &parts.agent]);
        let key = parts.key();
        for subject in &parts.annotation.subjects.0 {
            let Some(subject) = self.input.target(subject) else {
                continue;
            };
            self.declare(&subject);
            let key = key.iter().map(String::as_str);
            let key: Vec<&str> = ["annotation", &subject.iri]
                .into_iter()
                .chain(key)
                .collect();
            let iri = self.input.generated(&key);
            let annotation = self.element_with(&iri, "Annotation", info.clone());
            self.is_a(&info, "CreationInfo");
            self.text(&info, "specVersion", "3.0.1");
            self.created(&info, created);
            self.link_agent(&info, "createdBy", parts.class, parts.name, parts.email);
            self.link(&annotation, "subject", &subject.iri);
            self.text(&annotation, "statement", &parts.annotation.text);
            self.value(&annotation, "annotationType", parts.annotation_type());
            if let Some(annotator) = parts.kept_annotator {
                self.keep(&iri, "annotator", annotator);
            }
        }
    }
}
