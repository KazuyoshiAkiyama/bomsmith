//! The components, the services, and the vulnerabilities of a document, each with its IRI.

use std::collections::{HashMap, HashSet};

use crate::json::{ID_BYTES, Json, Object};
use crate::spdx2_to_spdx3::identifiers::hash16;

const RESERVED: [&str; 3] = ["bomsmith-", "SPDXRef-", "LicenseRef-"];
pub(crate) const ROOT_COMPONENT: &str = "/metadata/component";

pub(crate) fn digest<T: AsRef<str>>(parts: &[T]) -> String {
    let with_length = |part: &T| format!("{}:{}", part.as_ref().len(), part.as_ref());
    let parts: Vec<String> = parts.iter().map(with_length).collect();
    hash16(&parts.iter().map(String::as_str).collect::<Vec<_>>())
}

pub(crate) fn text<'a>(fields: &'a Object, key: &str) -> Option<&'a str> {
    fields.get(key)?.as_text()
}

pub(crate) fn items<'a>(fields: &'a Object, key: &str) -> &'a [Json] {
    fields.get(key).and_then(Json::as_array).unwrap_or_default()
}

/// RFC 3986 section 2.1. Only an unreserved character stays, so two names give two texts.
pub(crate) fn percent_encode(text: &str) -> String {
    let encoded = text.bytes().map(|byte| match byte {
        b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
        byte if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
        byte => format!("%{byte:02X}"),
    });
    encoded.collect()
}

pub(crate) fn is_hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn is_uuid_urn(text: &str) -> bool {
    text.strip_prefix("urn:uuid:").is_some_and(|uuid| {
        uuid.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && uuid.split('-').all(is_hex)
    })
}

pub(crate) struct Component<'a> {
    pub iri: String,
    pub fields: &'a Object,
    /// The IRIs of the components in it.
    pub children: Vec<String>,
    pub is_in_metadata: bool,
    pub is_top_level: bool,
    pub is_named_by_ref: bool,
}

impl Component<'_> {
    pub fn is_file(&self) -> bool {
        text(self.fields, "type") == Some("file")
    }
}

pub(crate) struct Service<'a> {
    pub iri: String,
    pub fields: &'a Object,
    pub is_nested: bool,
}

pub(crate) struct Vulnerability<'a> {
    pub iri: String,
    pub fields: &'a Object,
}

struct NamedElement {
    iri: String,
    /// The IRI gives the `bom-ref` back.
    holds_ref: bool,
}

/// What a `bom-ref` or a BOM-Link names.
pub(crate) struct Target {
    pub iri: String,
    pub is_element: bool,
    pub holds_ref: bool,
}

pub(crate) struct Input<'a> {
    pub fields: &'a Object,
    pub base: String,
    pub components: Vec<Component<'a>>,
    pub services: Vec<Service<'a>>,
    pub vulnerabilities: Vec<Vulnerability<'a>>,
    element_of_ref: HashMap<&'a str, NamedElement>,
    /// The IRI of each component by its JSON pointer.
    pub iri_of_pointer: HashMap<String, String>,
}

struct Names<'a> {
    base: String,
    element_of_ref: HashMap<&'a str, NamedElement>,
    used: HashSet<&'a str>,
}

impl<'a> Names<'a> {
    fn name(&mut self, fields: &'a Object, for_digest: impl FnOnce() -> String) -> (String, bool) {
        let reference = text(fields, "bom-ref");
        let of_ref = reference.and_then(|reference| {
            let iri = format!("{}{}", self.base, percent_encode(reference));
            let is_free = !RESERVED.iter().any(|prefix| reference.starts_with(prefix))
                && iri.len() <= ID_BYTES
                && self.used.insert(reference);
            is_free.then_some(iri)
        });
        let is_named_by_ref = of_ref.is_some();
        let iri =
            of_ref.unwrap_or_else(|| format!("{}bomsmith-{}", self.base, digest(&[for_digest()])));
        if let Some(reference) = reference {
            self.element_of_ref
                .entry(reference)
                .or_insert_with(|| NamedElement {
                    iri: iri.clone(),
                    holds_ref: is_named_by_ref,
                });
        }
        (iri, is_named_by_ref)
    }
}

pub(crate) fn namespace_base(fields: &Object, input_name: &str) -> String {
    match text(fields, "serialNumber").filter(|serial| is_uuid_urn(serial)) {
        Some(serial) => format!("{serial}#"),
        None => format!("urn:bomsmith:cdx:{}#", digest(&[input_name])),
    }
}

impl<'a> Input<'a> {
    pub fn new(fields: &'a Object, base: String) -> Input<'a> {
        let mut input = Input {
            fields,
            base: base.clone(),
            components: Vec::new(),
            services: Vec::new(),
            vulnerabilities: Vec::new(),
            element_of_ref: HashMap::new(),
            iri_of_pointer: HashMap::new(),
        };
        let mut names = Names {
            base,
            element_of_ref: HashMap::new(),
            used: HashSet::new(),
        };
        let root = fields
            .get("metadata")
            .and_then(|metadata| metadata.get("component"));
        if let Some(root) = root {
            input.add_component(root, ROOT_COMPONENT, true, true, &mut names);
        }
        for (i, component) in items(fields, "components").iter().enumerate() {
            let pointer = format!("/components/{i}");
            input.add_component(component, &pointer, false, true, &mut names);
        }
        for (i, service) in items(fields, "services").iter().enumerate() {
            input.add_service(service, service, i, &mut Vec::new(), &mut names);
        }
        for vulnerability in items(fields, "vulnerabilities") {
            if let Some(fields) = vulnerability.as_object() {
                let (iri, _) = names.name(fields, || vulnerability.to_string());
                input.vulnerabilities.push(Vulnerability { iri, fields });
            }
        }
        input.element_of_ref = names.element_of_ref;
        input
    }

    fn add_component(
        &mut self,
        component: &'a Json,
        pointer: &str,
        is_in_metadata: bool,
        is_outermost: bool,
        names: &mut Names<'a>,
    ) -> Option<String> {
        let fields = component.as_object()?;
        let (iri, is_named_by_ref) = names.name(fields, || pointer.to_owned());
        self.iri_of_pointer.insert(pointer.to_owned(), iri.clone());
        let place = self.components.len();
        self.components.push(Component {
            iri: iri.clone(),
            fields,
            children: Vec::new(),
            is_in_metadata,
            is_top_level: is_outermost && !is_in_metadata,
            is_named_by_ref,
        });
        for (i, child) in items(fields, "components").iter().enumerate() {
            let pointer = format!("{pointer}/components/{i}");
            let child = self.add_component(child, &pointer, is_in_metadata, false, names);
            self.components[place].children.extend(child);
        }
        Some(iri)
    }

    /// The name of a nested service does not depend on the order of `services`.
    fn add_service(
        &mut self,
        top: &'a Json,
        service: &'a Json,
        place_of_top: usize,
        path: &mut Vec<String>,
        names: &mut Names<'a>,
    ) {
        let Some(fields) = service.as_object() else {
            return;
        };
        let (iri, _) = names.name(fields, || {
            if path.is_empty() {
                format!("/services/{place_of_top}")
            } else {
                digest(&[&[top.to_string()], &path[..]].concat())
            }
        });
        self.services.push(Service {
            iri,
            fields,
            is_nested: !path.is_empty(),
        });
        for (i, child) in items(fields, "services").iter().enumerate() {
            path.extend(["services".to_owned(), i.to_string()]);
            self.add_service(top, child, place_of_top, path, names);
            path.truncate(path.len() - 2);
        }
    }

    pub fn metadata(&self) -> Option<&'a Object> {
        self.fields.get("metadata")?.as_object()
    }

    pub fn metadata_field(&self, key: &str) -> Option<&'a Json> {
        self.metadata()?.get(key)
    }

    pub fn local(&self, name: &str) -> String {
        format!("{}{name}", self.base)
    }

    pub fn document(&self) -> String {
        self.local("SPDXRef-DOCUMENT")
    }

    pub fn sbom(&self) -> String {
        self.local("SPDXRef-Sbom")
    }

    pub fn generated(&self, parts: &[&str]) -> String {
        self.local(&format!("bomsmith-{}", digest(parts)))
    }

    /// A reference to anything else has no element in the output, and SPDX 3 allows no relationship to it.
    pub fn target(&self, reference: &str) -> Option<Target> {
        if let Some(element) = self.element_of_ref.get(reference) {
            return Some(Target {
                iri: element.iri.clone(),
                is_element: true,
                holds_ref: element.holds_ref,
            });
        }
        bom_link(reference).map(|iri| Target {
            is_element: false,
            holds_ref: iri == reference,
            iri,
        })
    }

    pub fn holds_ref(&self, reference: &str) -> bool {
        self.target(reference)
            .is_some_and(|target| target.holds_ref)
    }
}

fn iri_text(text: &str) -> String {
    let mut out = String::new();
    for (at, c) in text.char_indices() {
        let is_escape = c == '%' && text.get(at + 1..at + 3).is_some_and(is_hex);
        if is_escape || c.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@/?".contains(c) {
            out.push(c);
        } else {
            out.push_str(&percent_encode(c.encode_utf8(&mut [0; 4])));
        }
    }
    out
}

/// The IRI of a BOM-Link that names an element (<https://cyclonedx.org/capabilities/bomlink/>).
pub(crate) fn bom_link(text: &str) -> Option<String> {
    let (bom, name) = text.split_once('#')?;
    let (serial, version) = bom.split_once('/')?;
    let is_version = !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && !version.starts_with('0');
    let is_bom = is_uuid_urn(&format!("urn:uuid:{}", serial.strip_prefix("urn:cdx:")?))
        && !serial.bytes().any(|byte| byte.is_ascii_uppercase())
        && is_version;
    let iri = format!("{bom}#{}", iri_text(name));
    (is_bom && !name.is_empty() && !text.contains('\n') && iri.len() <= ID_BYTES).then_some(iri)
}
