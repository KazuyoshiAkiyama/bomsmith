use std::collections::{HashMap, HashSet};

use crate::spdx2_to_spdx3::identifiers::Fnv;
use bomsmith_model::json::{ID_BYTES, Json, Object};

const RESERVED: [&str; 3] = ["bomsmith-", "SPDXRef-", "LicenseRef-"];
pub(crate) const ROOT_COMPONENT: &str = "/metadata/component";

fn with_length(part: &str) -> String {
    format!("{}:{part}", part.len())
}

pub(crate) fn digest<T: AsRef<str>>(parts: &[T]) -> String {
    let mut hash = Fnv::of("");
    for (i, part) in parts.iter().map(AsRef::as_ref).enumerate() {
        if i > 0 {
            hash = hash.then("\u{1f}");
        }
        hash = hash.then(&part.len().to_string()).then(":").then(part);
    }
    hash.hex()
}

pub(crate) fn text<'a>(fields: &'a Object, key: &str) -> Option<&'a str> {
    fields.get(key)?.as_text()
}

pub(crate) fn items<'a>(fields: &'a Object, key: &str) -> &'a [Json] {
    fields.get(key).and_then(Json::as_array).unwrap_or_default()
}

/// RFC 3986 section 2.1. Only an unreserved character stays, so two names give two texts.
/// The form of a `bom-ref` at the end of an IRI.
pub fn percent_encode(text: &str) -> String {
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
    pub(crate) iri: String,
    pub(crate) fields: &'a Object,
    pub(crate) children: Vec<String>,
    pub(crate) is_in_metadata: bool,
    pub(crate) is_top_level: bool,
    pub(crate) is_named_by_ref: bool,
}

impl Component<'_> {
    pub(crate) fn is_file(&self) -> bool {
        text(self.fields, "type") == Some("file")
    }
}

pub(crate) struct Service<'a> {
    pub(crate) iri: String,
    pub(crate) fields: &'a Object,
    pub(crate) is_nested: bool,
}

pub(crate) struct Vulnerability<'a> {
    pub(crate) iri: String,
    pub(crate) fields: &'a Object,
}

struct NamedElement {
    iri: String,
    iri_gives_ref: bool,
}

pub(crate) struct Target {
    pub(crate) iri: String,
    pub(crate) is_element: bool,
    pub(crate) iri_gives_ref: bool,
}

pub(crate) struct Input<'a> {
    pub(crate) fields: &'a Object,
    pub(crate) base: String,
    pub(crate) components: Vec<Component<'a>>,
    pub(crate) services: Vec<Service<'a>>,
    pub(crate) vulnerabilities: Vec<Vulnerability<'a>>,
    element_of_ref: HashMap<&'a str, NamedElement>,
    pub(crate) iri_of_pointer: HashMap<String, String>,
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
                    iri_gives_ref: is_named_by_ref,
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
    pub(crate) fn new(fields: &'a Object, base: String) -> Input<'a> {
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
            let hash_of_top = Fnv::of(&with_length(&service.to_string()));
            input.add_service(
                service,
                format!("/services/{i}"),
                hash_of_top,
                false,
                &mut names,
            );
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

    fn add_service(
        &mut self,
        service: &'a Json,
        for_digest: String,
        hash_of_top_and_place: Fnv,
        is_nested: bool,
        names: &mut Names<'a>,
    ) {
        let Some(fields) = service.as_object() else {
            return;
        };
        let (iri, _) = names.name(fields, || for_digest);
        self.services.push(Service {
            iri,
            fields,
            is_nested,
        });
        for (i, child) in items(fields, "services").iter().enumerate() {
            let place = [with_length("services"), with_length(&i.to_string())].join("\u{1f}");
            let hash = hash_of_top_and_place.then("\u{1f}").then(&place);
            self.add_service(child, hash.hex(), hash, true, names);
        }
    }

    pub(crate) fn metadata(&self) -> Option<&'a Object> {
        self.fields.get("metadata")?.as_object()
    }

    pub(crate) fn metadata_field(&self, key: &str) -> Option<&'a Json> {
        self.metadata()?.get(key)
    }

    pub(crate) fn local(&self, name: &str) -> String {
        format!("{}{name}", self.base)
    }

    pub(crate) fn document(&self) -> String {
        self.local("SPDXRef-DOCUMENT")
    }

    pub(crate) fn sbom(&self) -> String {
        self.local("SPDXRef-Sbom")
    }

    pub(crate) fn generated(&self, parts: &[&str]) -> String {
        self.local(&format!("bomsmith-{}", digest(parts)))
    }

    /// A reference to anything else has no element in the output, and SPDX 3 allows no relationship to it.
    pub(crate) fn target(&self, reference: &str) -> Option<Target> {
        if let Some(element) = self.element_of_ref.get(reference) {
            return Some(Target {
                iri: element.iri.clone(),
                is_element: true,
                iri_gives_ref: element.iri_gives_ref,
            });
        }
        bom_link(reference).map(|iri| Target {
            is_element: false,
            iri_gives_ref: iri == reference,
            iri,
        })
    }

    pub(crate) fn iri_gives_ref(&self, reference: &str) -> bool {
        self.target(reference)
            .is_some_and(|target| target.iri_gives_ref)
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
