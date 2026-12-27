//! Reads and writes the JSON of CycloneDX 1.6 (<https://github.com/CycloneDX/specification>, tag `1.6`,
//! `schema/bom-1.6.schema.json`).

pub mod tables;

use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::{Field, Record, Value, records, required_fields, unread_keys};

const VERSIONS: [&str; 8] = ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"];

/// `metadata.tools`: the array of CycloneDX 1.4, or the object of 1.5 and later.
#[derive(Debug, Clone, PartialEq)]
pub enum Tools {
    Array(Vec<Tool>),
    Object(ToolSet),
}

impl Value for Tools {
    fn from_json(json: &Json) -> Result<Tools, String> {
        if json.as_array().is_some() {
            Value::from_json(json).map(Tools::Array)
        } else {
            Value::from_json(json).map(Tools::Object)
        }
    }

    fn to_json(&self) -> Json {
        match self {
            Tools::Array(tools) => tools.to_json(),
            Tools::Object(tools) => tools.to_json(),
        }
    }
}

/// The elements of an annotation, which an annotation always has.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Subjects(pub Vec<String>);

impl Value for Subjects {
    fn from_json(json: &Json) -> Result<Subjects, String> {
        Value::from_json(json).map(Subjects)
    }

    fn to_json(&self) -> Json {
        self.0.to_json()
    }
}

required_fields!(Annotator Subjects);

records! {
    Hash {
        alg: String = "alg",
        content: String = "content",
    }

    Property {
        name: String = "name",
        value: Option<String> = "value",
    }

    ExternalReference {
        url: String = "url",
        kind: String = "type",
        comment: Option<String> = "comment",
        hashes: Option<Vec<Hash>> = "hashes",
    }

    Contact {
        bom_ref: Option<String> = "bom-ref",
        name: Option<String> = "name",
        email: Option<String> = "email",
        phone: Option<String> = "phone",
    }

    Organization {
        bom_ref: Option<String> = "bom-ref",
        name: Option<String> = "name",
        address: Option<Json> = "address",
        url: Option<Vec<String>> = "url",
        contact: Option<Vec<Contact>> = "contact",
    }

    License {
        bom_ref: Option<String> = "bom-ref",
        id: Option<String> = "id",
        name: Option<String> = "name",
        acknowledgement: Option<String> = "acknowledgement",
        text: Option<Json> = "text",
        url: Option<String> = "url",
        licensing: Option<Json> = "licensing",
        properties: Option<Vec<Property>> = "properties",
    }

    LicenseChoice {
        license: Option<License> = "license",
        expression: Option<String> = "expression",
        acknowledgement: Option<String> = "acknowledgement",
        bom_ref: Option<String> = "bom-ref",
    }

    Component {
        kind: String = "type",
        name: String = "name",
        bom_ref: Option<String> = "bom-ref",
        mime_type: Option<String> = "mime-type",
        supplier: Option<Organization> = "supplier",
        manufacturer: Option<Organization> = "manufacturer",
        authors: Option<Vec<Contact>> = "authors",
        author: Option<String> = "author",
        publisher: Option<String> = "publisher",
        group: Option<String> = "group",
        version: Option<String> = "version",
        description: Option<String> = "description",
        scope: Option<String> = "scope",
        hashes: Option<Vec<Hash>> = "hashes",
        licenses: Option<Vec<LicenseChoice>> = "licenses",
        copyright: Option<String> = "copyright",
        cpe: Option<String> = "cpe",
        purl: Option<String> = "purl",
        omnibor_id: Option<Vec<String>> = "omniborId",
        swhid: Option<Vec<String>> = "swhid",
        swid: Option<Json> = "swid",
        modified: Option<bool> = "modified",
        pedigree: Option<Json> = "pedigree",
        external_references: Option<Vec<ExternalReference>> = "externalReferences",
        evidence: Option<Json> = "evidence",
        release_notes: Option<Json> = "releaseNotes",
        model_card: Option<Json> = "modelCard",
        data: Option<Json> = "data",
        crypto_properties: Option<Json> = "cryptoProperties",
        properties: Option<Vec<Property>> = "properties",
        tags: Option<Vec<String>> = "tags",
        signature: Option<Json> = "signature",
        components: Option<Vec<Component>> = "components",
    }

    Service {
        name: String = "name",
        bom_ref: Option<String> = "bom-ref",
        provider: Option<Organization> = "provider",
        group: Option<String> = "group",
        version: Option<String> = "version",
        description: Option<String> = "description",
        endpoints: Option<Vec<String>> = "endpoints",
        authenticated: Option<bool> = "authenticated",
        x_trust_boundary: Option<bool> = "x-trust-boundary",
        trust_zone: Option<String> = "trustZone",
        data: Option<Json> = "data",
        licenses: Option<Vec<LicenseChoice>> = "licenses",
        external_references: Option<Vec<ExternalReference>> = "externalReferences",
        release_notes: Option<Json> = "releaseNotes",
        properties: Option<Vec<Property>> = "properties",
        tags: Option<Vec<String>> = "tags",
        signature: Option<Json> = "signature",
        services: Option<Vec<Service>> = "services",
    }

    Tool {
        vendor: Option<String> = "vendor",
        name: Option<String> = "name",
        version: Option<String> = "version",
        hashes: Option<Vec<Hash>> = "hashes",
        external_references: Option<Vec<ExternalReference>> = "externalReferences",
    }

    ToolSet {
        components: Option<Vec<Component>> = "components",
        services: Option<Vec<Service>> = "services",
    }

    Lifecycle {
        phase: Option<String> = "phase",
        name: Option<String> = "name",
        description: Option<String> = "description",
    }

    Metadata {
        timestamp: Option<String> = "timestamp",
        lifecycles: Option<Vec<Lifecycle>> = "lifecycles",
        tools: Option<Tools> = "tools",
        manufacturer: Option<Organization> = "manufacturer",
        authors: Option<Vec<Contact>> = "authors",
        component: Option<Component> = "component",
        manufacture: Option<Organization> = "manufacture",
        supplier: Option<Organization> = "supplier",
        licenses: Option<Vec<LicenseChoice>> = "licenses",
        properties: Option<Vec<Property>> = "properties",
    }

    Dependency {
        reference: String = "ref",
        depends_on: Option<Vec<String>> = "dependsOn",
        provides: Option<Vec<String>> = "provides",
    }

    Composition {
        aggregate: String = "aggregate",
        bom_ref: Option<String> = "bom-ref",
        assemblies: Option<Vec<String>> = "assemblies",
        dependencies: Option<Vec<String>> = "dependencies",
        vulnerabilities: Option<Vec<String>> = "vulnerabilities",
        signature: Option<Json> = "signature",
    }

    Source {
        url: Option<String> = "url",
        name: Option<String> = "name",
    }

    Analysis {
        state: Option<String> = "state",
        justification: Option<String> = "justification",
        response: Option<Vec<String>> = "response",
        detail: Option<String> = "detail",
        first_issued: Option<String> = "firstIssued",
        last_updated: Option<String> = "lastUpdated",
    }

    Affected {
        reference: String = "ref",
        versions: Option<Json> = "versions",
    }

    Vulnerability {
        bom_ref: Option<String> = "bom-ref",
        id: Option<String> = "id",
        source: Option<Source> = "source",
        references: Option<Json> = "references",
        ratings: Option<Json> = "ratings",
        cwes: Option<Json> = "cwes",
        description: Option<String> = "description",
        detail: Option<String> = "detail",
        recommendation: Option<String> = "recommendation",
        workaround: Option<String> = "workaround",
        proof_of_concept: Option<Json> = "proofOfConcept",
        advisories: Option<Json> = "advisories",
        created: Option<String> = "created",
        published: Option<String> = "published",
        updated: Option<String> = "updated",
        rejected: Option<String> = "rejected",
        credits: Option<Json> = "credits",
        tools: Option<Json> = "tools",
        analysis: Option<Analysis> = "analysis",
        affects: Option<Vec<Affected>> = "affects",
        properties: Option<Vec<Property>> = "properties",
    }

    Annotator {
        organization: Option<Organization> = "organization",
        individual: Option<Contact> = "individual",
        component: Option<Component> = "component",
        service: Option<Service> = "service",
    }

    Annotation {
        subjects: Subjects = "subjects",
        annotator: Annotator = "annotator",
        timestamp: String = "timestamp",
        text: String = "text",
        bom_ref: Option<String> = "bom-ref",
        signature: Option<Json> = "signature",
    }

    Document {
        bom_format: String = "bomFormat",
        spec_version: String = "specVersion",
        schema: Option<String> = "$schema",
        serial_number: Option<String> = "serialNumber",
        version: Option<Json> = "version",
        metadata: Option<Metadata> = "metadata",
        components: Option<Vec<Component>> = "components",
        services: Option<Vec<Service>> = "services",
        external_references: Option<Vec<ExternalReference>> = "externalReferences",
        dependencies: Option<Vec<Dependency>> = "dependencies",
        compositions: Option<Vec<Composition>> = "compositions",
        vulnerabilities: Option<Vec<Vulnerability>> = "vulnerabilities",
        annotations: Option<Vec<Annotation>> = "annotations",
        formulation: Option<Json> = "formulation",
        declarations: Option<Json> = "declarations",
        definitions: Option<Json> = "definitions",
        properties: Option<Vec<Property>> = "properties",
        signature: Option<Json> = "signature",
    }
}

pub struct Input {
    pub fields: Object,
    pub spec_version: String,
    pub lone_surrogates: Vec<(String, Json)>,
}

pub fn json_of(bytes: &[u8]) -> Result<Json, String> {
    Ok(json::parse_sbom(bytes)?.with_shortest_numbers())
}

/// The rules read the JSON and not the [`Document`], because a key that the document does not hold must reach the output too.
pub fn read(bytes: &[u8]) -> Result<Input, String> {
    let json = json_of(bytes)?;
    let document = Document::from_json(&json)?;
    if document.bom_format != "CycloneDX" {
        return Err(format!(
            "bomFormat is {:?}, not CycloneDX",
            document.bom_format
        ));
    }
    if !VERSIONS.contains(&document.spec_version.as_str()) {
        return Err(format!(
            "CycloneDX {} is not supported",
            document.spec_version
        ));
    }
    let lone_surrogates = json::lone_surrogates(&String::from_utf8_lossy(bytes), &json);
    let Json::Object(fields) = json else {
        return Err("expected an object".to_owned());
    };
    refuse(&fields, &|key| key.starts_with("metadata."))?;
    let component = fields
        .get("metadata")
        .and_then(|metadata| metadata.get("component"));
    component
        .into_iter()
        .chain(items(fields.get("components")))
        .try_for_each(refuse_in_components)?;
    Ok(Input {
        fields,
        spec_version: document.spec_version,
        lone_surrogates,
    })
}

fn items(list: Option<&Json>) -> &[Json] {
    list.and_then(Json::as_array).unwrap_or_default()
}

fn refuse_in_components(component: &Json) -> Result<(), String> {
    let Some(fields) = component.as_object() else {
        return Ok(());
    };
    refuse(fields, &|key| {
        key.starts_with("dependency.") || key == "service" || key == "nestedService"
    })?;
    items(fields.get("components"))
        .iter()
        .try_for_each(refuse_in_components)
}

fn refuse(fields: &Object, is_generated: &dyn Fn(&str) -> bool) -> Result<(), String> {
    match fields.keys().find(|key| is_generated(key)) {
        Some(key) => Err(format!(
            "the key {key} is not a key of CycloneDX at this place, and the output gives this name to another value"
        )),
        None => Ok(()),
    }
}

/// What `cdx-json` prints for a file, and whether the document comes back.
pub fn read_and_write(bytes: &[u8]) -> Result<(bool, String), String> {
    let json = json_of(bytes)?;
    let document = Document::from_json(&json)?;
    let written = document.to_json();
    let read_again =
        json_of(written.to_string().as_bytes()).and_then(|json| Document::from_json(&json));
    let comes_back = read_again.is_ok_and(|again| again == document);
    let mut unread = Vec::new();
    unread_keys(&json, &written, "", &mut unread);
    let unread: Vec<String> = unread.into_iter().map(|(path, _, _)| path).collect();
    let row = format!(
        "{}\tversion={}\tcomponents={}\tsameAsInput={}\tnotRead=[{}]",
        if comes_back { "OK" } else { "MISMATCH" },
        document.spec_version,
        document.components.map_or(0, |components| components.len()),
        json == written,
        unread.join(", ")
    );
    Ok((comes_back, row))
}
