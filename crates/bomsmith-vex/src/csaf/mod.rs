mod products;
mod read;
mod request;
mod tree;
mod write;

pub use read::read;
pub use request::{CsafRequest, Question};
pub use write::{CsafOutcome, write};

use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::record::{Field, Record, Value};
use bomsmith_model::records;

pub const CATEGORY: &str = "csaf_vex";
const VERSION: &str = "2.0";
pub(crate) const KEPT: &str = "bomsmith:csaf:";
pub(crate) const CVSS: [(&str, &str); 2] = [
    ("security_CvssV2VulnAssessmentRelationship", "cvss_v2"),
    ("security_CvssV3VulnAssessmentRelationship", "cvss_v3"),
];

const LISTS_BY_PRECEDENCE: [(&str, &str); 8] = [
    ("known_not_affected", "not_affected"),
    ("known_affected", "affected"),
    ("first_affected", "affected"),
    ("last_affected", "affected"),
    ("fixed", "fixed"),
    ("first_fixed", "fixed"),
    ("recommended", "fixed"),
    ("under_investigation", "under_investigation"),
];

const HASHES: [(&str, &str); 14] = [
    ("md2", "md2"),
    ("md4", "md4"),
    ("md5", "md5"),
    ("sha1", "sha1"),
    ("sha224", "sha224"),
    ("sha256", "sha256"),
    ("sha384", "sha384"),
    ("sha512", "sha512"),
    ("sha3-224", "sha3_224"),
    ("sha3-256", "sha3_256"),
    ("sha3-384", "sha3_384"),
    ("sha3-512", "sha3_512"),
    ("blake2b512", "blake2b512"),
    ("blake2b256", "blake2b256"),
];

const FIELDS_OF_REMARK: [&str; 5] = ["category", "date", "details", "group_ids", "product_ids"];

/// What a kept value of a vulnerability or of a document has, and no other property of SPDX 3.
pub(crate) fn only_in_kept_value(name: &str, value: &str) -> Vec<String> {
    let json = json::parse(value.as_bytes()).ok();
    let Some(Json::Object(fields)) = json else {
        return vec![format!("{name}: {value}")];
    };
    let known: &[&str] = match name {
        "vulnerability" => &["cve", "ids", "references", "release_date", "title"],
        "document" => &["category", "csaf_version", "publisher", "title", "tracking"],
        _ => &[],
    };
    let mut found = Vec::new();
    for (field, value) in fields
        .iter()
        .filter(|(field, _)| !known.contains(&field.as_str()))
    {
        let entries = value.as_array().filter(|_| name == "vulnerability");
        let Some(entries) = entries else {
            found.push(format!("{field}: {value}"));
            continue;
        };
        for entry in entries {
            let category = entry.get("category").and_then(Json::as_text);
            let mut keys = entry.as_object().into_iter().flat_map(Object::keys);
            let is_written = match field.as_str() {
                "notes" => category.is_some_and(|of| ["description", "summary"].contains(&of)),
                "remediations" => keys.all(|key| FIELDS_OF_REMARK.contains(&key.as_str())),
                _ => false,
            };
            if !is_written {
                found.push(format!("{field}: {entry}"));
            }
        }
    }
    found
}

pub fn category(json: &Json) -> Option<&str> {
    json.get("document")?.get("category")?.as_text()
}

records! {
    Tree {
        branches: Vec<Branch> = "branches",
        full_product_names: Vec<Product> = "full_product_names",
        relationships: Vec<Relationship> = "relationships",
        product_groups: Vec<Group> = "product_groups",
    }

    Branch {
        category: Option<String> = "category",
        name: Option<String> = "name",
        product: Option<Product> = "product",
        branches: Vec<Branch> = "branches",
    }

    Product {
        name: Option<String> = "name",
        product_id: Option<String> = "product_id",
        helper: Option<Json> = "product_identification_helper",
    }

    Relationship {
        category: Option<String> = "category",
        product: Option<Product> = "full_product_name",
        part: Option<String> = "product_reference",
        whole: Option<String> = "relates_to_product_reference",
    }

    Group {
        group_id: Option<String> = "group_id",
        product_ids: Vec<String> = "product_ids",
        summary: Option<String> = "summary",
    }

    Vulnerability {
        cve: Option<String> = "cve",
        title: Option<String> = "title",
        ids: Vec<Id> = "ids",
        notes: Vec<TextNote> = "notes",
        references: Vec<Reference> = "references",
        release_date: Option<String> = "release_date",
        product_status: Option<Json> = "product_status",
        flags: Vec<Flag> = "flags",
        threats: Vec<Remark> = "threats",
        remediations: Vec<Remark> = "remediations",
        scores: Vec<Score> = "scores",
    }

    Id {
        system_name: Option<String> = "system_name",
        text: Option<String> = "text",
    }

    TextNote {
        category: Option<String> = "category",
        text: Option<String> = "text",
    }

    Reference {
        category: Option<String> = "category",
        summary: Option<String> = "summary",
        url: Option<String> = "url",
    }

    Flag {
        label: Option<String> = "label",
        date: Option<String> = "date",
        product_ids: Vec<String> = "product_ids",
        group_ids: Vec<String> = "group_ids",
    }

    Remark {
        category: Option<String> = "category",
        details: Option<String> = "details",
        date: Option<String> = "date",
        product_ids: Vec<String> = "product_ids",
        group_ids: Vec<String> = "group_ids",
    }

    Score {
        products: Vec<String> = "products",
        cvss_v2: Option<Json> = "cvss_v2",
        cvss_v3: Option<Json> = "cvss_v3",
    }
}
