mod read;
mod write;

pub use read::read;
pub(crate) use write::status_of;
pub use write::{Identity, write};

use bomsmith_model::json::Json;
use bomsmith_model::record::{Field, Record, Value, records};

pub(crate) const KEPT: &str = "bomsmith:openvex:";
const CONTEXT: &str = "https://openvex.dev/ns/v0.2.";

pub(crate) const STATUSES: [(&str, &str, &str); 4] = [
    (
        "not_affected",
        "security_VexNotAffectedVulnAssessmentRelationship",
        "doesNotAffect",
    ),
    (
        "affected",
        "security_VexAffectedVulnAssessmentRelationship",
        "affects",
    ),
    (
        "fixed",
        "security_VexFixedVulnAssessmentRelationship",
        "fixedIn",
    ),
    (
        "under_investigation",
        "security_VexUnderInvestigationVulnAssessmentRelationship",
        "underInvestigationFor",
    ),
];

pub(crate) const JUSTIFICATIONS: [(&str, &str); 5] = [
    ("component_not_present", "componentNotPresent"),
    ("vulnerable_code_not_present", "vulnerableCodeNotPresent"),
    (
        "vulnerable_code_not_in_execute_path",
        "vulnerableCodeNotInExecutePath",
    ),
    (
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "vulnerableCodeCannotBeControlledByAdversary",
    ),
    (
        "inline_mitigations_already_exist",
        "inlineMitigationsAlreadyExist",
    ),
];

const HASHES: [(&str, &str); 11] = [
    ("md5", "md5"),
    ("sha1", "sha1"),
    ("sha-256", "sha256"),
    ("sha-384", "sha384"),
    ("sha-512", "sha512"),
    ("sha3-224", "sha3_224"),
    ("sha3-256", "sha3_256"),
    ("sha3-384", "sha3_384"),
    ("sha3-512", "sha3_512"),
    ("blake2b-256", "blake2b256"),
    ("blake2b-512", "blake2b512"),
];

records! {
    Document {
        context: Option<String> = "@context",
        id: Option<String> = "@id",
        author: Option<String> = "author",
        role: Option<String> = "role",
        timestamp: Option<String> = "timestamp",
        last_updated: Option<String> = "last_updated",
        version: Option<Json> = "version",
        tooling: Option<String> = "tooling",
        statements: Vec<Json> = "statements",
    }

    Statement {
        id: Option<String> = "@id",
        version: Option<Json> = "version",
        vulnerability: Option<Vulnerability> = "vulnerability",
        timestamp: Option<String> = "timestamp",
        last_updated: Option<String> = "last_updated",
        products: Vec<Component> = "products",
        status: Option<String> = "status",
        supplier: Option<String> = "supplier",
        status_notes: Option<String> = "status_notes",
        justification: Option<String> = "justification",
        impact_statement: Option<String> = "impact_statement",
        action_statement: Option<String> = "action_statement",
        action_statement_timestamp: Option<String> = "action_statement_timestamp",
    }

    Vulnerability {
        id: Option<String> = "@id",
        name: Option<String> = "name",
        description: Option<String> = "description",
        aliases: Vec<String> = "aliases",
    }

    Component {
        id: Option<String> = "@id",
        identifiers: Option<Identifiers> = "identifiers",
        hashes: Option<Json> = "hashes",
        subcomponents: Vec<Component> = "subcomponents",
    }

    Identifiers {
        purl: Option<String> = "purl",
        cpe23: Option<String> = "cpe23",
        cpe22: Option<String> = "cpe22",
    }
}
