//! The enumeration tables of `docs/development/mapping/spdx3-cdx16.md`, in the order of the JSON schema of CycloneDX 1.6.

/// The purpose of the package. `None` is a file.
pub const COMPONENT_TYPES: &[(&str, Option<&str>)] = &[
    ("application", Some("application")),
    ("framework", Some("framework")),
    ("library", Some("library")),
    ("container", Some("container")),
    ("platform", Some("platform")),
    ("operating-system", Some("operatingSystem")),
    ("device", Some("device")),
    ("device-driver", Some("deviceDriver")),
    ("firmware", Some("firmware")),
    ("file", None),
    ("machine-learning-model", Some("model")),
    ("data", Some("data")),
    ("cryptographic-asset", Some("other")),
];

pub const HASHES: &[(&str, &str)] = &[
    ("MD5", "md5"),
    ("SHA-1", "sha1"),
    ("SHA-256", "sha256"),
    ("SHA-384", "sha384"),
    ("SHA-512", "sha512"),
    ("SHA3-256", "sha3_256"),
    ("SHA3-384", "sha3_384"),
    ("SHA3-512", "sha3_512"),
    ("BLAKE2b-256", "blake2b256"),
    ("BLAKE2b-384", "blake2b384"),
    ("BLAKE2b-512", "blake2b512"),
    ("BLAKE3", "blake3"),
];

pub const REFERENCES: &[(&str, &str)] = &[
    ("vcs", "vcs"),
    ("issue-tracker", "issueTracker"),
    ("website", "altWebPage"),
    ("advisories", "securityAdvisory"),
    ("bom", "other"),
    ("mailing-list", "mailingList"),
    ("social", "socialMedia"),
    ("chat", "chat"),
    ("documentation", "documentation"),
    ("support", "support"),
    ("source-distribution", "sourceArtifact"),
    ("distribution", "altDownloadLocation"),
    ("distribution-intake", "other"),
    ("license", "license"),
    ("build-meta", "buildMeta"),
    ("build-system", "buildSystem"),
    ("release-notes", "releaseNotes"),
    ("security-contact", "other"),
    ("model-card", "other"),
    ("log", "other"),
    ("configuration", "other"),
    ("evidence", "other"),
    ("formulation", "other"),
    ("attestation", "other"),
    ("threat-model", "securityThreatModel"),
    ("adversary-model", "securityAdversaryModel"),
    ("risk-assessment", "riskAssessment"),
    ("vulnerability-assertion", "vulnerabilityDisclosureReport"),
    (
        "exploitability-statement",
        "vulnerabilityExploitabilityAssessment",
    ),
    ("pentest-report", "securityPenTestReport"),
    ("static-analysis-report", "staticAnalysisReport"),
    ("dynamic-analysis-report", "dynamicAnalysisReport"),
    ("runtime-analysis-report", "runtimeAnalysisReport"),
    ("component-analysis-report", "componentAnalysisReport"),
    ("maturity-report", "other"),
    ("certification-report", "certificationReport"),
    ("codified-infrastructure", "other"),
    ("quality-metrics", "other"),
    ("poam", "other"),
    ("electronic-signature", "other"),
    ("digital-signature", "other"),
    ("rfc-9116", "securityPolicy"),
    ("other", "other"),
];

/// The type of the SBOM.
pub const PHASES: &[(&str, Option<&str>)] = &[
    ("design", Some("design")),
    ("pre-build", Some("source")),
    ("build", Some("build")),
    ("post-build", Some("analyzed")),
    ("operations", Some("deployed")),
    ("discovery", None),
    ("decommission", None),
];

pub const AGGREGATES: &[(&str, &str)] = &[
    ("complete", "complete"),
    ("incomplete", "incomplete"),
    ("incomplete_first_party_only", "incomplete"),
    ("incomplete_first_party_proprietary_only", "incomplete"),
    ("incomplete_first_party_opensource_only", "incomplete"),
    ("incomplete_third_party_only", "incomplete"),
    ("incomplete_third_party_proprietary_only", "incomplete"),
    ("incomplete_third_party_opensource_only", "incomplete"),
    ("unknown", "noAssertion"),
    ("not_specified", "noAssertion"),
];

pub const STATES: &[(&str, VexStatus)] = &[
    ("resolved", VexStatus::Fixed),
    ("resolved_with_pedigree", VexStatus::Fixed),
    ("exploitable", VexStatus::Affected),
    ("in_triage", VexStatus::UnderInvestigation),
    ("false_positive", VexStatus::NotAffected),
    ("not_affected", VexStatus::NotAffected),
];

pub const JUSTIFICATIONS: &[(&str, Option<&str>)] = &[
    ("code_not_present", Some("vulnerableCodeNotPresent")),
    ("code_not_reachable", Some("vulnerableCodeNotInExecutePath")),
    ("requires_configuration", None),
    ("requires_dependency", None),
    ("requires_environment", None),
    ("protected_by_compiler", None),
    ("protected_at_runtime", None),
    ("protected_at_perimeter", None),
    (
        "protected_by_mitigating_control",
        Some("inlineMitigationsAlreadyExist"),
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexStatus {
    Affected,
    NotAffected,
    Fixed,
    UnderInvestigation,
}

impl VexStatus {
    pub const ALL: [VexStatus; 4] = [
        VexStatus::Affected,
        VexStatus::NotAffected,
        VexStatus::Fixed,
        VexStatus::UnderInvestigation,
    ];

    pub fn class(self) -> &'static str {
        match self {
            VexStatus::Affected => "security_VexAffectedVulnAssessmentRelationship",
            VexStatus::NotAffected => "security_VexNotAffectedVulnAssessmentRelationship",
            VexStatus::Fixed => "security_VexFixedVulnAssessmentRelationship",
            VexStatus::UnderInvestigation => {
                "security_VexUnderInvestigationVulnAssessmentRelationship"
            }
        }
    }

    pub fn relationship(self) -> &'static str {
        match self {
            VexStatus::Affected => "affects",
            VexStatus::NotAffected => "doesNotAffect",
            VexStatus::Fixed => "fixedIn",
            VexStatus::UnderInvestigation => "underInvestigationFor",
        }
    }

    /// The state of CycloneDX that adds no detail to the status.
    pub fn general_state(self) -> &'static str {
        match self {
            VexStatus::Affected => "exploitable",
            VexStatus::NotAffected => "not_affected",
            VexStatus::Fixed => "resolved",
            VexStatus::UnderInvestigation => "in_triage",
        }
    }
}

pub fn lookup<T: Copy>(table: &[(&str, T)], name: &str) -> Option<T> {
    table
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| *value)
}

/// The first name with the value.
pub fn name_of<T: PartialEq>(table: &[(&'static str, T)], value: &T) -> Option<&'static str> {
    table
        .iter()
        .find(|(_, of_name)| of_name == value)
        .map(|(name, _)| *name)
}

pub fn tables() -> String {
    let rows = |kind: &str, table: &[(&str, &str)]| {
        let row = |(a, b): &(&str, &str)| format!("{kind}\t{a}\t{b}\n");
        table.iter().map(row).collect::<String>()
    };
    let or = |none: &'static str, table: &[(&'static str, Option<&'static str>)]| {
        let row = |(a, b): &(&'static str, Option<&'static str>)| (*a, b.unwrap_or(none));
        table.iter().map(row).collect::<Vec<_>>()
    };
    let state = |(name, status): &(&str, VexStatus)| {
        let class = status.class().trim_start_matches("security_");
        format!("state\t{name}\t{class} {}\n", status.relationship())
    };
    [
        rows("component", &or("File", COMPONENT_TYPES)),
        rows("hash", HASHES),
        rows("reference", REFERENCES),
        rows("phase", &or("-", PHASES)),
        rows("aggregate", AGGREGATES),
        STATES.iter().map(state).collect(),
        rows("justification", &or("-", JUSTIFICATIONS)),
    ]
    .concat()
}
