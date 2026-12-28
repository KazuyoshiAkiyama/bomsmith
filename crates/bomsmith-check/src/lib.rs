//! The check of an SPDX 3 document against rule packs (`docs/development/p1/shacl-contract.md`).
//! The interface of this crate can change in any version.

mod data;
mod expression;
#[rustfmt::skip]
mod generated;
mod host;
mod license;
mod query;
mod rules;
mod shapes;

use std::collections::HashSet;

use data::{Index, data_graph, untyped_external_iris};
use host::Sets;
pub use rules::Severity;
use rules::{Rule, Target};
use shapes::Checker;
pub(crate) use shapes::Finding;

use bomsmith_model::graph::{Graph, Term, key};
use bomsmith_model::json::{Json, Number};

const CLASS: &str = "class";

pub struct Pack {
    pub id: &'static str,
    rules: &'static [Rule],
    sets: Sets,
}

pub static PACKS: [Pack; 6] = [
    Pack {
        id: "spdx-3.0.1",
        rules: generated::MODEL,
        sets: &[],
    },
    Pack {
        id: "core",
        rules: generated::CORE,
        sets: &[],
    },
    Pack {
        id: "ntia",
        rules: generated::NTIA,
        sets: &[],
    },
    Pack {
        id: "cisa",
        rules: generated::CISA,
        sets: &[],
    },
    Pack {
        id: "cisa-vex",
        rules: generated::CISA_VEX,
        sets: &[],
    },
    Pack {
        id: "bsi-tr-03183-2",
        rules: generated::BSI,
        sets: &[("hash-algorithms", generated::HASH_ALGORITHMS)],
    },
];

pub fn default_packs() -> Vec<&'static Pack> {
    PACKS.iter().take(2).collect()
}

/// The results of one pack, each once.
pub struct PackResult {
    pub id: &'static str,
    pub(crate) findings: Vec<Finding>,
}

impl PackResult {
    pub fn count(&self, severity: Severity) -> usize {
        let of_severity = self.findings.iter().filter(|f| f.severity == severity);
        of_severity.count()
    }
}

pub fn check(document: &Graph, packs: &[&'static Pack]) -> Result<Vec<PackResult>, String> {
    let data = data_graph(document)?;
    let rules = packs.iter().flat_map(|pack| pack.rules);
    let targets = rules.flat_map(|rule| rule.targets);
    let index = Index::new(document, &data, targets.filter_map(Target::predicate));
    let external = untyped_external_iris(document);
    let is_external = |finding: &Finding| {
        finding.component == CLASS
            && matches!(&finding.value, Some(Term::Iri(iri)) if external.contains(&**iri))
    };
    let of_pack = |pack: &&'static Pack| {
        let checker = Checker::new(&index, pack.sets);
        let mut findings = Vec::new();
        for rule in pack.rules {
            checker.check_rule(rule, &mut findings);
        }
        let mut seen = HashSet::new();
        findings.retain(|finding| !is_external(finding) && seen.insert(finding.clone()));
        PackResult {
            id: pack.id,
            findings,
        }
    };
    Ok(packs.iter().map(of_pack).collect())
}

fn row(finding: &Finding) -> Json {
    let severity = match finding.severity {
        Severity::Violation => "violation",
        Severity::Warning => "warning",
        Severity::Info => "info",
    };
    let path = finding.path.iter().map(|p| p.as_str().into()).collect();
    let mut row = Json::object([
        ("shape", finding.shape.into()),
        ("severity", severity.into()),
        ("component", finding.component.into()),
        ("focus", Json::Text(key(&finding.focus).into_owned())),
        ("path", Json::Array(path)),
        ("message", finding.message.as_str().into()),
    ]);
    if let (Json::Object(row), Some(value)) = (&mut row, &finding.value) {
        row.insert("value".to_owned(), Json::Text(key(value).into_owned()));
    }
    row
}

pub fn report(results: &[PackResult]) -> String {
    let count = |n| Json::Number(Number::from_count(n));
    let packs = results.iter().map(|result| {
        Json::object([
            ("id", result.id.into()),
            ("violations", count(result.count(Severity::Violation))),
            ("warnings", count(result.count(Severity::Warning))),
            (
                "results",
                Json::Array(result.findings.iter().map(row).collect()),
            ),
        ])
    });
    let report = Json::object([("packs", Json::Array(packs.collect()))]);
    let keys = [
        "packs",
        "id",
        "violations",
        "warnings",
        "results",
        "shape",
        "severity",
        "component",
        "focus",
        "path",
        "value",
        "message",
    ];
    report.pretty(&keys)
}
