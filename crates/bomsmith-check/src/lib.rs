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
pub mod syntax;

use std::collections::HashSet;

use data::{Index, data_graph, untyped_external_iris};
use host::Sets;
use rules::{Rule, Target};
use shapes::Checker;
pub(crate) use shapes::Finding;

use bomsmith_model::diagnostic::{Diagnostic, Outcome, Subject};
use bomsmith_model::graph::{Graph, Term, key};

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

/// The results of each pack, each result once.
pub fn check(document: &Graph, packs: &[&'static Pack]) -> Result<Vec<Outcome>, String> {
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
        Outcome {
            id: pack.id,
            diagnostics: findings.into_iter().map(diagnostic).collect(),
        }
    };
    Ok(packs.iter().map(of_pack).collect())
}

fn diagnostic(finding: Finding) -> Diagnostic {
    let text = |term: &Term| key(term).into_owned();
    Diagnostic {
        rule: finding.shape.to_owned(),
        severity: finding.severity,
        component: finding.component.to_owned(),
        subject: Subject {
            focus: Some(text(&finding.focus)),
            ..Subject::default()
        },
        path: finding.path.iter().map(|p| p.as_str().into()).collect(),
        value: finding.value.as_ref().map(text),
        message: finding.message,
    }
}
