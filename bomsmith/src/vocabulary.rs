//! The IRIs of SPDX 3.0.1, by the short names of its JSON-LD context. `RelationshipType/contains` is a value of an enumeration.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::graph::Iri;

const TERMS: &str = "https://spdx.org/rdf/3.0.1/terms/";
const PROFILES: [(&str, &str); 8] = [
    ("ai_", "AI"),
    ("build_", "Build"),
    ("dataset_", "Dataset"),
    ("expandedlicensing_", "ExpandedLicensing"),
    ("extension_", "Extension"),
    ("security_", "Security"),
    ("simplelicensing_", "SimpleLicensing"),
    ("software_", "Software"),
];

pub fn iri(short: &str) -> Iri {
    thread_local! {
        static MADE: RefCell<HashMap<String, Iri>> = RefCell::default();
    }
    MADE.with_borrow_mut(|made| match made.get(short) {
        Some(iri) => iri.clone(),
        None => made
            .entry(short.to_owned())
            .or_insert(new_iri(short))
            .clone(),
    })
}

fn new_iri(short: &str) -> Iri {
    let of_profile = PROFILES
        .iter()
        .find_map(|(prefix, profile)| Some((*profile, short.strip_prefix(prefix)?)));
    let (profile, name) = of_profile.unwrap_or(("Core", short));
    format!("{TERMS}{profile}/{name}").into()
}
