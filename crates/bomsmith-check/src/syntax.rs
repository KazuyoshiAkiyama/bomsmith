//! The texts that have a syntax of their own in SPDX and in CycloneDX.

use super::host::{CPE_22, CPE_23, PURL, digest_digits, matches_pattern};
pub use super::license::problem as license_problem;

pub fn is_package_url(text: &str) -> bool {
    matches_pattern(PURL, text) == Some(true)
}

pub fn is_cpe_22(text: &str) -> bool {
    matches_pattern(CPE_22, text) == Some(true)
}

pub fn is_cpe_23(text: &str) -> bool {
    matches_pattern(CPE_23, text) == Some(true)
}

/// The length of a hash for the name of its algorithm in SPDX 2.3 or CycloneDX, such as `SHA3-256` or `BLAKE2b-256`.
pub fn hash_digits(algorithm: &str) -> Option<usize> {
    let name = algorithm.to_ascii_lowercase();
    let name = name.replace('-', if name.starts_with("sha3") { "_" } else { "" });
    digest_digits(&name)
}
