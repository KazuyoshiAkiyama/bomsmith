//! The functions that a pack calls: B15, J39, and J40 of `docs/open-questions.md`.

use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock};

use regex::Regex;

use super::expression::{boolean, string};
use super::generated::PATTERNS;
use super::license;
use super::shapes::LEXICAL_FORMS;
use crate::graph::{Term, xsd};

/// The named lists of a pack.
pub(super) type Sets = &'static [(&'static str, &'static [&'static str])];

/// SPDX 2.3 annex F.2. The published pattern of `CPE_23` has soft hyphens and line breaks, which are not in this one.
const CPE_22: &str = "^c[pP][eE]:/[AHOaho]?(:[A-Za-z0-9._~%-]*){0,6}$";
const CPE_23: &str = r##"^cpe:2[.]3:[aho*-](:(((\?*|\*?)([a-zA-Z0-9._-]|(\\[\\*?!"#$%&'()+,/:;<=>@\[\]^`{|}~]))+(\?*|\*?))|[*-])){5}(:(([a-zA-Z]{2,3}(-([a-zA-Z]{2}|[0-9]{3}))?)|[*-]))(:(((\?*|\*?)([a-zA-Z0-9._-]|(\\[\\*?!"#$%&'()+,/:;<=>@\[\]^`{|}~]))+(\?*|\*?))|[*-])){4}$"##;

/// `docs/specification/lenient-ABNF-grammar.md` of https://github.com/package-url/purl-spec at commit 7c32581.
const PURL: &str = r"^pkg:/*[A-Za-z][A-Za-z0-9.-]*/([^?#]*/)?[^/?#@]+/*(@[^?#]*)?(\?([A-Za-z][A-Za-z0-9._-]*(=[^&#]*)?)?(&([A-Za-z][A-Za-z0-9._-]*(=[^&#]*)?)?)*)?(#[^\x00]*)?$";

const SEMVER: &str = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*)?(\+[0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*)?$";

type Compiled = OnceLock<Option<Regex>>;

static REGEXES: LazyLock<HashMap<&'static str, Compiled>> = LazyLock::new(|| {
    let of_host = [
        CPE_22,
        CPE_23,
        PURL,
        SEMVER,
        license::LICENSE_REF,
        license::ADDITION_REF,
    ];
    let of_datatypes = LEXICAL_FORMS.iter().map(|(_, form)| *form);
    let all = PATTERNS.iter().copied().chain(of_host).chain(of_datatypes);
    all.map(|pattern| (pattern, OnceLock::new())).collect()
});

/// `None` for a pattern that is not in the packs.
pub(super) fn matches_pattern(pattern: &str, text: &str) -> Option<bool> {
    let (pattern, regex) = REGEXES.get_key_value(pattern)?;
    let regex = regex.get_or_init(|| Regex::new(pattern).ok()).as_ref()?;
    Some(regex.is_match(text))
}

/// The number of hexadecimal digits, or 0 for an algorithm with no fixed length.
fn digest_digits(algorithm: &str) -> usize {
    let name = algorithm.strip_prefix("https://spdx.org/rdf/3.0.1/terms/Core/HashAlgorithm/");
    match name.unwrap_or_default() {
        "adler32" => 8,
        "md2" | "md4" | "md5" => 32,
        "sha1" => 40,
        "sha224" | "sha3_224" => 56,
        "blake2b256" | "sha256" | "sha3_256" => 64,
        "blake2b384" | "sha384" | "sha3_384" => 96,
        "blake2b512" | "sha512" | "sha3_512" => 128,
        _ => 0,
    }
}

pub(super) fn of_one(name: &str, text: &str) -> Option<Term> {
    Some(match name {
        "purl.valid" => boolean(matches_pattern(PURL, text)?),
        "cpe.valid" => boolean(matches_pattern(CPE_22, text)? || matches_pattern(CPE_23, text)?),
        "semver.valid" => boolean(matches_pattern(SEMVER, text)?),
        "license.valid" => boolean(license::is_valid(text)),
        "license.problem" => string(&license::problem(text)),
        "hash.digits" => Term::Literal {
            text: digest_digits(text).to_string().into(),
            datatype: xsd("integer"),
        },
        _ => return None,
    })
}

pub(super) fn of_two(sets: Sets, name: &str, a: &str, b: &str) -> Option<bool> {
    Some(match name {
        "hash.valid" => {
            b.len() == digest_digits(a) && b.bytes().all(|digit| digit.is_ascii_hexdigit())
        }
        "license.within" => license::is_within(a, b),
        "set.contains" => {
            let (_, members) = sets.iter().find(|(name, _)| *name == a)?;
            members.contains(&b)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{REGEXES, matches_pattern};

    #[test]
    fn each_pattern_compiles() {
        for pattern in REGEXES.keys() {
            assert!(matches_pattern(pattern, "").is_some(), "{pattern}");
        }
    }
}
