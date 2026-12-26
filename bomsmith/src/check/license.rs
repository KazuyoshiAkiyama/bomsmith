//! SPDX license expressions: SPDX 3.0.1, annex "SPDX license expressions".

use std::collections::HashSet;
use std::sync::LazyLock;

use super::host::matches_pattern;
use crate::json::{self, Json};

pub(super) const LICENSE_REF: &str = "^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$";
pub(super) const ADDITION_REF: &str = "^(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$";

struct Identifiers {
    licenses: HashSet<String>,
    exceptions: HashSet<String>,
}

static IDENTIFIERS: LazyLock<Identifiers> = LazyLock::new(|| {
    let bytes = include_bytes!("../../../spec-sources/spdx-license-ids.json");
    let lists = json::parse(bytes).unwrap_or(Json::Null);
    let names = |key| {
        let names = lists.get(key).and_then(Json::as_array).unwrap_or_default();
        let names = names.iter().filter_map(Json::as_text);
        names.map(str::to_ascii_lowercase).collect()
    };
    Identifiers {
        licenses: names("licenses"),
        exceptions: names("exceptions"),
    }
});

#[derive(Debug, PartialEq, Eq)]
enum Token<'t> {
    Open,
    Close,
    AndOr,
    With,
    Word(&'t str),
}

fn tokens(text: &str) -> Vec<Token<'_>> {
    let words = text.split([' ', '\t', '\r', '\n']).flat_map(|part| {
        let parts = part.split_inclusive(['(', ')']);
        parts.flat_map(|part| {
            let word = part.trim_end_matches(['(', ')']);
            [word, &part[word.len()..]]
        })
    });
    let words = words.filter(|word| !word.is_empty());
    words
        .map(|word| match word {
            "(" => Token::Open,
            ")" => Token::Close,
            "AND" | "and" | "OR" | "or" => Token::AndOr,
            "WITH" | "with" => Token::With,
            word => Token::Word(word),
        })
        .collect()
}

fn is_license(word: &str) -> bool {
    let has = |id: &str| IDENTIFIERS.licenses.contains(&id.to_ascii_lowercase());
    has(word)
        || word.strip_suffix('+').is_some_and(has)
        || matches_pattern(LICENSE_REF, word) == Some(true)
}

fn is_addition(word: &str) -> bool {
    IDENTIFIERS.exceptions.contains(&word.to_ascii_lowercase())
        || matches_pattern(ADDITION_REF, word) == Some(true)
}

fn is_expression(tokens: &[Token<'_>]) -> bool {
    let mut open = 0usize;
    let mut wants_operand = true;
    let mut rest = tokens;
    while !rest.is_empty() {
        rest = match (wants_operand, rest) {
            (true, [Token::Open, rest @ ..]) => {
                open += 1;
                rest
            }
            (true, [Token::Word(word), rest @ ..]) if is_license(word) => {
                wants_operand = false;
                match rest {
                    [Token::With, Token::Word(addition), rest @ ..] if is_addition(addition) => {
                        rest
                    }
                    _ => rest,
                }
            }
            (false, [Token::AndOr, rest @ ..]) => {
                wants_operand = true;
                rest
            }
            (false, [Token::Close, rest @ ..]) if open > 0 => {
                open -= 1;
                rest
            }
            _ => return false,
        };
    }
    !wants_operand && open == 0
}

pub(super) fn is_valid(text: &str) -> bool {
    is_expression(&tokens(text))
}

/// Empty for a valid expression.
pub(super) fn problem(text: &str) -> String {
    let tokens = tokens(text);
    if is_expression(&tokens) {
        return String::new();
    }
    let unknown = tokens.iter().find_map(|token| match token {
        Token::Word(word) if !is_license(word) && !is_addition(word) => Some(word),
        _ => None,
    });
    unknown.map_or("syntax error".to_owned(), |word| {
        format!("unknown identifier {word}")
    })
}

/// Whether the expression has only the licenses of `allowed`, a list with spaces or commas.
pub(super) fn is_within(text: &str, allowed: &str) -> bool {
    let allowed: HashSet<String> = allowed
        .split([' ', ','])
        .filter(|id| !id.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let tokens = tokens(text);
    is_expression(&tokens)
        && tokens.iter().all(|token| match token {
            Token::Word(word) => is_addition(word) || allowed.contains(&word.to_ascii_lowercase()),
            _ => true,
        })
}

#[cfg(test)]
mod tests {
    use super::{is_valid, is_within, problem};

    #[test]
    fn an_expression_follows_the_grammar() {
        for text in [
            "MIT",
            "mit",
            "GPL-2.0-only+",
            "(MIT)",
            "((MIT OR Apache-2.0))AND(BSD-3-Clause)",
            "GPL-2.0-or-later WITH Classpath-exception-2.0 and MIT",
            "DocumentRef-a:LicenseRef-b\tor\nLicenseRef-c",
            "MIT WITH AdditionRef-x",
        ] {
            assert!(is_valid(text), "{text}");
            assert_eq!(problem(text), "");
        }
        for text in [
            "",
            "()",
            "MIT MIT",
            "MIT AND",
            "AND MIT",
            "(MIT",
            "MIT)",
            "MIT(",
            "MIT WITH",
            "MIT WITH MIT",
            "WITH",
            "(MIT) WITH Classpath-exception-2.0",
            "MIT And MIT",
            "MIT\u{a0}OR MIT",
            ")(",
        ] {
            assert!(!is_valid(text), "{text}");
            assert_ne!(problem(text), "");
        }
        assert_eq!(problem("MIT OR x y"), "unknown identifier x");
        assert_eq!(problem("MIT OR"), "syntax error");
    }

    #[test]
    fn an_expression_within_a_list_has_no_other_license() {
        assert!(is_within("mit OR (Apache-2.0)", "MIT, Apache-2.0"));
        assert!(!is_within("MIT OR ISC", "MIT,Apache-2.0"));
        assert!(!is_within("MIT OR", "MIT"));
    }
}
