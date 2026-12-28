use sha2::{Digest, Sha256};
use std::cell::RefCell;

pub(crate) fn digest(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The one form of a Package URL whose tools escape, order, and capitalize it in different ways.
pub(crate) fn canonical_purl(purl: &str) -> String {
    let (rest, subpath) = purl.split_once('#').unwrap_or((purl, ""));
    let (package, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    let mut package = decode(package, "/?#%");
    if let Some((kind, rest)) = package.split_once('/') {
        let kind = kind.to_ascii_lowercase();
        package = match &*kind {
            // https://github.com/package-url/purl-spec/blob/main/types/pypi-definition.json
            "pkg:pypi" => {
                let (name, version) = match rest.split_once('@') {
                    Some((name, version)) => (name, format!("@{version}")),
                    None => (rest, String::new()),
                };
                format!(
                    "{kind}/{}{version}",
                    name.to_ascii_lowercase()
                        .split(['-', '_', '.'])
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join("-")
                )
            }
            _ => format!("{kind}/{rest}"),
        };
    }
    let qualifiers = qualifiers.split('&').filter_map(|qualifier| {
        let (name, value) = qualifier.split_once('=')?;
        let value = decode(value, "&#%");
        (!value.is_empty()).then(|| format!("{}={value}", name.to_ascii_lowercase()))
    });
    let mut qualifiers: Vec<String> = qualifiers.collect();
    qualifiers.sort_unstable();
    for (mark, part) in [("?", qualifiers.join("&")), ("#", decode(subpath, "%"))] {
        if !part.is_empty() {
            package.push_str(mark);
            package.push_str(&part);
        }
    }
    package
}

/// Decodes `%` and two digits, except for the characters in `kept`.
fn decode(text: &str, kept: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((byte, after)) = rest.split_first() {
        let digits = after.first_chunk::<2>().filter(|_| *byte == b'%');
        let digits = digits.and_then(|digits| std::str::from_utf8(digits).ok());
        let code = digits.and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code {
            Some(code) if kept.as_bytes().contains(&code) => {
                out.extend(format!("%{code:02X}").bytes());
            }
            Some(code) => out.push(code),
            None => out.push(*byte),
        }
        rest = if code.is_some() { &after[2..] } else { after };
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

pub(crate) type Rename<'r> = &'r dyn Fn(&str) -> Option<String>;

/// `AND` and `OR` give the same license in any order. `rename` gives the text for an identifier.
pub(crate) fn canonical_expression(expression: &str, rename: Rename) -> String {
    parsed(expression, rename).unwrap_or_else(|| with_names(expression, rename))
}

fn parsed(expression: &str, rename: Rename) -> Option<String> {
    let spaced = expression.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut parser = Parser {
        tokens: &tokens,
        rename,
    };
    let canonical = parser.any_of(&["OR", "AND"])?;
    parser.tokens.is_empty().then(|| canonical.text())
}

/// The licenses and exceptions of an expression, or nothing when the text is no expression.
pub(crate) fn names_in(expression: &str) -> Option<Vec<String>> {
    let names = RefCell::new(Vec::new());
    parsed(expression, &|name| {
        names.borrow_mut().push(name.to_owned());
        None
    })?;
    Some(names.into_inner())
}

/// `one AND other`, with parentheses around a part that has an `OR`.
pub(crate) fn joined(parts: &[&str], operator: &str) -> String {
    let in_parentheses = |part: &&str| {
        let mut words = part.split_whitespace();
        let has_or = words.any(|word| word.eq_ignore_ascii_case("OR"));
        if operator == "AND" && has_or && parts.len() > 1 {
            format!("({part})")
        } else {
            (*part).to_owned()
        }
    };
    let parts: Vec<String> = parts.iter().map(in_parentheses).collect();
    parts.join(&format!(" {operator} "))
}

pub(crate) fn with_names(expression: &str, rename: Rename) -> String {
    let is_of_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | ':');
    let mut out = String::new();
    let mut rest = expression;
    while let Some(first) = rest.chars().next() {
        let is_name = is_of_name(first);
        let end = rest
            .find(|c| is_of_name(c) != is_name)
            .unwrap_or(rest.len());
        let (part, after) = rest.split_at(end);
        out.push_str(&rename(part).unwrap_or_else(|| part.to_owned()));
        rest = after;
    }
    out
}

enum Parsed<'t> {
    One(String),
    Many(&'t str, Vec<String>),
}

impl Parsed<'_> {
    fn text(self) -> String {
        match self {
            Parsed::One(license) => license,
            Parsed::Many(operator, parts) => format!("({})", parts.join(&format!(" {operator} "))),
        }
    }
}

struct Parser<'t> {
    tokens: &'t [&'t str],
    rename: Rename<'t>,
}

impl<'t> Parser<'t> {
    fn next(&mut self) -> Option<&'t str> {
        let (first, rest) = self.tokens.split_first()?;
        self.tokens = rest;
        Some(first)
    }

    fn next_is(&mut self, word: &str) -> bool {
        let is_next = self
            .tokens
            .first()
            .is_some_and(|token| token.eq_ignore_ascii_case(word));
        if is_next {
            self.tokens = &self.tokens[1..];
        }
        is_next
    }

    /// `operators` starts with the operator that binds the least.
    fn any_of(&mut self, operators: &[&'static str]) -> Option<Parsed<'static>> {
        let Some((operator, tighter)) = operators.split_first() else {
            return self.license();
        };
        let first = self.any_of(tighter)?;
        let mut parts = vec![first];
        while self.next_is(operator) {
            parts.push(self.any_of(tighter)?);
        }
        if parts.len() == 1 {
            return parts.pop();
        }
        let mut texts = Vec::new();
        for part in parts {
            match part {
                Parsed::Many(of, parts) if of == *operator => texts.extend(parts),
                part => texts.push(part.text()),
            }
        }
        texts.sort_unstable();
        texts.dedup();
        Some(match &texts[..] {
            [one] => Parsed::One(one.clone()),
            _ => Parsed::Many(operator, texts),
        })
    }

    fn license(&mut self) -> Option<Parsed<'static>> {
        let token = self.next()?;
        if token == "(" {
            let inner = self.any_of(&["OR", "AND"])?;
            return (self.next()? == ")").then_some(inner);
        }
        let license = self.name(token)?;
        if self.next_is("WITH") {
            let exception = self.next()?;
            let exception = self.name(exception)?;
            return Some(Parsed::One(format!("{license} WITH {exception}")));
        }
        Some(Parsed::One(license))
    }

    fn name(&self, token: &str) -> Option<String> {
        let is_operator = ["AND", "OR", "WITH"].contains(&&*token.to_ascii_uppercase());
        if is_operator || ["(", ")"].contains(&token) {
            return None;
        }
        Some((self.rename)(token).unwrap_or_else(|| token.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{canonical_expression, canonical_purl};

    #[test]
    fn one_license_expression_has_one_form() {
        let form = |expression: &str| canonical_expression(expression, &|_| None);
        for (a, b, is_same) in [
            ("MIT OR ISC", "ISC OR MIT", true),
            ("(MIT AND ISC) OR 0BSD", "0BSD OR ISC AND MIT", true),
            ("MIT AND (ISC OR 0BSD)", "MIT AND ISC OR 0BSD", false),
            ("MIT AND ISC", "MIT OR ISC", false),
            ("A WITH B", "B WITH A", false),
            ("A WITH B OR C", "C OR A WITH B", true),
            ("(MIT", "MIT", false),
            ("MIT ISC", "ISC MIT", false),
            ("MIT OR (ISC OR 0BSD)", "(MIT OR ISC) OR 0BSD", true),
        ] {
            assert_eq!(form(a) == form(b), is_same, "{a} {b}");
        }
    }

    #[test]
    fn one_package_url_has_one_form() {
        for (a, b, is_same) in [
            ("pkg:npm/%40x/a@1", "pkg:npm/@x/a@1", true),
            (
                "pkg:deb/d/a@1%3a2?b=1&a=2#s",
                "pkg:deb/d/a@1:2?a=2&b=1#s",
                true,
            ),
            ("pkg:npm/a@1?x=1", "pkg:npm/a@1?x=2", false),
            ("pkg:NPM/a%20b?", "pkg:npm/a b", true),
            ("pkg:pypi/Foo_bar@1_A", "pkg:pypi/foo-bar@1_A", true),
            ("pkg:pypi/a.b__c@1", "pkg:pypi/a-b-c@1", true),
            ("pkg:npm/a.b@1", "pkg:npm/a-b@1", false),
            (
                "pkg:npm/a?Repository_URL=https:%2F%2fx",
                "pkg:npm/a?repository_url=https://x",
                true,
            ),
            ("pkg:golang/a%2fb", "pkg:golang/a%2Fb", true),
            ("pkg:golang/a%2Fb", "pkg:golang/a/b", false),
            ("pkg:npm/a%", "pkg:npm/a", false),
        ] {
            assert_eq!(canonical_purl(a) == canonical_purl(b), is_same, "{a} {b}");
        }
    }
}
