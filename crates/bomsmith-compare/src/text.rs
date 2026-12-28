use sha2::{Digest, Sha256};

pub(crate) fn digest(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Tools escape other characters, and write the qualifiers in another order.
pub(crate) fn canonical_purl(purl: &str) -> String {
    const PLAIN: [(&str, &str); 5] = [
        ("%40", "@"),
        ("%3A", ":"),
        ("%2B", "+"),
        ("%2C", ","),
        ("%7E", "~"),
    ];
    let mut text = purl.to_owned();
    for (escaped, plain) in PLAIN {
        text = text.replace(escaped, plain);
        text = text.replace(&escaped.to_ascii_lowercase(), plain);
    }
    let (rest, subpath) = match text.split_once('#') {
        Some((rest, subpath)) => (rest, format!("#{subpath}")),
        None => (&*text, String::new()),
    };
    let Some((package, qualifiers)) = rest.split_once('?') else {
        return text;
    };
    let mut qualifiers: Vec<&str> = qualifiers.split('&').collect();
    qualifiers.sort_unstable();
    format!("{package}?{}{subpath}", qualifiers.join("&"))
}

/// `AND` and `OR` give the same license in any order. `rename` gives the text for an identifier.
pub(crate) fn canonical_expression(
    expression: &str,
    rename: &dyn Fn(&str) -> Option<String>,
) -> String {
    let spaced = expression.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut parser = Parser {
        tokens: &tokens,
        rename,
    };
    let parsed = parser.any_of(&["OR", "AND"]);
    match parsed {
        Some(canonical) if parser.tokens.is_empty() => canonical,
        _ => expression.to_owned(),
    }
}

struct Parser<'t> {
    tokens: &'t [&'t str],
    rename: &'t dyn Fn(&str) -> Option<String>,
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
    fn any_of(&mut self, operators: &[&str]) -> Option<String> {
        let Some((operator, tighter)) = operators.split_first() else {
            return self.license();
        };
        let mut parts = vec![self.any_of(tighter)?];
        while self.next_is(operator) {
            parts.push(self.any_of(tighter)?);
        }
        if parts.len() == 1 {
            return parts.pop();
        }
        parts.sort_unstable();
        parts.dedup();
        match &parts[..] {
            [one] => Some(one.clone()),
            _ => Some(format!("({})", parts.join(&format!(" {operator} ")))),
        }
    }

    fn license(&mut self) -> Option<String> {
        let token = self.next()?;
        if token == "(" {
            let inner = self.any_of(&["OR", "AND"])?;
            return (self.next()? == ")").then_some(inner);
        }
        let is_word = |token: &str| {
            !["(", ")"].contains(&token)
                && !["AND", "OR", "WITH"].contains(&&*token.to_ascii_uppercase())
        };
        if !is_word(token) {
            return None;
        }
        let license = (self.rename)(token).unwrap_or_else(|| token.to_owned());
        if self.next_is("WITH") {
            let exception = self.next().filter(|token| is_word(token))?;
            return Some(format!("{license} WITH {exception}"));
        }
        Some(license)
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
        ] {
            assert_eq!(canonical_purl(a) == canonical_purl(b), is_same, "{a} {b}");
        }
    }
}
