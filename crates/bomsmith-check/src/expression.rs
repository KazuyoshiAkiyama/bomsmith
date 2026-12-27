//! Expressions: SPARQL 1.1 section 17. `None` is an error.

use std::cmp::Ordering;

use super::host::{self, Sets, matches_pattern};
use super::rules::{Binary, Constant, Expression, Unary};
use bomsmith_model::graph::{Term, XSD, xsd};

pub(super) type Bindings = Vec<(&'static str, Term)>;

pub(super) fn value_of<'b>(bindings: &'b Bindings, variable: &str) -> Option<&'b Term> {
    let found = bindings.iter().find(|(name, _)| *name == variable);
    found.map(|(_, value)| value)
}

const INTEGER_TYPES: [&str; 13] = [
    "integer",
    "nonNegativeInteger",
    "positiveInteger",
    "nonPositiveInteger",
    "negativeInteger",
    "long",
    "int",
    "short",
    "byte",
    "unsignedLong",
    "unsignedInt",
    "unsignedShort",
    "unsignedByte",
];

pub(super) fn string(text: &str) -> Term {
    Term::Literal {
        text: text.into(),
        datatype: xsd("string"),
    }
}

pub(super) fn boolean(value: bool) -> Term {
    Term::Literal {
        text: if value { "true" } else { "false" }.into(),
        datatype: xsd("boolean"),
    }
}

fn literal(term: &Term) -> Option<(&str, &str)> {
    match term {
        Term::Literal { text, datatype } => Some((text, datatype.strip_prefix(XSD)?)),
        _ => None,
    }
}

pub(super) fn as_string(term: &Term) -> Option<&str> {
    literal(term).and_then(|(text, datatype)| (datatype == "string").then_some(text))
}

fn as_boolean(term: &Term) -> Option<bool> {
    match literal(term)? {
        ("true" | "1", "boolean") => Some(true),
        ("false" | "0", "boolean") => Some(false),
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
struct Decimal<'t> {
    is_negative: bool,
    whole: &'t str,
    fraction: &'t str,
}

impl Decimal<'_> {
    fn is_zero(&self) -> bool {
        self.whole.is_empty() && self.fraction.is_empty()
    }

    fn compare(&self, other: &Decimal<'_>) -> Ordering {
        let size = |n: &Self, other: &Decimal<'_>| {
            let of_whole = (n.whole.len(), n.whole).cmp(&(other.whole.len(), other.whole));
            of_whole.then_with(|| n.fraction.cmp(other.fraction))
        };
        match (self.is_negative, other.is_negative) {
            (false, false) => size(self, other),
            (true, true) => size(self, other).reverse(),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        }
    }
}

fn as_number(term: &Term) -> Option<Decimal<'_>> {
    let (text, datatype) = literal(term)?;
    if datatype != "decimal" && (!INTEGER_TYPES.contains(&datatype) || text.contains('.')) {
        return None;
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let has_only_digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() && fraction.is_empty()
        || !has_only_digits(whole)
        || !has_only_digits(fraction)
    {
        return None;
    }
    let number = Decimal {
        is_negative: text.starts_with('-'),
        whole: whole.trim_start_matches('0'),
        fraction: fraction.trim_end_matches('0'),
    };
    Some(Decimal {
        is_negative: number.is_negative && !number.is_zero(),
        ..number
    })
}

/// J42: two times compare as texts, and only in this form.
fn as_utc_time(term: &Term) -> Option<&str> {
    let (text, datatype) = literal(term)?;
    let has_form = text.len() == 20
        && text.bytes().zip(*b"0000-00-00T00:00:00Z").all(|(c, form)| {
            if form == b'0' {
                c.is_ascii_digit()
            } else {
                c == form
            }
        });
    let is_time = matches!(datatype, "dateTime" | "dateTimeStamp");
    (is_time && has_form && !text.contains("T24")).then_some(text)
}

fn truth(term: &Term) -> Option<bool> {
    as_boolean(term)
        .or_else(|| as_string(term).map(|text| !text.is_empty()))
        .or_else(|| as_number(term).map(|number| !number.is_zero()))
        .or_else(|| {
            let (_, datatype) = literal(term)?;
            let is_ill_formed =
                matches!(datatype, "boolean" | "decimal") || INTEGER_TYPES.contains(&datatype);
            is_ill_formed.then_some(false)
        })
}

fn or(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

fn not(a: Option<bool>) -> Option<bool> {
    a.map(|value| !value)
}

fn equal(a: &Term, b: &Term) -> Option<bool> {
    if let (Some(a), Some(b)) = (as_number(a), as_number(b)) {
        return Some(a == b);
    }
    if a == b {
        return Some(true);
    }
    if !matches!((a, b), (Term::Literal { .. }, Term::Literal { .. })) {
        return Some(false);
    }
    if as_string(a).is_some() && as_string(b).is_some() {
        return Some(false);
    }
    if let (Some(a), Some(b)) = (as_boolean(a), as_boolean(b)) {
        return Some(a == b);
    }
    Some(as_utc_time(a)? == as_utc_time(b)?)
}

pub(super) fn order(a: &Term, b: &Term) -> Option<Ordering> {
    if let (Some(a), Some(b)) = (as_number(a), as_number(b)) {
        return Some(a.compare(&b));
    }
    if let (Some(a), Some(b)) = (as_string(a), as_string(b)) {
        return Some(a.cmp(b));
    }
    Some(as_utc_time(a)?.cmp(as_utc_time(b)?))
}

fn unary(function: &Unary, term: Term) -> Option<Term> {
    Some(match (function, &term) {
        (Unary::Str, Term::Blank(_)) => return None,
        (Unary::Str, Term::Iri(text) | Term::Literal { text, .. }) => string(text),
        (Unary::IsLiteral, _) => boolean(matches!(term, Term::Literal { .. })),
        (Unary::IsIri, _) => boolean(matches!(term, Term::Iri(_))),
        (Unary::Iri, Term::Iri(_)) => term,
        (Unary::Iri, _) => Term::Iri(as_string(&term)?.into()),
        (Unary::Host(name), _) => host::of_one(name, as_string(&term)?)?,
    })
}

fn binary(sets: Sets, function: &Binary, a: &Term, b: &Term) -> Option<Term> {
    if let (Binary::StrDt, Term::Iri(datatype)) = (function, b) {
        return Some(Term::Literal {
            text: as_string(a)?.into(),
            datatype: datatype.clone(),
        });
    }
    let (a, b) = (as_string(a)?, as_string(b)?);
    Some(match function {
        Binary::StrDt => return None,
        Binary::StrAfter => string(a.split_once(b).map_or("", |(_, after)| after)),
        Binary::StrStarts => boolean(a.starts_with(b)),
        Binary::Contains => boolean(a.contains(b)),
        Binary::Regex => boolean(matches_pattern(b, a)?),
        Binary::Host(name) => boolean(host::of_two(sets, name, a, b)?),
    })
}

pub(super) fn evaluate(sets: Sets, bindings: &Bindings, expression: &Expression) -> Option<Term> {
    let value = |e| evaluate(sets, bindings, e);
    let is_true = |e| value(e).as_ref().and_then(truth);
    let result = match expression {
        Expression::Variable(name) => return value_of(bindings, name).cloned(),
        Expression::Constant(constant) => return Some(constant.term()),
        Expression::If(condition, a, b) => {
            return value(if is_true(condition)? { a } else { b });
        }
        Expression::Unary(function, a) => return unary(function, value(a)?),
        Expression::Binary(function, a, b) => {
            return binary(sets, function, &value(a)?, &value(b)?);
        }
        Expression::Not(a) => not(is_true(a)),
        Expression::Or(a, b) => or(is_true(a), is_true(b)),
        Expression::And(a, b) => not(or(not(is_true(a)), not(is_true(b)))),
        Expression::Equal(a, b) => equal(&value(a)?, &value(b)?),
        Expression::Greater(a, b) => Some(order(&value(a)?, &value(b)?)? == Ordering::Greater),
        Expression::IsIn(a, members) => {
            let a = value(a)?;
            let results = members.iter().map(|m: &Constant| equal(&a, &m.term()));
            results.fold(Some(false), or)
        }
    };
    result.map(boolean)
}

pub(super) fn holds(sets: Sets, bindings: &Bindings, expression: &Expression) -> bool {
    evaluate(sets, bindings, expression)
        .as_ref()
        .and_then(truth)
        == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(text: &str, datatype: &str) -> Term {
        Term::Literal {
            text: text.into(),
            datatype: xsd(datatype),
        }
    }

    #[test]
    fn numbers_compare_by_value() {
        let cases = [
            ("1", "01.0", Ordering::Equal),
            ("0", "-0.0", Ordering::Equal),
            ("9", "10", Ordering::Less),
            ("1.5", "1.25", Ordering::Greater),
            ("-2", "-1", Ordering::Less),
            ("-1", "0", Ordering::Less),
            ("0.1", "-7", Ordering::Greater),
        ];
        for (a, b, expected) in cases {
            let (x, y) = (term(a, "decimal"), term(b, "decimal"));
            assert_eq!(order(&x, &y), Some(expected), "{a} {b}");
            assert_eq!(equal(&x, &y), Some(expected.is_eq()), "{a} {b}");
        }
        assert_eq!(order(&term("1.5", "integer"), &term("1", "integer")), None);
        assert_eq!(order(&term("1", "integer"), &term("1", "string")), None);
    }

    #[test]
    fn times_compare_only_in_utc_with_whole_seconds() {
        let time = |text| term(text, "dateTimeStamp");
        let (a, b) = (time("2026-01-01T00:00:00Z"), time("2026-01-02T00:00:00Z"));
        assert_eq!(order(&a, &b), Some(Ordering::Less));
        assert_eq!(equal(&a, &b), Some(false));
        for text in [
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00Zx",
            "2026-01-01T00:00:00+0",
        ] {
            assert_eq!(order(&a, &time(text)), None, "{text}");
        }
    }

    #[test]
    fn other_terms_are_equal_or_unknown() {
        let iri = Term::Iri("urn:a".into());
        assert_eq!(equal(&iri, &term("urn:a", "string")), Some(false));
        assert_eq!(
            equal(&term("a", "string"), &term("b", "string")),
            Some(false)
        );
        assert_eq!(
            equal(&term("1", "boolean"), &term("true", "boolean")),
            Some(true)
        );
        assert_eq!(equal(&term("a", "string"), &term("a", "anyURI")), None);
    }

    #[test]
    fn a_value_counts_as_true_or_false_or_neither() {
        let cases = [
            ("", "string", Some(false)),
            ("a", "string", Some(true)),
            ("0.0", "decimal", Some(false)),
            ("-1", "integer", Some(true)),
            ("1", "boolean", Some(true)),
            ("x", "boolean", Some(false)),
            ("x", "integer", Some(false)),
            ("x", "anyURI", None),
        ];
        for (text, datatype, expected) in cases {
            assert_eq!(truth(&term(text, datatype)), expected, "{text} {datatype}");
        }
        assert_eq!(truth(&Term::Iri("urn:a".into())), None);
    }

    #[test]
    fn an_error_counts_only_when_the_other_side_does_not_decide() {
        assert_eq!(or(Some(true), None), Some(true));
        assert_eq!(or(None, Some(true)), Some(true));
        assert_eq!(or(None, Some(false)), None);
        assert_eq!(or(Some(false), Some(false)), Some(false));
    }

    #[test]
    fn the_text_after_the_first_match() {
        let sets: Sets = &[];
        let after = |a, b| binary(sets, &Binary::StrAfter, &string(a), &string(b));
        assert_eq!(after("a:b:c", ":"), Some(string("b:c")));
        assert_eq!(after("abc", ":"), Some(string("")));
    }
}
