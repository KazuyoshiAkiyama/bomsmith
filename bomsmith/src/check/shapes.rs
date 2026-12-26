//! The results of a rule: SHACL 1.0 sections 2 to 6.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::data::{Index, objects, text};
use super::expression::{Bindings, order, value_of};
use super::host::{Sets, matches_pattern};
use super::query::Queries;
use super::rules::{
    Constant, Constraint, NodeKind, Rule, Select, Severity, Shape, Target, ValueTest,
};
use crate::graph::{Term, XSD, key};

pub(super) const LEXICAL_FORMS: [(&str, &str); 6] = [
    ("positiveInteger", r"^\+?0*[1-9][0-9]*$"),
    ("nonNegativeInteger", r"^(\+?[0-9]+|-0+)$"),
    ("integer", "^[+-]?[0-9]+$"),
    ("decimal", r"^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)$"),
    ("boolean", "^(true|false|1|0)$"),
    (
        DATE_TIME_STAMP,
        r"^-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?|24:00:00(\.0+)?)(Z|[+-]((0[0-9]|1[0-3]):[0-5][0-9]|14:00))$",
    ),
];

const DATE_TIME_STAMP: &str = "dateTimeStamp";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    pub shape: &'static str,
    pub severity: Severity,
    pub component: &'static str,
    pub focus: Term,
    pub path: Vec<String>,
    pub value: Option<Term>,
    pub message: String,
}

/// The time has the lexical form of `dateTimeStamp`.
fn is_calendar_day(time: &str) -> bool {
    let date = time.split('T').next().unwrap_or_default();
    let mut parts = date.rsplit('-');
    let mut number = || {
        let digits = parts.next().unwrap_or_default();
        // The last four digits of a year decide whether it is a leap year.
        let last = digits.len().saturating_sub(4);
        digits[last..].parse::<u32>().unwrap_or(0)
    };
    let (day, month, year) = (number(), number(), number());
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    day <= match month {
        2 if is_leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn has_datatype(term: &Term, wanted: &str) -> bool {
    let Term::Literal { text, datatype } = term else {
        return false;
    };
    let name = wanted.strip_prefix(XSD).unwrap_or_default();
    let form = LEXICAL_FORMS.iter().find(|(datatype, _)| *datatype == name);
    **datatype == *wanted
        && form.is_none_or(|(_, form)| matches_pattern(form, text) == Some(true))
        && (name != DATE_TIME_STAMP || is_calendar_day(text))
}

fn allows(kind: &NodeKind, term: &Term) -> bool {
    match kind {
        NodeKind::Iri => matches!(term, Term::Iri(_)),
        NodeKind::Literal => matches!(term, Term::Literal { .. }),
        NodeKind::BlankNodeOrIri => !matches!(term, Term::Literal { .. }),
    }
}

fn is_at_most(a: &Term, b: &Term) -> bool {
    order(a, b).is_some_and(Ordering::is_le)
}

/// Replaces each `{?name}` with the value of the variable.
fn filled(template: &str, bindings: &Bindings) -> String {
    let mut parts = template.split('{');
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.split_once('}') {
            Some((name, after)) => {
                let value = value_of(bindings, name.trim_start_matches(['?', '$']));
                text.extend(value.map(key));
                text.push_str(after);
            }
            None => {
                text.push('{');
                text.push_str(part);
            }
        }
    }
    text
}

fn component(test: &ValueTest) -> &'static str {
    match test {
        ValueTest::Class(_) => super::CLASS,
        ValueTest::Datatype(_) => "datatype",
        ValueTest::Kind(_) => "nodeKind",
        ValueTest::IsIn(_) => "in",
        ValueTest::Pattern(_) => "pattern",
        ValueTest::AtLeast(_) => "minInclusive",
        ValueTest::AtMost(_) => "maxInclusive",
        ValueTest::Ask(ask) => ask.component,
    }
}

fn bound(select: &Select, variables: &[(&'static str, &Term)]) -> Bindings {
    let variables = variables
        .iter()
        .map(|(name, term)| (*name, (*term).clone()));
    let parameters = select.parameters.iter().map(|(name, c)| (*name, c.term()));
    variables.chain(parameters).collect()
}

fn of_ask(ask: &Select, focus: &Term, value: &Term) -> Bindings {
    bound(ask, &[("this", focus), ("value", value)])
}

impl Shape {
    fn finding(&self, component: &'static str, focus: &Term, value: Option<&Term>) -> Finding {
        Finding {
            shape: self.id,
            severity: self.severity,
            component,
            focus: focus.clone(),
            path: self.path.iter().map(|p| (*p).to_owned()).collect(),
            value: value.cloned(),
            message: self.message.unwrap_or_default().to_owned(),
        }
    }
}

pub(super) struct Checker<'i, 'g> {
    index: &'i Index<'g>,
    queries: Queries<'i, 'g>,
}

impl<'i, 'g> Checker<'i, 'g> {
    pub fn new(index: &'i Index<'g>, sets: Sets) -> Checker<'i, 'g> {
        Checker {
            index,
            queries: Queries { index, sets },
        }
    }

    pub fn check_rule(&self, rule: &'static Rule, found: &mut Vec<Finding>) {
        let mut focuses = BTreeSet::new();
        for target in rule.targets {
            let nodes = &self.index.data.nodes;
            match target {
                Target::Class(class) => {
                    focuses.extend(
                        self.index
                            .described
                            .get(class)
                            .into_iter()
                            .flatten()
                            .copied(),
                    );
                }
                Target::SubjectsOf(property) => focuses.extend(
                    nodes
                        .iter()
                        .filter(|(_, p)| p.contains_key(*property))
                        .map(|(node, _)| node),
                ),
                Target::ObjectsOf(property) => {
                    let values = nodes.values().filter_map(|p| p.get(*property));
                    focuses.extend(values.flat_map(|values| values.iter()));
                }
            }
        }
        for focus in focuses {
            self.check(&rule.shape, focus, found);
        }
    }

    fn conforms(&self, shape: &'static Shape, focus: &Term) -> bool {
        let mut found = Vec::new();
        self.check(shape, focus, &mut found);
        found.is_empty()
    }

    fn check(&self, shape: &'static Shape, focus: &Term, found: &mut Vec<Finding>) {
        let mut values = BTreeSet::from([focus]);
        for property in shape.path {
            let next = values
                .iter()
                .flat_map(|v| objects(self.index.data, v, property));
            values = next.collect();
        }
        for constraint in shape.constraints {
            self.check_constraint(shape, constraint, focus, &values, found);
        }
    }

    fn check_constraint(
        &self,
        shape: &'static Shape,
        constraint: &'static Constraint,
        focus: &Term,
        values: &BTreeSet<&Term>,
        found: &mut Vec<Finding>,
    ) {
        let mut each_that_fails = |component, fails: &dyn Fn(&Term) -> bool| {
            let failing = values.iter().filter(|value| fails(value));
            found.extend(failing.map(|value| shape.finding(component, focus, Some(value))));
        };
        let of_focus = |component| shape.finding(component, focus, None);
        match constraint {
            Constraint::Value(test) => {
                for value in values.iter().filter(|v| !self.holds(test, focus, v)) {
                    let mut finding = shape.finding(component(test), focus, Some(value));
                    if let ValueTest::Ask(ask) = test {
                        let message = shape.message.or(ask.message).unwrap_or_default();
                        finding.message = filled(message, &of_ask(ask, focus, value));
                    }
                    found.push(finding);
                }
            }
            Constraint::MinCount(least) => {
                found.extend((values.len() < *least).then(|| of_focus("minCount")));
            }
            Constraint::MaxCount(most) => {
                found.extend((values.len() > *most).then(|| of_focus("maxCount")));
            }
            Constraint::HasValue(wanted) => {
                let has_value = values.iter().any(|value| *wanted == **value);
                found.extend((!has_value).then(|| of_focus("hasValue")));
            }
            Constraint::LessThanOrEquals(property) => {
                let others: Vec<_> = objects(self.index.data, focus, property).collect();
                each_that_fails("lessThanOrEquals", &|value| {
                    others.iter().any(|other| !is_at_most(value, other))
                });
            }
            Constraint::Select(select) => {
                let bindings = bound(select, &[("this", focus)]);
                let solutions = self.queries.solutions(&select.query, &bindings);
                found.extend(
                    solutions
                        .iter()
                        .map(|s| of_solution(shape, select, focus, s)),
                );
            }
            Constraint::Property(inner) => {
                values
                    .iter()
                    .for_each(|value| self.check(inner, value, found));
            }
            Constraint::Not(inner) => each_that_fails("not", &|v| self.conforms(inner, v)),
            Constraint::And(all) => {
                each_that_fails("and", &|v| !all.iter().all(|s| self.conforms(s, v)));
            }
            Constraint::Or(any) => {
                each_that_fails("or", &|v| !any.iter().any(|s| self.conforms(s, v)));
            }
            Constraint::QualifiedMin(inner, least) => {
                let count = values.iter().filter(|v| self.conforms(inner, v)).count();
                found.extend((count < *least).then(|| of_focus("qualifiedMinCount")));
            }
        }
    }

    fn holds(&self, test: &'static ValueTest, focus: &Term, value: &Term) -> bool {
        match test {
            ValueTest::Class(class) => self.index.is_instance(value, class),
            ValueTest::Datatype(datatype) => has_datatype(value, datatype),
            ValueTest::Kind(kind) => allows(kind, value),
            ValueTest::IsIn(members) => members.iter().any(|m: &Constant| m == value),
            ValueTest::Pattern(pattern) => {
                text(value).and_then(|text| matches_pattern(pattern, text)) == Some(true)
            }
            ValueTest::AtLeast(bound) => is_at_most(&bound.term(), value),
            ValueTest::AtMost(bound) => is_at_most(value, &bound.term()),
            ValueTest::Ask(ask) => {
                let bindings = of_ask(ask, focus, value);
                !self.queries.solutions(&ask.query, &bindings).is_empty()
            }
        }
    }
}

fn of_solution(shape: &Shape, select: &Select, focus: &Term, solution: &Bindings) -> Finding {
    let value = value_of(solution, "value").or(shape.path.is_empty().then_some(focus));
    let message = select.message.or(shape.message).unwrap_or_default();
    let mut finding = Finding {
        message: filled(message, solution),
        ..shape.finding(select.component, focus, value)
    };
    if let Some(Term::Iri(path)) = value_of(solution, "path") {
        finding.path = vec![path.to_string()];
    }
    finding
}
