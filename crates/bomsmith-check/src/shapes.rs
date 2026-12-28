//! The results of a rule: SHACL 1.0 sections 2 to 6.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::data::{Index, Node, objects, text};
use super::expression::{Bindings, order, value_of};
use super::host::{Sets, matches_pattern};
use super::query::Queries;
use super::rules::{
    Constant, Constraint, NodeKind, Rule, Select, Severity, Shape, Target, ValueTest,
};
use bomsmith_model::graph::{Objects, Term, XSD, key};
use bomsmith_model::vocabulary::short;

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
pub(crate) struct Finding {
    pub(crate) shape: &'static str,
    pub(crate) severity: Severity,
    pub(crate) component: &'static str,
    pub(crate) focus: Term,
    pub(crate) path: Vec<String>,
    pub(crate) value: Option<Term>,
    pub(crate) message: String,
}

fn is_calendar_day(time: &str) -> bool {
    let date = time.split('T').next().unwrap_or_default();
    let mut parts = date.rsplit('-');
    let mut number = || {
        let digits = parts.next().unwrap_or_default();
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

/// The text for a finding of a shape that has no `sh:message`.
fn default_message(constraint: &Constraint, count: usize) -> String {
    let name = short;
    let bound = |constant: &Constant| key(&constant.term()).into_owned();
    match constraint {
        Constraint::Value(test) => match test {
            ValueTest::Class(class) => format!("the value is not of the class {}", name(class)),
            ValueTest::Datatype(datatype) => format!("the value is not a valid {}", name(datatype)),
            ValueTest::Kind(NodeKind::Iri) => "the value is not an IRI".to_owned(),
            ValueTest::Kind(NodeKind::Literal) => "the value is not a literal".to_owned(),
            ValueTest::Kind(NodeKind::BlankNodeOrIri) => "the value is a literal".to_owned(),
            ValueTest::IsIn(_) => "the value is not one of the allowed values".to_owned(),
            ValueTest::Pattern(pattern) => format!("the value does not match {pattern}"),
            ValueTest::AtLeast(least) => format!("the value is not at least {}", bound(least)),
            ValueTest::AtMost(most) => format!("the value is not at most {}", bound(most)),
            ValueTest::Ask(_) => "the value does not satisfy the rule".to_owned(),
        },
        Constraint::MinCount(least) => {
            format!("the number of values is {count}, and the rule needs at least {least}")
        }
        Constraint::MaxCount(most) => {
            format!("the number of values is {count}, and the rule allows at most {most}")
        }
        Constraint::HasValue(wanted) => format!("the value {} is absent", bound(wanted)),
        Constraint::LessThanOrEquals(property) => {
            format!("the value is not at most the value of {}", name(property))
        }
        Constraint::QualifiedMin(_, least) => {
            format!("fewer than {least} of the {count} values satisfy the rule")
        }
        Constraint::Not(_) => "the value satisfies a rule that it must not satisfy".to_owned(),
        Constraint::And(_) | Constraint::Property(_) | Constraint::Select(_) => {
            "the value does not satisfy the rule".to_owned()
        }
        Constraint::Or(_) => "the value satisfies none of the rules".to_owned(),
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
    pub(crate) fn new(index: &'i Index<'g>, sets: Sets) -> Checker<'i, 'g> {
        Checker {
            index,
            queries: Queries { index, sets },
        }
    }

    pub(crate) fn check_rule(&self, rule: &'static Rule, found: &mut Vec<Finding>) {
        let of_targets: Vec<_>;
        let focuses: &[Node] = match rule.targets {
            [Target::Class(class)] => {
                let nodes = self.index.document_nodes_of_class.get(class);
                nodes.map_or(&[], Vec::as_slice)
            }
            targets => {
                let terms = targets.iter().flat_map(|target| self.targets(target));
                let terms: BTreeSet<_> = terms.collect();
                of_targets = terms.into_iter().map(|t| self.index.node(t)).collect();
                &of_targets
            }
        };
        for focus in focuses {
            self.check(&rule.shape, *focus, found);
        }
    }

    fn targets(&self, target: &Target) -> Vec<&'g Term> {
        let with = |property| {
            self.index
                .nodes_with_predicate
                .get(property)
                .into_iter()
                .flatten()
        };
        match target {
            Target::Class(class) => {
                let of_class = self.index.document_nodes_of_class.get(class);
                of_class.into_iter().flatten().map(|(t, _)| *t).collect()
            }
            Target::SubjectsOf(property) => with(property).map(|((t, _), _)| *t).collect(),
            Target::ObjectsOf(property) => with(property)
                .flat_map(|(_, values)| values.iter())
                .collect(),
        }
    }

    fn conforms(&self, shape: &'static Shape, focus: &'g Term) -> bool {
        let mut found = Vec::new();
        self.check(shape, self.index.node(focus), &mut found);
        found.is_empty()
    }

    fn check(&self, shape: &'static Shape, node: Node<'g>, found: &mut Vec<Finding>) {
        let (focus, properties) = node;
        let (one, many);
        let values: &[&'g Term] = match shape.path {
            [] => {
                one = [focus];
                &one
            }
            [first, rest @ ..] => {
                let of_first = properties.and_then(|p| p.get(*first));
                let mut next: Vec<_> = of_first.into_iter().flat_map(Objects::iter).collect();
                for property in rest {
                    let after = next
                        .iter()
                        .flat_map(|v| objects(self.index.data, v, property));
                    next = after.collect::<BTreeSet<_>>().into_iter().collect();
                }
                many = next;
                &many
            }
        };
        for constraint in shape.constraints {
            self.check_constraint(shape, constraint, node, values, found);
        }
    }

    fn check_constraint(
        &self,
        shape: &'static Shape,
        constraint: &'static Constraint,
        node: Node<'g>,
        values: &[&'g Term],
        found: &mut Vec<Finding>,
    ) {
        let (focus, _) = node;
        let before = found.len();
        let mut each_that_fails = |component, fails: &dyn Fn(&'g Term) -> bool| {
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
                for value in values {
                    let of_value = if std::ptr::eq(*value, focus) {
                        node
                    } else {
                        self.index.node(value)
                    };
                    self.check(inner, of_value, found);
                }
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
        for finding in &mut found[before..] {
            if finding.message.is_empty() {
                finding.message = default_message(constraint, values.len());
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
                self.queries.has_solution(&ask.query, &bindings)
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
