use bomsmith_model::graph::Term;

pub(super) enum Constant {
    Iri(&'static str),
    Literal {
        text: &'static str,
        datatype: &'static str,
    },
}

impl Constant {
    pub(crate) fn term(&self) -> Term {
        match self {
            Constant::Iri(iri) => Term::Iri((*iri).into()),
            Constant::Literal { text, datatype } => Term::Literal {
                text: (*text).into(),
                datatype: (*datatype).into(),
            },
        }
    }
}

impl PartialEq<Term> for Constant {
    fn eq(&self, term: &Term) -> bool {
        match (self, term) {
            (Constant::Iri(a), Term::Iri(b)) => **a == **b,
            (
                Constant::Literal { text, datatype },
                Term::Literal {
                    text: t,
                    datatype: d,
                },
            ) => **text == **t && **datatype == **d,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    Violation,
    Warning,
    Info,
}

pub(super) enum NodeKind {
    Iri,
    Literal,
    BlankNodeOrIri,
}

pub(super) enum Target {
    Class(&'static str),
    SubjectsOf(&'static str),
    ObjectsOf(&'static str),
}

impl Target {
    pub(crate) fn predicate(&self) -> Option<&'static str> {
        match self {
            Target::Class(_) => None,
            Target::SubjectsOf(property) | Target::ObjectsOf(property) => Some(property),
        }
    }
}

pub(super) struct Rule {
    pub targets: &'static [Target],
    pub shape: Shape,
}

pub(super) struct Shape {
    pub id: &'static str,
    pub severity: Severity,
    pub message: Option<&'static str>,
    pub path: &'static [&'static str],
    pub constraints: &'static [Constraint],
}

pub(super) enum Constraint {
    Value(ValueTest),
    MinCount(usize),
    MaxCount(usize),
    HasValue(Constant),
    LessThanOrEquals(&'static str),
    Select(Select),
    Property(Shape),
    Not(Shape),
    And(&'static [Shape]),
    Or(&'static [Shape]),
    QualifiedMin(Shape, usize),
}

pub(super) enum ValueTest {
    Class(&'static str),
    Datatype(&'static str),
    Kind(NodeKind),
    IsIn(&'static [Constant]),
    Pattern(&'static str),
    AtLeast(Constant),
    AtMost(Constant),
    Ask(Select),
}

pub(super) struct Select {
    pub component: &'static str,
    pub message: Option<&'static str>,
    pub parameters: &'static [(&'static str, Constant)],
    pub query: Pattern,
}

pub(super) enum Pattern {
    Triples(&'static [TriplePattern]),
    Join(&'static Pattern, &'static Pattern),
    Union(&'static Pattern, &'static Pattern),
    Filter(Expression, &'static Pattern),
    FilterExists(bool, &'static Pattern, &'static Pattern),
    Extend(&'static Pattern, &'static str, Expression),
    Project(&'static [&'static str], &'static Pattern),
}

pub(super) struct TriplePattern {
    pub subject: Slot,
    pub verb: Verb,
    pub object: Slot,
}

pub(super) enum Slot {
    Variable(&'static str),
    Constant(Constant),
}

pub(super) enum Verb {
    Variable(&'static str),
    AnyOf(&'static [&'static str]),
}

pub(super) enum Expression {
    Variable(&'static str),
    Constant(Constant),
    Not(&'static Expression),
    And(&'static Expression, &'static Expression),
    Or(&'static Expression, &'static Expression),
    Equal(&'static Expression, &'static Expression),
    Greater(&'static Expression, &'static Expression),
    IsIn(&'static Expression, &'static [Constant]),
    If(
        &'static Expression,
        &'static Expression,
        &'static Expression,
    ),
    Unary(Unary, &'static Expression),
    Binary(Binary, &'static Expression, &'static Expression),
}

pub(super) enum Unary {
    Str,
    IsLiteral,
    IsIri,
    Iri,
    Host(&'static str),
}

pub(super) enum Binary {
    StrAfter,
    StrStarts,
    Contains,
    StrDt,
    Regex,
    Host(&'static str),
}
