//! Writes RDF 1.1 N-Triples (<https://www.w3.org/TR/n-triples/>).

use crate::graph::{Graph, Term, XSD};

fn iri(iri: &str) -> String {
    let mut out = String::from("<");
    for c in iri.chars() {
        if c <= ' ' || "<>\"{}|^`\\".contains(c) {
            out.push_str(&format!("\\u{:04X}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out.push('>');
    out
}

fn term(term: &Term) -> String {
    match term {
        Term::Iri(name) => iri(name),
        Term::Blank(label) => format!("_:{label}"),
        Term::Literal { text, datatype } => {
            let text = text
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t");
            if datatype.strip_prefix(XSD) == Some("string") {
                format!("\"{text}\"")
            } else {
                format!("\"{text}\"^^{}", iri(datatype))
            }
        }
    }
}

/// The triples of `graph` in the order of their lines.
pub fn write(graph: &Graph) -> String {
    let mut lines = Vec::new();
    for (subject, properties) in &graph.nodes {
        for (property, objects) in properties {
            let start = format!("{} {}", term(subject), iri(property));
            lines.extend(objects.iter().map(|o| format!("{start} {} .\n", term(o))));
        }
    }
    lines.sort_unstable();
    lines.concat()
}
