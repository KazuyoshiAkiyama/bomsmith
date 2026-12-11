import Bomsmith.Rdf.NTriples

/-!
Writing N-Triples (RDF 1.1 N-Triples, https://www.w3.org/TR/n-triples/), the
inverse of `NTriples.parse`. A literal escapes `\`, `"`, line feed, carriage
return and tab; an IRI escapes the characters the grammar excludes.
-/

namespace Bomsmith.Rdf.NTriples

private def hex4 (n : Nat) : String :=
  let ds := Nat.toDigits 16 n
  String.ofList (List.replicate (4 - ds.length) '0' ++ ds.map Char.toUpper)

def escapeLiteral (s : String) : String :=
  s.foldl (init := "") fun acc c =>
    match c with
    | '\\' => acc ++ "\\\\"
    | '"' => acc ++ "\\\""
    | '\n' => acc ++ "\\n"
    | '\r' => acc ++ "\\r"
    | '\t' => acc ++ "\\t"
    | c => acc.push c

def escapeIri (s : String) : String :=
  s.foldl (init := "") fun acc c =>
    if c.toNat ≤ 0x20 || "<>\"{}|^`\\".contains c then acc ++ "\\u" ++ hex4 c.toNat else acc.push c

def renderTerm : Term → String
  | .iri s => "<" ++ escapeIri s ++ ">"
  | .bnode b => "_:" ++ b
  | .literal lex dt lang =>
    let q := "\"" ++ escapeLiteral lex ++ "\""
    match lang with
    | some l => q ++ "@" ++ l
    | none => if dt == xsdString then q else q ++ "^^<" ++ escapeIri dt ++ ">"

def renderTriple (t : Triple) : String :=
  renderTerm t.subject ++ " <" ++ escapeIri t.predicate ++ "> " ++ renderTerm t.object ++ " ."

/-- One line per triple, in the order of the graph. -/
def render (g : Graph) : String :=
  String.join (g.map fun t => renderTriple t ++ "\n")

/-- The lines of a graph, sorted and without duplicates. -/
def sortedLines (g : Graph) : Array String :=
  let lines := (g.map renderTriple).toArray.qsort (· < ·)
  lines.foldl (init := #[]) fun acc l => if acc.back? == some l then acc else acc.push l

/-- `render` of the sorted, duplicate-free lines. -/
def renderSorted (g : Graph) : String :=
  String.join ((sortedLines g).toList.map (· ++ "\n"))

end Bomsmith.Rdf.NTriples
