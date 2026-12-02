import Bomsmith.Rdf.Graph

/-!
Reading N-Triples (RDF 1.1 N-Triples, https://www.w3.org/TR/n-triples/), the
form in which bomsmith 0.1 hands graphs to the Lean side. One triple per
line; comments and blank lines are skipped. This reader is not verified: it
is the boundary to the test inputs, not part of the proved core.
-/

namespace Bomsmith.Rdf.NTriples

abbrev Parser := StateT (List Char) (Except String)

private def peek? : Parser (Option Char) := do
  return (← get).head?

private def next : Parser Char := do
  match ← get with
  | c :: rest => set rest; return c
  | [] => throw "unexpected end of line"

private def expect (c : Char) : Parser Unit := do
  let d ← next
  unless d == c do throw s!"expected '{c}', found '{d}'"

private partial def skipWs : Parser Unit := do
  match ← peek? with
  | some ' ' | some '\t' => discard next; skipWs
  | _ => pure ()

private def hexDigit (c : Char) : Except String Nat :=
  if '0' ≤ c ∧ c ≤ '9' then .ok (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then .ok (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c ∧ c ≤ 'F' then .ok (c.toNat - 'A'.toNat + 10)
  else .error s!"bad hex digit '{c}'"

private def hex (n : Nat) : Parser Char := do
  let mut v := 0
  for _ in [0:n] do
    let d ← next
    match hexDigit d with
    | .ok x => v := v * 16 + x
    | .error e => throw e
  return Char.ofNat v

/-- `\uXXXX`, `\UXXXXXXXX` and, in literals, `\t \b \n \r \f \" \' \\`. -/
private def escape : Parser Char := do
  match ← next with
  | 'u' => hex 4
  | 'U' => hex 8
  | 't' => pure '\t'
  | 'b' => pure (Char.ofNat 8)
  | 'n' => pure '\n'
  | 'r' => pure '\r'
  | 'f' => pure (Char.ofNat 12)
  | '"' => pure '"'
  | '\'' => pure '\''
  | '\\' => pure '\\'
  | c => throw s!"bad escape '\\{c}'"

private partial def iriBody (acc : String) : Parser String := do
  match ← next with
  | '>' => pure acc
  | '\\' => iriBody (acc.push (← escape))
  | c => iriBody (acc.push c)

private def iri : Parser String := do
  expect '<'
  iriBody ""

private partial def labelBody (acc : String) : Parser String := do
  match ← peek? with
  | some c =>
    if c == ' ' || c == '\t' then pure acc
    else discard next; labelBody (acc.push c)
  | none => pure acc

private partial def literalBody (acc : String) : Parser String := do
  match ← next with
  | '"' => pure acc
  | '\\' => literalBody (acc.push (← escape))
  | c => literalBody (acc.push c)

private partial def langBody (acc : String) : Parser String := do
  match ← peek? with
  | some c => if c.isAlphanum || c == '-' then do discard next; langBody (acc.push c) else pure acc
  | none => pure acc

def xsdString : String := "http://www.w3.org/2001/XMLSchema#string"
def rdfLangString : String := "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString"

private def term : Parser Term := do
  match ← peek? with
  | some '<' => return .iri (← iri)
  | some '_' =>
    expect '_'; expect ':'
    return .bnode (← labelBody "")
  | some '"' =>
    discard next
    let lex ← literalBody ""
    match ← peek? with
    | some '^' => expect '^'; expect '^'; return .literal lex (← iri) none
    | some '@' => discard next; return .literal lex rdfLangString (some (← langBody ""))
    | _ => return .literal lex xsdString none
  | some c => throw s!"unexpected '{c}'"
  | none => throw "unexpected end of line"

/-- One line: a triple, or nothing for a blank or comment line. -/
def line (s : String) : Except String (Option Triple) := do
  let p : Parser (Option Triple) := do
    skipWs
    match ← peek? with
    | none | some '#' => return none
    | _ =>
      let s ← term
      skipWs
      let p ← iri
      skipWs
      let o ← term
      skipWs
      expect '.'
      return some ⟨s, p, o⟩
  (·.1) <$> p.run s.toList

/-- A whole document. Errors name the line. -/
def parse (text : String) : Except String Graph := do
  let mut out : Array Triple := #[]
  let mut n := 0
  for l in text.splitOn "\n" do
    n := n + 1
    match line l with
    | .ok (some t) => out := out.push t
    | .ok none => pure ()
    | .error e => throw s!"line {n}: {e}"
  return out.toList

end Bomsmith.Rdf.NTriples
