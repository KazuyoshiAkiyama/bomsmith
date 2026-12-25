import Bomsmith.Rdf.Canon
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Build
import Bomsmith.Spdx3To2.ValidityChange
import Bomsmith.Spdx3To2.MakeValid

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf Bomsmith.Spdx2.Json

structure Result where
  doc : Doc
  losses : List Spdx2.Loss
  synthesized : List Synthesized
  /-- The input after `relabelBlanks`. The subjects of `losses` use its blank node labels. -/
  nodes : Nodes := { nodes := [] }
  ctx : Ctx := Ctx.ofNodes nodes
  /-- The subjects of `toSpdx3 doc`. -/
  returned : Std.HashSet Term := {}
  docSubject : Term := .iri ""
  readerLosses : List (LossKind × String × Lean.Json) := []

def ValidityChange.loss (subject : Term) : ValidityChange → Option Spdx2.Loss
  | .dropped loc detail =>
    some (LossKind.invalidOutput.at subject
      ((Spdx2To3.locToJson loc).compress ++ ": " ++ detail))
  | .filled .. => none

def ValidityChange.synthesized : ValidityChange → Option Synthesized
  | .filled loc value =>
    some { loc, value, reason := "SPDX 2.3 requires this field, and the node has no value for it." }
  | .dropped .. => none

def padNat (width n : Nat) : String :=
  let s := toString n
  "".pushn '0' (width - s.length) ++ s

def isBNode : Term → Bool
  | .bnode _ => true
  | _ => false

/-- The blank nodes of the graph, each once, in the order they first appear. -/
def blankTerms (m : Nodes) : List Term :=
  ((m.nodes.flatMap fun n => n.subject :: n.props.map (·.2)).foldl
    (init := ((∅ : Std.HashSet Term), ([] : List Term))) fun (seen, acc) t =>
      if isBNode t && !seen.contains t then (seen.insert t, t :: acc) else (seen, acc)).2.reverse

/-- A value as the text of a class writes it: `\`, U+001F, and line feed each become `\` and
a letter, so the two characters that the text puts between values appear only there. -/
def colorField (s : String) : String :=
  s.foldl (init := "") fun acc c =>
    if c == '\\' then acc ++ "\\\\"
    else if c == '\x1f' then acc ++ "\\u"
    else if c == '\n' then acc ++ "\\n"
    else acc.push c

/-- The class of each blank node by colour refinement: a round gives each blank node the
text of its class, its properties with their values, and the subject and property of each
triple that names it, with each blank node in that text written as its class. Classes are
numbered in the order of their text, so no label of the input reaches them. -/
def blankColors (m : Nodes) (blanks : List Term) : Std.HashMap Term Nat :=
  let props := m.nodes.foldl (init := (∅ : Std.HashMap Term (List (String × Term)))) fun acc n =>
    acc.insert n.subject (acc.getD n.subject [] ++ n.props)
  let incoming := m.nodes.foldl (init := (∅ : Std.HashMap Term (List (Term × String)))) fun acc n =>
    n.props.foldl (init := acc) fun acc (p, o) =>
      if isBNode o then acc.insert o ((n.subject, p) :: acc.getD o []) else acc
  let width := (toString blanks.length).length
  let text (cls : Std.HashMap Term Nat) (t : Term) : String :=
    if isBNode t then "B" ++ padNat width (cls.getD t 0)
    else "\x1f".intercalate (t.fields.map colorField)
  let signature (cls : Std.HashMap Term Nat) (t : Term) : String :=
    "\n".intercalate (padNat width (cls.getD t 0) ::
      sortOn id ((props.getD t []).map fun (p, o) => ">" ++ colorField p ++ "\x1f" ++ text cls o) ++
      sortOn id ((incoming.getD t []).map fun (s, p) => "<" ++ text cls s ++ "\x1f" ++ colorField p))
  let rec go : Nat → Nat → Std.HashMap Term Nat → Std.HashMap Term Nat
    | 0, _, cls => cls
    | fuel + 1, count, cls =>
      let sigs := blanks.map fun t => (t, signature cls t)
      let order := sortedStrings (sigs.map (·.2))
      let index := order.zipIdx.foldl (init := (∅ : Std.HashMap String Nat)) fun m (s, i) =>
        m.insert s i
      let next := sigs.foldl (init := (∅ : Std.HashMap Term Nat)) fun m (t, s) =>
        m.insert t (index.getD s 0)
      if order.length == count then next else go fuel order.length next
  go (blanks.length + 1) 0 ∅

/-- The graph with each blank node labelled by its class and a counter in input order, and
with nodes and properties in the order of `canon`. After this, an order by `Term.key` is an
order by content, so the result does not depend on the labels of the input (R14 of `docs/p1/e4-contract.md`). -/
def relabelBlanks (m : Nodes) : Nodes :=
  let blanks := blankTerms m
  let cls := blankColors m blanks
  let width := (toString blanks.length).length
  let fresh := (blanks.foldl (init := ((∅ : Std.HashMap Nat Nat), (∅ : Std.HashMap Term Term)))
    fun (counts, fresh) t =>
      let c := cls.getD t 0
      let k := counts.getD c 0
      (counts.insert c (k + 1),
        fresh.insert t (.bnode ("c" ++ padNat width c ++ "." ++ padNat width k)))).2
  let r (t : Term) : Term := fresh.getD t t
  let propLe (a b : String × Term) : Bool := decide ((a.1 :: a.2.fields) ≤ (b.1 :: b.2.fields))
  let nodes := m.nodes.map fun n =>
    ({ subject := r n.subject, props := (n.props.map fun (p, o) => (p, r o)).mergeSort propLe } : Node)
  { nodes := nodes.mergeSort fun a b => decide (a.subject.fields ≤ b.subject.fields) }

/-- The loss is about its subject, and not about one property or a blank node (`relocate`). -/
def isAboutSubject (kinds : List LossKind) (l : Spdx2.Loss) : Bool :=
  l.unplaced.isNone && l.property.isNone && (kinds.map (·.pattern)).contains l.pattern

def kindsThatDeclareAnIri : List LossKind :=
  [.unsupportedElement, .relationshipType, .generatedIdentifier, .nodeIri]

/-- `docs/conversion-rules.md` section 11, "Identifiers". -/
def nodeIriLosses (c : Ctx) (m : Nodes) (returned : Std.HashSet Term) (declared : List Spdx2.Loss) : List Spdx2.Loss :=
  let named : Std.HashSet Term := Std.HashSet.ofList
    ((declared.filter (isAboutSubject kindsThatDeclareAnIri)).map (·.subject))
  let isWrittenRelationship (n : Node) : Bool :=
    isA n N.relationshipClasses && !(c.plan (RelParts.of n)).written.isEmpty
  m.nodes.filterMap fun n =>
    if isBNode n.subject || returned.contains n.subject ||
        (named.contains n.subject && !isWrittenRelationship n) then none
    else some (LossKind.nodeIri.at n.subject n.typeTerms)

/-- SPDX 2.3 lists external documents and not their elements (clause 6.6,
https://spdx.github.io/spdx-spec/v2.3/document-creation-information/). -/
def externalIdLosses (m : Nodes) (again : Rdf.Graph) (docSubject : Term) (declared : List Spdx2.Loss) :
    List Spdx2.Loss :=
  let given : Std.HashSet String := Std.HashSet.ofList ((again.filter
    (·.predicate == Spdx2To3.Terms.P.externalSpdxId)).map (·.object.text))
  let imported : Std.HashSet Term := Std.HashSet.ofList (m.nodes.flatMap (·.values Spdx2To3.Terms.P.import))
  let named : Std.HashSet String := Std.HashSet.ofList ((declared.filter fun l =>
    l.subject == docSubject && l.property == some Spdx2To3.Terms.P.import).flatMap (·.detail.splitOn " "))
  (m.nodes.filter (imported.contains ·.subject)).flatMap fun n =>
    ((n.lits Spdx2To3.Terms.P.externalSpdxId).filter fun v => !given.contains v && !named.contains v).map fun v =>
      { LossKind.unsupportedProperty.at docSubject ("import/externalSpdxId " ++ v) with
        property := some Spdx2To3.Terms.P.import }

def convert (m : Nodes) : Result :=
  let m := relabelBlanks m
  let b := build m
  let doc := makeValid b.doc
  let rs := validityChanges b.doc doc
  let losses := b.losses ++ rs.filterMap (ValidityChange.loss b.docSubject)
  let again := (toSpdx3 doc).graph
  let losses := losses ++ externalIdLosses m again b.docSubject losses
  let returned := Std.HashSet.ofList (again.map (·.subject))
  { doc, returned, docSubject := b.docSubject,
    losses := losses ++ nodeIriLosses b.ctx m returned losses,
    synthesized := b.synthesized ++ rs.filterMap ValidityChange.synthesized,
    nodes := m, ctx := b.ctx }

def convertGraph (g : Rdf.Graph) : Option Result :=
  (Rdf.decode (Rdf.canon g)).map convert

def Result.withUnread (r : Result) (parts : List (LossKind × String × Lean.Json)) : Result :=
  { r with readerLosses := parts, losses := r.losses ++ parts.map fun (kind, pointer, v) =>
      kind.at r.docSubject (pointer ++ " " ++ v.compress) }

end Bomsmith.Spdx3To2

namespace Bomsmith.Stage1

/-- The element-level extension of `Spdx2.project`,
written to the JSON model; `none` only when a subject is a literal. -/
def toSpdx2 (g : Rdf.Graph) : Option Out2 :=
  (Spdx3To2.convertGraph g).map fun r => { doc := r.doc, losses := r.losses }

end Bomsmith.Stage1
