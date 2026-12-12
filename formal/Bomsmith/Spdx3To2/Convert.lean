import Bomsmith.Rdf.Canon
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Build
import Bomsmith.Spdx3To2.Repair
import Bomsmith.Spdx3To2.Seal

/-!
The conversion to SPDX 2.3: `build` reads the nodes, `sealDoc` makes the
document satisfy `Valid2`, and `repairs` turns each change of the guard into a
declared loss or a declared synthesized value.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf Bomsmith.Spdx2.Json

structure Result where
  doc : Doc
  losses : List Spdx2.Loss
  synthesized : List Synthesized

def Repair.loss (subject : Term) : Repair → Option Spdx2.Loss
  | .dropped loc detail =>
    some (LossKind.invalidOutput.at subject
      ((Spdx2To3.locToJson loc).compress ++ ": " ++ detail))
  | .filled .. => none

def Repair.synthesized : Repair → Option Synthesized
  | .filled loc value =>
    some { loc, value, reason := "SPDX 2.3 requires this field, and the node has no value for it." }
  | .dropped .. => none

/-- `n` in decimal with leading zeros to `width` digits, so that text order is number order. -/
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
def classField (s : String) : String :=
  s.foldl (init := "") fun acc c =>
    if c == '\\' then acc ++ "\\\\"
    else if c == '\x1f' then acc ++ "\\u"
    else if c == '\n' then acc ++ "\\n"
    else acc.push c

/-- The class of each blank node by colour refinement: a round gives each blank node the
text of its class, its properties with their values, and the subject and property of each
triple that names it, with each blank node in that text written as its class. Classes are
numbered in the order of their text, so no label of the input reaches them. Each round
before the last splits a class, so the rounds are at most one more than the blank nodes. -/
def blankClasses (m : Nodes) (blanks : List Term) : Std.HashMap Term Nat :=
  let props := m.nodes.foldl (init := (∅ : Std.HashMap Term (List (String × Term)))) fun acc n =>
    acc.insert n.subject (acc.getD n.subject [] ++ n.props)
  let incoming := m.nodes.foldl (init := (∅ : Std.HashMap Term (List (Term × String)))) fun acc n =>
    n.props.foldl (init := acc) fun acc (p, o) =>
      if isBNode o then acc.insert o ((n.subject, p) :: acc.getD o []) else acc
  let width := (toString blanks.length).length
  let text (cls : Std.HashMap Term Nat) (t : Term) : String :=
    if isBNode t then "B" ++ padNat width (cls.getD t 0)
    else "\x1f".intercalate (t.fields.map classField)
  let signature (cls : Std.HashMap Term Nat) (t : Term) : String :=
    "\n".intercalate (padNat width (cls.getD t 0) ::
      sortOn id ((props.getD t []).map fun (p, o) => ">" ++ classField p ++ "\x1f" ++ text cls o) ++
      sortOn id ((incoming.getD t []).map fun (s, p) => "<" ++ text cls s ++ "\x1f" ++ classField p))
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
order by content, so the result does not depend on the labels of the input (contract R14). -/
def relabelBlanks (m : Nodes) : Nodes :=
  let blanks := blankTerms m
  let cls := blankClasses m blanks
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

def convert (m : Nodes) : Result :=
  let m := relabelBlanks m
  let b := build m
  let doc := sealDoc b.doc
  let rs := repairs b.doc doc
  { doc,
    losses := b.losses ++ rs.filterMap (Repair.loss b.docSubject),
    synthesized := b.synthesized ++ rs.filterMap Repair.synthesized }

def convertGraph (g : Rdf.Graph) : Option Result :=
  (Rdf.decode (Rdf.canon g)).map convert

end Bomsmith.Spdx3To2

namespace Bomsmith.Stage1

/-- The element-level extension of `Spdx2.project` (P0),
written to the JSON model; `none` only when a subject is a literal. -/
def toSpdx2 (g : Rdf.Graph) : Option Out2 :=
  (Spdx3To2.convertGraph g).map fun r => { doc := r.doc, losses := r.losses }

end Bomsmith.Stage1
