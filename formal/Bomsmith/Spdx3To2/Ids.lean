import Bomsmith.Spdx3To2.Ctx
import Bomsmith.Spdx3To2.Hashes
import Bomsmith.Convert.Hash

/-!
Which elements SPDX 2.3 writes (D7) and the identifier of each (D8).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Convert
open Bomsmith.Spdx2To3.Terms

/-- D7 for a package or a file. A blank node is not written, because its
identifier would depend on its label. -/
def baseKind (byKey : Std.HashMap Term Node) (n : Node) : Option Written :=
  match n.subject with
  | .iri _ =>
    if isA n N.packageClasses then some .package
    else if isA n [C.file] then
      some (if (writableHashes byKey n).isEmpty then .filePackage else .file)
    else none
  | _ => none

/-- A number of a range: a literal of one or more ASCII digits (contract section 16).
`String.toNat?` alone also reads `1_0`. -/
def numberOf : Term → Option Nat
  | .literal l _ _ => if !l.isEmpty && l.all Char.isDigit then l.toNat? else none
  | _ => none

/-- The two numbers of a range node, when both are there: of each, the smallest number.
D7 and the rule that writes the range both read a range here. -/
def rangeOf (byKey : Std.HashMap Term Node) (t : Term) : Option (Nat × Nat) := do
  let n ← byKey.get? t
  let b ← (n.sorted P.beginIntegerRange).findSome? numberOf
  let e ← (n.sorted P.endIntegerRange).findSome? numberOf
  return (b, e)

def rangesOf (byKey : Std.HashMap Term Node) (n : Node) : List (Nat × Nat) :=
  ((n.sorted P.byteRange) ++ (n.sorted P.lineRange)).filterMap (rangeOf byKey)

/-- D7 for a snippet: a file that is written as a file, and a range. -/
def snippetFile? (kinds : Std.HashMap Term Written) (n : Node) : Option Term :=
  (n.first? P.snippetFromFile).filter fun f => kinds.get? f == some .file

def isSnippetWritten (byKey : Std.HashMap Term Node) (kinds : Std.HashMap Term Written)
    (n : Node) : Bool :=
  match n.subject with
  | .iri _ => isA n [C.snippet] && (snippetFile? kinds n).isSome && !(rangesOf byKey n).isEmpty
  | _ => false

def writtenKinds (byKey : Std.HashMap Term Node) (nodes : List Node) : Std.HashMap Term Written :=
  let first := nodes.foldl (init := (∅ : Std.HashMap Term Written)) fun m n =>
    match baseKind byKey n with
    | some k => m.insert n.subject k
    | none => m
  nodes.foldl (init := first) fun m n =>
    if isSnippetWritten byKey first n then m.insert n.subject .snippet else m

def idChar (c : Char) : Bool := c.isAlphanum || c == '.' || c == '-'

/-- D8: `<ns><pre>-<characters>`, and not the identifier of the document. -/
def naturalId? (ns pre iri : String) : Option String :=
  if iri.startsWith ns then
    let l := (iri.drop ns.length).toString
    let tail := (l.drop (pre.length + 1)).toString
    if l.startsWith (pre ++ "-") && !tail.isEmpty && tail.all idChar && l != "SPDXRef-DOCUMENT"
    then some l else none
  else none

/-- The identifier made for `iri` with the counter `k`: the hash of the IRI, and from the
second on, of the IRI and the counter. -/
def madeId (pre iri : String) : Nat → String
  | 0 => pre ++ "-" ++ hash16 [iri]
  | k => pre ++ "-" ++ hash16 [iri, toString k]

/-- The first identifier made for `iri` that is not in `taken`. Of `fuel` counters at least one
gives a free identifier when `fuel` is more than the size of `taken`. -/
def freshId (taken : Std.HashSet String) (pre iri : String) : Nat → Nat → String
  | 0, k => madeId pre iri k
  | fuel + 1, k => if taken.contains (madeId pre iri k) then freshId taken pre iri fuel (k + 1)
    else madeId pre iri k

/-- D8: an identifier for each element, and the elements that got one made
from a hash. Natural identifiers come first, and the smallest IRI keeps one that
two elements would share. Then each other element, in the order of its IRI, gets
the first identifier made for it that no element holds, so no two elements share
one and the result does not depend on the order of the input. -/
def assignIds (ns pre : String) (elems : List (Term × String)) :
    Std.HashMap Term String × List (Term × String) :=
  let sorted := sortOn (·.2) elems
  let (taken, ids, rest) := sorted.foldl
    (init := ((∅ : Std.HashSet String), (∅ : Std.HashMap Term String), ([] : List (Term × String))))
    fun (taken, ids, rest) e =>
      match naturalId? ns pre e.2 with
      | some l => if taken.contains l then (taken, ids, e :: rest) else (taken.insert l, ids.insert e.1 l, rest)
      | none => (taken, ids, e :: rest)
  let (_, ids, losses) := rest.reverse.foldl (init := (taken, ids, ([] : List (Term × String))))
    fun (taken, ids, losses) (t, iri) =>
      let h := freshId taken pre iri (taken.size + 1) 0
      (taken.insert h, ids.insert t h, (t, h) :: losses)
  (ids, losses.reverse)

end Bomsmith.Spdx3To2
