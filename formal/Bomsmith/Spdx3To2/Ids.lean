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

/-- The two numbers of a range node, when both are there. -/
def rangeOf (byKey : Std.HashMap Term Node) (t : Term) : Option (Nat × Nat) := do
  let n ← byKey.get? t
  let b ← (n.text? P.beginIntegerRange).bind String.toNat?
  let e ← (n.text? P.endIntegerRange).bind String.toNat?
  return (b, e)

def rangesOf (byKey : Std.HashMap Term Node) (n : Node) : List (Nat × Nat) :=
  ((n.sorted P.byteRange) ++ (n.sorted P.lineRange)).filterMap (rangeOf byKey)

/-- D7 for a snippet: a file that is written as a file, and a range. -/
def snippetFile? (kinds : Std.HashMap Term Written)
    (n : Node) : Option Term :=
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

/-- D8: an identifier for each element, and the elements that got one made
from a hash. The smallest IRI keeps a natural identifier that two elements
would share. -/
def assignIds (ns pre : String) (elems : List (Term × String)) :
    Std.HashMap Term String × List (Term × String) :=
  let sorted := sortOn (·.2) elems
  let step := fun (st : Std.HashMap String Term × Std.HashMap Term String × List (Term × String))
      (e : Term × String) =>
    let (owners, ids, losses) := st
    match naturalId? ns pre e.2 with
    | some l =>
      match owners.get? l with
      | none => (owners.insert l e.1, ids.insert e.1 l, losses)
      | some _ =>
        let h := pre ++ "-" ++ hash16 [e.2]
        (owners, ids.insert e.1 h, (e.1, h) :: losses)
    | none =>
      let h := pre ++ "-" ++ hash16 [e.2]
      (owners, ids.insert e.1 h, (e.1, h) :: losses)
  let (_, ids, losses) := sorted.foldl step (∅, ∅, [])
  (ids, losses.reverse)

end Bomsmith.Spdx3To2
