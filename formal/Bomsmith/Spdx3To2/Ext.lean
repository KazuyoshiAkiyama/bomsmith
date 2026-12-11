import Bomsmith.Spdx3To2.Ctx
import Bomsmith.Spdx3To2.Hashes
import Bomsmith.Spdx2.Project
import Bomsmith.Convert.Hash

/-!
Other documents (D6, section 7 of the spec): the `import` maps of the document
grouped by namespace, with the `DocumentRef-` names of `namespaceMap` and the
checksum of the reference.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Convert Bomsmith.Spdx2.Json Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx2 (trimEnd)

/-- The namespace of a map: the part of `externalSpdxId` before `SPDXRef-`
when the IRI has the shape `<namespace>#SPDXRef-…` or `<namespace>/SPDXRef-…`,
and otherwise `locationHint`. -/
def mapNamespace (n : Node) : Option String :=
  let shaped := (n.text? P.externalSpdxId).bind fun i =>
    match i.splitOn "SPDXRef-" with
    | head :: _ :: _ => if head.endsWith "#" || head.endsWith "/" then some head else none
    | _ => none
  shaped.orElse fun _ => n.text? P.locationHint

def isDocumentMap (n : Node) : Bool := ((n.text? P.externalSpdxId).getD "").endsWith "SPDXRef-DOCUMENT"

def withoutHash (s : String) : String := trimEnd s (· == '#')

/-- SPDX 2.3 requires `spdxDocument`: a namespace that is empty without its final `#` names
no document. -/
def namedDocument (ns : String) : Bool := !(withoutHash ns).isEmpty

def documentRefPrefix : String := "DocumentRef-"

/-- The members of every list. -/
def intersectAll {α : Type} [BEq α] : List (List α) → List α
  | [] => []
  | l :: ls => ls.foldl (fun acc m => acc.filter m.contains) l

def extDocs (byKey : Std.HashMap Term Node) (doc : Node) : List ExtDoc :=
  let maps := (doc.sorted P.import).filterMap fun t => do
    let n ← byKey.get? t
    let ns ← mapNamespace n
    guard (namedDocument ns)
    return (t, n, ns)
  let named := (doc.sorted P.namespaceMap).filterMap fun t => do
    let n ← byKey.get? t
    let p ← n.text? P.prefix
    let ns ← n.text? P.namespace
    guard (documentRefPrefix.isPrefixOf p && namedDocument ns)
    return (p, ns)
  let keys := sortedStrings ((maps.map (withoutHash ·.2.2)) ++ (named.map (withoutHash ·.2)))
  keys.map fun k =>
    let mine := maps.filter fun m => withoutHash m.2.2 == k
    let called := named.filter fun m => withoutHash m.2 == k
    let base := ((sortedStrings (mine.map (·.2.2) ++ called.map (·.2))).head?).getD k
    let given := sortedStrings (called.map (·.1))
    let checksum :=
      let docSums := sortedChecksums (mine.filter (isDocumentMap ·.2.1) |>.flatMap
        fun m => writableHashes byKey m.2.1)
      match docSums.head? with
      | some s => some s
      | none =>
        let elems := mine.filter (!isDocumentMap ·.2.1)
        if elems.isEmpty then none
        else (sortedChecksums (intersectAll (elems.map fun m => writableHashes byKey m.2.1))).head?
    { base, hashed := given.isEmpty,
      names := if given.isEmpty then [documentRefPrefix ++ hash16 [base]] else given,
      maps := mine.map (·.1),
      elementIds := sortedStrings (mine.filterMap fun m => m.2.1.text? P.externalSpdxId),
      checksum }

end Bomsmith.Spdx3To2
