import Bomsmith.Spdx3To2.Ids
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
  let shaped := (n.lit? P.externalSpdxId).bind fun i =>
    match i.splitOn "SPDXRef-" with
    | head :: _ :: _ => if head.endsWith "#" || head.endsWith "/" then some head else none
    | _ => none
  shaped.orElse fun _ => n.lit? P.locationHint

def isDocumentMap (n : Node) : Bool := ((n.lit? P.externalSpdxId).getD "").endsWith "SPDXRef-DOCUMENT"

def withoutHash (s : String) : String := trimEnd s (· == '#')

/-- SPDX 2.3 requires `spdxDocument`: a namespace that is empty without its final `#` names
no document. -/
def namedDocument (ns : String) : Bool := !(withoutHash ns).isEmpty

/-- The members of every list. -/
def intersectAll {α : Type} [BEq α] : List (List α) → List α
  | [] => []
  | l :: ls => ls.foldl (fun acc m => acc.filter m.contains) l

/-- The `DocumentRef-` names of each namespace, by the rule of `assignIds` (contract section
16): first each prefix of a `NamespaceMap`, which the first namespace in text order keeps when
two hold it; then, for each namespace with no prefix left, in text order, the first name made from
the namespace that no namespace holds. -/
def extNames (prefixes : List (String × List String)) : List (List String) :=
  let (taken, kept) := prefixes.foldl (init := ((∅ : Std.HashSet String), ([] : List (List String))))
    fun (taken, kept) (_, ps) =>
      let own := ps.filter (!taken.contains ·)
      (own.foldl (·.insert ·) taken, kept ++ [own])
  ((prefixes.zip kept).foldl (init := (taken, ([] : List (List String))))
    fun (taken, acc) ((base, _), own) =>
      if own.isEmpty then
        let made := freshId taken "DocumentRef" base (taken.size + 1) 0
        (taken.insert made, acc ++ [[made]])
      else (taken, acc ++ [own])).2

def extDocs (byKey : Std.HashMap Term Node) (doc : Node) : List ExtDoc :=
  let maps := (doc.sorted P.import).filterMap fun t => do
    let n ← byKey.get? t
    let ns ← mapNamespace n
    guard (namedDocument ns)
    return (t, n, ns)
  let named := (doc.sorted P.namespaceMap).filterMap fun t => do
    let n ← byKey.get? t
    let p ← n.lit? P.prefix
    let ns ← n.lit? P.namespace
    guard (documentRefPrefix.isPrefixOf p && namedDocument ns)
    return (p, ns)
  let keys := sortedStrings ((maps.map (withoutHash ·.2.2)) ++ (named.map (withoutHash ·.2)))
  let groups := keys.map fun k =>
    let mine := maps.filter fun m => withoutHash m.2.2 == k
    let called := named.filter fun m => withoutHash m.2 == k
    let base := ((sortedStrings (mine.map (·.2.2) ++ called.map (·.2))).head?).getD k
    (mine, base, sortedStrings (called.map (·.1)))
  let names := extNames (groups.map fun (_, base, given) => (base, given))
  (groups.zip names).map fun ((mine, base, given), names) =>
    let checksum :=
      let docSums := sortedChecksums (mine.filter (isDocumentMap ·.2.1) |>.flatMap
        fun m => writableHashes byKey m.2.1)
      match docSums.head? with
      | some s => some s
      | none =>
        let elems := mine.filter (!isDocumentMap ·.2.1)
        if elems.isEmpty then none
        else (sortedChecksums (intersectAll (elems.map fun m => writableHashes byKey m.2.1))).head?
    { base, names, hashed := !names.any given.contains, prefixes := given,
      maps := mine.map (·.1),
      elementIds := sortedStrings (mine.filterMap fun m => m.2.1.lit? P.externalSpdxId),
      checksum }

end Bomsmith.Spdx3To2
