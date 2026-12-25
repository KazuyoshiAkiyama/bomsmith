import Bomsmith.Spdx3To2.Ids
import Bomsmith.Spdx2.Project
import Bomsmith.Convert.Hash

/-!
External documents (D6; `docs/conversion-rules.md` section 11, "External documents"): the `import` maps of the document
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

def intersectAll {α : Type} [BEq α] : List (List α) → List α
  | [] => []
  | l :: ls => ls.foldl (fun acc m => acc.filter m.contains) l

/-- The `DocumentRef-` names of each namespace, by the rule of `assignIds` (contract section
16): first each prefix of a `NamespaceMap`, which the first namespace in code point order keeps when
two hold it; then, for each namespace with no prefix left, in code point order, the first name made from
the namespace that no namespace holds and that is not in `reserved` (`docs/p1/e4-contract.md` section 17). -/
def extNames (prefixes : List (String × List String)) (reserved : List String) : List (List String) :=
  let (taken, kept) := prefixes.foldl (init := ((∅ : Std.HashSet String), ([] : List (List String))))
    fun (taken, kept) (_, ps) =>
      let own := ps.filter (!taken.contains ·)
      (own.foldl (·.insert ·) taken, own :: kept)
  ((prefixes.zip kept.reverse).foldl (init := (reserved.foldl (·.insert ·) taken, ([] : List (List String))))
    fun (taken, acc) ((base, _), own) =>
      if own.isEmpty then
        let made := freshId taken "DocumentRef" base (taken.size + 1) 0
        (taken.insert made, [made] :: acc)
      else (taken, own :: acc)).2.reverse

def groupBy {α : Type} (key : α → String) (l : List α) : Std.HashMap String (List α) :=
  l.foldr (init := ∅) fun a m => m.alter (key a) fun as => some (a :: as.getD [])

def extDocs (byKey : Std.HashMap Term Node) (reserved : List String) (doc : Node) : List ExtDoc :=
  let maps := (doc.sorted P.import).filterMap fun t => do
    let n ← byKey.get? t
    guard (isA n [C.externalMap])
    let ns ← mapNamespace n
    guard (namedDocument ns)
    return (t, n, ns)
  let named := (doc.sorted P.namespaceMap).filterMap fun t => do
    let n ← byKey.get? t
    guard (isA n [C.namespaceMap])
    let p ← n.lit? P.prefix
    let ns ← n.lit? P.namespace
    guard (documentRefPrefix.isPrefixOf p && namedDocument ns)
    return (p, ns)
  let keys := sortedStrings ((maps.map (withoutHash ·.2.2)) ++ (named.map (withoutHash ·.2)))
  let mapsOf := groupBy (withoutHash ·.2.2) maps
  let namedOf := groupBy (withoutHash ·.2) named
  let groups := keys.map fun k =>
    let mine := mapsOf.getD k []
    let called := namedOf.getD k []
    let base := ((sortedStrings (mine.map (·.2.2) ++ called.map (·.2))).head?).getD k
    (mine, base, sortedStrings (called.map (·.1)))
  let names := extNames (groups.map fun (_, base, given) => (base, given)) reserved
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

/-- The reference of each external element that `iris` names (D6, D8, contract
section 16), and the identifier made for it, if any. An IRI belongs to the external document with the
longest namespace that starts it, and otherwise to the document of the map whose `externalSpdxId`
it is. The local part is `SPDXRef-DOCUMENT` or the identifier under the namespace, and otherwise
one made by `assignIds`, so that no two elements of one document share one. -/
def extReferences (exts : List ExtDoc) (iris : List String) : Std.HashMap String (String × Option String) :=
  let bases : Std.HashSet String := .ofList (exts.map (·.base))
  let lengths : List Nat := (Std.HashSet.ofList (exts.map (·.base.length))).toList.mergeSort (· ≥ ·)
  let byElement : Std.HashMap String ExtDoc :=
    exts.foldl (init := ∅) fun m e => e.elementIds.foldl (fun m i => m.insert i e) m
  let owner (s : String) : Option String :=
    (lengths.findSome? fun n => bases.get? (s.take n).toString).orElse fun _ => (byElement.get? s).map (·.base)
  let owned := groupBy (·.1) <| (sortedStrings iris).filterMap fun s => (owner s).map (·, s)
  exts.foldl (init := ∅) fun m e =>
    let name := e.names.headD ""
    let (docs, elems) := ((owned.getD e.base []).map (·.2)).partition
      (· == e.base ++ "SPDXRef-DOCUMENT")
    let m := docs.foldl (fun m s => m.insert s (name ++ ":SPDXRef-DOCUMENT", none)) m
    let (ids, made) := assignIds e.base "SPDXRef" (elems.map fun s => (Term.iri s, s))
    elems.foldl (init := m) fun m s =>
      match ids.get? (.iri s) with
      | some l => m.insert s (name ++ ":" ++ l, if made.any (·.1 == .iri s) then some l else none)
      | none => m

end Bomsmith.Spdx3To2
