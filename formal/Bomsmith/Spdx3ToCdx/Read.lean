import Bomsmith.CdxToSpdx3.Rules
import Bomsmith.Spdx2.Project
import Bomsmith.Convert.Sha256
import Bomsmith.Spdx3To2.Names

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf Bomsmith.Model
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx3To2 (isA sortOn sortedStrings N.packageClasses N.collectionClasses)

structure Input where
  nodes : List Node
  byKey : Std.HashMap Term Node
  doc? : Option Node
  sbom? : Option Node
  nsBase : String

def Input.node? (i : Input) (t : Term) : Option Node := i.byKey.get? t

def Input.nodesAt (i : Input) (n : Node) (p : String) : List Node := (n.sorted p).filterMap i.node?

def Input.of (m : Nodes) : Input :=
  let nodes := sortOn (·.subject.key) m.nodes
  let byKey := nodes.foldl (init := (∅ : Std.HashMap Term Node)) fun b n => b.insert n.subject n
  let doc? := nodes.find? (isA · [C.spdxDocument])
  let sboms := match doc? with
    | some d => (d.sorted P.rootElement).filterMap byKey.get?
    | none => nodes
  { nodes, byKey, doc?, sbom? := sboms.find? (isA · [C.sbom]),
    nsBase := Spdx2.namespaceOf m (Spdx2.documentNode? m) }

def entries (i : Input) (n : Node) : List (String × Option String) :=
  sortOn (fun (k, v) => k ++ "\x00" ++ v.getD "") <|
    (i.nodesAt n P.extension).flatMap fun x => (i.nodesAt x P.cdxProperty).filterMap fun e =>
      (e.lit? P.cdxPropName).map (·, e.lit? P.cdxPropValue)

def keptValues (i : Input) (n : Node) : O :=
  (entries i n).filterMap fun (k, v) =>
    if CdxToSpdx3.keptPrefix.isPrefixOf k then
      (v.bind fun s => ((Lean.Json.parse s).toOption.bind fun j => (ofJson j).toOption)).map
        ((k.drop CdxToSpdx3.keptPrefix.length).toString, ·)
    else none

def hasEntry (i : Input) (n : Node) (name : String) : Bool := (entries i n).any (·.1 == name)

def isComponent (i : Input) (n : Node) : Bool :=
  n.subject.iri?.isSome && isA n (C.file :: N.packageClasses) &&
  !hasEntry i n "bomsmith:cdx:service" && !hasEntry i n "bomsmith:cdx:nestedService"

def isGeneratedName (name : String) : Bool :=
  "bomsmith-".isPrefixOf name && name.length == 25 && CdxToSpdx3.isHex (name.drop 9).toString

def hexValue (c : Char) : Option Nat :=
  let i := "0123456789ABCDEF".toList.idxOf c.toUpper
  if i < 16 then some i else none

def percentDecode (s : String) : String :=
  let rec go : List UInt8 → List UInt8
    | 37 :: a :: b :: rest =>
      match hexValue (Char.ofNat a.toNat), hexValue (Char.ofNat b.toNat) with
      | some x, some y => UInt8.ofNat (16 * x + y) :: go rest
      | _, _ => 37 :: go (a :: b :: rest)
    | b :: rest => b :: go rest
    | [] => []
  (String.fromUTF8? ⟨(go s.toUTF8.toList).toArray⟩).getD s

def Input.localName? (i : Input) (iri : String) : Option String :=
  if i.nsBase.isPrefixOf iri then some (iri.drop i.nsBase.length).toString else none

def Input.refOf (i : Input) (iri : String) : String := ((i.localName? iri).map percentDecode).getD iri

def relationshipsWithoutRef : List V.RelationshipType := [.contains, .hasDeclaredLicense, .hasConcludedLicense]

def referredIris (i : Input) : Std.HashSet Term :=
  i.nodes.foldl (init := ∅) fun s n =>
    if (n.values P.relationshipType).any fun t => relationshipsWithoutRef.any (Term.iri ·.iri == t) then s
    else (n.values P.from ++ n.values P.to ++ n.values P.subject).foldl (·.insert ·) s

structure Placed where
  node : Node
  iri : String
  bomRef : Option String

def placeStep (i : Input) (referred : Std.HashSet Term) (acc : List Placed × Std.HashSet String) (n : Node) :
    List Placed × Std.HashSet String :=
  let iri := n.subject.key
  let isUnnamed := ((i.localName? iri).any isGeneratedName) && !referred.contains n.subject
  match if isUnnamed then none else [i.refOf iri, iri].find? (!acc.2.contains ·) with
  | some ref => ({ node := n, iri, bomRef := some ref } :: acc.1, acc.2.insert ref)
  | none => ({ node := n, iri, bomRef := none } :: acc.1, acc.2)

def placeKey (i : Input) (p : Placed) : String :=
  match CdxToSpdx3.strOf (keptValues i p.node) "bom-ref" with
  | some ref => "\x00".intercalate [ref, "1", p.iri]
  | none => "\x00".intercalate [p.bomRef.getD p.iri, "0", p.iri]

def place (i : Input) : List Placed :=
  sortOn (placeKey i)
    ((i.nodes.filter (isComponent i)).foldl (placeStep i (referredIris i)) ([], ∅)).1

def rootIris (i : Input) : List Term :=
  let own := (i.doc?.map (·.sorted P.rootElement)).getD []
  own ++ (i.sbom?.map (·.sorted P.rootElement)).getD []

structure Ctx where
  input : Input
  root? : Option Placed
  components : List Placed

def Ctx.of (i : Input) : Ctx :=
  let placed := place i
  let hasNoRoot := i.doc?.any (hasEntry i · "bomsmith:cdx-roots")
  let root? := if hasNoRoot then none else
    (rootIris i).findSome? fun t => placed.find? (·.node.subject == t)
  { input := i, root?, components := placed.filter fun p => !root?.any (·.iri == p.iri) }

end Bomsmith.Spdx3ToCdx
