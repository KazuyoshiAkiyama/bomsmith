import Bomsmith.Spdx3To2.Licenses
import Bomsmith.CdxToSpdx3.Rules
import Bomsmith.Spdx2.Project
import Bomsmith.Convert.Sha256
import Bomsmith.Spdx3To2.Names

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf Bomsmith.Model Bomsmith.Mapping.Cdx
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx3To2 (isA sortOn sortedStrings N.packageClasses N.collectionClasses)

structure Input where
  nodes : List Node
  byKey : Std.HashMap Term Node
  doc? : Option Node
  sbom? : Option Node
  nsBase : String
  usesKept : Bool

def Input.node? (i : Input) (t : Term) : Option Node := i.byKey.get? t

def Input.nodesAt (i : Input) (n : Node) (p : String) : List Node := (n.sorted p).filterMap i.node?

def Input.of (m : Nodes) (usesKept : Bool) : Input :=
  let nodes := sortOn (·.subject.key) m.nodes
  let byKey := nodes.foldl (init := (∅ : Std.HashMap Term Node)) fun b n => b.insert n.subject n
  let doc? := nodes.find? (isA · [C.spdxDocument])
  let sboms := match doc? with
    | some d => (d.sorted P.rootElement).filterMap byKey.get?
    | none => nodes
  { nodes, byKey, doc?, sbom? := sboms.find? (isA · [C.sbom]),
    nsBase := Spdx2.namespaceOf m (Spdx2.documentNode? m), usesKept }

def entries (i : Input) (n : Node) : List (String × Option String) :=
  sortOn (fun (k, v) => k ++ "\x00" ++ v.getD "") <|
    (i.nodesAt n P.extension).flatMap fun x => (i.nodesAt x P.cdxProperty).filterMap fun e =>
      (e.lit? P.cdxPropName).map (·, e.lit? P.cdxPropValue)

def keptValues (i : Input) (n : Node) : O :=
  (entries i n).filterMap fun (k, v) =>
    if i.usesKept && CdxToSpdx3.keptPrefix.isPrefixOf k then
      (v.bind fun s => ((parseSbom s).toOption.bind fun j => (ofJson j).toOption)).map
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

def vexStatuses : List VexStatus := [.affected, .notAffected, .fixed, .underInvestigation]

def relationshipClasses : List String :=
  [C.relationship, C.lifecycleScopedRelationship] ++ vexStatuses.map (·.toClass.iri)

structure Rel where
  node : Node
  frm : Term
  type : Term
  to : List Term

def relOf? (n : Node) : Option Rel := do
  guard (isA n relationshipClasses)
  let frm ← (n.sorted P.from).head?
  let type ← (n.sorted P.relationshipType).head?
  return { node := n, frm, type, to := n.sorted P.to }

def Rel.is (r : Rel) (t : V.RelationshipType) : Bool := r.type == .iri t.iri

def rootIris (i : Input) : List Term :=
  let own := (i.doc?.map (·.sorted P.rootElement)).getD []
  own ++ (i.sbom?.map (·.sorted P.rootElement)).getD []

def rootNode? (i : Input) : Option Node :=
  if i.doc?.any (hasEntry i · "bomsmith:cdx-roots") then none
  else (rootIris i).findSome? fun t => (i.node? t).filter (isComponent i)

def nestsUnderMetadata (i : Input) (root : Node) : Bool := hasEntry i root "bomsmith:cdx-nested-in-metadata"

def irisNeedingRef (i : Input) (rels : List Rel) : Std.HashSet Term :=
  let start : Std.HashSet Term := match rootNode? i with
    | some r => if !nestsUnderMetadata i r && rels.any (fun x => x.is .contains && x.frm == r.subject) then {r.subject} else ∅
    | none => ∅
  i.nodes.foldl (init := start) fun s n =>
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
  match if isUnnamed then none else ([i.refOf iri].filter (CdxToSpdx3.bomLink? · |>.isNone) ++ [iri]).find? (!acc.2.contains ·) with
  | some ref => ({ node := n, iri, bomRef := some ref } :: acc.1, acc.2.insert ref)
  | none => ({ node := n, iri, bomRef := none } :: acc.1, acc.2)

def placeKey (i : Input) (p : Placed) : String :=
  match CdxToSpdx3.strOf (keptValues i p.node) "bom-ref" with
  | some ref => "\x00".intercalate [ref, "1", p.iri]
  | none => "\x00".intercalate [p.bomRef.getD p.iri, "0", p.iri]

def place (i : Input) (rels : List Rel) : List Placed :=
  sortOn (placeKey i)
    ((i.nodes.filter (isComponent i)).foldl (placeStep i (irisNeedingRef i rels)) ([], ∅)).1

def uniqueParents (placed : Std.HashSet Term) (rels : List Rel) : Std.HashMap Term (Option Term) :=
  rels.foldl (init := ∅) fun m r =>
    if !r.is .contains || !placed.contains r.frm then m else
    r.to.foldl (init := m) fun m t =>
      if !placed.contains t then m
      else m.insert t (if (m.getD t (some r.frm)) == some r.frm then some r.frm else none)

def nestedLevels : Nat := ({} : Limits).depth * 3 / 8

def reachesTop (uniqueParents : Std.HashMap Term (Option Term)) (root? : Option Term) : Nat → Term → Bool
  | 0, _ => false
  | n + 1, t => match (uniqueParents.get? t).join with
    | none => true
    | some p => some p == root? || reachesTop uniqueParents root? n p

def customId (n : Node) : String :=
  CdxToSpdx3.licenseRef ((n.lit? P.name).getD "") ((n.lit? P.licenseText).filter (!·.isEmpty))

structure Ctx where
  input : Input
  rels : List Rel
  root? : Option Placed
  components : List Placed
  children : Std.HashMap Term (List Placed)
  topLevelServices : List (Node × O)
  vulnerabilities : List (Node × Option O)
  topLevelInRoot : Std.HashSet Term
  refs : Std.HashMap Term (Option String)
  elementRefs : Std.HashSet String
  relsFrom : Std.HashMap Term (List Rel)
  relsTo : Std.HashMap Term (List Rel)
  licenseEnv : Spdx3To2.LicEnv
  specVersion : String

def Ctx.of (i : Input) : Ctx :=
  let rels := i.nodes.filterMap relOf?
  let placed := place i rels
  let root? := (rootNode? i).bind fun r => placed.find? (·.node.subject == r.subject)
  let rootTerm? := root?.map (·.node.subject)
  let up := uniqueParents (.ofList (placed.map (·.node.subject))) rels
  let nests := root?.any fun r => nestsUnderMetadata i r.node
  let parentOf (p : Placed) : Option Term :=
    let t := p.node.subject
    ((up.get? t).join).filter fun _ => reachesTop up rootTerm? nestedLevels t
  let rest := placed.filter fun p => some p.node.subject != rootTerm?
  let (nested, top) := rest.partition fun p => (parentOf p).any fun q => nests || some q != rootTerm?
  let bomRefs : Std.HashSet String := .ofList (placed.filterMap (·.bomRef))
  let written (p : Placed) : Option String := match CdxToSpdx3.strOf (keptValues i p.node) "bom-ref" with
    | some ref => if bomRefs.contains ref && p.bomRef != some ref then none else some ref
    | none => p.bomRef
  let keptObject (n : Node) (key : String) : Option O := match (keptValues i n).get? key with
    | some (.obj o) => some o
    | _ => none
  let byRef (n : Node) (fields? : Option O) : String := ((fields?.bind (CdxToSpdx3.strOf · "bom-ref")).getD "") ++ "\x00" ++ n.subject.key
  let services := sortOn (fun (n, o) => byRef n (some o)) <| (i.nodes.filter (isA · N.packageClasses)).filterMap fun n =>
    (keptObject n "service").map (n, ·)
  let vulnerabilities := sortOn (fun (n, o) => byRef n o) <|
    (i.nodes.filter (isA · [Class.security_Vulnerability.iri])).map fun n => (n, keptObject n "vulnerability")
  let writtenServices := (CdxToSpdx3.flattenList "services" "" false 0
    (CdxToSpdx3.topTrees "services" [("services", .arr (services.map (.obj ·.2)))])).filterMap fun r => CdxToSpdx3.strOf r.fields "bom-ref"
  let isWritten : String → Bool := (Std.HashSet.ofList writtenServices).contains
  let needed := irisNeedingRef i rels
  let ownRef (n : Node) : Option String :=
    let iri := n.subject.key
    if ((i.localName? iri).any isGeneratedName) && !needed.contains n.subject then none else some (i.refOf iri)
  let nestedServices := (i.nodes.filter fun n => isA n N.packageClasses && hasEntry i n "bomsmith:cdx:nestedService").filterMap fun n =>
    ((ownRef n).filter isWritten).map fun ref => (n.subject, some ref)
  let vulnerabilityRef (n : Node) : Option String :=
    (ownRef n).map fun ref => if bomRefs.contains ref || isWritten ref then n.subject.key else ref
  let refs : Std.HashMap Term (Option String) := .ofList (placed.map (fun p => (p.node.subject, written p)) ++ services.map (fun (n, o) => (n.subject, CdxToSpdx3.strOf o "bom-ref")) ++
      nestedServices ++ vulnerabilities.map fun (n, o) => (n.subject, match o with
        | some o => CdxToSpdx3.strOf o "bom-ref"
        | none => vulnerabilityRef n))
  { input := i, rels, root?, components := top, topLevelServices := services, vulnerabilities,
    children := nested.reverse.foldl (init := ∅) fun m p => match parentOf p with
      | some q => m.insert q (p :: m.getD q [])
      | none => m
    topLevelInRoot := .ofList ((top.filter fun p => (parentOf p).isSome).map (·.node.subject)),
    refs, elementRefs := .ofList (refs.toList.filterMap (·.2)),
    relsTo := rels.reverse.foldl (init := ∅) fun m r => r.to.foldl (init := m) fun m t => m.insert t (r :: m.getD t []),
    relsFrom := rels.reverse.foldl (init := ∅) fun m r => m.insert r.frm (r :: m.getD r.frm []),
    licenseEnv := { byKey := i.byKey, customIds := .ofList ((i.nodes.filter (isA · [C.customLicense])).map fun n => (n.subject, customId n)) },
    specVersion := if (i.doc?.bind fun d => CdxToSpdx3.strOf (keptValues i d) "specVersion") == some "1.7" then "1.7" else "1.6" }

def Ctx.ref? (c : Ctx) (t : Term) : Option String :=
  match c.refs.get? t with
  | some r => r
  | none => t.iri?.filter fun iri => (c.input.node? t).isNone && CdxToSpdx3.bomLink? iri == some iri

end Bomsmith.Spdx3ToCdx
