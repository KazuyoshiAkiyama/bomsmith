import Bomsmith.Spdx3ToCdx.Rules

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf Bomsmith.Model
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx3To2 (isA sortOn)
open Bomsmith.CdxToSpdx3 (strOf)

def rename (iris : Std.HashMap Term Term) (t : Term) : Term := iris.getD t t

def renameTriple (names : Std.HashMap Term Term) (t : Triple) : Triple :=
  { t with subject := rename names t.subject, object := rename names t.object }

def blankDepth : Nat := 8

def blankNames (g : Graph) (creation? : Option Term) : Std.HashMap Term Term :=
  let content := g.foldl (init := (∅ : Std.HashMap Term (List (String × Term)))) fun m t =>
    let m := match t.object with
      | .bnode _ => m.insertIfNew t.object []
      | _ => m
    match t.subject with
    | .bnode _ => m.insert t.subject ((t.predicate, t.object) :: m.getD t.subject [])
    | _ => m
  let digestOf (p : String) (o : Term) : String := CdxToSpdx3.digest (p :: match o with
    | .iri s => ["iri", s]
    | .bnode s => ["blank", s]
    | .literal l d lang => ["literal", l, d] ++ lang.toList)
  let isBlank : Term → Bool | .bnode _ => true | _ => false
  let nodes : List (Term × List (String × Term) × List String) := content.toList.map fun (t, props) =>
    let (blanks, others) := props.partition fun (_, o) => isBlank o
    (t, blanks, others.map fun (p, o) => digestOf p o)
  let text (names : Std.HashMap Term Term) (blanks : List (String × Term)) (others : List String) : Term :=
    .bnode (CdxToSpdx3.digest (Spdx3To2.sortedStrings (others ++ blanks.map fun (p, o) => digestOf p (rename names o))))
  let (holders, leaves) := nodes.partition fun (_, blanks, _) => !blanks.isEmpty
  let start : Std.HashMap Term Term := .ofList (nodes.map fun (t, _) => (t, .bnode ""))
  let withLeaves (names : Std.HashMap Term Term) := leaves.foldl (init := names) fun m (t, _, others) => m.insert t (text ∅ [] others)
  let round (names : Std.HashMap Term Term) : Std.HashMap Term Term :=
    holders.foldl (init := names) fun m (t, blanks, others) => m.insert t (text names blanks others)
  let names := (List.range (blankDepth - 1)).foldl (fun names _ => round names) (withLeaves (round start))
  let names := match creation?.bind names.get? with
    | some shared => names.fold (init := ∅) fun m t n => m.insert t (if n == shared then .bnode "creationinfo" else n)
    | none => names
  g.foldl (init := names) fun m t =>
    if t.predicate == P.extension && content.contains t.object then
      m.insert t.object (.bnode ("extension of " ++ t.subject.key))
    else m

def placedAt (c : Ctx) : Nat → String → Placed → List (String × Placed)
  | 0, pointer, p => [(pointer, p)]
  | n + 1, pointer, p => (pointer, p) :: (c.children.getD p.node.subject []).zipIdx.flatMap fun (q, k) =>
      placedAt c n s!"{pointer}/components/{k}" q

def distinctTriples (g : Graph) : Graph :=
  (g.foldl (init := (([] : Graph), (∅ : Std.HashSet Triple))) fun (out, seen) t =>
    if seen.contains t then (out, seen) else (t :: out, seen.insert t)).1.reverse

structure BackIndex where
  licenses : Std.HashMap Term Term
  relationshipByEnds : Std.HashMap (Term × Term × String) Term
  annotationByParts : Std.HashMap (List Term) Term

def endKeysFromExactToNone (to : List Term) : List String :=
  ("all\x00" ++ "\x00".intercalate (Spdx3To2.sortedStrings (to.map (·.key)))) :: to.map ("one\x00" ++ ·.key) ++ [""]

def annotationKeys (iri subject statement : Term) (created agents : List Term) : List (List Term) :=
  [[iri, subject, statement], subject :: statement :: created ++ sortOn (·.key) agents, [subject, statement]]

def BackIndex.of (g : Graph) : BackIndex :=
  let g := distinctTriples g
  let valuesOf (p : String) : Std.HashMap Term (List Term) :=
    g.foldl (init := ∅) fun m t => if t.predicate == p then m.insert t.subject (t.object :: m.getD t.subject []) else m
  let types := valuesOf P.relationshipType
  let ends := valuesOf P.to
  let statements := valuesOf P.statement
  let infos := valuesOf P.creationInfo
  let created := valuesOf P.created
  let agents := valuesOf P.createdBy
  let ofPredicate (p : String) : List Triple := g.filter (·.predicate == p)
  let firstOf {κ : Type} [BEq κ] [Hashable κ] (rows : List (κ × Term)) : Std.HashMap κ Term :=
    rows.foldl (init := ∅) fun m (k, t) => m.insertIfNew k t
  { licenses := firstOf ((ofPredicate P.licenseExpression).map fun t => (t.object, t.subject)),
    relationshipByEnds := firstOf <| (ofPredicate P.from).flatMap fun t =>
      (types.getD t.subject []).flatMap fun type =>
        (endKeysFromExactToNone (ends.getD t.subject [])).map fun key => ((t.object, type, key), t.subject),
    annotationByParts := firstOf <| (ofPredicate P.subject).flatMap fun t =>
      let of (m : Std.HashMap Term (List Term)) := (infos.getD t.subject []).flatMap (m.getD · [])
      (statements.getD t.subject []).flatMap fun statement =>
        (annotationKeys t.subject t.object statement (of created) (of agents)).map (·, t.subject) }

def licenseIris (c : Ctx) (back : CdxToSpdx3.Ctx) (x : BackIndex) : List (Term × Term) :=
  c.input.nodes.filterMap fun n =>
    if isA n [C.customLicense] then some (n.subject, .iri (back.local (customId n)))
    else if isA n Spdx3To2.N.licenseClasses then do
      let l ← c.licenseOf? n.subject
      return (n.subject, ← x.licenses.get? (.literal l.expression Xsd.string none))
    else none

def renamedIris (c : Ctx) (back : CdxToSpdx3.Ctx) (graph : Graph) : Std.HashMap Term Term :=
  let x := BackIndex.of graph
  let i := c.input
  let own (n? : Option Node) (iri : String) : List (Term × Term) := n?.toList.map fun n => (n.subject, .iri iri)
  let place (pointer : String) (p : Placed) : List (Term × Term) :=
    (placedAt c nestedLevels pointer p).filterMap fun (pointer, p) =>
      (back.iriOfPointer.get? pointer).map fun iri => (p.node.subject, .iri iri)
  let actors := i.nodes.filterMap fun n =>
    if n.subject.iri?.isNone then none
    else [C.person, C.organization, C.tool, C.softwareAgent].find? (n.types == [·]) |>.bind fun cls =>
      (agentOf i n).map fun a =>
        (n.subject, Term.iri (CdxToSpdx3.agent back cls a.name (if cls == C.person then a.email else none)).1)
  let elements : Std.HashMap Term Term := .ofList <|
    own i.doc? back.docIri ++ own i.sbom? back.sbomIri ++
    c.root?.toList.flatMap (place "/metadata/component") ++
    c.components.zipIdx.flatMap (fun (p, k) => place s!"/components/{k}" p) ++ actors ++
    licenseIris c back x ++
    ((i.nodes.filter (hasEntry i · "bomsmith:cdx:nestedService")).filterMap fun n =>
      (n.subject.iri?.bind i.localName?).map fun name => (n.subject, .iri (back.local name))) ++
    (c.topLevelServices.zip (back.services.filter (!·.isNested))).map (fun ((n, _), x) => (n.subject, .iri x.iri)) ++
    ((vulnerabilityEntries c).zip back.vulnerabilities).reverse.map fun ((t, _), x) => (t, .iri x.iri)
  let renamed := rename elements
  let relationships := c.rels.filterMap fun r =>
    ((endKeysFromExactToNone (r.to.map renamed)).findSome? fun key => x.relationshipByEnds.get? (renamed r.frm, r.type, key)).map
      (r.node.subject, ·)
  let annotations := (i.nodes.filter (isA · [C.annotation])).filterMap fun n => do
    let info := i.nodesAt n P.creationInfo
    let iri := ((n.subject.iri?.bind i.localName?).map (Term.iri ∘ back.local)).getD n.subject
    let keys := annotationKeys iri (renamed (← (n.sorted P.subject).head?)) (← (n.sorted P.statement).head?)
      (info.flatMap (·.sorted P.created)) (info.flatMap fun x => (x.sorted P.createdBy).map renamed)
    return (n.subject, ← keys.findSome? x.annotationByParts.get?)
  let named := (relationships ++ annotations).foldl (init := elements) fun m (t, iri) => m.insert t iri
  let taken : Std.HashSet Term := named.fold (init := ∅) fun s t iri => if t == iri then s else s.insert iri
  i.nodes.foldl (init := named) fun m n =>
    if taken.contains n.subject && !named.contains n.subject then m.insert n.subject (.iri (n.subject.key ++ "\x00other")) else m

def writtenBase (inputBase : String) (fields : O) : String :=
  match strOf fields "serialNumber" with
  | some s => if CdxToSpdx3.isUuidUrn s then s ++ "#" else unnamed
  | none => unnamed
where
  unnamed := if "urn:bomsmith:cdx:".isPrefixOf inputBase then inputBase else "urn:bomsmith:cdx:#"

def reverse (c : Ctx) (fields : O) : CdxToSpdx3.Ctx := .within (writtenBase c.input.nsBase fields) fields

structure Returned where
  names : Std.HashMap Term Term
  triples : Std.HashSet Triple
  subjects : Std.HashSet Term
  collections : List Term
  root? : Option Term

def Returned.impliesMember (r : Returned) (t : Triple) : Bool :=
  r.collections.contains t.subject &&
  ((t.predicate == P.element && r.subjects.contains t.object) ||
   (t.predicate == P.rootElement && some t.object == r.root?))

def Returned.holds (r : Returned) (t : Triple) : Bool :=
  let t := renameTriple r.names t
  r.triples.contains t || r.impliesMember t

def returned (g : Graph) (c : Ctx) (fields : O) : Returned :=
  let back := reverse c fields
  let graph := CdxToSpdx3.toSpdx3 back
  let iris := renamedIris c back graph
  let blanks := blankNames (g.map (renameTriple iris)) (c.creation?.map (·.subject))
  let backNames := blankNames graph (some CdxToSpdx3.creationInfo)
  let triples := graph.map (renameTriple backNames)
  { names := blanks.fold (init := iris) fun m t n => m.insert t n,
    triples := .ofList triples, subjects := .ofList (triples.map (·.subject)),
    collections := [.iri back.docIri, .iri back.sbomIri],
    root? := c.root?.bind fun p => iris.get? p.node.subject }

structure Out where
  fields : O
  losses : List Triple
  otherIris : List (String × String)
  sharedCreation : Std.HashSet Term

def otherIri? (inputBase base : String) (iri back : String) : Option (String × String) :=
  let name? := if inputBase.isPrefixOf iri then some (iri.drop inputBase.length).toString else none
  let bothGenerated := name?.any isGeneratedName && isGeneratedName (back.drop base.length).toString
  if bothGenerated || name?.map (base ++ ·) == some back || iri == back then none else some (iri, back)

def mergedNames (i : Input) (names : Std.HashMap Term Term) : List (Term × Term) :=
  let named := i.nodes.filterMap fun n =>
    if n.subject.iri?.isNone || isA n relationshipClasses then none else (names.get? n.subject).map (n.subject, ·)
  let count : Std.HashMap Term Nat := named.foldl (init := ∅) fun m (_, t) => m.insert t (m.getD t 0 + 1)
  named.filter fun (n, t) => count.getD t 0 > 1 && n != t

def convert (g : Graph) (m : Nodes) (usesKept : Bool := true) : Out :=
  let c := Ctx.of (.of m usesKept)
  let fields := documentFields c
  let r := returned g c fields
  let inputBase := c.input.nsBase
  let base := writtenBase inputBase fields
  let merged : Std.HashMap Term Term := .ofList (mergedNames c.input r.names)
  { fields, losses := g.filter (!r.holds ·),
    otherIris := (if base == inputBase then [] else [(inputBase, base)]) ++ c.input.nodes.filterMap fun n => do
      let back ← r.names.get? n.subject
      guard (r.subjects.contains back)
      let (iri, other) := (← n.subject.iri?, ← back.iri?)
      if merged.contains n.subject then some (iri, other) else otherIri? inputBase base iri other,
    sharedCreation := r.names.fold (init := ∅) fun s t n => if n == CdxToSpdx3.creationInfo then s.insert t else s }

def toCdx (g : Graph) (usesKept : Bool) : Option Out := (Rdf.decode g).map (convert g · usesKept)

end Bomsmith.Spdx3ToCdx
