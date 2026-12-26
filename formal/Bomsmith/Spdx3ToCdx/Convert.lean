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
  let text (names : Std.HashMap Term Term) (props : List (String × Term)) : Term :=
    .bnode (CdxToSpdx3.digest (Spdx3To2.sortedStrings (props.map fun (p, o) =>
      CdxToSpdx3.digest (p :: match rename names o with
        | .iri s => ["iri", s]
        | .bnode s => ["blank", s]
        | .literal l d lang => ["literal", l, d] ++ lang.toList))))
  let round (names : Std.HashMap Term Term) : Std.HashMap Term Term :=
    content.fold (init := ∅) fun m t props => m.insert t (text names props)
  let start : Std.HashMap Term Term := content.fold (init := ∅) fun m t _ => m.insert t (.bnode "")
  let names := (List.range blankDepth).foldl (fun names _ => round names) start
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

structure BackIndex where
  licenses : Std.HashMap Term Term
  relationshipByFromTypeTo : Std.HashMap (Term × Term × Option Term) Term

def BackIndex.of (g : Graph) : BackIndex :=
  let valuesOf (p : String) : Std.HashMap Term (List Term) :=
    g.foldl (init := ∅) fun m t => if t.predicate == p then m.insert t.subject (t.object :: m.getD t.subject []) else m
  let types := valuesOf P.relationshipType
  let ends := valuesOf P.to
  g.foldl (init := ⟨∅, ∅⟩) fun x t =>
    if t.predicate == P.licenseExpression then { x with licenses := x.licenses.insertIfNew t.object t.subject }
    else if t.predicate == P.from then
      (types.getD t.subject []).foldl (init := x) fun x type =>
        (none :: (ends.getD t.subject []).map some).foldl (init := x) fun x to =>
          { x with relationshipByFromTypeTo := x.relationshipByFromTypeTo.insertIfNew (t.object, type, to) t.subject }
    else x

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
    licenseIris c back x
  c.rels.foldl (init := elements) fun m r =>
    match (r.to.map (some ∘ rename elements) ++ [none]).findSome? fun to =>
        x.relationshipByFromTypeTo.get? (rename elements r.frm, r.type, to) with
    | some iri => m.insert r.node.subject iri
    | none => m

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

def convert (g : Graph) (m : Nodes) : Out :=
  let c := Ctx.of (.of m)
  let fields := documentFields c
  let r := returned g c fields
  let inputBase := c.input.nsBase
  let base := writtenBase inputBase fields
  { fields, losses := g.filter (!r.holds ·),
    otherIris := (if base == inputBase then [] else [(inputBase, base)]) ++ c.input.nodes.filterMap fun n => do
      let back ← r.names.get? n.subject
      guard (r.subjects.contains back)
      otherIri? inputBase base (← n.subject.iri?) (← back.iri?),
    sharedCreation := r.names.fold (init := ∅) fun s t n => if n == CdxToSpdx3.creationInfo then s.insert t else s }

def toCdx (g : Graph) : Option Out := (Rdf.decode g).map (convert g)

end Bomsmith.Spdx3ToCdx
