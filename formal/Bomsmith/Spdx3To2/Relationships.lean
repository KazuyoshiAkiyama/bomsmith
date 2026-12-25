import Bomsmith.Spdx3To2.LicenseNodes
import Bomsmith.Spdx3To2.Elements
import Bomsmith.Mapping.Relationship
import Bomsmith.Spdx3To2.Retreat
import Bomsmith.Spdx2To3.Convert

/-!
Relationships (D10; `docs/conversion-rules.md` section 11, "Relationships" and "Licenses"): the SPDX 2.3 type is the row
of the table of `Mapping/Relationship.lean` that reads back to the SPDX 3 type,
one relationship is written for each `to` and each comment, and the licenses
of an element come from the relationships `hasConcludedLicense` and
`hasDeclaredLicense`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Mapping Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Convert
open Bomsmith.Spdx2To3 (ctorName localName retreatedText shortTerm)
open Bomsmith.Spdx2To3.Terms

/-- The reference of a relationship end, and the identifier generated from a hash
when an external element has no SPDX 2.3 identifier. -/
structure EndRes where
  text : Option String
  idLoss : Option String := none

/-- The external element (D6, D8, `extReferences`). -/
def Ctx.extEnd (c : Ctx) (s : String) : EndRes :=
  match c.extEnds.get? s with
  | some (r, h) => ⟨some r, h⟩
  | none => ⟨none, none⟩

/-- D8 and D10: the reference SPDX 2.3 writes for an end. An element with a type that is
not in the output, and a term with no node that is not an external document's, cannot be written. -/
def Ctx.endOf (c : Ctx) (t : Term) : EndRes :=
  if c.isDocument t then ⟨some "SPDXRef-DOCUMENT", none⟩
  else match c.ids.get? t with
    | some id => ⟨some id, none⟩
    | none =>
      if t == .iri I.noneElement then ⟨some "NONE", none⟩
      else if t == .iri I.noAssertionElement then ⟨some "NOASSERTION", none⟩
      else if (c.node? t).any (!·.types.isEmpty) then ⟨none, none⟩
      else match t with
        | .iri s => c.extEnd s
        | _ => ⟨none, none⟩

structure RelParts where
  frm : Option Term
  tos : List Term
  type : Option String
  scope : Option String
  comments : List String

def RelParts.of (n : Node) : RelParts :=
  { frm := n.first? P.from, tos := n.sorted P.to, type := n.text? P.relationshipType,
    scope := n.text? P.scope, comments := n.lits P.comment }

structure Plan where
  written : List Relationship := []
  losses : List (LossKind × String) := []
  generatedIds : List String := []
  restored : Option (List Relationship) := none

def Ctx.plan (c : Ctx) (p : RelParts) : Plan :=
  let missing : List (LossKind × String) :=
    (if p.frm.isNone then [(.unsupportedElement, "no from")] else []) ++
    (if p.tos.isEmpty then [(.unsupportedElement, "no to")] else []) ++
    (if p.type.isNone then [(.unsupportedElement, "no relationshipType")] else [])
  match p.frm, p.type with
  | some f, some ty =>
    if !missing.isEmpty then { losses := missing } else
    let (rows, dropped) := relRows ty p.scope
    let scopeSuffix := (p.scope.map (" " ++ localName ·)).getD ""
    let scopeLoss : List (LossKind × String) :=
      if dropped && !rows.isEmpty then [(.unsupportedProperty, "scope " ++ p.scope.getD "")] else []
    if rows.isEmpty then { losses := [(.relationshipType, localName ty ++ scopeSuffix)] }
    else
      let fe := c.endOf f
      match fe.text with
      | none =>
        let n := p.tos.length
        { losses := scopeLoss ++ [(.unsupportedElement,
            if n ≥ 2 then s!"from {c.unit f} ({n} targets)" else "from " ++ c.unit f)] }
      | some ftext =>
        let comments : List (Option String) :=
          if p.comments.isEmpty then [none] else p.comments.map some
        let step (t : Term) : Plan :=
          let te := c.endOf t
          match te.text with
          | none => { losses := [(.unsupportedElement, "to " ++ c.unit t)] }
          | some ttext =>
            match pickRow rows ftext ttext with
            | none => { losses := [(.relationshipType, localName ty ++ scopeSuffix)] }
            | some (r, a, b) =>
              { written := comments.map fun comment =>
                  { spdxElementId := a, relationshipType := ctorName r, relatedSpdxElement := b, comment },
                generatedIds := fe.idLoss.toList ++ te.idLoss.toList }
        let plans := p.tos.map step
        { written := plans.flatMap (·.written), losses := scopeLoss ++ plans.flatMap (·.losses),
          generatedIds := plans.flatMap (·.generatedIds) }
  | _, _ => { losses := missing }

def hasConcluded : String := V.RelationshipType.hasConcludedLicense.iri
def hasDeclared : String := V.RelationshipType.hasDeclaredLicense.iri
def containsType : String := V.RelationshipType.contains.iri

def relKey (r : Relationship) : String :=
  r.spdxElementId ++ "\x1f" ++ r.relationshipType ++ "\x1f" ++ r.relatedSpdxElement ++ "\x1f" ++
    r.comment.getD ""

/-- A relationship that only repeats `snippetFromFile` (`docs/conversion-rules.md` section 11,
"Snippets"). -/
def isSnippetContains (c : Ctx) (n : Node) : Bool :=
  isA n N.relationshipClasses && n.values P.relationshipType == [.iri containsType] &&
  onlyProps n [P.from, P.to, P.relationshipType, P.creationInfo] &&
  match n.sorted P.from, n.sorted P.to with
  | [f], [s] =>
    c.written.get? s == some .snippet && (c.node? s).any (·.first? P.snippetFromFile == some f)
  | _, _ => false

inductive RelKind where
  | distributionFiles
  | license (concluded : Bool) (owner : Term)
  | snippetContains
  | general

def Ctx.relKind (c : Ctx) (n : Node) : RelKind :=
  if c.distributionRels.contains n.subject then .distributionFiles
  else if isSnippetContains c n then .snippetContains
  else
    match n.text? P.relationshipType, n.first? P.from with
    | some ty, some f =>
      if (ty == hasConcluded || ty == hasDeclared) && c.written.contains f then
        .license (ty == hasConcluded) f
      else .general
    | _, _ => .general

/-- A relationship that a field of its owner holds, or that is not written. -/
def fieldRelationshipRules : List (PropRule Unit) :=
  [{ predicate := P.from, target := "(the owner of the field)", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.from vs; pure a },
   readElsewhere P.to "(the value of the field)",
   { predicate := P.relationshipType, target := "(the field)", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.relationshipType vs; pure a },
   creationRule]

def entryProperties : List String :=
  [P.from, P.to, P.relationshipType, P.scope, P.completeness, P.comment]

def Ctx.referenceDoc (c : Ctx) : Doc :=
  { spdxVersion := "", dataLicense := "", spdxId := documentId, name := "", creationInfo := {},
    documentNamespace := c.ns,
    externalDocumentRefs := c.exts.flatMap fun e => e.names.map fun name =>
      { externalDocumentId := name, spdxDocument := e.base } }

def externalLocalPart? (r : String) : Option String :=
  if documentRefPrefix.isPrefixOf r then (Spdx2To3.splitColon r).map (·.2) else none

/-- Each end of an entry is a reference that SPDX 2.3 writes for an end of `n`, up to the name of the document. -/
def Ctx.namesEndsOf (c : Ctx) (n : Node) (entries : List Relationship) : Bool :=
  let ends := (n.values P.from ++ n.values P.to).filterMap (c.endOf · |>.text)
  let named (r : String) := ends.contains r ||
    (externalLocalPart? r).any fun l => ends.any fun x => (externalLocalPart? x).getD x == l
  entries.all fun r => named r.spdxElementId && named r.relatedSpdxElement

/-- The conversion to SPDX 3 of the entries gives one node, with the values that `n` has. -/
def Ctx.regenerates (c : Ctx) (n : Node) (entries : List Relationship) : Bool :=
  let e3 := Spdx2To3.Ctx.ofDoc c.referenceDoc
  let made := entries.map fun r =>
    (Spdx2To3.relationshipRule e3 (.relationship r) r).triples.filter (entryProperties.contains ·.predicate)
  made.all (!·.isEmpty) && (made.flatten.map (·.subject)).eraseDups.length == 1 &&
  entryProperties.all fun p =>
    sortedTerms ((made.flatten.filter (·.predicate == p)).map (·.object)) == n.sorted p

def retreatRule : PropRule Plan :=
  { predicate := P.extension, target := "(the retreated entry)", losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      if a.written.isEmpty then return a
      let found ← readRetreated c site vs
      let read := found.map fun x =>
        if x.name == Spdx2To3.retreatedRelationship then
          ((parseRetreated x.value >>= Relationship.read).toOption).filter (retreatedText ·.write == x.value)
        else none
      let entries := read.filterMap id
      if !entries.isEmpty && c.regenerates n entries && c.namesEndsOf n entries then
        for (x, r) in found.zip read do
          if r.isNone then propLoss c x.site P.cdxProperty x.node
        return { a with restored := some entries }
      for x in found do propLoss c x.site P.cdxProperty x.node
      return a }

def relRules : List (PropRule Plan) :=
  [{ predicate := P.from, target := "spdxElementId, relatedSpdxElement", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.from vs; pure a },
   readElsewhere P.to "relatedSpdxElement, spdxElementId",
   { predicate := P.relationshipType, target := "relationshipType",
     losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.relationshipType vs; pure a },
   { predicate := P.scope, target := "relationshipType", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.scope vs; pure a },
   literalsReadElsewhere P.comment "comment",
   { predicate := P.completeness, target := "(none: NONE or NOASSERTION)",
     losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do
       unless a.written.isEmpty do
         for v in vs do
           let ok := a.written.all fun r =>
             (v.text == V.RelationshipCompleteness.complete.iri && r.relatedSpdxElement == "NONE") ||
             (v.text == V.RelationshipCompleteness.noAssertion.iri && r.relatedSpdxElement == "NOASSERTION")
           unless ok do propLoss c site P.completeness v
       return a },
   retreatRule,
   creationRule]

def readRelationship (c : Ctx) (n : Node) : M Plan := do
  let plan := c.plan (RelParts.of n)
  for (k, d) in plan.losses do
    if k == .unsupportedElement && plan.written.isEmpty then addNodeLoss n.subject d else addLoss k n.subject d
  for i in plan.generatedIds do addLoss .generatedIdentifier n.subject i
  let plan ← readNode relRules c (Site.of n) n plan (unruled := if plan.written.isEmpty then .readElsewhere else .lost)
    (says := if (n.first? P.scope).isSome && !plan.losses.any (·.2.startsWith "scope ") then
      C.lifecycleScopedRelationship else C.relationship)
  if plan.written.isEmpty then visitWithParts c n.subject
  return plan

/-- A license that a relationship names for an element. -/
structure LicCand where
  str : String
  rel : Term
  to : Term

/-- The licenses of a node, from the relationships that are fields of it. -/
structure Licensed where
  concluded : List LicCand := []
  declared : List LicCand := []

/-- A relationship `hasConcludedLicense` or `hasDeclaredLicense` from an element of the output.
Each `to` is one license, or a loss. -/
def readLicenseRelationship (c : Ctx) (n : Node) : M (List LicCand) := do
  visit n.subject
  let mut out := []
  if n.sorted P.to |>.isEmpty then addNodeLoss n.subject "no to"
  for t in n.sorted P.to do
    match (c.lic t).str with
    | some s => out := { str := s, rel := n.subject, to := t } :: out
    | none => addLoss .unsupportedProperty n.subject ("to " ++ c.unit t) (some P.to)
  let _ ← readNode fieldRelationshipRules c (Site.of n) n () (says := C.relationship)
  return out

/-- The smallest license of an element; each other relationship is a loss. -/
def chooseOne (c : Ctx) (cands : List LicCand) : M (Option String) := do
  let sorted := sortOn (fun x => x.str ++ "\x1f" ++ x.rel.key ++ "\x1f" ++ x.to.key) cands
  match sorted with
  | [] => return none
  | x :: rest =>
    readLicense c x.to
    for y in rest do addLoss .unsupportedProperty y.rel ("to " ++ c.unit y.to) (some P.to)
    return some x.str

def chooseAll (c : Ctx) (cands : List LicCand) : M (List String) := do
  for x in cands do readLicense c x.to
  return sortedStrings (cands.map (·.str))

end Bomsmith.Spdx3To2
