import Bomsmith.Spdx2To3.Fields

/-!
The conversion from SPDX 2.3 to SPDX 3.0.1 (`docs/mapping/spdx2-spdx3.md` §1 to
§7). `toSpdx3` is the approved shape: the union of what the rule of each field
makes (`rule`) and the triples of no single field (`structural`). `rule` looks
the field up in the tables of `Fields.lean`; a field that no table row
handles, or whose value has an unexpected type, becomes the loss
`spdx2-to-spdx3/unmapped-field`, so no field is dropped silently.
-/

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json
open Bomsmith.Model Bomsmith.Rdf Terms

/-- A field that carries nothing SPDX 3 has to hold. -/
structure NoInfoRule where
  owner : String
  key : String
  condition : String
  reason : String
  holds : JV → Bool

def noInfoRules : List NoInfoRule :=
  [⟨"document", "SPDXID", "always", "It is the local part of the document IRI.", fun _ => true⟩,
   ⟨"document", "spdxVersion", "always",
    "The output is SPDX 3.0.1 and says so in specVersion.", fun _ => true⟩,
   ⟨"document", "documentNamespace", "always",
    "It is the prefix of every IRI of the document.", fun _ => true⟩,
   ⟨"document", "creationInfo/creators", "the value is the empty array",
    "An empty list names no creator.", fun v => match v with | .arr [] => true | _ => false⟩,
   ⟨"package", "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨"file", "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨"snippet", "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨"license", "licenseId", "always", "It is the local part of the license IRI.", fun _ => true⟩,
   ⟨"package", "filesAnalyzed", "the value is true",
    "true is the default (SPDX 2.3 clause 7.8).", fun v => match v with | .bool true => true | _ => false⟩]

/-- The kind of owner, the identifier and the key of a field. -/
def locParts : Loc → String × String × String
  | .document k => ("document", "", k)
  | .package id k => ("package", id, k)
  | .file id k => ("file", id, k)
  | .snippet id k => ("snippet", id, k)
  | .license id k => ("license", id, k)
  | .relationship _ => ("relationship", "", "")

def locSite (c : Ctx) (l : Loc) : Site :=
  let (kind, id, _) := locParts l
  { loc := l, id, iri := if kind == "document" then c.docIri else c.iri id }

/-- Every field table, by the kind of owner. -/
def registries : List (String × List FieldRule) :=
  [("document", documentFields ++ creationInfoFields), ("license", licenseFields),
   ("package", packageFields), ("file", fileFields), ("snippet", snippetFields)]

def ruleFor? (l : Loc) : Option FieldRule :=
  let (kind, _, key) := locParts l
  ((registries.find? (·.1 == kind)).bind fun (_, rs) => rs.find? (·.key == key))

/-- §6: a relationship of the document. -/
def relationshipRule (c : Ctx) (loc : Loc) (r : Relationship) : Emit :=
  match (rel2Table.find? (·.1 == r.relationshipType)) with
  | none => LossKind.relationshipType.emit loc r.relationshipType
  | some (_, t) =>
    let rule := t.toSpdx3
    let a := c.resolve r.spdxElementId
    let b := c.resolve r.relatedSpdxElement
    let unresolved := [(r.spdxElementId, a), (r.relatedSpdxElement, b)].filterMap fun (n, x) =>
      match x with
      | .unresolved => some (LossKind.unresolvedReference.at loc n)
      | _ => none
    let iriOf : Ref → String
      | .here i => i
      | .external i _ => i
      | .unresolved => ""
    let maps := [a, b].map fun x => match x with
      | .external i e => externalMap loc c i e
      | _ => {}
    if !unresolved.isEmpty then { losses := unresolved }
    else
      let (frm, to) := if rule.swap then (iriOf b, iriOf a) else (iriOf a, iriOf b)
      let completeness :=
        if r.relatedSpdxElement == "NONE" then some V.RelationshipCompleteness.complete
        else if r.relatedSpdxElement == "NOASSERTION" then some V.RelationshipCompleteness.noAssertion
        else none
      Emit.cat maps ++
      { triples := relationship c frm rule.type rule.scope to completeness r.comment ++
          (if rule.type == V.RelationshipType.describes && frm == c.docIri && to != c.docIri
           then [link (.iri c.sbomIri) P.rootElement to] else []) } ++
      (if r.relationshipType == "PATCH_APPLIED" then LossKind.relationshipType.emit loc "PATCH_APPLIED" else {})

/-- The row of the relationship table of `oracle tables`: its target and the losses it can declare. -/
def relationshipRow : String × List String :=
  ("Relationship or LifecycleScopedRelationship, by the relationship table",
   [LossKind.relationshipType.name, LossKind.unresolvedReference.name])

/-- What the table row of a field makes of it. -/
def fieldRule (d : Doc) (i : Item) : Emit :=
  let c := Ctx.ofDoc d
  match i.loc with
  | .relationship r => relationshipRule c i.loc r
  | l => match ruleFor? l with
    | some fr => fr.apply c (locSite c l) i.value
    | none => {}

def noInformation (i : Item) : Bool :=
  let (kind, _, key) := locParts i.loc
  noInfoRules.any fun r => r.owner == kind && r.key == key && r.holds i.value

end Bomsmith.Spdx2To3

namespace Bomsmith.Stage1

open Bomsmith.Spdx2To3 Bomsmith.Spdx2.Json

/-- The triples that are of no single field: the types and
IRIs of the elements (from `SPDXID` and the namespace, §1), the one
`CreationInfo` and its links (§2), the Sbom and the default roots (§1). -/
def structural (d : Doc) : List Rdf.Triple :=
  let c := Ctx.ofDoc d
  let doc : Rdf.Term := .iri c.docIri
  let sbom : Rdf.Term := .iri c.sbomIri
  let ci := creationInfoNode
  let described : List String :=
    (d.documentDescribes ++
      (d.relationships.filter fun r => r.relationshipType == "DESCRIBES" && r.spdxElementId == d.spdxId).map
        (·.relatedSpdxElement) ++
      (d.relationships.filter fun r => r.relationshipType == "DESCRIBED_BY" && r.relatedSpdxElement == d.spdxId).map
        (·.spdxElementId)).filterMap fun r =>
      match c.resolve r with
      | .here i => if i == c.docIri then none else some i
      | .external i _ => some i
      | .unresolved => none
  let roots : List String :=
    if !described.isEmpty then []
    else if !d.packages.isEmpty then d.packages.map (c.iri ·.spdxId)
    else d.files.map (c.iri ·.spdxId)
  [isA doc Terms.C.spdxDocument, linkN doc Terms.P.creationInfo ci,
   link doc Terms.P.rootElement c.sbomIri, link doc Terms.P.element c.sbomIri,
   isA ci Terms.C.creationInfo, lit ci Terms.P.specVersion "3.0.1",
   isA sbom Terms.C.sbom, linkN sbom Terms.P.creationInfo ci] ++
  d.packages.flatMap (fun p => element c (c.iri p.spdxId) Terms.C.package) ++
  d.files.flatMap (fun f => element c (c.iri f.spdxId) Terms.C.file) ++
  d.snippets.flatMap (fun s => element c (c.iri s.spdxId) Terms.C.snippet) ++
  d.hasExtractedLicensingInfos.flatMap (fun l => element c (c.iri l.licenseId) Terms.C.customLicense) ++
  roots.map (link sbom Terms.P.rootElement)

/-- The mapping tables §1–§7 of
`docs/mapping/spdx2-spdx3.md`, one case per row; the enumerations are
`Mapping/Relationship.lean` and `Mapping/Enums.lean`. The document is the
context (a package's `checksums` go to its file when it has a
`packageFileName`). -/
def rule (d : Doc) (i : Item) : Emit :=
  let e := fieldRule d i
  if e.triples.isEmpty && e.losses.isEmpty && !noInformation i then
    { losses := [LossKind.unmappedField.at i.loc] }
  else e

/-- The fields that say nothing SPDX 3 has to hold, listed
one by one: `SPDXID` and `spdxVersion` (they are in the IRIs and in
`specVersion`), `filesAnalyzed: true` (the default, 7.8), `dataLicense:
CC0-1.0` if it is not written. -/
def NoInformation (_d : Doc) (i : Item) : Prop := noInformation i = true

/-- The conversion: what the rules make of the fields, and the structure.
Losses are returned, not acted on: annotate/drop/fail is a later layer. -/
def toSpdx3 (d : Doc) : Out3 :=
  { graph := structural d ++ (items d).flatMap fun i => (rule d i).triples,
    losses := (items d).flatMap fun i => (rule d i).losses }

end Bomsmith.Stage1

namespace Bomsmith.Spdx2To3

/-- Every loss a table row names is a pattern of `lossPatterns`. -/
theorem rule_losses_known :
    ∀ p ∈ registries, ∀ r ∈ p.2, ∀ n ∈ r.losses, n ∈ lossPatterns.map (·.1) := by
  decide +kernel

theorem relationship_losses_known : ∀ n ∈ relationshipRow.2, n ∈ lossPatterns.map (·.1) := by
  decide +kernel

/-- A key has one row in its table. -/
theorem registry_keys_nodup : ∀ p ∈ registries, (p.2.map (·.key)).Nodup := by
  decide +kernel

end Bomsmith.Spdx2To3
