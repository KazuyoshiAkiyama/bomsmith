import Bomsmith.Spdx2To3.Fields

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json
open Bomsmith.Model Bomsmith.Rdf Terms

structure NoInfoRule where
  owner : OwnerKind
  key : String
  condition : String
  reason : String
  holds : JV → Bool

def noInfoRules : List NoInfoRule :=
  [⟨.document, "SPDXID", "always", "It is the local part of the document IRI.", fun _ => true⟩,
   ⟨.document, "spdxVersion", "the value is SPDX-2.3 or empty",
    "The output is SPDX 3.0.1 and says so in specVersion. An empty value names no version.", fun v => match v with | .str s => s == "SPDX-2.3" || s.isEmpty | _ => false⟩,
   ⟨.document, "documentNamespace", "always",
    "It is the prefix of every IRI of the document.", fun _ => true⟩,
   ⟨.document, "creationInfo/creators", "the value is the empty array",
    "An empty list names no creator.", fun v => match v with | .arr [] => true | _ => false⟩,
   ⟨.package, "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨.file, "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨.snippet, "SPDXID", "always", "It is the local part of the element IRI.", fun _ => true⟩,
   ⟨.license, "licenseId", "always", "It is the local part of the license IRI.", fun _ => true⟩,
   ⟨.package, "filesAnalyzed", "the value is true",
    "true is the default (SPDX 2.3 clause 7.8).", fun v => match v with | .bool true => true | _ => false⟩]

def locSite (c : Ctx) (l : Loc) : Site :=
  let (kind, id, _) := locParts l
  { loc := l, iri := if kind == .document then c.docIri else c.iri id }

def registries : List (OwnerKind × List FieldRule) :=
  [(.document, documentFields ++ creationInfoFields), (.license, licenseFields),
   (.package, packageFields), (.file, fileFields), (.snippet, snippetFields)]

def ruleFor? (l : Loc) : Option FieldRule :=
  let (kind, _, key) := locParts l
  ((registries.find? (·.1 == kind)).bind fun (_, rs) => rs.find? (·.key == key))

def Ctx.writesBack (c : Ctx) (n : RelNode) (r : Relationship) : Bool :=
  let (f, t) := if n.rule.swap then (r.relatedSpdxElement, r.spdxElementId)
    else (r.spdxElementId, r.relatedSpdxElement)
  let repeatsSnippetFile := r.relationshipType == "CONTAINS" && r.comment.isNone &&
    c.doc.snippets.any fun s => s.spdxId == r.relatedSpdxElement && s.snippetFromFile == r.spdxElementId
  !repeatsSnippetFile &&
    Bomsmith.Mapping.pickRow (Bomsmith.Mapping.relRows n.rule.type.iri (n.rule.scope.map (·.iri))).1 f t ==
      some (n.row, r.spdxElementId, r.relatedSpdxElement)

/-- The relationship nodes that keep their retreated entries (G49). -/
def Ctx.findRetreatedNodes (c : Ctx) : Std.HashSet String :=
  let byNode := c.doc.relationships.foldl (init := (∅ : Std.HashMap String (List (RelNode × Relationship))))
    fun m r => match c.relNode? r with
      | some n => m.alter n.iri fun o => some ((n, r) :: o.getD [])
      | none => m
  byNode.fold (init := ∅) fun s iri es =>
    let commented := es.map (·.2.comment.isSome)
    if es.any (fun (n, r) => c.sharesNamespace n.a || c.sharesNamespace n.b || !c.writesBack n r) ||
        (commented.contains true && commented.contains false)
    then s.insert iri else s

def Ctx.ofDoc (d : Doc) : Ctx :=
  let nsBase := base d.documentNamespace
  let c : Ctx := { doc := d, nsBase, docIri := nsBase ++ d.spdxId, sbomIri := nsBase ++ "sbom",
                   externalDocuments := Thunk.mk fun _ => .of nsBase d.externalDocumentRefs,
                   retreatedNodes := Thunk.pure ∅,
                   describedByEntries := Thunk.pure ∅,
                   describedByMembers := Thunk.pure ∅,
                   actorTables := Thunk.mk fun _ => .of (actorDigits d) (inputIds d) }
  { c with retreatedNodes := Thunk.mk fun _ => c.findRetreatedNodes,
           describedByEntries := Thunk.mk fun _ => c.findDescribedByEntries,
           describedByMembers := Thunk.mk fun _ => c.findDescribedByMembers }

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
    let maps := [a, b].map fun x => match x with
      | .external i e => externalMap loc c i e
      | _ => {}
    match RelNode.of? c t a b with
    | none => { losses := unresolved }
    | some n =>
      let (frm, to) := (n.frm, n.to)
      let completeness :=
        if r.relatedSpdxElement == "NONE" then some V.RelationshipCompleteness.complete
        else if r.relatedSpdxElement == "NOASSERTION" then some V.RelationshipCompleteness.noAssertion
        else none
      Emit.cat maps ++
      { triples := relationship c frm rule.type rule.scope to completeness r.comment ++
          (if c.describesFromDocument n
           then [link (.iri c.sbomIri) P.rootElement to] else []) ++
          (if c.retreatedNodes.get.contains n.iri then retreat n.iri retreatedRelationship r.write else []) } ++
      (if r.relationshipType == "PATCH_APPLIED" then LossKind.relationshipType.emit loc "PATCH_APPLIED" else {}) ++
      (if c.describesFromDocument n &&
          !Bomsmith.Mapping.keyword r.spdxElementId && !Bomsmith.Mapping.keyword r.relatedSpdxElement &&
          !c.describesByMember to
       then LossKind.relationshipSource.emit (.document "documentDescribes")
         (if n.rule.swap then r.spdxElementId else r.relatedSpdxElement)
       else {})

structure RelationshipRow where
  target : String
  losses : List LossKind

def relationshipRow : RelationshipRow :=
  { target := "Relationship or LifecycleScopedRelationship, by the relationship table",
    losses := [LossKind.relationshipType, LossKind.unresolvedReference, LossKind.relationshipSource] }

def fieldRule (c : Ctx) (i : Item) : Emit :=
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

def ruleWith (c : Spdx2To3.Ctx) (i : Item) : Emit :=
  let e := fieldRule c i
  if e.triples.isEmpty && e.losses.isEmpty && !noInformation i then
    { losses := [LossKind.unmappedField.at i.loc (Bomsmith.Json.toLean i.value).compress] }
  else e

/-- The mapping tables §1–§7 of
`docs/mapping/spdx2-spdx3.md`, one case per row; the enumerations are
`Mapping/Relationship.lean` and `Mapping/Enums.lean`. The document is the
context (a package's `checksums` go to its file when it has a
`packageFileName`). -/
def rule (d : Doc) (i : Item) : Emit := ruleWith (Spdx2To3.Ctx.ofDoc d) i

/-- The fields that say nothing SPDX 3 has to hold: exactly the rows of `noInfoRules`. -/
def NoInformation (_d : Doc) (i : Item) : Prop := noInformation i = true

/-- The conversion: what the rules make of the fields, and the structure.
Losses are returned, not acted on: annotate/drop/fail is a later layer. -/
def toSpdx3 (d : Doc) : Out3 :=
  let c := Spdx2To3.Ctx.ofDoc d
  { graph := structural d ++ (items d).flatMap fun i => (ruleWith c i).triples,
    losses := (items d).flatMap fun i => (ruleWith c i).losses }

end Bomsmith.Stage1

namespace Bomsmith.Spdx2To3

theorem registry_keys_nodup : ∀ p ∈ registries, (p.2.map (·.key)).Nodup := by
  decide +kernel

end Bomsmith.Spdx2To3
