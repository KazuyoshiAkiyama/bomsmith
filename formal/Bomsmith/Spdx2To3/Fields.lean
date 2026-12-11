import Bomsmith.Spdx2To3.Build

/-!
The field rules of `docs/mapping/spdx2-spdx3.md` §1 to §7: one `FieldRule` per
field of the document, of an extracted license, of a package, of a file and of
a snippet. `Convert.lean` finds the rule of an `Item` by its key; the report,
`oracle rules` and the rules document read the same tables.
-/

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Mapping Bomsmith.Convert
open Bomsmith.Model Bomsmith.Rdf Terms

structure FieldRule where
  key : String
  /-- The SPDX 3 side as the rules document prints it. -/
  target : String
  /-- The short names of the loss patterns this rule can declare. -/
  losses : List String := []
  /-- The context, where the rule applies, and the value of the field. A value
  of an unexpected type gives no triple and no loss, so the guard in `rule` declares it. -/
  apply : Ctx → Site → JV → Emit

/-- `software_packageVersion`: the term of the official JSON-LD context. -/
def shortTerm (iri : String) : String :=
  match (iri.splitOn "/").reverse with
  | name :: "Core" :: _ => name
  | name :: profile :: _ => profile.toLower ++ "_" ++ name
  | _ => iri

def owner (s : Site) : Term := .iri s.iri

def onStr (f : Ctx → Site → String → Emit) : Ctx → Site → JV → Emit :=
  fun c s v => match v with
    | .str x => f c s x
    | _ => {}

def strs? (v : JV) : Option (List String) :=
  match v with
  | .arr xs => xs.mapM fun x => match x with
    | .str s => some s
    | _ => none
  | _ => none

def onStrs (f : Ctx → Site → List String → Emit) : Ctx → Site → JV → Emit :=
  fun c s v => match strs? v with
    | some xs => f c s xs
    | none => {}

def onList {α : Type} (rd : JV → R α) (f : Ctx → Site → List α → Emit) : Ctx → Site → JV → Emit :=
  fun c s v => match (asArr v >>= (·.mapM rd)).toOption with
    | some xs => f c s xs
    | none => {}

def onOne {α : Type} (rd : JV → R α) (f : Ctx → Site → α → Emit) : Ctx → Site → JV → Emit :=
  fun c s v => match (rd v).toOption with
    | some x => f c s x
    | none => {}

def noInfo (key : String) : FieldRule :=
  { key, target := "(none)", apply := fun _ _ _ => {} }

def litRule (key : String) (p : String) (dt : String := Xsd.string) : FieldRule :=
  { key, target := shortTerm p, apply := onStr fun _ s v => { triples := [lit (owner s) p v dt] } }

def litListRule (key : String) (p : String) (dt : String := Xsd.string) : FieldRule :=
  { key, target := shortTerm p,
    apply := onStrs fun _ s xs => { triples := xs.map (lit (owner s) p · dt) } }

/-- The text a loss of a whole field carries. -/
def detailOf (v : JV) : Option String :=
  match v with
  | .str s => some s
  | _ => (strs? v).map (", ".intercalate ·)

def lossRule (key : String) (k : LossKind) : FieldRule :=
  { key, target := "(none)", losses := [k.name],
    apply := fun _ s v => match detailOf v with
      | some d => k.emit s.loc d
      | none => {} }

/-- A keyword that SPDX 3 holds as an element and not as a value. -/
def isKeyword (s : String) : Bool := s == "NONE" || s == "NOASSERTION"

def keywordLitRule (key : String) (p : String) (dt : String) : FieldRule :=
  { key, target := shortTerm p, losses := [LossKind.noAssertion.name],
    apply := onStr fun _ s v =>
      if isKeyword v then LossKind.noAssertion.emit s.loc v
      else { triples := [lit (owner s) p v dt] } }

def licenseRelRule (key : String) (type : V.RelationshipType) : FieldRule :=
  { key, target := "relationship " ++ localName type.iri ++ " to a LicenseExpression",
    apply := onStr fun c s v => { triples := licenseRel c s.iri type v } }

def licenseListRule (key : String) : FieldRule :=
  { key, target := "relationship hasDeclaredLicense to a LicenseExpression",
    losses := [LossKind.noAssertion.name, LossKind.licenseInfoJoined.name],
    apply := onStrs fun c s xs => licenseList c s.loc s.iri xs }

def annotationsRule : FieldRule :=
  { key := "annotations", target := "Annotation",
    losses := [LossKind.unknownValue.name, LossKind.actor.name],
    apply := onList Annotation.read fun c s xs => Emit.cat (xs.map (annotation c s.loc s.iri)) }

def checksumsRule (target : Ctx → Site → Term) : FieldRule :=
  { key := "checksums", target := "verifiedUsing (Hash)", losses := [LossKind.unknownValue.name],
    apply := onList Checksum.read fun c s xs => Emit.cat (xs.map (hashOn s.loc (target c s))) }

/-! ## Document -/

def externalDocumentRefsRule : FieldRule :=
  { key := "externalDocumentRefs", target := "import (ExternalMap), namespaceMap (NamespaceMap)",
    losses := [LossKind.unknownValue.name],
    apply := onList ExternalDocumentRef.read fun _ s xs => Emit.cat <| xs.map fun e =>
      let x := base e.spdxDocument ++ "SPDXRef-DOCUMENT"
      let m : Term := .bnode ("extmap-" ++ hash16 [x])
      let n : Term := .bnode ("nsmap-" ++ hash16 [e.externalDocumentId])
      { triples := [linkN (owner s) P.«import» m, isA m C.externalMap, lit m P.externalSpdxId x Xsd.anyURI,
                    linkN (owner s) P.namespaceMap n, isA n C.namespaceMap,
                    lit n P.«prefix» e.externalDocumentId,
                    lit n P.«namespace» (base e.spdxDocument) Xsd.anyURI] } ++
      (match e.checksum with
       | some cs => hashOn s.loc m cs
       | none => {}) }

def documentDescribesRule : FieldRule :=
  { key := "documentDescribes", target := "describes relationship, Sbom rootElement",
    losses := [LossKind.unresolvedReference.name],
    apply := onStrs fun c s xs => Emit.cat <| xs.map fun member =>
      withRef s.loc c member fun t =>
        { triples := relationship c c.docIri V.RelationshipType.describes none t ++
            (if t != c.docIri then [link (.iri c.sbomIri) P.rootElement t] else []) } }

def documentAnnotationsRule : FieldRule :=
  { annotationsRule with
    apply := onList Annotation.read fun c s xs => Emit.cat (xs.map (annotation c s.loc c.docIri)) }

def documentFields : List FieldRule :=
  [noInfo "spdxVersion", noInfo "SPDXID", noInfo "documentNamespace",
   { key := "dataLicense", target := "dataLicense (a LicenseExpression)",
     apply := onStr fun c _ v =>
       let (t, ts) := licenseTarget c v
       { triples := ts ++ [link (.iri c.docIri) P.dataLicense t] } },
   litRule "name" P.name,
   externalDocumentRefsRule,
   litRule "comment" P.comment,
   documentDescribesRule,
   documentAnnotationsRule,
   { key := "revieweds", target := "Annotation (review)", losses := [LossKind.actor.name],
     apply := onList Review.read fun c s xs => Emit.cat (xs.map (review c s.loc)) }]

def creationInfoFields : List FieldRule :=
  [{ key := "creationInfo/created", target := "created",
     apply := onStr fun _ _ v => { triples := [lit creationInfoNode P.created v Xsd.dateTimeStamp] } },
   { key := "creationInfo/creators", target := "createdBy, createdUsing", losses := [LossKind.actor.name],
     apply := onStrs fun c s xs => creators c s.loc creationInfoNode xs },
   { key := "creationInfo/comment", target := "comment",
     apply := onStr fun _ _ v => { triples := [lit creationInfoNode P.comment v] } },
   { key := "creationInfo/licenseListVersion", target := "licenseListVersion of the dataLicense LicenseExpression",
     losses := [LossKind.unmappedField.name],
     apply := onStr fun c _ v =>
       if isKeyword c.doc.dataLicense then {}
       else
         let (e, _) := licenseTarget c c.doc.dataLicense
         { triples := [lit (.iri e) P.licenseListVersion (patchVersion v)] } }]

/-! ## Extracted license -/

def licenseFields : List FieldRule :=
  [noInfo "licenseId",
   litRule "extractedText" P.licenseText,
   litRule "name" P.name,
   litRule "comment" P.comment,
   litListRule "seeAlsos" P.seeAlso Xsd.anyURI]

/-! ## Package -/

def packageFileIri (c : Ctx) (id : String) (fileName : String) : String :=
  c.iri ("SPDXRef-File-" ++ hash16 [id, fileName])

def actorRule (key : String) (p : String) : FieldRule :=
  { key, target := shortTerm p, losses := [LossKind.noAssertion.name, LossKind.actor.name],
    apply := onStr fun c s v =>
      if v == "NOASSERTION" then LossKind.noAssertion.emit s.loc v
      else match parseActor v with
        | some a =>
          if a.kind == .tool then LossKind.actor.emit s.loc v
          else
            let (iri, ts) := a.element c
            { triples := ts ++ [link (owner s) p iri] }
        | none => LossKind.actor.emit s.loc v }

def packageFields : List FieldRule :=
  [noInfo "SPDXID",
   litRule "name" P.name,
   litRule "versionInfo" P.packageVersion,
   { key := "packageFileName", target := "software_File, hasDistributionArtifact relationship",
     apply := onStr fun c s v =>
       let f := packageFileIri c s.id v
       { triples := element c f C.file ++ [lit (.iri f) P.name v] ++
           relationship c s.iri V.RelationshipType.hasDistributionArtifact none f } },
   actorRule "supplier" P.suppliedBy,
   actorRule "originator" P.originatedBy,
   keywordLitRule "downloadLocation" P.downloadLocation Xsd.anyURI,
   { key := "filesAnalyzed", target := "(none)", losses := [LossKind.filesAnalyzed.name],
     apply := fun _ s v => match v with
       | .bool false => LossKind.filesAnalyzed.emit s.loc "false"
       | _ => {} },
   { key := "packageVerificationCode", target := "verifiedUsing (PackageVerificationCode)",
     apply := onOne PackageVerificationCode.read fun _ s v =>
       let n : Term := .bnode ("pvc-" ++ hash16 [s.iri, v.value])
       { triples := [linkN (owner s) P.verifiedUsing n, isA n C.packageVerificationCode,
                     link n P.algorithm V.HashAlgorithm.sha1.iri, lit n P.hashValue v.value] ++
           v.excludedFiles.map (lit n P.packageVerificationCodeExcludedFile ·) } },
   checksumsRule fun c s =>
     match (c.package? s.id).bind (·.packageFileName) with
     | some fn => .iri (packageFileIri c s.id fn)
     | none => owner s,
   keywordLitRule "homepage" P.homePage Xsd.anyURI,
   litRule "sourceInfo" P.sourceInfo,
   licenseRelRule "licenseConcluded" V.RelationshipType.hasConcludedLicense,
   lossRule "licenseInfoFromFiles" .licenseInfoFromFiles,
   licenseRelRule "licenseDeclared" V.RelationshipType.hasDeclaredLicense,
   lossRule "licenseComments" .licenseComments,
   litRule "copyrightText" P.copyrightText,
   litRule "summary" P.summary,
   litRule "description" P.description,
   litRule "comment" P.comment,
   { key := "externalRefs", target := "packageUrl, externalIdentifier, contentIdentifier, externalRef",
     losses := [LossKind.externalRefType.name],
     apply := onList ExternalRef.read fun _ s xs => externalRefs s.loc s.iri xs },
   litListRule "attributionTexts" P.attributionText,
   { key := "primaryPackagePurpose", target := "software_primaryPurpose", losses := [LossKind.unknownValue.name],
     apply := onStr fun _ s v => primaryPurpose s.loc s.iri v },
   litRule "releaseDate" P.releaseTime Xsd.dateTimeStamp,
   litRule "builtDate" P.builtTime Xsd.dateTimeStamp,
   litRule "validUntilDate" P.validUntilTime Xsd.dateTimeStamp,
   annotationsRule,
   { key := "hasFiles", target := "contains relationship", losses := [LossKind.unresolvedReference.name],
     apply := onStrs fun c s xs => Emit.cat <| xs.map fun member =>
       withRef s.loc c member fun t =>
         { triples := relationship c s.iri V.RelationshipType.contains none t } }]

/-! ## File -/

def fileFields : List FieldRule :=
  [noInfo "SPDXID",
   { key := "fileName", target := "name, software_fileKind",
     apply := onStr fun _ s v =>
       { triples := [lit (owner s) P.name v, link (owner s) P.fileKind V.software_FileKindType.file.iri] } },
   { key := "fileTypes", target := "software_primaryPurpose, software_additionalPurpose, contentType",
     losses := [LossKind.fileContentType.name, LossKind.unknownValue.name],
     apply := onStrs fun _ s xs => fileTypes s.loc s.iri xs },
   checksumsRule fun _ s => owner s,
   licenseRelRule "licenseConcluded" V.RelationshipType.hasConcludedLicense,
   licenseListRule "licenseInfoInFiles",
   lossRule "licenseComments" .licenseComments,
   litRule "copyrightText" P.copyrightText,
   litRule "comment" P.comment,
   lossRule "noticeText" .noticeText,
   { key := "fileContributors", target := "originatedBy (Person)",
     apply := onStrs fun c s xs => Emit.cat <| xs.map fun m =>
       let (a, ts) := actor c "Person" C.person m none
       { triples := ts ++ [link (owner s) P.originatedBy a] } },
   litListRule "attributionTexts" P.attributionText,
   annotationsRule,
   lossRule "fileDependencies" .deprecatedField]

/-! ## Snippet -/

def snippetFields : List FieldRule :=
  [noInfo "SPDXID",
   { key := "snippetFromFile", target := "software_snippetFromFile, contains relationship",
     losses := [LossKind.unresolvedReference.name],
     apply := onStr fun c s v => withRef s.loc c v fun t =>
       { triples := link (owner s) P.snippetFromFile t ::
           relationship c t V.RelationshipType.contains none s.iri } },
   { key := "ranges", target := "software_byteRange, software_lineRange", losses := [LossKind.snippetRange.name],
     apply := onList Range.read fun c s xs => snippetRanges c s.loc s.iri xs },
   licenseRelRule "licenseConcluded" V.RelationshipType.hasConcludedLicense,
   licenseListRule "licenseInfoInSnippets",
   lossRule "licenseComments" .licenseComments,
   litRule "copyrightText" P.copyrightText,
   litRule "comment" P.comment,
   litRule "name" P.name,
   litListRule "attributionTexts" P.attributionText,
   annotationsRule]

end Bomsmith.Spdx2To3
