import Bomsmith.Spdx2To3.Build
import Bomsmith.Spdx2.Project

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Mapping Bomsmith.Convert
open Bomsmith.Model Bomsmith.Rdf Terms

structure FieldRule where
  key : String
  target : String
  losses : List LossKind := []
  apply : Ctx → Site → JV → Emit

/-- `software_packageVersion`: the term of the official JSON-LD context. -/
def shortTerm (iri : String) : String :=
  if iri == Rdf.rdfType then "type"
  else if !iri.startsWith terms then iri
  else match (iri.splitOn "/").reverse with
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

def detailOf (v : JV) : Option String :=
  match v with
  | .str s => some s
  | _ => (strs? v).map (", ".intercalate ·)

def lossRule (key : String) (k : LossKind) : FieldRule :=
  { key, target := "(none)", losses := [k],
    apply := fun _ s v => match detailOf v with
      | some d => k.emit s.loc d
      | none => {} }

def keywordLitRule (key : String) (p : String) (dt : String) : FieldRule :=
  { key, target := shortTerm p, losses := [LossKind.noAssertion],
    apply := onStr fun _ s v =>
      if keyword v then LossKind.noAssertion.emit s.loc v
      else { triples := [lit (owner s) p v dt] } }

def licenseRelRule (key : String) (type : V.RelationshipType) : FieldRule :=
  { key, target := "relationship " ++ localName type.iri ++ " to a LicenseExpression",
    apply := onStr fun c s v => { triples := licenseRel c s.iri type v } }

def licenseListRule (key : String) : FieldRule :=
  { key, target := "relationship hasDeclaredLicense to a LicenseExpression",
    losses := [LossKind.noAssertion, LossKind.licenseInfoJoined],
    apply := onStrs fun c s xs => licenseList c s.loc s.iri xs }

def annotationsRule : FieldRule :=
  { key := "annotations", target := "Annotation",
    losses := [LossKind.spelling, LossKind.unknownValue, LossKind.actor],
    apply := onList Annotation.read fun c s xs => Emit.cat (xs.map (annotation c s.loc s.iri)) }

def checksumsRule (target : Ctx → Site → Term) : FieldRule :=
  { key := "checksums", target := "verifiedUsing (Hash)", losses := [LossKind.spelling, LossKind.unknownValue],
    apply := onList Checksum.read fun c s xs => Emit.cat (xs.map (hashOn s.loc (target c s))) }

def externalDocumentRefsRule : FieldRule :=
  { key := "externalDocumentRefs", target := "import (ExternalMap), namespaceMap (NamespaceMap)",
    losses := [LossKind.spelling, LossKind.unknownValue],
    apply := onList ExternalDocumentRef.read fun _ s xs => Emit.cat <| xs.map fun e =>
      let x := base e.spdxDocument ++ "SPDXRef-DOCUMENT"
      let m : Term := .bnode ("extmap-" ++ hash16 [x])
      let n : Term := .bnode ("nsmap-" ++ hash16 [e.externalDocumentId])
      { triples := [linkN (owner s) P.«import» m, isA m C.externalMap, lit m P.externalSpdxId x Xsd.anyURI,
                    linkN (owner s) P.namespaceMap n, isA n C.namespaceMap,
                    lit n P.«prefix» e.externalDocumentId,
                    lit n P.«namespace» (base e.spdxDocument) Xsd.anyURI] } ++
      spelling s.loc (Spdx2.trimEnd e.spdxDocument (· == '#')) e.spdxDocument ++
      (match e.checksum with
       | some cs => hashOn s.loc m cs
       | none => {}) }

def Ctx.memberThatComesBack (c : Ctx) (r : String) : String :=
  match c.resolve r, splitColon r with
  | .external _ e, some (_, localPart) =>
    let name := c.externalDocuments.get.namesThatComeBack.getD (Spdx2.trimEnd e.spdxDocument (· == '#'))
      e.externalDocumentId
    (c.ownElement? r).getD (name ++ ":" ++ localPart)
  | _, _ => r

def documentDescribesRule : FieldRule :=
  { key := "documentDescribes", target := "describes relationship, Sbom rootElement",
    losses := [LossKind.unresolvedReference, LossKind.relationshipSource, LossKind.spelling],
    apply := onStrs fun c s xs => Emit.cat <| xs.map fun member =>
      withRef s.loc c member fun t =>
        { triples := relationship c c.docIri V.RelationshipType.describes none t ++
            (if t != c.docIri then [link (.iri c.sbomIri) P.rootElement t] else []),
          losses := if c.describesByEntry t then [] else [LossKind.relationshipSource.at s.loc member] } ++
        spelling s.loc (c.memberThatComesBack member) member }

def documentFields : List FieldRule :=
  [{ key := "spdxVersion", target := "(none)", losses := [LossKind.unknownValue],
     apply := onStr fun _ s v => if v == "SPDX-2.3" || v.isEmpty then {} else LossKind.unknownValue.emit s.loc v },
   noInfo "SPDXID",
   { key := "documentNamespace", target := "(none)", losses := [LossKind.spelling],
     apply := onStr fun _ s v => spelling s.loc (Spdx2.trimEnd v (· == '#')) v },
   { key := "dataLicense", target := "dataLicense (a LicenseExpression)",
     apply := onStr fun c _ v =>
       let (t, ts) := licenseTarget c v
       { triples := ts ++ [link (.iri c.docIri) P.dataLicense t] } },
   litRule "name" P.name,
   externalDocumentRefsRule,
   litRule "comment" P.comment,
   documentDescribesRule,
   annotationsRule,
   { key := "revieweds", target := "Annotation (review)", losses := [LossKind.actor],
     apply := onList Review.read fun c s xs => Emit.cat (xs.map (review c s.loc)) }]

def writtenExpressions (d : Doc) : List String :=
  [d.dataLicense] ++
  d.packages.flatMap (fun p => p.licenseConcluded.toList ++ p.licenseDeclared.toList) ++
  d.files.flatMap (fun f => f.licenseConcluded.toList ++ [licenseJoin f.licenseInfoInFiles]) ++
  d.snippets.flatMap (fun s => s.licenseConcluded.toList ++ [licenseJoin s.licenseInfoInSnippets])

def creationInfoFields : List FieldRule :=
  [{ key := "creationInfo/created", target := "created",
     apply := onStr fun _ _ v => { triples := [lit creationInfoNode P.created v Xsd.dateTimeStamp] } },
   { key := "creationInfo/creators", target := "createdBy, createdUsing", losses := [LossKind.spelling, LossKind.actor],
     apply := onStrs fun c s xs =>
       creators c s.loc creationInfoNode xs ++ Emit.cat (xs.map (actorSpelling s.loc)) },
   { key := "creationInfo/comment", target := "comment",
     apply := onStr fun _ _ v => { triples := [lit creationInfoNode P.comment v] } },
   { key := "creationInfo/licenseListVersion", target := "licenseListVersion of every LicenseExpression",
     losses := [LossKind.spelling, LossKind.unmappedField],
     apply := onStr fun c s v =>
       { triples := (writtenExpressions c.doc).flatMap fun e =>
           (licenseTarget c e).2.filter (·.predicate == P.licenseListVersion) } ++
       spelling s.loc (fromSemVer (toSemVer v)) v }]

def licenseFields : List FieldRule :=
  [noInfo "licenseId",
   litRule "extractedText" P.licenseText,
   litRule "name" P.name,
   litRule "comment" P.comment,
   litListRule "seeAlsos" P.seeAlso Xsd.anyURI]

def packageFileIri (c : Ctx) (id : String) (fileName : String) : String :=
  c.iri ("SPDXRef-File-" ++ hash16 [id, fileName])

def actorRule (key : String) (p : String) : FieldRule :=
  { key, target := shortTerm p, losses := [LossKind.spelling, LossKind.noAssertion, LossKind.actor],
    apply := onStr fun c s v =>
      if v == "NOASSERTION" then LossKind.noAssertion.emit s.loc v
      else match parseActor v with
        | some a =>
          if a.kind == .tool then LossKind.actor.emit s.loc v
          else spelling s.loc a.text v ++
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
   { key := "filesAnalyzed", target := "(none)", losses := [LossKind.filesAnalyzed],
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
   { key := "licenseInfoFromFiles", target := "Annotation (other)", losses := [LossKind.licenseInfoFromFiles],
     apply := onStrs fun c s xs => licenseInfo c s.loc s.iri xs },
   licenseRelRule "licenseDeclared" V.RelationshipType.hasDeclaredLicense,
   lossRule "licenseComments" .licenseComments,
   litRule "copyrightText" P.copyrightText,
   litRule "summary" P.summary,
   litRule "description" P.description,
   litRule "comment" P.comment,
   { key := "externalRefs", target := "packageUrl, externalIdentifier, contentIdentifier, externalRef",
     losses := [LossKind.spelling, LossKind.externalRefType],
     apply := onList ExternalRef.read fun _ s xs => externalRefs s.loc s.iri xs },
   litListRule "attributionTexts" P.attributionText,
   { key := "primaryPackagePurpose", target := "software_primaryPurpose", losses := [LossKind.spelling, LossKind.unknownValue],
     apply := onStr fun _ s v => primaryPurpose s.loc s.iri v },
   litRule "releaseDate" P.releaseTime Xsd.dateTimeStamp,
   litRule "builtDate" P.builtTime Xsd.dateTimeStamp,
   litRule "validUntilDate" P.validUntilTime Xsd.dateTimeStamp,
   annotationsRule,
   { key := "hasFiles", target := "contains relationship",
     losses := [LossKind.unresolvedReference, LossKind.relationshipSource, LossKind.spelling],
     apply := onStrs fun c s xs => Emit.cat <| xs.map fun member =>
       withRef s.loc c member fun t =>
         { triples := relationship c s.iri V.RelationshipType.contains none t,
           losses := [LossKind.relationshipSource.at s.loc member] } ++
         spelling s.loc (c.memberThatComesBack member) member }]

def fileFields : List FieldRule :=
  [noInfo "SPDXID",
   { key := "fileName", target := "name, software_fileKind",
     apply := onStr fun _ s v =>
       { triples := [lit (owner s) P.name v, link (owner s) P.fileKind V.software_FileKindType.file.iri] } },
   { key := "fileTypes", target := "software_primaryPurpose, software_additionalPurpose, contentType",
     losses := [LossKind.spelling, LossKind.fileContentType, LossKind.unknownValue],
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
       let (name, email) := splitContributor m
       let (a, ts) := actor c "Person" C.person name email
       { triples := ts ++ [link (owner s) P.originatedBy a] } },
   litListRule "attributionTexts" P.attributionText,
   annotationsRule,
   lossRule "fileDependencies" .deprecatedField]

def snippetFields : List FieldRule :=
  [noInfo "SPDXID",
   { key := "snippetFromFile", target := "software_snippetFromFile, contains relationship",
     losses := [LossKind.unresolvedReference, LossKind.snippetRange],
     apply := onStr fun c s v => withRef s.loc c v fun t =>
       { triples := link (owner s) P.snippetFromFile t ::
           relationship c t V.RelationshipType.contains none s.iri } ++
       (if v.startsWith "DocumentRef-" then LossKind.snippetRange.emit s.loc v else {}) ++
       match s.loc with
       | .snippet id _ =>
         if (c.snippet? id).any (·.ranges.isEmpty) then LossKind.snippetRange.emit (.snippet id "ranges") "no range"
         else {}
       | _ => {} },
   { key := "ranges", target := "software_byteRange, software_lineRange", losses := [LossKind.snippetRange],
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
