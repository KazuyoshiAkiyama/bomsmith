import Bomsmith.Json.Value

/-!
P1 E1: the SPDX 2.3 document as its JSON serialization holds it (SPDX 2.3
clauses 6–12 and the JSON schema, https://github.com/spdx/spdx-spec tag
`v2.3`, `schemas/spdx-schema.json`), with the fields that bomsmith 0.1 reads
(`crates/bomsmith-fmt-spdx2/src/model.rs`). Values are kept as written
(strings for enumerations and license expressions); the mapping
(`Mapping/`) interprets them. Fields the model does not know are ignored when
reading, as 0.1 does.

`write` and `read` are meant to be inverse (`Drafts/Spdx2Json.lean`,
statement for review).
-/

namespace Bomsmith.Spdx2.Json

open Bomsmith.Json

structure Checksum where
  algorithm : String
  checksumValue : String
  deriving DecidableEq, Repr, Inhabited

structure CreationInfo where
  comment : Option String := none
  created : Option String := none
  creators : List String := []
  licenseListVersion : Option String := none
  deriving DecidableEq, Repr, Inhabited

structure ExternalDocumentRef where
  externalDocumentId : String
  spdxDocument : String
  checksum : Option Checksum := none
  deriving DecidableEq, Repr, Inhabited

structure ExtractedLicensingInfo where
  licenseId : String
  extractedText : Option String := none
  name : Option String := none
  comment : Option String := none
  seeAlsos : List String := []
  deriving DecidableEq, Repr, Inhabited

structure Annotation where
  annotationDate : String
  annotationType : String
  annotator : String
  comment : String
  deriving DecidableEq, Repr, Inhabited

structure Review where
  reviewer : Option String := none
  reviewDate : String
  comment : Option String := none
  deriving DecidableEq, Repr, Inhabited

structure ExternalRef where
  referenceCategory : String
  referenceLocator : String
  referenceType : String
  comment : Option String := none
  deriving DecidableEq, Repr, Inhabited

structure PackageVerificationCode where
  value : String
  excludedFiles : List String := []
  deriving DecidableEq, Repr, Inhabited

structure Package where
  spdxId : String
  name : String
  versionInfo : Option String := none
  packageFileName : Option String := none
  supplier : Option String := none
  originator : Option String := none
  downloadLocation : Option String := none
  filesAnalyzed : Option Bool := none
  packageVerificationCode : Option PackageVerificationCode := none
  checksums : List Checksum := []
  homepage : Option String := none
  sourceInfo : Option String := none
  licenseConcluded : Option String := none
  licenseInfoFromFiles : List String := []
  licenseDeclared : Option String := none
  licenseComments : Option String := none
  copyrightText : Option String := none
  summary : Option String := none
  description : Option String := none
  comment : Option String := none
  externalRefs : List ExternalRef := []
  attributionTexts : List String := []
  primaryPackagePurpose : Option String := none
  releaseDate : Option String := none
  builtDate : Option String := none
  validUntilDate : Option String := none
  annotations : List Annotation := []
  hasFiles : List String := []
  deriving DecidableEq, Repr, Inhabited

structure File where
  spdxId : String
  fileName : String
  fileTypes : List String := []
  checksums : List Checksum := []
  licenseConcluded : Option String := none
  licenseInfoInFiles : List String := []
  licenseComments : Option String := none
  copyrightText : Option String := none
  comment : Option String := none
  noticeText : Option String := none
  fileContributors : List String := []
  attributionTexts : List String := []
  annotations : List Annotation := []
  fileDependencies : List String := []
  deriving DecidableEq, Repr, Inhabited

structure Pointer where
  reference : Option String := none
  offset : Option Nat := none
  lineNumber : Option Nat := none
  deriving DecidableEq, Repr, Inhabited

structure Range where
  startPointer : Pointer
  endPointer : Pointer
  deriving DecidableEq, Repr, Inhabited

structure Snippet where
  spdxId : String
  snippetFromFile : String
  ranges : List Range := []
  licenseConcluded : Option String := none
  licenseInfoInSnippets : List String := []
  licenseComments : Option String := none
  copyrightText : Option String := none
  comment : Option String := none
  name : Option String := none
  attributionTexts : List String := []
  annotations : List Annotation := []
  deriving DecidableEq, Repr, Inhabited

structure Relationship where
  spdxElementId : String
  relatedSpdxElement : String
  relationshipType : String
  comment : Option String := none
  deriving DecidableEq, Repr, Inhabited

structure Doc where
  spdxVersion : String
  dataLicense : String
  spdxId : String
  name : String
  documentNamespace : String
  externalDocumentRefs : List ExternalDocumentRef := []
  creationInfo : CreationInfo
  comment : Option String := none
  documentDescribes : List String := []
  annotations : List Annotation := []
  revieweds : List Review := []
  hasExtractedLicensingInfos : List ExtractedLicensingInfo := []
  packages : List Package := []
  files : List File := []
  snippets : List Snippet := []
  relationships : List Relationship := []
  deriving DecidableEq, Repr, Inhabited

/-! ### Writing -/

def str (s : String) : JV := .str s

def Checksum.write (c : Checksum) : JV :=
  .obj (wReq "algorithm" (str c.algorithm) ++ wReq "checksumValue" (str c.checksumValue))

def CreationInfo.write (c : CreationInfo) : JV :=
  .obj (wOpt "comment" str c.comment ++ wOpt "created" str c.created ++
    wReq "creators" (.arr (c.creators.map str)) ++
    wOpt "licenseListVersion" str c.licenseListVersion)

def ExternalDocumentRef.write (r : ExternalDocumentRef) : JV :=
  .obj (wReq "externalDocumentId" (str r.externalDocumentId) ++
    wReq "spdxDocument" (str r.spdxDocument) ++ wOpt "checksum" Checksum.write r.checksum)

def ExtractedLicensingInfo.write (e : ExtractedLicensingInfo) : JV :=
  .obj (wReq "licenseId" (str e.licenseId) ++ wOpt "extractedText" str e.extractedText ++
    wOpt "name" str e.name ++ wOpt "comment" str e.comment ++ wList "seeAlsos" str e.seeAlsos)

def Annotation.write (a : Annotation) : JV :=
  .obj (wReq "annotationDate" (str a.annotationDate) ++
    wReq "annotationType" (str a.annotationType) ++ wReq "annotator" (str a.annotator) ++
    wReq "comment" (str a.comment))

def Review.write (r : Review) : JV :=
  .obj (wOpt "reviewer" str r.reviewer ++ wReq "reviewDate" (str r.reviewDate) ++
    wOpt "comment" str r.comment)

def ExternalRef.write (r : ExternalRef) : JV :=
  .obj (wReq "referenceCategory" (str r.referenceCategory) ++
    wReq "referenceLocator" (str r.referenceLocator) ++
    wReq "referenceType" (str r.referenceType) ++ wOpt "comment" str r.comment)

def PackageVerificationCode.write (v : PackageVerificationCode) : JV :=
  .obj (wReq "packageVerificationCodeValue" (str v.value) ++
    wList "packageVerificationCodeExcludedFiles" str v.excludedFiles)

def Package.write (p : Package) : JV :=
  .obj (wReq "SPDXID" (str p.spdxId) ++ wReq "name" (str p.name) ++
    wOpt "versionInfo" str p.versionInfo ++ wOpt "packageFileName" str p.packageFileName ++
    wOpt "supplier" str p.supplier ++ wOpt "originator" str p.originator ++
    wOpt "downloadLocation" str p.downloadLocation ++
    wOpt "filesAnalyzed" JV.bool p.filesAnalyzed ++
    wOpt "packageVerificationCode" PackageVerificationCode.write p.packageVerificationCode ++
    wList "checksums" Checksum.write p.checksums ++ wOpt "homepage" str p.homepage ++
    wOpt "sourceInfo" str p.sourceInfo ++ wOpt "licenseConcluded" str p.licenseConcluded ++
    wList "licenseInfoFromFiles" str p.licenseInfoFromFiles ++
    wOpt "licenseDeclared" str p.licenseDeclared ++
    wOpt "licenseComments" str p.licenseComments ++ wOpt "copyrightText" str p.copyrightText ++
    wOpt "summary" str p.summary ++ wOpt "description" str p.description ++
    wOpt "comment" str p.comment ++ wList "externalRefs" ExternalRef.write p.externalRefs ++
    wList "attributionTexts" str p.attributionTexts ++
    wOpt "primaryPackagePurpose" str p.primaryPackagePurpose ++
    wOpt "releaseDate" str p.releaseDate ++ wOpt "builtDate" str p.builtDate ++
    wOpt "validUntilDate" str p.validUntilDate ++
    wList "annotations" Annotation.write p.annotations ++ wList "hasFiles" str p.hasFiles)

def File.write (f : File) : JV :=
  .obj (wReq "SPDXID" (str f.spdxId) ++ wReq "fileName" (str f.fileName) ++
    wList "fileTypes" str f.fileTypes ++ wList "checksums" Checksum.write f.checksums ++
    wOpt "licenseConcluded" str f.licenseConcluded ++
    wList "licenseInfoInFiles" str f.licenseInfoInFiles ++
    wOpt "licenseComments" str f.licenseComments ++ wOpt "copyrightText" str f.copyrightText ++
    wOpt "comment" str f.comment ++ wOpt "noticeText" str f.noticeText ++
    wList "fileContributors" str f.fileContributors ++
    wList "attributionTexts" str f.attributionTexts ++
    wList "annotations" Annotation.write f.annotations ++
    wList "fileDependencies" str f.fileDependencies)

def Pointer.write (p : Pointer) : JV :=
  .obj (wOpt "reference" str p.reference ++ wOpt "offset" (JV.num ∘ Int.ofNat) p.offset ++
    wOpt "lineNumber" (JV.num ∘ Int.ofNat) p.lineNumber)

def Range.write (r : Range) : JV :=
  .obj (wReq "startPointer" r.startPointer.write ++ wReq "endPointer" r.endPointer.write)

def Snippet.write (s : Snippet) : JV :=
  .obj (wReq "SPDXID" (str s.spdxId) ++ wReq "snippetFromFile" (str s.snippetFromFile) ++
    wList "ranges" Range.write s.ranges ++ wOpt "licenseConcluded" str s.licenseConcluded ++
    wList "licenseInfoInSnippets" str s.licenseInfoInSnippets ++
    wOpt "licenseComments" str s.licenseComments ++ wOpt "copyrightText" str s.copyrightText ++
    wOpt "comment" str s.comment ++ wOpt "name" str s.name ++
    wList "attributionTexts" str s.attributionTexts ++
    wList "annotations" Annotation.write s.annotations)

def Relationship.write (r : Relationship) : JV :=
  .obj (wReq "spdxElementId" (str r.spdxElementId) ++
    wReq "relatedSpdxElement" (str r.relatedSpdxElement) ++
    wReq "relationshipType" (str r.relationshipType) ++ wOpt "comment" str r.comment)

def Doc.write (d : Doc) : JV :=
  .obj (wReq "spdxVersion" (str d.spdxVersion) ++ wReq "dataLicense" (str d.dataLicense) ++
    wReq "SPDXID" (str d.spdxId) ++ wReq "name" (str d.name) ++
    wReq "documentNamespace" (str d.documentNamespace) ++
    wList "externalDocumentRefs" ExternalDocumentRef.write d.externalDocumentRefs ++
    wReq "creationInfo" d.creationInfo.write ++ wOpt "comment" str d.comment ++
    wList "documentDescribes" str d.documentDescribes ++
    wList "annotations" Annotation.write d.annotations ++
    wList "revieweds" Review.write d.revieweds ++
    wList "hasExtractedLicensingInfos" ExtractedLicensingInfo.write d.hasExtractedLicensingInfos ++
    wList "packages" Package.write d.packages ++ wList "files" File.write d.files ++
    wList "snippets" Snippet.write d.snippets ++
    wList "relationships" Relationship.write d.relationships)

/-! ### Reading -/

def Checksum.read (v : JV) : R Checksum := do
  let o ← asObj v
  return { algorithm := ← rReq o "algorithm" asStr, checksumValue := ← rReq o "checksumValue" asStr }

def CreationInfo.read (v : JV) : R CreationInfo := do
  let o ← asObj v
  return { comment := ← rOpt o "comment" asStr, created := ← rOpt o "created" asStr,
           creators := ← rList o "creators" asStr,
           licenseListVersion := ← rOpt o "licenseListVersion" asStr }

def ExternalDocumentRef.read (v : JV) : R ExternalDocumentRef := do
  let o ← asObj v
  return { externalDocumentId := ← rReq o "externalDocumentId" asStr,
           spdxDocument := ← rReq o "spdxDocument" asStr,
           checksum := ← rOpt o "checksum" Checksum.read }

def ExtractedLicensingInfo.read (v : JV) : R ExtractedLicensingInfo := do
  let o ← asObj v
  return { licenseId := ← rReq o "licenseId" asStr, extractedText := ← rOpt o "extractedText" asStr,
           name := ← rOpt o "name" asStr, comment := ← rOpt o "comment" asStr,
           seeAlsos := ← rList o "seeAlsos" asStr }

def Annotation.read (v : JV) : R Annotation := do
  let o ← asObj v
  return { annotationDate := ← rReq o "annotationDate" asStr,
           annotationType := ← rReq o "annotationType" asStr,
           annotator := ← rReq o "annotator" asStr,
           comment := ← rReq o "comment" asStr }

def Review.read (v : JV) : R Review := do
  let o ← asObj v
  return { reviewer := ← rOpt o "reviewer" asStr, reviewDate := ← rReq o "reviewDate" asStr,
           comment := ← rOpt o "comment" asStr }

def ExternalRef.read (v : JV) : R ExternalRef := do
  let o ← asObj v
  return { referenceCategory := ← rReq o "referenceCategory" asStr,
           referenceLocator := ← rReq o "referenceLocator" asStr,
           referenceType := ← rReq o "referenceType" asStr,
           comment := ← rOpt o "comment" asStr }

def PackageVerificationCode.read (v : JV) : R PackageVerificationCode := do
  let o ← asObj v
  return { value := ← rReq o "packageVerificationCodeValue" asStr,
           excludedFiles := ← rList o "packageVerificationCodeExcludedFiles" asStr }

def Package.read (v : JV) : R Package := do
  let o ← asObj v
  return { spdxId := ← rReq o "SPDXID" asStr, name := ← rReq o "name" asStr,
           versionInfo := ← rOpt o "versionInfo" asStr,
           packageFileName := ← rOpt o "packageFileName" asStr,
           supplier := ← rOpt o "supplier" asStr, originator := ← rOpt o "originator" asStr,
           downloadLocation := ← rOpt o "downloadLocation" asStr,
           filesAnalyzed := ← rOpt o "filesAnalyzed" asBool,
           packageVerificationCode := ← rOpt o "packageVerificationCode" PackageVerificationCode.read,
           checksums := ← rList o "checksums" Checksum.read,
           homepage := ← rOpt o "homepage" asStr, sourceInfo := ← rOpt o "sourceInfo" asStr,
           licenseConcluded := ← rOpt o "licenseConcluded" asStr,
           licenseInfoFromFiles := ← rList o "licenseInfoFromFiles" asStr,
           licenseDeclared := ← rOpt o "licenseDeclared" asStr,
           licenseComments := ← rOpt o "licenseComments" asStr,
           copyrightText := ← rOpt o "copyrightText" asStr,
           summary := ← rOpt o "summary" asStr, description := ← rOpt o "description" asStr,
           comment := ← rOpt o "comment" asStr,
           externalRefs := ← rList o "externalRefs" ExternalRef.read,
           attributionTexts := ← rList o "attributionTexts" asStr,
           primaryPackagePurpose := ← rOpt o "primaryPackagePurpose" asStr,
           releaseDate := ← rOpt o "releaseDate" asStr, builtDate := ← rOpt o "builtDate" asStr,
           validUntilDate := ← rOpt o "validUntilDate" asStr,
           annotations := ← rList o "annotations" Annotation.read,
           hasFiles := ← rList o "hasFiles" asStr }

def File.read (v : JV) : R File := do
  let o ← asObj v
  return { spdxId := ← rReq o "SPDXID" asStr, fileName := ← rReq o "fileName" asStr,
           fileTypes := ← rList o "fileTypes" asStr, checksums := ← rList o "checksums" Checksum.read,
           licenseConcluded := ← rOpt o "licenseConcluded" asStr,
           licenseInfoInFiles := ← rList o "licenseInfoInFiles" asStr,
           licenseComments := ← rOpt o "licenseComments" asStr,
           copyrightText := ← rOpt o "copyrightText" asStr, comment := ← rOpt o "comment" asStr,
           noticeText := ← rOpt o "noticeText" asStr,
           fileContributors := ← rList o "fileContributors" asStr,
           attributionTexts := ← rList o "attributionTexts" asStr,
           annotations := ← rList o "annotations" Annotation.read,
           fileDependencies := ← rList o "fileDependencies" asStr }

def Pointer.read (v : JV) : R Pointer := do
  let o ← asObj v
  return { reference := ← rOpt o "reference" asStr, offset := ← rOpt o "offset" asNat,
           lineNumber := ← rOpt o "lineNumber" asNat }

def Range.read (v : JV) : R Range := do
  let o ← asObj v
  return { startPointer := ← rReq o "startPointer" Pointer.read,
           endPointer := ← rReq o "endPointer" Pointer.read }

def Snippet.read (v : JV) : R Snippet := do
  let o ← asObj v
  return { spdxId := ← rReq o "SPDXID" asStr, snippetFromFile := ← rReq o "snippetFromFile" asStr,
           ranges := ← rList o "ranges" Range.read,
           licenseConcluded := ← rOpt o "licenseConcluded" asStr,
           licenseInfoInSnippets := ← rList o "licenseInfoInSnippets" asStr,
           licenseComments := ← rOpt o "licenseComments" asStr,
           copyrightText := ← rOpt o "copyrightText" asStr, comment := ← rOpt o "comment" asStr,
           name := ← rOpt o "name" asStr, attributionTexts := ← rList o "attributionTexts" asStr,
           annotations := ← rList o "annotations" Annotation.read }

def Relationship.read (v : JV) : R Relationship := do
  let o ← asObj v
  return { spdxElementId := ← rReq o "spdxElementId" asStr,
           relatedSpdxElement := ← rReq o "relatedSpdxElement" asStr,
           relationshipType := ← rReq o "relationshipType" asStr,
           comment := ← rOpt o "comment" asStr }

def Doc.read (v : JV) : R Doc := do
  let o ← asObj v
  return { spdxVersion := ← rReq o "spdxVersion" asStr, dataLicense := ← rReq o "dataLicense" asStr,
           spdxId := ← rReq o "SPDXID" asStr, name := ← rReq o "name" asStr,
           documentNamespace := ← rReq o "documentNamespace" asStr,
           externalDocumentRefs := ← rList o "externalDocumentRefs" ExternalDocumentRef.read,
           creationInfo := ← rReq o "creationInfo" CreationInfo.read,
           comment := ← rOpt o "comment" asStr,
           documentDescribes := ← rList o "documentDescribes" asStr,
           annotations := ← rList o "annotations" Annotation.read,
           revieweds := ← rList o "revieweds" Review.read,
           hasExtractedLicensingInfos := ← rList o "hasExtractedLicensingInfos" ExtractedLicensingInfo.read,
           packages := ← rList o "packages" Package.read, files := ← rList o "files" File.read,
           snippets := ← rList o "snippets" Snippet.read,
           relationships := ← rList o "relationships" Relationship.read }

end Bomsmith.Spdx2.Json
