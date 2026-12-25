import Std.Data.HashSet
import Bomsmith.RefNames
import Bomsmith.Spdx3To2.Types

/-!
The validity step: `makeValid` makes any SPDX 2.3 document satisfy `Valid2`
(`docs/mapping/spdx2-spdx3.md` §10.2). It fills the fields that SPDX 2.3
requires, and it removes what would break an invariant. `validityChanges` lists every change.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

/-- §10.1 D4. -/
def epoch : String := "1970-01-01T00:00:00Z"

/-- §10.1 D4. -/
def toolCreator : String := "Tool: bomsmith-0.0.1"

def fallbackName : String := "document"

def fallbackNamespace : String := "https://spdx.org/spdxdocs/bomsmith-document"

def noAssertion : String := "NOASSERTION"

def refNames (refs : List ExternalDocumentRef) : RefNames := .of (refs.map (·.externalDocumentId))

def externalRefTo (refs : RefNames) (x : String) : Bool := refs.hold x

def expressionsOk (refs : RefNames) (es : List String) : Bool :=
  es.all fun e => (operands e).all fun o => !"DocumentRef-".isPrefixOf o || externalRefTo refs o

def packageExpressions (p : Package) : List String :=
  p.licenseConcluded.toList ++ p.licenseDeclared.toList ++ p.licenseInfoFromFiles

def fileExpressions (f : File) : List String := f.licenseConcluded.toList ++ f.licenseInfoInFiles

def snippetExpressions (s : Snippet) : List String :=
  s.licenseConcluded.toList ++ s.licenseInfoInSnippets

def fillPackage (p : Package) : Package :=
  { p with
    name := if p.name = "" then noAssertion else p.name,
    downloadLocation := some (p.downloadLocation.getD noAssertion),
    filesAnalyzed :=
      if p.packageVerificationCode.isSome ∧ p.filesAnalyzed = some false then none else p.filesAnalyzed }

def fillFile (f : File) : File :=
  { f with fileName := if f.fileName = "" then noAssertion else f.fileName }

def fillLicense (l : ExtractedLicensingInfo) : ExtractedLicensingInfo :=
  { l with extractedText := some (l.extractedText.getD noAssertion) }

/-- The members whose key is not in `used` and not the key of an earlier member. -/
def dedupByKey {α : Type} (key : α → String) : Std.HashSet String → List α → List α
  | _, [] => []
  | used, a :: l =>
    if key a ∈ used then dedupByKey key used l else a :: dedupByKey key (used.insert (key a)) l

def validPackages (refs : RefNames) (d : Doc) : List Package :=
  dedupByKey (·.spdxId) ∅ <| (d.packages.map fillPackage).filter fun p =>
    decide (p.spdxId ≠ "") && expressionsOk refs (packageExpressions p)

def validFiles (refs : RefNames) (used : Std.HashSet String) (d : Doc) : List File :=
  dedupByKey (·.spdxId) used <| (d.files.map fillFile).filter fun f =>
    decide (f.spdxId ≠ "") && decide (f.checksums ≠ []) && expressionsOk refs (fileExpressions f)

def validSnippets (refs : RefNames) (used : Std.HashSet String) (d : Doc) : List Snippet :=
  dedupByKey (·.spdxId) used <| d.snippets.filter fun s =>
    decide (s.spdxId ≠ "") && decide (s.snippetFromFile ≠ "") && decide (s.ranges ≠ []) &&
      expressionsOk refs (snippetExpressions s)

/-- §8: a `LicenseRef-` that an expression uses and nothing defines gets a
definition with the text `NOASSERTION`. -/
def validLicenses (d : Doc) (expressions : List String) : List ExtractedLicensingInfo :=
  dedupByKey (·.licenseId) ∅ <|
    d.hasExtractedLicensingInfos.map fillLicense ++
    ((expressions.flatMap operands).filter ("LicenseRef-".isPrefixOf ·)).map fun o =>
      { licenseId := o, extractedText := some noAssertion }

def resolves (ids : Std.HashSet String) (refs : RefNames) (x : String) : Bool :=
  ids.contains x || externalRefTo refs x

def documentId : String := "SPDXRef-DOCUMENT"

def makeValid (d : Doc) : Doc :=
  let documents := d.externalDocumentRefs.filter fun r => decide (r.spdxDocument ≠ "")
  let refs := refNames documents
  let packages := validPackages refs d
  let files := validFiles refs (.ofList (packages.map (·.spdxId))) d
  let snippets := validSnippets refs (.ofList (packages.map (·.spdxId) ++ files.map (·.spdxId))) d
  let ids := .ofList (packages.map (·.spdxId) ++ files.map (·.spdxId) ++ snippets.map (·.spdxId))
  let expressions := packages.flatMap packageExpressions ++ files.flatMap fileExpressions ++
    snippets.flatMap snippetExpressions
  { spdxVersion := "SPDX-2.3",
    dataLicense := "CC0-1.0",
    spdxId := documentId,
    name := if d.name = "" ∨ d.name = noAssertion then fallbackName else d.name,
    documentNamespace := if d.documentNamespace = "" then fallbackNamespace else d.documentNamespace,
    externalDocumentRefs := documents,
    creationInfo :=
      { d.creationInfo with
        created := some (d.creationInfo.created.getD epoch),
        creators := if d.creationInfo.creators = [] then [toolCreator] else d.creationInfo.creators },
    comment := d.comment,
    documentDescribes := d.documentDescribes.filter (resolves ids refs),
    annotations := d.annotations,
    revieweds := d.revieweds,
    hasExtractedLicensingInfos := validLicenses d expressions,
    packages, files, snippets,
    relationships := d.relationships.filter fun r =>
      (decide (r.spdxElementId = documentId) || resolves ids refs r.spdxElementId) &&
      (decide (r.relatedSpdxElement = documentId) || resolves ids refs r.relatedSpdxElement ||
        decide (r.relatedSpdxElement = "NONE") || decide (r.relatedSpdxElement = noAssertion)) }

end Bomsmith.Spdx3To2
