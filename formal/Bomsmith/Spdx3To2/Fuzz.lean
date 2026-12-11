import Bomsmith.Mapping.Enums
import Bomsmith.Rdf.Graph
import Bomsmith.Spdx2To3.Build
import Bomsmith.Spdx3To2.Roundtrip

/-!
Random SPDX 2.3 documents for `oracle roundtrip-fuzz` and `oracle back-fuzz`.

`genDoc` writes a well-formed document: every value is in the value space
SPDX 2.3 gives its field, and the document satisfies `Valid2`. It still covers
what a conversion finds hard (`hardCaseNames`). `looseDoc` breaks one to three
rules of a well-formed document at random, to give the guard of the conversion
back something to do.
-/

namespace Bomsmith.Spdx3To2.Fuzz

open Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Mapping

def below (n : Nat) : IO Nat := IO.rand 0 (n - 1)

def pick {α : Type} [Inhabited α] (xs : List α) : IO α := do
  let i ← below xs.length
  return xs[i]!

def chance (num den : Nat) : IO Bool := do return (← below den) < num

def maybe {α : Type} (num den : Nat) (g : IO α) : IO (Option α) := do
  if ← chance num den then return some (← g) else return none

def times {α : Type} (lo hi : Nat) (g : Nat → IO α) : IO (List α) := do
  let n ← IO.rand lo hi
  let mut out := []
  for i in [0:n] do out := out ++ [← g i]
  return out

def pad2 (n : Nat) : String := if n < 10 then s!"0{n}" else toString n

def hex (n : Nat) : IO String := do
  let mut s := ""
  for _ in [0:n] do s := s.push (← pick "0123456789abcdef".toList)
  return s

def date : IO String := do
  let y ← IO.rand 2015 2026
  let m ← IO.rand 1 12
  let d ← IO.rand 1 28
  let h ← IO.rand 0 23
  let mi ← IO.rand 0 59
  let s ← IO.rand 0 59
  return s!"{y}-{pad2 m}-{pad2 d}T{pad2 h}:{pad2 mi}:{pad2 s}Z"

def text : IO String :=
  pick ["a plain comment", "line one\nline two", "a \"quoted\" word and a back\\slash", "tab\there",
        "caf\u00e9 and \u65e5\u672c\u8a9e", "colon: and, comma; and # hash", "ends with a period.", "x < y > z & w"]

def url : IO String :=
  pick ["https://example.org/a.tar.gz", "https://github.com/acme/app", "git+https://github.com/acme/lib.git@v1",
        "http://example.org/x?y=z", "ftp://example.org/f.zip"]

def urlOrKeyword : IO String := do
  match ← below 8 with
  | 0 => return "NONE"
  | 1 => return "NOASSERTION"
  | _ => url

/-- A person, an organization, or a tool, as SPDX 2.3 writes it (clause 6.8, 7.6). -/
def actor (n : Nat) (tool : Bool) : IO String := do
  let people := [s!"Person: Jane {n} (jane{n}@example.org)", s!"Person: John {n}",
    s!"Organization: Acme {n} (info{n}@acme.example)", s!"Organization: Acme {n}",
    s!"Organization: Acme {n} (EU)", s!"Organization: Acme {n} (EU) (info{n}@acme.example)",
    s!"Person: Jane {n} (J) Doe (doe{n}@example.org)", s!"Person: Jane {n} ()"]
  if tool && (← chance 1 4) then return s!"Tool: builder-{n}"
  else pick people

def supplier (n : Nat) : IO String := do
  if ← chance 1 8 then return "NOASSERTION" else
  let a ← actor n false
  return a

def licenseIds : List String :=
  ["MIT", "Apache-2.0", "GPL-2.0-only", "BSD-3-Clause", "ISC", "MPL-2.0", "LGPL-2.1-or-later"]

/-- The operand of an expression: an identifier, one of the document's own
`LicenseRef-` names, or a name from another document that the document lists. -/
def operand (refs docRefs : List String) : IO String := do
  match ← below 6 with
  | 0 => if refs.isEmpty then pick licenseIds else pick refs
  | 1 => if docRefs.isEmpty then pick licenseIds else return s!"{← pick docRefs}:LicenseRef-remote"
  | 2 => return s!"{← pick licenseIds}+"
  | _ => pick licenseIds

/-- An expression of a small Annex D grammar. -/
def expression (refs docRefs : List String) : IO String := do
  match ← below 7 with
  | 0 => return s!"{← operand refs docRefs} AND {← operand refs docRefs}"
  | 1 => return s!"{← operand refs docRefs} OR {← operand refs docRefs}"
  | 2 => return s!"({← operand refs docRefs} OR {← operand refs docRefs}) AND {← operand refs docRefs}"
  | 3 => return "GPL-2.0-only WITH Classpath-exception-2.0"
  | _ => operand refs docRefs

def licenseField (refs docRefs : List String) : IO String := do
  match ← below 10 with
  | 0 => return "NONE"
  | 1 => return "NOASSERTION"
  | _ => expression refs docRefs

/-- A list that does not mix a keyword with another member. -/
def licenseList (refs docRefs : List String) : IO (List String) := do
  match ← below 8 with
  | 0 => return []
  | 1 => return ["NOASSERTION"]
  | 2 => return ["NONE"]
  | _ => return (← times 1 3 fun _ => expression refs docRefs).eraseDups

def algorithms : List (String × Nat) :=
  [("SHA1", 40), ("SHA256", 64), ("MD5", 32), ("SHA512", 128), ("SHA384", 96), ("BLAKE3", 64)]

/-- A hex value, now and then in upper case (the eighth equivalence of
`docs/p1/e4-contract.md` section 4: a `checksumValue` in either letter case). -/
def hexValue (n : Nat) : IO String := do
  let v ← hex n
  if ← chance 1 20 then return v.toUpper else return v

def checksum : IO Checksum := do
  let (a, n) ← pick algorithms
  return { algorithm := a, checksumValue := ← hexValue n }

/-- Distinct algorithms, so that two checksums are never the same field. -/
def checksums (lo hi : Nat) : IO (List Checksum) := do
  let cs ← times lo hi fun _ => checksum
  return cs.foldl (fun acc c => if acc.any (·.algorithm == c.algorithm) then acc else acc ++ [c]) []

def annotation (n : Nat) : IO Annotation := do
  return { annotationDate := ← date, annotationType := ← pick ["REVIEW", "OTHER"],
           annotator := ← actor n true, comment := ← text }

def pointer (file : String) (offset line : Option Nat) : Pointer :=
  { reference := some file, offset, lineNumber := line }

/-- Now and then a pointer with no `reference` (the tenth equivalence). -/
def dropReferences (r : Range) : IO Range := do
  let drop (p : Pointer) : IO Pointer := do
    if ← chance 1 8 then return { p with reference := none } else return p
  return { startPointer := ← drop r.startPointer, endPointer := ← drop r.endPointer }

/-- One or two ranges. Some are the hard ones: both kinds in one range, a range
that starts at 0, a second range of one kind. -/
def snippetRanges (file : String) : IO (List Range) := do
  let a ← IO.rand 1 500
  let b := a + (← IO.rand 1 500)
  let l1 ← IO.rand 1 50
  let l2 := l1 + (← IO.rand 0 30)
  let byte : Range := ⟨pointer file (some a) none, pointer file (some b) none⟩
  let line : Range := ⟨pointer file none (some l1), pointer file none (some l2)⟩
  let both : Range := ⟨pointer file (some a) (some l1), pointer file (some b) (some l2)⟩
  match ← below 14 with
  | 0 | 1 | 2 => return [byte]
  | 3 | 4 => return [line]
  | 5 | 6 | 7 | 8 => return [byte, line]
  | 9 | 10 | 11 => return [both]
  | 12 => return [⟨pointer file (some 0) none, pointer file (some b) none⟩]
  | _ => return [byte, ⟨pointer file (some (b + 1)) none, pointer file (some (b + 9)) none⟩]

def refTypes : List (String × String) :=
  RefTarget.known.map fun (t, c, _) => (t, Spdx2To3.ctorName c)

def locatorOf : String → IO String
  | "purl" => return s!"pkg:generic/{← pick ["app", "lib", "zlib"]}@{← IO.rand 1 9}.0"
  | "cpe22Type" => return "cpe:/a:acme:app:1.0"
  | "cpe23Type" => return "cpe:2.3:a:acme:app:1.0:*:*:*:*:*:*:*"
  | "swh" => return s!"swh:1:cnt:{← hex 40}"
  | "gitoid" => return s!"gitoid:blob:sha1:{← hex 40}"
  | _ => url

def externalRef : IO ExternalRef := do
  if ← chance 1 8 then
    return { referenceCategory := "OTHER", referenceType := "custom-kind", referenceLocator := ← url,
             comment := ← maybe 1 3 text }
  let (t, c) ← pick refTypes
  return { referenceCategory := c, referenceType := t, referenceLocator := ← locatorOf t,
           comment := ← maybe 1 4 text }

def package (id : String) (n : Nat) (fileIds refs docRefs : List String) : IO Package := do
  let filesAnalyzed ← pick [none, some true, some false]
  let code ← if filesAnalyzed == some false then pure none
    else maybe 1 2 (do return { value := ← hex 40, excludedFiles := ← times 0 1 fun _ => pure "./a.spdx" })
  let hasFiles ← fileIds.filterM fun _ => chance 1 4
  let fromFiles ← licenseList refs docRefs
  return {
    spdxId := id, name := s!"package-{n}",
    versionInfo := ← maybe 2 3 (do return s!"{← IO.rand 0 5}.{← IO.rand 0 9}"),
    packageFileName := ← maybe 1 3 (do return s!"package-{n}.tar.gz"),
    supplier := ← maybe 1 2 (supplier n), originator := ← maybe 1 3 (supplier n),
    downloadLocation := some (← urlOrKeyword),
    filesAnalyzed, packageVerificationCode := code,
    checksums := ← checksums 0 2, homepage := ← maybe 1 3 urlOrKeyword,
    sourceInfo := ← maybe 1 5 text,
    licenseConcluded := ← maybe 2 3 (licenseField refs docRefs),
    licenseInfoFromFiles := if filesAnalyzed == some false then [] else fromFiles,
    licenseDeclared := ← maybe 2 3 (licenseField refs docRefs),
    licenseComments := ← maybe 1 5 text, copyrightText := ← maybe 1 2 (pick ["NOASSERTION", "Copyright Acme", "NONE"]),
    summary := ← maybe 1 4 text, description := ← maybe 1 4 text, comment := ← maybe 1 4 text,
    externalRefs := ← times 0 3 fun _ => externalRef,
    attributionTexts := ← times 0 2 fun _ => text,
    primaryPackagePurpose := ← maybe 1 2 (do
      if ← chance 1 10 then return "OPERATING_SYSTEM" else return Spdx2To3.ctorName (← pick Purpose2.all)),
    releaseDate := ← maybe 1 4 date, builtDate := ← maybe 1 4 date, validUntilDate := ← maybe 1 4 date,
    annotations := ← times 0 1 fun i => annotation (n * 10 + i), hasFiles }

def file (id : String) (n : Nat) (refs docRefs : List String) : IO File := do
  /- A checksum that SPDX 3 cannot name keeps nothing SPDX 2.3 can write; the
  conversion declares it. -/
  let sums ← if ← chance 1 12 then pure [{ algorithm := "X-CUSTOM-1", checksumValue := ← hex 32 }]
    else checksums 1 2
  return {
    spdxId := id, fileName := s!"./src/file{n}.c",
    fileTypes := (← times 0 2 fun _ => pick FileType2.all).eraseDups.map Spdx2To3.ctorName,
    checksums := sums,
    licenseConcluded := ← maybe 2 3 (licenseField refs docRefs),
    licenseInfoInFiles := ← licenseList refs docRefs,
    licenseComments := ← maybe 1 6 text, copyrightText := ← maybe 1 2 (pick ["NOASSERTION", "Copyright Acme", "NONE"]),
    comment := ← maybe 1 4 text, noticeText := ← maybe 1 6 text,
    fileContributors := ← times 0 2 fun i => pure s!"Jane Doe {n}-{i}",
    attributionTexts := ← times 0 2 fun _ => text,
    annotations := ← times 0 1 fun i => annotation (n * 10 + i + 100) }

def snippet (id : String) (n : Nat) (fileIds refs docRefs : List String) : IO Snippet := do
  let from_ ← pick fileIds
  return {
    spdxId := id, snippetFromFile := from_, ranges := ← (← snippetRanges from_).mapM dropReferences,
    licenseConcluded := ← maybe 2 3 (licenseField refs docRefs),
    licenseInfoInSnippets := ← licenseList refs docRefs,
    licenseComments := ← maybe 1 6 text, copyrightText := ← maybe 1 2 (pick ["NOASSERTION", "Copyright Acme"]),
    comment := ← maybe 1 4 text, name := ← maybe 1 2 (pure s!"snippet-{n}"),
    attributionTexts := ← times 0 2 fun _ => text,
    annotations := ← times 0 1 fun i => annotation (n * 10 + i + 200) }

def relationshipTypes : List String := Rel2.all.map Spdx2To3.ctorName

/-- The types that are most of the documents in practice, with the inverse ones. -/
def commonTypes : List String :=
  ["DESCRIBES", "CONTAINS", "DEPENDS_ON", "DEPENDENCY_OF", "CONTAINED_BY", "DESCRIBED_BY",
   "GENERATED_FROM", "PREREQUISITE_FOR", "BUILD_DEPENDENCY_OF", "DISTRIBUTION_ARTIFACT"]

def relationships (ends related : List String) : IO (List Relationship) := do
  let groups ← times 0 4 fun _ => do
    let a ← pick ends
    let b ← pick related
    let types := (← times 1 3 fun _ => do if ← chance 2 3 then pick commonTypes else pick relationshipTypes).eraseDups
    types.mapM fun t => do
      return { spdxElementId := a, relatedSpdxElement := b, relationshipType := t,
               comment := ← maybe 1 4 text : Relationship }
  return groups.flatten

def genDoc (serial : Nat) : IO Doc := do
  let namespace_ := s!"https://example.org/spdxdocs/doc-{serial}" ++ (if ← chance 1 4 then "#" else "")
  let extNames := (List.range (← below 3)).map fun i => s!"DocumentRef-ext{i + 1}"
  let licNames := (List.range (← below 3)).map fun i => s!"LicenseRef-lic{i + 1}"
  let fileIds := (List.range (← below 4)).map fun i => s!"SPDXRef-file{i}"
  let pkgIds := (List.range (← below 4)).map fun i => s!"SPDXRef-pkg{i}"
  let nSnippets ← below 3
  let snipIds := if fileIds.isEmpty then [] else (List.range nSnippets).map fun i => s!"SPDXRef-snip{i}"
  let externalDocumentRefs ← extNames.zipIdx.mapM fun (x, i) => do
    return { externalDocumentId := x,
             spdxDocument := s!"https://example.org/other-{i}" ++ (if ← chance 1 4 then "#" else ""),
             checksum := some { algorithm := "SHA1", checksumValue := ← hexValue 40 } : ExternalDocumentRef }
  let packages ← pkgIds.zipIdx.mapM fun (id, i) => package id i fileIds licNames extNames
  let files ← fileIds.zipIdx.mapM fun (id, i) => file id i licNames extNames
  let snippets ← snipIds.zipIdx.mapM fun (id, i) => snippet id i fileIds licNames extNames
  let licenses ← licNames.mapM fun l => do
    return { licenseId := l, extractedText := some (← text), name := ← maybe 1 2 (pure s!"name of {l}"),
             comment := ← maybe 1 4 text, seeAlsos := ← times 0 2 fun _ => url : ExtractedLicensingInfo }
  let docId := "SPDXRef-DOCUMENT"
  let ends := [docId] ++ pkgIds ++ fileIds ++ snipIds
  let related := ends ++ ends ++ extNames.map (s!"{·}:SPDXRef-remote") ++ ["NONE", "NOASSERTION"]
  let general ← relationships ends related
  let describing ← pkgIds.filterMapM fun p => do
    match ← below 6 with
    | 0 => return some (Relationship.mk docId p "DESCRIBES" none)
    | 1 => return some (Relationship.mk p docId "DESCRIBED_BY" none)
    | _ => return none
  let distribution ← (pkgIds.flatMap fun p => fileIds.map fun f => (p, f)).filterMapM fun (p, f) => do
    if ← chance 1 4 then return some (Relationship.mk p f "DISTRIBUTION_ARTIFACT" none) else return none
  let containing ← snippets.filterMapM fun s => do
    match ← below 4 with
    | 0 => return some (Relationship.mk s.snippetFromFile s.spdxId "CONTAINS" none)
    | 1 => return some (Relationship.mk s.spdxId s.snippetFromFile "CONTAINED_BY" none)
    | _ => return none
  return {
    spdxVersion := "SPDX-2.3", dataLicense := "CC0-1.0", spdxId := docId, name := s!"document {serial}",
    documentNamespace := namespace_, externalDocumentRefs,
    creationInfo := {
      comment := ← maybe 1 4 text, created := some (← date),
      creators := ← times 1 3 fun i => actor (serial * 10 + i) true,
      licenseListVersion := ← maybe 1 3 (pick ["3.21", "3.21.0", "3.19"]) },
    comment := ← maybe 1 3 text,
    documentDescribes := ← pkgIds.filterM fun _ => chance 1 3,
    annotations := ← times 0 2 fun i => annotation (serial * 10 + i + 300),
    revieweds := ← times 0 2 fun i => do
      return { reviewer := some (← actor (serial * 10 + i + 400) false), reviewDate := ← date,
               comment := ← maybe 2 3 text : Review },
    hasExtractedLicensingInfos := licenses, packages, files, snippets,
    relationships := general ++ describing ++ distribution ++ containing }

/-! ### Coverage -/

def hardCaseNames : List String :=
  ["same-ends", "inverse-type", "document-ref-in-relationship", "document-ref-in-license",
   "snippet-one-range", "snippet-two-ranges", "range-with-offset-and-line", "annotations", "reviews",
   "actor-with-email", "actor-without-email", "actor-with-parentheses-in-name",
   "package-with-file-name", "package-without-file-name", "distribution-artifact-file",
   "file-with-unknown-checksum", "purpose-with-underscore", "checksum-in-upper-case",
   "external-document-with-hash", "pointer-without-reference", "declared-loss"]

def actors (d : Doc) : List String :=
  d.creationInfo.creators ++ d.packages.flatMap (fun p => p.supplier.toList ++ p.originator.toList) ++
  (d.annotations ++ d.packages.flatMap (·.annotations) ++ d.files.flatMap (·.annotations) ++
    d.snippets.flatMap (·.annotations)).map (·.annotator) ++
  d.revieweds.filterMap (·.reviewer)

def isActor (s : String) : Bool := s.startsWith "Person: " || s.startsWith "Organization: "

/-- The name of an actor: what comes before the parenthesis that holds an email. -/
def actorName (s : String) : String :=
  if s.contains '@' then String.ofList (s.toList.reverse.dropWhile (· != '(')).reverse.dropLast else s

/-- A name that holds a parenthesis of its own (an empty `()` is only a spelling). -/
def parenthesesInName (s : String) : Bool :=
  let n := actorName s
  n.contains '(' && !n.endsWith "()"

/-- The hard cases a document holds. -/
def hardCases (d : Doc) (a : List Loss23) : List String :=
  let rels := d.relationships
  let expressions := licenseExpressions d
  let ranges := d.snippets.map (·.ranges)
  let people := (actors d).filter isActor
  let checks : List (String × Bool) :=
    [("same-ends", rels.any fun r => (rels.filter fun s => Roundtrip.sameEnds r s).length > 1),
     ("inverse-type", rels.any fun r => (Roundtrip.inverseType r.relationshipType).isSome),
     ("document-ref-in-relationship", rels.any fun r =>
        "DocumentRef-".isPrefixOf r.spdxElementId || "DocumentRef-".isPrefixOf r.relatedSpdxElement),
     ("document-ref-in-license", expressions.any fun e => (operands e).any ("DocumentRef-".isPrefixOf ·)),
     ("snippet-one-range", ranges.any (·.length == 1)),
     ("snippet-two-ranges", ranges.any (·.length == 2)),
     ("range-with-offset-and-line", ranges.any fun rs => rs.any fun r =>
        r.startPointer.offset.isSome && r.startPointer.lineNumber.isSome),
     ("annotations", !(d.annotations ++ d.packages.flatMap (·.annotations) ++ d.files.flatMap (·.annotations) ++
        d.snippets.flatMap (·.annotations)).isEmpty),
     ("reviews", !d.revieweds.isEmpty),
     ("actor-with-email", people.any (·.contains '@')),
     ("actor-without-email", people.any (!·.contains '@')),
     ("actor-with-parentheses-in-name", people.any parenthesesInName),
     ("package-with-file-name", d.packages.any (·.packageFileName.isSome)),
     ("package-without-file-name", d.packages.any (·.packageFileName.isNone)),
     ("distribution-artifact-file", rels.any fun r => r.relationshipType == "DISTRIBUTION_ARTIFACT" &&
        d.files.any (·.spdxId == r.relatedSpdxElement)),
     ("file-with-unknown-checksum", d.files.any fun f => f.checksums.all fun c =>
        !Hash2.all.any (Spdx2To3.ctorName · == c.algorithm)),
     ("purpose-with-underscore", d.packages.any fun p => p.primaryPackagePurpose.any (·.contains '_')),
     ("checksum-in-upper-case", (d.packages.flatMap (·.checksums) ++ d.files.flatMap (·.checksums) ++
        d.externalDocumentRefs.filterMap (·.checksum)).any fun c => c.checksumValue != c.checksumValue.toLower),
     ("external-document-with-hash", d.externalDocumentRefs.any (·.spdxDocument.endsWith "#")),
     ("pointer-without-reference", ranges.any fun rs => rs.any fun r =>
        r.startPointer.reference.isNone || r.endPointer.reference.isNone),
     ("declared-loss", !a.isEmpty)]
  (checks.filter (·.2)).map (·.1)

/-! ### Documents that break the rules, and graphs that lose triples -/

def mutate (d : Doc) : IO Doc := do
  match ← below 14 with
  | 0 => return { d with name := "" }
  | 1 => return { d with documentNamespace := "" }
  | 2 => return { d with creationInfo := { d.creationInfo with creators := [], created := none } }
  | 3 => return { d with packages := d.packages ++ d.packages.take 1 }
  | 4 => return { d with packages := d.packages.map fun p => { p with downloadLocation := none } }
  | 5 => return { d with files := d.files.map fun f => { f with checksums := [] } }
  | 6 => return { d with snippets := d.snippets.map fun s => { s with ranges := [] } }
  | 7 => return { d with packages := d.packages.map fun p =>
      { p with licenseConcluded := some "LicenseRef-nowhere AND MIT" } }
  | 8 => return { d with relationships := d.relationships ++ [Relationship.mk "SPDXRef-ghost" "DEPENDS_ON" "SPDXRef-pkg0" none] }
  | 9 => return { d with documentDescribes := d.documentDescribes ++ ["SPDXRef-ghost"] }
  | 10 => return { d with hasExtractedLicensingInfos := d.hasExtractedLicensingInfos ++ d.hasExtractedLicensingInfos.take 1 }
  | 11 => return { d with externalDocumentRefs := d.externalDocumentRefs.map fun r => { r with spdxDocument := "" } }
  | 12 => return { d with packages := d.packages.map fun p =>
      { p with filesAnalyzed := some false, packageVerificationCode := some ⟨"abc", []⟩ } }
  | _ => return { d with packages := d.packages.map fun p => { p with name := "" } }

def looseDoc (serial : Nat) : IO Doc := do
  let mut d ← genDoc serial
  for _ in [0:(← IO.rand 1 3)] do d ← mutate d
  return d

/-- Some triples removed and some repeated. -/
def mutateGraph (g : Rdf.Graph) : IO Rdf.Graph := do
  let removal ← pick [0, 2, 5, 10, 25]
  let repeating ← pick [0, 5, 20]
  let mut out := #[]
  for t in g do
    if (← below 100) < removal then continue
    out := out.push t
    if (← below 100) < repeating then out := out.push t
  return out.toList

/-- The literal with its last digit changed, so that a number, a date, or a hex
value keeps its form. -/
def changeLexical (s : String) : String :=
  let cs := s.toList
  match (cs.zipIdx.filter (·.1.isDigit)).getLast? with
  | some (c, i) => String.ofList (cs.set i (Char.ofNat ((c.toNat - '0'.toNat + 1) % 10 + '0'.toNat)))
  | none => s ++ "-copy"

def isLiteral : Rdf.Term → Bool
  | .literal .. => true
  | _ => false

/-- Now and then a second blank node under one property (R13 of
`docs/p1/e4-contract.md`): the triples of one blank node with an owner and a
literal, copied under a fresh label with one literal changed, and the triple by
which that owner names the copy with the same property. The second value is the
property and the type of the owner. -/
def copyBlankNode (g : Rdf.Graph) : IO (Rdf.Graph × Option String) := do
  unless ← chance 1 4 do return (g, none)
  let withLiteral := Roundtrip.sortUniqOn id (g.filterMap fun t => match t.subject with
    | .bnode b => if isLiteral t.object then some b else none
    | _ => none)
  let owned := withLiteral.filter fun b => g.any (·.object == .bnode b)
  if owned.isEmpty then return (g, none)
  let b ← pick owned
  let copy := b ++ "-copy"
  if g.any fun t => t.subject == .bnode copy || t.object == .bnode copy then return (g, none)
  let owner ← pick (g.filter (·.object == .bnode b))
  let own := g.filter (·.subject == .bnode b)
  let changed ← pick (own.filter (isLiteral ·.object))
  let copied := own.map fun t =>
    { t with subject := .bnode copy,
             object := match t.object with
               | .literal l dt lang => if t == changed then .literal (changeLexical l) dt lang else t.object
               | o => o }
  let ownerType := ((g.find? fun t => t.subject == owner.subject && t.predicate == Rdf.rdfType).map
    (·.object.key)).getD "untyped"
  let last (s : String) := ((s.splitOn "/").getLast!.splitOn "#").getLast!
  return (g ++ copied ++ [{ owner with object := .bnode copy }],
    some s!"{last owner.predicate} of {last ownerType}")

/-- The graph with each blank node label replaced by a new label, so that the new
labels sort in the reverse order of the old ones (R14 of `docs/p1/e4-contract.md`). -/
def reverseLabels (g : Rdf.Graph) : Rdf.Graph :=
  let bnodes := (g.flatMap fun t => [t.subject, t.object]).filterMap fun
    | .bnode b => some b
    | _ => none
  let labels := Roundtrip.sortUniqOn id bnodes
  let width := (toString labels.length).length
  let padded (i : Nat) := let s := toString i; String.ofList (List.replicate (width - s.length) '0') ++ s
  let fresh : Std.HashMap String String :=
    labels.zipIdx.foldl (fun m (b, i) => m.insert b ("r" ++ padded (labels.length - 1 - i))) {}
  let relabel : Rdf.Term → Rdf.Term
    | .bnode b => .bnode (fresh.getD b b)
    | t => t
  g.map fun t => { t with subject := relabel t.subject, object := relabel t.object }

end Bomsmith.Spdx3To2.Fuzz
