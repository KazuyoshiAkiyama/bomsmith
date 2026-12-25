import Std.Data.HashMap
import Bomsmith.Distinct
import Bomsmith.Spdx2.Json

/-!
SPDX 2.3 tag-value (SPDX 2.3 clauses 5–12; https://github.com/spdx/spdx-spec
tag `v2.3`), reading into and writing from the same document model as JSON
(`Spdx2/Json.lean`).

Two layers:

* lexical: a file is a list of `Tag: value` lines (`Line`); a value with a
  line break or outer white space is written in `<text>…</text>`
  (`renderLines`, `lexLines`);
* document: an element starts with its first tag (`PackageName`, `FileName`,
  `SnippetSPDXID`, `LicenseID`, `Annotator`, `Reviewer`, `Relationship`) and
  ends where the next one starts (`toLines`, `ofLines`).

Tag-value cannot hold everything the JSON model does: `tvNorm` is what a
document becomes when written and read back, and `tvOk` are the conditions
under which that is exact (`readLines_writeLines`, proved in
`Proofs/TagValue/RoundTrip.lean`).

Text is split into lines outside these definitions (`readText`, `writeText`).
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

abbrev Chars := List Char

/-- White space as tag-value lines are trimmed: space, tab, CR, LF. -/
def isWs (c : Char) : Bool := c == ' ' || c == '\t' || c == '\r' || c == '\n'

def trimLeft (s : Chars) : Chars := s.dropWhile isWs

def trimRight (s : Chars) : Chars := (s.reverse.dropWhile isWs).reverse

def trim (s : Chars) : Chars := trimRight (trimLeft s)

/-- Split at the first `c`. -/
def splitOnce (c : Char) : Chars → Option (Chars × Chars)
  | [] => none
  | x :: xs => if x == c then some ([], xs) else (splitOnce c xs).map fun (a, b) => (x :: a, b)

def stripPrefix : Chars → Chars → Option Chars
  | [], s => some s
  | _ :: _, [] => none
  | p :: ps, x :: xs => if p == x then stripPrefix ps xs else none

/-- The text before and after the first occurrence of `p`. -/
def findSub (p : Chars) : Chars → Option (Chars × Chars)
  | [] => (stripPrefix p []).map fun r => ([], r)
  | x :: xs =>
    match stripPrefix p (x :: xs) with
    | some rest => some ([], rest)
    | none => (findSub p xs).map fun (a, b) => (x :: a, b)

/-- Split at every `c`; never empty. -/
def splitOn (c : Char) : Chars → List Chars
  | [] => [[]]
  | x :: xs =>
    if x == c then [] :: splitOn c xs
    else match splitOn c xs with
      | l :: ls => (x :: l) :: ls
      | [] => [[x]]

/-- Join with `c` between the parts. -/
def joinWith (c : Char) : List Chars → Chars
  | [] => []
  | [x] => x
  | x :: xs => x ++ c :: joinWith c xs

def wordsAux : Chars → Chars → List Chars
  | cur, [] => if cur.isEmpty then [] else [cur.reverse]
  | cur, x :: xs =>
    if isWs x then (if cur.isEmpty then wordsAux [] xs else cur.reverse :: wordsAux [] xs)
    else wordsAux (x :: cur) xs

/-- The maximal runs without white space. -/
def words (s : Chars) : List Chars := wordsAux [] s

def S (c : Chars) : String := String.ofList c

/-- Non-empty and without white space: what a space-separated field can hold. -/
def isWord (s : String) : Bool := !s.isEmpty && !s.toList.any isWs

structure Line where
  tag : String
  value : String
  deriving DecidableEq, Repr, Inhabited

def textOpen : Chars := "<text>".toList

def textClose : Chars := "</text>".toList

/-- A value is written in `<text>` when it would not survive as a bare line. -/
def needsText (v : Chars) : Bool :=
  v.contains '\n' || (v.head?.map isWs).getD false || (v.getLast?.map isWs).getD false ||
    (stripPrefix textOpen v).isSome

/-- The tags that start an element; a blank line is written before them. -/
def starters : List String :=
  ["PackageName", "FileName", "SnippetSPDXID", "LicenseID", "Annotator", "Reviewer"]

def renderLine (l : Line) : List String :=
  let v := l.value.toList
  let head := l.tag.toList ++ [':', ' ']
  if needsText v then
    match splitOn '\n' (textOpen ++ v ++ textClose) with
    | first :: rest => S (head ++ first) :: rest.map S
    | [] => []
  else [S (head ++ v)]

def renderLines (ls : List Line) : List String :=
  ls.flatMap fun l => (if starters.contains l.tag then [""] else []) ++ renderLine l

abbrev Warning := Nat × String

structure LexSt where
  /-- The lines read, last first, with the number of the line they start on. -/
  out : List (Nat × Line) := []
  /-- An open `<text>`: its line, its tag and the lines so far, last first. -/
  pending : Option (Nat × String × List Chars) := none
  warnings : List Warning := []

def lexStep (st : LexSt) (n : Nat) (line : String) : LexSt :=
  let cs := line.toList
  match st.pending with
  | some (start, tag, acc) =>
    match findSub textClose cs with
    | some (before, _) =>
      { st with pending := none,
                out := (start, ⟨tag, S (joinWith '\n' (before :: acc).reverse)⟩) :: st.out }
    | none => { st with pending := some (start, tag, cs :: acc) }
  | none =>
    let t := trim cs
    if t.isEmpty || t.head? == some '#' then st
    else match splitOnce ':' cs with
      | none => { st with warnings := (n, s!"line is not `Tag: value`: {S t}") :: st.warnings }
      | some (tag, rest) =>
        let tag := S (trim tag)
        let v := trimLeft rest
        match stripPrefix textOpen v with
        | some body =>
          match findSub textClose body with
          | some (before, _) => { st with out := (n, ⟨tag, S before⟩) :: st.out }
          | none => { st with pending := some (n, tag, [body]) }
        | none => { st with out := (n, ⟨tag, S (trimRight v)⟩) :: st.out }

/-- The `Tag: value` lines of a file given as its lines, numbered from 1. -/
def lexLines (lines : List String) : List (Nat × Line) × List Warning :=
  let (st, _) := lines.foldl (fun (st, n) l => (lexStep st n l, n + 1)) (({} : LexSt), 1)
  let warnings := match st.pending with
    | some (start, tag, _) => (start, s!"`{tag}`: <text> is not closed") :: st.warnings
    | none => st.warnings
  (st.out.reverse, warnings.reverse)

def checksumText (c : Checksum) : String := c.algorithm ++ ": " ++ c.checksumValue

/-- `ALGORITHM: value`. -/
def checksumOf (v : Chars) : Option Checksum :=
  (splitOnce ':' v).map fun (a, b) => { algorithm := S (trim a), checksumValue := S (trim b) }

def externalDocumentRefText (r : ExternalDocumentRef) : String :=
  r.externalDocumentId ++ " " ++ r.spdxDocument ++
    (match r.checksum with | some c => " " ++ checksumText c | none => "")

/-- `DocumentRef-x <namespace> ALGORITHM: value` (6.6). -/
def externalDocumentRefOf (v : Chars) : Option ExternalDocumentRef :=
  match words v with
  | id :: ns :: rest =>
    some { externalDocumentId := S id, spdxDocument := S ns,
           checksum := checksumOf (joinWith ' ' rest) }
  | _ => none

def externalRefText (r : ExternalRef) : String :=
  r.referenceCategory ++ " " ++ r.referenceType ++ " " ++ r.referenceLocator

/-- `<category> <type> <locator>` (7.21). -/
def externalRefOf (v : Chars) : Option ExternalRef :=
  match words v with
  | c :: t :: l :: more =>
    some { referenceCategory := S c, referenceType := S t,
           referenceLocator := S (joinWith ' ' (l :: more)) }
  | _ => none

def relationshipText (r : Relationship) : String :=
  r.spdxElementId ++ " " ++ r.relationshipType ++ " " ++ r.relatedSpdxElement

/-- `<element> <TYPE> <element>` (11.1). -/
def relationshipOf (v : Chars) : Option Relationship :=
  match words v with
  | [a, t, b] => some { spdxElementId := S a, relatedSpdxElement := S b, relationshipType := S t }
  | _ => none

def verificationCodeText (c : PackageVerificationCode) : String :=
  c.value ++ (if c.excludedFiles.isEmpty then ""
    else " (excludes: " ++ ", ".intercalate c.excludedFiles ++ ")")

/-- `<code> (excludes: a, b)` (7.9). -/
def verificationCodeOf (v : Chars) : PackageVerificationCode :=
  match splitOnce '(' v with
  | some (c, rest) =>
    let rest := match rest.reverse with
      | ')' :: r => r.reverse
      | _ => rest
    let rest := trimLeft rest
    let rest := (stripPrefix "excludes:".toList rest).getD rest
    { value := S (trim c),
      excludedFiles := (((splitOn ',' rest).map trim).filter (!·.isEmpty)).map S }
  | none => { value := S (trim v) }

/-- A snippet range is written as a byte range or as a line range (9.3, 9.4). -/
def rangeLine (r : Range) : Option Line :=
  match r.startPointer.offset, r.endPointer.offset with
  | some a, some b => some ⟨"SnippetByteRange", s!"{a}:{b}"⟩
  | _, _ =>
    match r.startPointer.lineNumber, r.endPointer.lineNumber with
    | some a, some b => some ⟨"SnippetLineRange", s!"{a}:{b}"⟩
    | _, _ => none

/-- `<start>:<end>`; the pointers refer to the snippet's file. -/
def rangeOf (byte : Bool) (file : String) (v : Chars) : Option Range :=
  match splitOnce ':' v with
  | some (a, b) =>
    match (S (trim a)).toNat?, (S (trim b)).toNat? with
    | some a, some b =>
      let ptr (n : Nat) : Pointer :=
        { reference := some file, offset := if byte then some n else none,
          lineNumber := if byte then none else some n }
      some { startPointer := ptr a, endPointer := ptr b }
    | _, _ => none
  | none => none

def ln (t v : String) : Line := ⟨t, v⟩

def opt (t : String) : Option String → List Line
  | some v => [⟨t, v⟩]
  | none => []

def many (t : String) (vs : List String) : List Line := vs.map (ln t)

/-- The lines of one annotation of the element `target`. -/
def annLines (target : String) (a : Annotation) : List Line :=
  [ln "Annotator" a.annotator, ln "AnnotationDate" a.annotationDate,
   ln "AnnotationType" a.annotationType, ln "SPDXREF" target,
   ln "AnnotationComment" a.comment]

def annotationLines (target : String) (anns : List Annotation) : List Line :=
  anns.flatMap (annLines target)

def reviewLines (r : Review) : List Line :=
  [ln "Reviewer" (r.reviewer.getD ""), ln "ReviewDate" r.reviewDate] ++
    opt "ReviewComment" r.comment

def relationshipLines (r : Relationship) : List Line :=
  [ln "Relationship" (relationshipText r)] ++ opt "RelationshipComment" r.comment

/-- The lines of a package without those of its annotations. -/
def pkgHead (p : Package) : List Line :=
  [ln "PackageName" p.name, ln "SPDXID" p.spdxId] ++
  opt "PackageVersion" p.versionInfo ++ opt "PackageFileName" p.packageFileName ++
  opt "PackageSupplier" p.supplier ++ opt "PackageOriginator" p.originator ++
  opt "PackageDownloadLocation" p.downloadLocation ++
  opt "FilesAnalyzed" (p.filesAnalyzed.map fun b => if b then "true" else "false") ++
  opt "PackageVerificationCode" (p.packageVerificationCode.map verificationCodeText) ++
  many "PackageChecksum" (p.checksums.map checksumText) ++
  opt "PackageHomePage" p.homepage ++ opt "PackageSourceInfo" p.sourceInfo ++
  opt "PackageLicenseConcluded" p.licenseConcluded ++
  many "PackageLicenseInfoFromFiles" p.licenseInfoFromFiles ++
  opt "PackageLicenseDeclared" p.licenseDeclared ++
  opt "PackageLicenseComments" p.licenseComments ++
  opt "PackageCopyrightText" p.copyrightText ++ opt "PackageSummary" p.summary ++
  opt "PackageDescription" p.description ++ opt "PackageComment" p.comment ++
  (p.externalRefs.flatMap fun r =>
    [ln "ExternalRef" (externalRefText r)] ++ opt "ExternalRefComment" r.comment) ++
  many "PackageAttributionText" p.attributionTexts ++
  opt "PrimaryPackagePurpose" p.primaryPackagePurpose ++ opt "ReleaseDate" p.releaseDate ++
  opt "BuiltDate" p.builtDate ++ opt "ValidUntilDate" p.validUntilDate

def packageLines (p : Package) : List Line :=
  pkgHead p ++ annotationLines p.spdxId p.annotations

/-- The lines of a file without those of its annotations. -/
def fileHead (f : File) : List Line :=
  [ln "FileName" f.fileName, ln "SPDXID" f.spdxId] ++ many "FileType" f.fileTypes ++
  many "FileChecksum" (f.checksums.map checksumText) ++
  opt "LicenseConcluded" f.licenseConcluded ++ many "LicenseInfoInFile" f.licenseInfoInFiles ++
  opt "LicenseComments" f.licenseComments ++ opt "FileCopyrightText" f.copyrightText ++
  opt "FileComment" f.comment ++ opt "FileNotice" f.noticeText ++
  many "FileContributor" f.fileContributors ++ many "FileAttributionText" f.attributionTexts ++
  many "FileDependency" f.fileDependencies

def fileLines (f : File) : List Line :=
  fileHead f ++ annotationLines f.spdxId f.annotations

/-- The lines of a snippet without those of its annotations. -/
def snippetHead (s : Snippet) : List Line :=
  [ln "SnippetSPDXID" s.spdxId, ln "SnippetFromFileSPDXID" s.snippetFromFile] ++
  s.ranges.filterMap rangeLine ++
  opt "SnippetLicenseConcluded" s.licenseConcluded ++
  many "LicenseInfoInSnippet" s.licenseInfoInSnippets ++
  opt "SnippetLicenseComments" s.licenseComments ++ opt "SnippetCopyrightText" s.copyrightText ++
  opt "SnippetComment" s.comment ++ opt "SnippetName" s.name ++
  many "SnippetAttributionText" s.attributionTexts

def snippetLines (s : Snippet) : List Line :=
  snippetHead s ++ annotationLines s.spdxId s.annotations

def licenseLines (l : ExtractedLicensingInfo) : List Line :=
  [ln "LicenseID" l.licenseId] ++ opt "ExtractedText" l.extractedText ++
  opt "LicenseName" l.name ++ many "LicenseCrossReference" l.seeAlsos ++
  opt "LicenseComment" l.comment

/-- Tag-value has no `documentDescribes`: the roots are `DESCRIBES`
relationships, added unless the relationships already say so. -/
def describesRels (d : Doc) : List Relationship :=
  (d.documentDescribes.filter fun x =>
    !d.relationships.any fun r =>
      r.spdxElementId == d.spdxId && r.relationshipType == "DESCRIBES" &&
        r.relatedSpdxElement == x).map fun x =>
    { spdxElementId := d.spdxId, relatedSpdxElement := x, relationshipType := "DESCRIBES" }

/-- Tag-value has no `hasFiles`: written as
`CONTAINS` relationships. -/
def hasFilesRels (d : Doc) : List Relationship :=
  d.packages.flatMap fun p => p.hasFiles.map fun f =>
    { spdxElementId := p.spdxId, relatedSpdxElement := f, relationshipType := "CONTAINS" }

def containsFile (rels : List Relationship) (p f : String) : Bool :=
  rels.any fun r =>
    (r.relationshipType == "CONTAINS" && r.spdxElementId == p && r.relatedSpdxElement == f) ||
    (r.relationshipType == "CONTAINED_BY" && r.spdxElementId == f && r.relatedSpdxElement == p)

/-- The first package that contains the file: the file is written after it,
since a file belongs to the package before it (5.2.3). -/
def ownerOf (d : Doc) (f : File) : Option Nat :=
  d.packages.findIdx? fun p => containsFile (d.relationships ++ hasFilesRels d) p.spdxId f.spdxId

def orphans (d : Doc) : List File := d.files.filter fun f => (ownerOf d f).isNone

def owned (d : Doc) (i : Nat) : List File := d.files.filter fun f => ownerOf d f == some i

/-- The lines of the document's own fields. -/
def headerLines (d : Doc) : List Line :=
  [ln "SPDXVersion" d.spdxVersion, ln "DataLicense" d.dataLicense, ln "SPDXID" d.spdxId,
   ln "DocumentName" d.name, ln "DocumentNamespace" d.documentNamespace] ++
  many "ExternalDocumentRef" (d.externalDocumentRefs.map externalDocumentRefText) ++
  opt "DocumentComment" d.comment ++
  opt "LicenseListVersion" d.creationInfo.licenseListVersion ++
  many "Creator" d.creationInfo.creators ++ opt "Created" d.creationInfo.created ++
  opt "CreatorComment" d.creationInfo.comment

def toLines (d : Doc) : List Line :=
  headerLines d ++
  annotationLines d.spdxId d.annotations ++ d.revieweds.flatMap reviewLines ++
  (describesRels d).flatMap relationshipLines ++
  (orphans d).flatMap fileLines ++
  (d.packages.zipIdx.flatMap fun (p, i) => packageLines p ++ (owned d i).flatMap fileLines) ++
  d.snippets.flatMap snippetLines ++ d.hasExtractedLicensingInfos.flatMap licenseLines ++
  (d.relationships ++ hasFilesRels d).flatMap relationshipLines

structure Containment where
  package : String
  file : String

def containment (r : Relationship) : Option Containment :=
  if r.relationshipType == "CONTAINS" then some ⟨r.spdxElementId, r.relatedSpdxElement⟩
  else if r.relationshipType == "CONTAINED_BY" then some ⟨r.relatedSpdxElement, r.spdxElementId⟩
  else none

theorem containsFile_cons (r : Relationship) (rels : List Relationship) (p f : String) :
    containsFile (r :: rels) p f = true ↔ containment r = some ⟨p, f⟩ ∨ containsFile rels p f = true := by
  simp only [containsFile, List.any_cons, Bool.or_eq_true, containment, Bool.and_eq_true, beq_iff_eq]
  refine or_congr ?_ Iff.rfl
  by_cases h : r.relationshipType = "CONTAINS"
  · simp [h]
  · by_cases h' : r.relationshipType = "CONTAINED_BY"
    · simp [h', and_comm]
    · simp [h, h']

def contents (rels : List Relationship) : Std.HashMap String (List String) :=
  rels.foldr (init := ∅) fun r m =>
    match containment r with
    | some c => m.alter c.package fun fs => some (c.file :: fs.getD [])
    | none => m

theorem mem_contents (rels : List Relationship) (p f : String) :
    f ∈ (contents rels).getD p [] ↔ containsFile rels p f = true := by
  induction rels with
  | nil => simp [contents, containsFile]
  | cons r rels ih =>
    rw [containsFile_cons, ← ih, contents, List.foldr_cons, ← contents]
    split
    · rename_i c h
      obtain ⟨q, g⟩ := c
      rw [Std.HashMap.getD_alter, h]
      by_cases e : q = p
      · subst e
        simp [Std.HashMap.getD_eq_getD_getElem?, eq_comm (a := f)]
      · simp [e]
    · rename_i h; simp [h]

def firstOwners (contents : Std.HashMap String (List String)) (packages : List Package) (first : Nat) :
    Std.HashMap String Nat :=
  (packages.zipIdx first).foldr (init := ∅) fun (p, i) m =>
    (contents.getD p.spdxId []).foldl (·.insert · i) m

theorem getElem?_foldl_insert (fs : List String) (m : Std.HashMap String Nat) (i : Nat) (f : String) :
    (fs.foldl (·.insert · i) m)[f]? = if f ∈ fs then some i else m[f]? := by
  induction fs generalizing m with
  | nil => simp
  | cons g fs ih =>
    rw [List.foldl_cons, ih, Std.HashMap.getElem?_insert]
    by_cases h : f ∈ fs
    · simp [h]
    · simp [h, eq_comm (a := f)]

theorem getElem?_firstOwners (rels : List Relationship) (packages : List Package) (first : Nat) (f : String) :
    (firstOwners (contents rels) packages first)[f]? =
      (packages.findIdx? fun p => containsFile rels p.spdxId f).map (· + first) := by
  induction packages generalizing first with
  | nil => simp [firstOwners]
  | cons p ps ih =>
    have := ih (first + 1)
    simp only [firstOwners, List.zipIdx_cons, List.foldr_cons] at this ⊢
    rw [getElem?_foldl_insert, this, List.findIdx?_cons]
    simp only [mem_contents]
    split
    · simp
    · simp [Option.map_map, Function.comp_def, Nat.add_assoc, Nat.add_comm 1]

def allOwners (d : Doc) : Std.HashMap String Nat :=
  firstOwners (contents (d.relationships ++ hasFilesRels d)) d.packages 0

theorem getElem?_allOwners (d : Doc) (f : File) : (allOwners d)[f.spdxId]? = ownerOf d f := by
  simp [allOwners, getElem?_firstOwners, ownerOf]

def orphansFast (d : Doc) : List File :=
  let owner := allOwners d
  d.files.filter fun f => owner[f.spdxId]?.isNone

@[csimp] theorem orphans_eq_orphansFast : @orphans = @orphansFast := by
  funext d; simp only [orphans, orphansFast, getElem?_allOwners]

def filesByPackage (d : Doc) : Std.HashMap Nat (List File) :=
  let owner := allOwners d
  d.files.foldr (init := ∅) fun f m =>
    match owner[f.spdxId]? with
    | some i => m.alter i fun fs => some (f :: fs.getD [])
    | none => m

theorem getD_filesByPackage (d : Doc) (i : Nat) : (filesByPackage d).getD i [] = owned d i := by
  simp only [filesByPackage, owned, getElem?_allOwners]
  induction d.files with
  | nil => simp
  | cons f fs ih =>
    rw [List.foldr_cons, List.filter_cons]
    split
    · rename_i j h
      rw [Std.HashMap.getD_alter, h]
      by_cases e : j = i
      · subst e; simp [← ih, Std.HashMap.getD_eq_getD_getElem?]
      · simp [e, ih]
    · rename_i h; simp [h, ih]

def toLinesFast (d : Doc) : List Line :=
  let files := filesByPackage d
  headerLines d ++
  annotationLines d.spdxId d.annotations ++ d.revieweds.flatMap reviewLines ++
  (describesRels d).flatMap relationshipLines ++
  (orphans d).flatMap fileLines ++
  (d.packages.zipIdx.flatMap fun (p, i) => packageLines p ++ (files.getD i []).flatMap fileLines) ++
  d.snippets.flatMap snippetLines ++ d.hasExtractedLicensingInfos.flatMap licenseLines ++
  (d.relationships ++ hasFilesRels d).flatMap relationshipLines

@[csimp] theorem toLines_eq_toLinesFast : @toLines = @toLinesFast := by
  funext d; simp only [toLines, toLinesFast, getD_filesByPackage]

/-- The element being read. -/
inductive Cur where
  | header
  | package (p : Package)
  | file (f : File)
  | snippet (s : Snippet)
  | license (l : ExtractedLicensingInfo)
  | annotation (target : String) (a : Annotation)
  | review (r : Review)
  | relationship (r : Relationship)

def emptyDoc : Doc :=
  { spdxVersion := "", dataLicense := "", spdxId := "", name := "", documentNamespace := "",
    creationInfo := {} }

structure St where
  doc : Doc := emptyDoc
  cur : Cur := .header
  /-- The package the following files belong to (5.2.3). -/
  owner : Option String := none
  packages : List Package := []
  files : List File := []
  snippets : List Snippet := []
  licenses : List ExtractedLicensingInfo := []
  annotations : List (String × Annotation) := []
  reviews : List Review := []
  relationships : List Relationship := []
  /-- (package, file) of the files read after a package. -/
  implied : List (String × String) := []
  warnings : List Warning := []

def St.warn (st : St) (n : Nat) (m : String) : St := { st with warnings := (n, m) :: st.warnings }

/-- Close the element being read. -/
def flush (st : St) : St :=
  match st.cur with
  | .header => st
  | .package p =>
    { st with cur := .header, packages := p :: st.packages,
              owner := if p.spdxId == "" then none else some p.spdxId }
  | .file f =>
    { st with cur := .header, files := f :: st.files,
              implied := match st.owner with
                | some o => if f.spdxId == "" then st.implied else (o, f.spdxId) :: st.implied
                | none => st.implied }
  | .snippet s => { st with cur := .header, snippets := s :: st.snippets }
  | .license l => { st with cur := .header, licenses := l :: st.licenses }
  | .annotation t a => { st with cur := .header, annotations := (t, a) :: st.annotations }
  | .review r => { st with cur := .header, reviews := r :: st.reviews }
  | .relationship r => { st with cur := .header, relationships := r :: st.relationships }

def unknownTag (st : St) (n : Nat) (tag : String) : St :=
  st.warn n s!"unexpected tag `{tag}` here; ignored"

def headerTag (st : St) (n : Nat) (tag v : String) : St :=
  let d := st.doc
  let ci := d.creationInfo
  let set (d : Doc) : St := { st with doc := d }
  match tag with
  | "SPDXVersion" => set { d with spdxVersion := v }
  | "DataLicense" => set { d with dataLicense := v }
  | "SPDXID" => set { d with spdxId := v }
  | "DocumentName" => set { d with name := v }
  | "DocumentNamespace" => set { d with documentNamespace := v }
  | "DocumentComment" => set { d with comment := some v }
  | "LicenseListVersion" => set { d with creationInfo := { ci with licenseListVersion := some v } }
  | "Creator" => set { d with creationInfo := { ci with creators := ci.creators ++ [v] } }
  | "Created" => set { d with creationInfo := { ci with created := some v } }
  | "CreatorComment" => set { d with creationInfo := { ci with comment := some v } }
  | "DocumentDescribes" => set { d with documentDescribes := d.documentDescribes ++ [v] }
  | "ExternalDocumentRef" =>
    match externalDocumentRefOf v.toList with
    | some r => set { d with externalDocumentRefs := d.externalDocumentRefs ++ [r] }
    | none => st.warn n s!"malformed ExternalDocumentRef `{v}`"
  | _ => unknownTag st n tag

def packageTag (st : St) (n : Nat) (p : Package) (tag v : String) : St :=
  let set (p : Package) : St := { st with cur := .package p }
  match tag with
  | "SPDXID" => set { p with spdxId := v }
  | "PackageVersion" => set { p with versionInfo := some v }
  | "PackageFileName" => set { p with packageFileName := some v }
  | "PackageSupplier" => set { p with supplier := some v }
  | "PackageOriginator" => set { p with originator := some v }
  | "PackageDownloadLocation" => set { p with downloadLocation := some v }
  | "FilesAnalyzed" =>
    let st := if v == "true" || v == "false" then st
      else st.warn n s!"FilesAnalyzed `{v}` is not `true` or `false` (7.8)"
    { st with cur := .package { p with filesAnalyzed := some (v.toLower == "true") } }
  | "PackageVerificationCode" =>
    set { p with packageVerificationCode := some (verificationCodeOf v.toList) }
  | "PackageChecksum" =>
    match checksumOf v.toList with
    | some c => set { p with checksums := p.checksums ++ [c] }
    | none => st.warn n s!"malformed PackageChecksum `{v}`; it is not read"
  | "PackageHomePage" => set { p with homepage := some v }
  | "PackageSourceInfo" => set { p with sourceInfo := some v }
  | "PackageLicenseConcluded" => set { p with licenseConcluded := some v }
  | "PackageLicenseInfoFromFiles" =>
    set { p with licenseInfoFromFiles := p.licenseInfoFromFiles ++ [v] }
  | "PackageLicenseDeclared" => set { p with licenseDeclared := some v }
  | "PackageLicenseComments" => set { p with licenseComments := some v }
  | "PackageCopyrightText" => set { p with copyrightText := some v }
  | "PackageSummary" => set { p with summary := some v }
  | "PackageDescription" => set { p with description := some v }
  | "PackageComment" => set { p with comment := some v }
  | "ExternalRef" =>
    match externalRefOf v.toList with
    | some r => set { p with externalRefs := p.externalRefs ++ [r] }
    | none =>
      st.warn n s!"ExternalRef `{v}` is not `<category> <type> <locator>`; it is not read"
  | "ExternalRefComment" =>
    match p.externalRefs.getLast? with
    | some r =>
      if r.comment.isNone then
        set { p with externalRefs := p.externalRefs.dropLast ++ [{ r with comment := some v }] }
      else st.warn n "ExternalRefComment does not follow an ExternalRef (7.22); it is not read"
    | none => st.warn n "ExternalRefComment does not follow an ExternalRef (7.22); it is not read"
  | "PackageAttributionText" => set { p with attributionTexts := p.attributionTexts ++ [v] }
  | "PrimaryPackagePurpose" => set { p with primaryPackagePurpose := some v }
  | "ReleaseDate" => set { p with releaseDate := some v }
  | "BuiltDate" => set { p with builtDate := some v }
  | "ValidUntilDate" => set { p with validUntilDate := some v }
  | _ => unknownTag st n tag

def fileTag (st : St) (n : Nat) (f : File) (tag v : String) : St :=
  let set (f : File) : St := { st with cur := .file f }
  match tag with
  | "SPDXID" => set { f with spdxId := v }
  | "FileType" => set { f with fileTypes := f.fileTypes ++ [v] }
  | "FileChecksum" =>
    match checksumOf v.toList with
    | some c => set { f with checksums := f.checksums ++ [c] }
    | none => st.warn n s!"malformed FileChecksum `{v}`; it is not read"
  | "LicenseConcluded" => set { f with licenseConcluded := some v }
  | "LicenseInfoInFile" => set { f with licenseInfoInFiles := f.licenseInfoInFiles ++ [v] }
  | "LicenseComments" => set { f with licenseComments := some v }
  | "FileCopyrightText" => set { f with copyrightText := some v }
  | "FileComment" => set { f with comment := some v }
  | "FileNotice" => set { f with noticeText := some v }
  | "FileContributor" => set { f with fileContributors := f.fileContributors ++ [v] }
  | "FileAttributionText" => set { f with attributionTexts := f.attributionTexts ++ [v] }
  | "FileDependency" => set { f with fileDependencies := f.fileDependencies ++ [v] }
  | _ => unknownTag st n tag

def snippetTag (st : St) (n : Nat) (s : Snippet) (tag v : String) : St :=
  let set (s : Snippet) : St := { st with cur := .snippet s }
  let range (byte : Bool) : St :=
    match rangeOf byte s.snippetFromFile v.toList with
    | some r => set { s with ranges := s.ranges ++ [r] }
    | none => st.warn n s!"malformed {tag} `{v}`; it is not read"
  match tag with
  | "SnippetFromFileSPDXID" => set { s with snippetFromFile := v }
  | "SnippetByteRange" => range true
  | "SnippetLineRange" => range false
  | "SnippetLicenseConcluded" => set { s with licenseConcluded := some v }
  | "LicenseInfoInSnippet" => set { s with licenseInfoInSnippets := s.licenseInfoInSnippets ++ [v] }
  | "SnippetLicenseComments" => set { s with licenseComments := some v }
  | "SnippetCopyrightText" => set { s with copyrightText := some v }
  | "SnippetComment" => set { s with comment := some v }
  | "SnippetName" => set { s with name := some v }
  | "SnippetAttributionText" => set { s with attributionTexts := s.attributionTexts ++ [v] }
  | _ => unknownTag st n tag

def licenseTag (st : St) (n : Nat) (l : ExtractedLicensingInfo) (tag v : String) : St :=
  let set (l : ExtractedLicensingInfo) : St := { st with cur := .license l }
  match tag with
  | "ExtractedText" => set { l with extractedText := some v }
  | "LicenseName" => set { l with name := some v }
  | "LicenseCrossReference" => set { l with seeAlsos := l.seeAlsos ++ [v] }
  | "LicenseComment" => set { l with comment := some v }
  | _ => unknownTag st n tag

def annotationTag (st : St) (n : Nat) (t : String) (a : Annotation) (tag v : String) : St :=
  match tag with
  | "AnnotationDate" => { st with cur := .annotation t { a with annotationDate := v } }
  | "AnnotationType" => { st with cur := .annotation t { a with annotationType := v } }
  | "SPDXREF" => { st with cur := .annotation v a }
  | "AnnotationComment" => { st with cur := .annotation t { a with comment := v } }
  | _ => unknownTag st n tag

def reviewTag (st : St) (n : Nat) (r : Review) (tag v : String) : St :=
  match tag with
  | "ReviewDate" => { st with cur := .review { r with reviewDate := v } }
  | "ReviewComment" => { st with cur := .review { r with comment := some v } }
  | _ => unknownTag st n tag

def relationshipTag (st : St) (n : Nat) (r : Relationship) (tag v : String) : St :=
  match tag with
  | "RelationshipComment" => { st with cur := .relationship { r with comment := some v } }
  | _ => unknownTag st n tag

/-- One `Tag: value` line. -/
def step (st : St) (n : Nat) (l : Line) : St :=
  let v := l.value
  match l.tag with
  | "PackageName" => { flush st with cur := .package { spdxId := "", name := v } }
  | "FileName" => { flush st with cur := .file { spdxId := "", fileName := v } }
  | "SnippetSPDXID" => { flush st with cur := .snippet { spdxId := v, snippetFromFile := "" } }
  | "LicenseID" => { flush st with cur := .license { licenseId := v } }
  | "Annotator" =>
    let a : Annotation :=
      { annotator := v, annotationDate := "", annotationType := "", comment := "" }
    { flush st with cur := .annotation "" a }
  | "Reviewer" => { flush st with cur := .review { reviewer := some v, reviewDate := "" } }
  | "Relationship" =>
    match relationshipOf v.toList with
    | some r => { flush st with cur := .relationship r }
    | none => (flush st).warn n s!"malformed Relationship `{v}`"
  | tag =>
    match st.cur with
    | .header => headerTag st n tag v
    | .package p => packageTag st n p tag v
    | .file f => fileTag st n f tag v
    | .snippet s => snippetTag st n s tag v
    | .license x => licenseTag st n x tag v
    | .annotation t a => annotationTag st n t a tag v
    | .review r => reviewTag st n r tag v
    | .relationship r => relationshipTag st n r tag v

/-- The annotations of the element `id`, in the order read. -/
def annotationsOf (anns : List (String × Annotation)) (id : String) : List Annotation :=
  if id == "" then [] else (anns.filter (·.1 == id)).map (·.2)

/-- Close the last element and put the document together: annotations go to
the element their `SPDXREF` names (to the document when it names the document
or is absent), and each file read after a package is contained by it. -/
def finish (st : St) : Doc × List Warning :=
  let st := flush st
  let anns := st.annotations.reverse
  let d := st.doc
  let packages := st.packages.reverse.map fun p =>
    { p with annotations := p.annotations ++ annotationsOf anns p.spdxId }
  let files := st.files.reverse.map fun f =>
    { f with annotations := f.annotations ++ annotationsOf anns f.spdxId }
  let snippets := st.snippets.reverse.map fun s =>
    { s with annotations := s.annotations ++ annotationsOf anns s.spdxId }
  let ids := d.spdxId :: "" :: (packages.map (·.spdxId) ++ files.map (·.spdxId) ++
    snippets.map (·.spdxId))
  let dangling := (anns.filter fun (t, _) => !ids.contains t).map fun (t, _) =>
    (0, s!"annotation of `{t}`, which is not an element of this document; it is not read")
  let implied := st.implied.reverse.map fun (p, f) =>
    ({ spdxElementId := p, relatedSpdxElement := f, relationshipType := "CONTAINS" } : Relationship)
  ({ d with
      annotations := (anns.filter fun (t, _) => t == "" || t == d.spdxId).map (·.2),
      revieweds := st.reviews.reverse,
      hasExtractedLicensingInfos := st.licenses.reverse,
      packages, files, snippets,
      relationships := st.relationships.reverse ++ implied },
   st.warnings.reverse ++ dangling)

def ofLines (ls : List (Nat × Line)) : Doc × List Warning :=
  finish (ls.foldl (fun st (n, l) => step st n l) {})

/-- Read a tag-value file given as its lines. -/
def readLines (lines : List String) : Doc × List Warning :=
  let (ls, w) := lexLines lines
  let (d, w') := ofLines ls
  (d, w ++ w')

/-- Write a document as the lines of a tag-value file. -/
def writeLines (d : Doc) : List String := renderLines (toLines d)

/-- The files each package is followed by, as relationships. -/
def impliedRels (d : Doc) : List Relationship :=
  d.packages.zipIdx.flatMap fun (p, i) =>
    if p.spdxId == "" then []
    else (owned d i).filterMap fun f =>
      if f.spdxId == "" then none
      else some { spdxElementId := p.spdxId, relatedSpdxElement := f.spdxId,
                  relationshipType := "CONTAINS" }

def impliedRelsFast (d : Doc) : List Relationship :=
  let files := filesByPackage d
  d.packages.zipIdx.flatMap fun (p, i) =>
    if p.spdxId == "" then []
    else (files.getD i []).filterMap fun f =>
      if f.spdxId == "" then none
      else some { spdxElementId := p.spdxId, relatedSpdxElement := f.spdxId,
                  relationshipType := "CONTAINS" }

@[csimp] theorem impliedRels_eq_impliedRelsFast : @impliedRels = @impliedRelsFast := by
  funext d; simp only [impliedRels, impliedRelsFast, getD_filesByPackage]

/-- A document as tag-value holds it: no `documentDescribes` and `hasFiles`
(they become relationships), the files in the order written (those of no
package, then each package's), and a `CONTAINS` relationship for every file
written after a package. -/
def tvNorm (d : Doc) : Doc :=
  { d with
    documentDescribes := [],
    packages := d.packages.map (fun p => { p with hasFiles := [] }),
    files := orphans d ++ (List.range d.packages.length).flatMap (owned d),
    relationships := describesRels d ++ d.relationships ++ hasFilesRels d ++ impliedRels d }

def tvNormFast (d : Doc) : Doc :=
  let owned := filesByPackage d
  { d with
    documentDescribes := [],
    packages := d.packages.map (fun p => { p with hasFiles := [] }),
    files := orphans d ++ (List.range d.packages.length).flatMap (owned.getD · []),
    relationships := describesRels d ++ d.relationships ++ hasFilesRels d ++ impliedRels d }

@[csimp] theorem tvNorm_eq_tvNormFast : @tvNorm = @tvNormFast := by
  funext d; simp only [tvNorm, tvNormFast, getD_filesByPackage]

/-- A value written in `<text>` does not contain `</text>`. -/
def valueOk (v : String) : Bool :=
  !needsText v.toList || (findSub textClose v.toList).isNone

def checksumOk (c : Checksum) : Bool :=
  isWord c.algorithm && !c.algorithm.toList.contains ':' && isWord c.checksumValue

/-- A byte range or a line range whose pointers refer to the snippet's file. -/
def rangeOk (file : String) (r : Range) : Bool :=
  let ptr (p : Pointer) (byte : Bool) : Bool :=
    p.reference == some file && (if byte then p.offset.isSome && p.lineNumber.isNone
      else p.offset.isNone && p.lineNumber.isSome)
  (ptr r.startPointer true && ptr r.endPointer true) ||
    (ptr r.startPointer false && ptr r.endPointer false)

def verificationCodeOk (c : PackageVerificationCode) : Bool :=
  isWord c.value && !c.value.toList.contains '(' &&
    c.excludedFiles.all fun f =>
      f != "" && trim f.toList == f.toList && !f.toList.contains ',' && !f.toList.contains '\n'

/-- The conditions under which writing and reading gives `tvNorm d` exactly:
the fields written side by side on one line are words (the SPDX identifiers
among them: they are written on `Relationship` lines), the identifiers are
distinct (an annotation names its element by it), and the values the lexical
layer cannot hold do not occur. -/
def tvOk (d : Doc) : Bool :=
  let ids := d.spdxId :: (d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
    d.snippets.map (·.spdxId))
  (toLines d).all (valueOk ·.value) &&
  ids.all isWord && ids.eraseDups.length == ids.length &&
  d.externalDocumentRefs.all (fun r =>
    isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) &&
  d.documentDescribes.all isWord &&
  d.revieweds.all (·.reviewer.isSome) &&
  d.packages.all (fun p =>
    p.checksums.all checksumOk && p.packageVerificationCode.all verificationCodeOk &&
    p.hasFiles.all isWord &&
    p.externalRefs.all fun r =>
      isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) &&
  d.files.all (·.checksums.all checksumOk) &&
  d.snippets.all (fun s => s.ranges.all (rangeOk s.snippetFromFile)) &&
  d.relationships.all fun r =>
    isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement

theorem length_eraseDups_le (l : List String) : l.eraseDups.length ≤ l.length := by
  generalize hn : l.length = n
  induction n using Nat.strongRecOn generalizing l with
  | _ n ih =>
    cases l with
    | nil => simp
    | cons a as =>
      rw [List.eraseDups_cons]
      simp only [List.length_cons] at hn ⊢
      have hf : (as.filter fun b => !b == a).length ≤ as.length := List.length_filter_le _ _
      have := ih (as.filter fun b => !b == a).length (by omega) (as.filter fun b => !b == a) rfl
      omega

theorem nodup_of_length_eraseDups (l : List String) (h : l.eraseDups.length = l.length) :
    l.Nodup := by
  induction l with
  | nil => exact List.nodup_nil
  | cons a as ih =>
    rw [List.eraseDups_cons] at h
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    have h1 := length_eraseDups_le (as.filter fun b => !b == a)
    have h2 : (as.filter fun b => !b == a).length ≤ as.length := List.length_filter_le _ _
    have hfl : (as.filter fun b => !b == a).length = as.length := by omega
    have hall := List.length_filter_eq_length_iff.1 hfl
    have hfe : (as.filter fun b => !b == a) = as := List.filter_eq_self.2 hall
    rw [hfe] at h
    refine List.nodup_cons.2 ⟨fun hm => ?_, ih h⟩
    have := hall a hm
    simp at this

theorem length_eraseDups_beq (l : List String) : (l.eraseDups.length == l.length) = distinct ∅ l := by
  rw [Bool.eq_iff_iff, distinct_empty_iff, beq_iff_eq]
  refine ⟨nodup_of_length_eraseDups l, fun h => ?_⟩
  induction l with
  | nil => rfl
  | cons a as ih =>
    obtain ⟨h1, h2⟩ := List.nodup_cons.1 h
    have hf : (as.filter fun b => !b == a) = as :=
      List.filter_eq_self.2 fun b hb => by simpa using fun e : b = a => h1 (e ▸ hb)
    rw [List.eraseDups_cons, hf, List.length_cons, ih h2, List.length_cons]

def tvOkFast (d : Doc) : Bool :=
  let ids := d.spdxId :: (d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
    d.snippets.map (·.spdxId))
  (toLines d).all (valueOk ·.value) &&
  ids.all isWord && distinct ∅ ids &&
  d.externalDocumentRefs.all (fun r =>
    isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) &&
  d.documentDescribes.all isWord &&
  d.revieweds.all (·.reviewer.isSome) &&
  d.packages.all (fun p =>
    p.checksums.all checksumOk && p.packageVerificationCode.all verificationCodeOk &&
    p.hasFiles.all isWord &&
    p.externalRefs.all fun r =>
      isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) &&
  d.files.all (·.checksums.all checksumOk) &&
  d.snippets.all (fun s => s.ranges.all (rangeOk s.snippetFromFile)) &&
  d.relationships.all fun r =>
    isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement

@[csimp] theorem tvOk_eq_tvOkFast : @tvOk = @tvOkFast := by
  funext d; simp only [tvOk, tvOkFast, length_eraseDups_beq]

/-- The lines of a file: split at LF, without a byte order mark. A CR before
the LF stays on the line: outside `<text>` it is trimmed as white space, inside
it belongs to the value. -/
def readText (text : String) : Doc × List Warning :=
  let text := if text.startsWith "\uFEFF" then (text.drop 1).toString else text
  readLines (text.splitOn "\n")

def writeText (d : Doc) : String := "\n".intercalate (writeLines d) ++ "\n"

end Bomsmith.Spdx2.TagValue
