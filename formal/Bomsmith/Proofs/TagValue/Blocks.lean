import Bomsmith.Proofs.TagValue.Reads

/-!
P1 E1: reading the lines `toLines` writes for one element (a package, a file,
a snippet, an extracted license, an annotation, a review, a relationship) and
for the document's own fields gives the element back.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

/-! ### The reader's state while it reads an element -/

def withPkg (st : St) (q : Package) : St := { st with cur := .package q }

def withFile (st : St) (f : File) : St := { st with cur := .file f }

def withSnippet (st : St) (s : Snippet) : St := { st with cur := .snippet s }

def withLicense (st : St) (l : ExtractedLicensingInfo) : St := { st with cur := .license l }

def withAnn (st : St) (ta : String × Annotation) : St := { st with cur := .annotation ta.1 ta.2 }

def withReview (st : St) (r : Review) : St := { st with cur := .review r }

def withRel (st : St) (r : Relationship) : St := { st with cur := .relationship r }

/-- The header: the document's own fields. -/
def withDoc (st : St) (d : Doc) : St := { st with doc := d, cur := .header }

/-- An optional string field `f`, written with the tag `t`. -/
local macro "rOpt(" mk:term "," t:term "," x:term "," f:ident "," a:term ")" : term =>
  `(reads_opt (mk := $mk) (a' := $a) $t $x (fun y q => { q with $f:ident := y }) (fun _ _ => rfl) rfl rfl)

/-- A list-of-strings field `f`, written with one line of tag `t` each. -/
local macro "rMany(" mk:term "," t:term "," x:term "," f:ident "," a:term ")" : term =>
  `(reads_manyS (mk := $mk) (a' := $a) $t (fun q => (q |>.$f:ident)) (fun y q => { q with $f:ident := y }) $x
      (fun _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)

/-! ### Packages -/

theorem step_FilesAnalyzed (st : St) (q : Package) (b : Bool) (n : Nat) :
    step (withPkg st q) n ⟨"FilesAnalyzed", if b then "true" else "false"⟩ =
      withPkg st { q with filesAnalyzed := some b } := by
  have e : ∀ v : String, step (withPkg st q) n ⟨"FilesAnalyzed", v⟩ =
      { (if v == "true" || v == "false" then withPkg st q
          else (withPkg st q).warn n s!"FilesAnalyzed `{v}` is not `true` or `false` (7.8)") with
        cur := .package { q with filesAnalyzed := some (v.toLower == "true") } } := fun _ => rfl
  cases b with
  | true =>
    have : (if true = true then "true" else "false") = "true" := rfl
    rw [this, e, toLower_true]
    rfl
  | false =>
    have : (if false = true then "true" else "false") = "false" := rfl
    rw [this, e, toLower_false]
    rfl

theorem step_PackageVerificationCode (st : St) (q : Package) (c : PackageVerificationCode) (n : Nat)
    (h : verificationCodeOk c = true) :
    step (withPkg st q) n ⟨"PackageVerificationCode", verificationCodeText c⟩ =
      withPkg st { q with packageVerificationCode := some c } := by
  have e : step (withPkg st q) n ⟨"PackageVerificationCode", verificationCodeText c⟩ =
      withPkg st
        { q with packageVerificationCode := some (verificationCodeOf (verificationCodeText c).toList) } :=
    rfl
  rw [e, verificationCodeOf_text c h]

theorem step_PackageChecksum (st : St) (q : Package) (c : Checksum) (n : Nat)
    (h : checksumOk c = true) :
    step (withPkg st q) n ⟨"PackageChecksum", checksumText c⟩ =
      withPkg st { q with checksums := q.checksums ++ [c] } := by
  have e : ∀ v : String, step (withPkg st q) n ⟨"PackageChecksum", v⟩ =
      (match checksumOf v.toList with
        | some c => withPkg st { q with checksums := q.checksums ++ [c] }
        | none => (withPkg st q).warn n s!"malformed PackageChecksum `{v}`; it is not read") :=
    fun _ => rfl
  rw [e, checksumOf_checksumText c h]

theorem reads_externalRef (st : St) (q : Package) (r : ExternalRef)
    (h : (isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) = true) :
    Reads (withPkg st q)
      ([ln "ExternalRef" (externalRefText r)] ++ opt "ExternalRefComment" r.comment)
      (withPkg st { q with externalRefs := q.externalRefs ++ [r] }) := by
  have e1 : ∀ n, step (withPkg st q) n ⟨"ExternalRef", externalRefText r⟩ =
      withPkg st { q with externalRefs := q.externalRefs ++ [{ r with comment := none }] } := by
    intro n
    have e : ∀ v : String, step (withPkg st q) n ⟨"ExternalRef", v⟩ =
        (match externalRefOf v.toList with
          | some r => withPkg st { q with externalRefs := q.externalRefs ++ [r] }
          | none => (withPkg st q).warn n
              s!"ExternalRef `{v}` is not `<category> <type> <locator>`; it is not read") :=
      fun _ => rfl
    rw [e, externalRefOf_text r h]
  obtain ⟨cat, loc, typ, comment⟩ := r
  cases comment with
  | none => exact (Reads.single e1).app (Reads.nil _)
  | some v =>
    refine (Reads.single e1).app (Reads.single fun n => ?_)
    have e : ∀ q' : Package, step (withPkg st q') n ⟨"ExternalRefComment", v⟩ =
        (match q'.externalRefs.getLast? with
          | some r =>
            if r.comment.isNone then
              withPkg st { q' with
                externalRefs := q'.externalRefs.dropLast ++ [{ r with comment := some v }] }
            else (withPkg st q').warn n
              "ExternalRefComment does not follow an ExternalRef (7.22); it is not read"
          | none => (withPkg st q').warn n
              "ExternalRefComment does not follow an ExternalRef (7.22); it is not read") :=
      fun _ => rfl
    rw [e]
    simp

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

theorem packageLines_eq (p : Package) :
    packageLines p = pkgHead p ++ annotationLines p.spdxId p.annotations := rfl

/-- The package after the first `k` fields that follow `SPDXID` are read. -/
def pkgUpTo (k : Nat) (p : Package) : Package :=
  { spdxId := p.spdxId, name := p.name,
    versionInfo := if 1 ≤ k then p.versionInfo else none,
    packageFileName := if 2 ≤ k then p.packageFileName else none,
    supplier := if 3 ≤ k then p.supplier else none,
    originator := if 4 ≤ k then p.originator else none,
    downloadLocation := if 5 ≤ k then p.downloadLocation else none,
    filesAnalyzed := if 6 ≤ k then p.filesAnalyzed else none,
    packageVerificationCode := if 7 ≤ k then p.packageVerificationCode else none,
    checksums := if 8 ≤ k then p.checksums else [],
    homepage := if 9 ≤ k then p.homepage else none,
    sourceInfo := if 10 ≤ k then p.sourceInfo else none,
    licenseConcluded := if 11 ≤ k then p.licenseConcluded else none,
    licenseInfoFromFiles := if 12 ≤ k then p.licenseInfoFromFiles else [],
    licenseDeclared := if 13 ≤ k then p.licenseDeclared else none,
    licenseComments := if 14 ≤ k then p.licenseComments else none,
    copyrightText := if 15 ≤ k then p.copyrightText else none,
    summary := if 16 ≤ k then p.summary else none,
    description := if 17 ≤ k then p.description else none,
    comment := if 18 ≤ k then p.comment else none,
    externalRefs := if 19 ≤ k then p.externalRefs else [],
    attributionTexts := if 20 ≤ k then p.attributionTexts else [],
    primaryPackagePurpose := if 21 ≤ k then p.primaryPackagePurpose else none,
    releaseDate := if 22 ≤ k then p.releaseDate else none,
    builtDate := if 23 ≤ k then p.builtDate else none,
    validUntilDate := if 24 ≤ k then p.validUntilDate else none }

/-- A package as tag-value reads it: its annotations come later, by `SPDXREF`,
and `hasFiles` is not a tag-value field. -/
def pkgRead (p : Package) : Package := { p with annotations := [], hasFiles := [] }

/-- The conditions of `tvOk` on one package. -/
def PkgOk (p : Package) : Prop :=
  (∀ c ∈ p.checksums, checksumOk c = true) ∧
  (∀ c, p.packageVerificationCode = some c → verificationCodeOk c = true) ∧
  ∀ r ∈ p.externalRefs,
    (isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) = true

set_option maxRecDepth 4000 in
theorem reads_pkgHead (st : St) (p : Package) (h : PkgOk p) :
    Reads st (pkgHead p) (withPkg (flush st) (pkgRead p)) := by
  obtain ⟨h1, h2, h3⟩ := h
  have start : Reads st [ln "PackageName" p.name, ln "SPDXID" p.spdxId]
      (withPkg (flush st) (pkgUpTo 0 p)) :=
    (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _))).congr rfl
  exact (start
    |>.app rOpt(withPkg, "PackageVersion", p.versionInfo, versionInfo, pkgUpTo 1 p)
    |>.app rOpt(withPkg, "PackageFileName", p.packageFileName, packageFileName, pkgUpTo 2 p)
    |>.app rOpt(withPkg, "PackageSupplier", p.supplier, supplier, pkgUpTo 3 p)
    |>.app rOpt(withPkg, "PackageOriginator", p.originator, originator, pkgUpTo 4 p)
    |>.app rOpt(withPkg, "PackageDownloadLocation", p.downloadLocation, downloadLocation, pkgUpTo 5 p)
    |>.app (reads_optMap (mk := withPkg) (a' := pkgUpTo 6 p) "FilesAnalyzed"
        (fun b => if b then "true" else "false") p.filesAnalyzed
        (fun y q => { q with filesAnalyzed := y }) (fun b n _ => step_FilesAnalyzed _ _ b n) rfl rfl)
    |>.app (reads_optMap (mk := withPkg) (a' := pkgUpTo 7 p) "PackageVerificationCode"
        verificationCodeText p.packageVerificationCode
        (fun y q => { q with packageVerificationCode := y })
        (fun c n hc => step_PackageVerificationCode _ _ c n (h2 c hc)) rfl rfl)
    |>.app (reads_many (mk := withPkg) (a' := pkgUpTo 8 p) "PackageChecksum" checksumText
        (fun q => q.checksums) (fun y q => { q with checksums := y }) p.checksums
        (fun _ c n hc => step_PackageChecksum _ _ c n (h1 c hc))
        (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)
    |>.app rOpt(withPkg, "PackageHomePage", p.homepage, homepage, pkgUpTo 9 p)
    |>.app rOpt(withPkg, "PackageSourceInfo", p.sourceInfo, sourceInfo, pkgUpTo 10 p)
    |>.app rOpt(withPkg, "PackageLicenseConcluded", p.licenseConcluded, licenseConcluded, pkgUpTo 11 p)
    |>.app rMany(withPkg, "PackageLicenseInfoFromFiles", p.licenseInfoFromFiles, licenseInfoFromFiles,
        pkgUpTo 12 p)
    |>.app rOpt(withPkg, "PackageLicenseDeclared", p.licenseDeclared, licenseDeclared, pkgUpTo 13 p)
    |>.app rOpt(withPkg, "PackageLicenseComments", p.licenseComments, licenseComments, pkgUpTo 14 p)
    |>.app rOpt(withPkg, "PackageCopyrightText", p.copyrightText, copyrightText, pkgUpTo 15 p)
    |>.app rOpt(withPkg, "PackageSummary", p.summary, summary, pkgUpTo 16 p)
    |>.app rOpt(withPkg, "PackageDescription", p.description, description, pkgUpTo 17 p)
    |>.app rOpt(withPkg, "PackageComment", p.comment, comment, pkgUpTo 18 p)
    |>.app (reads_flatMap (mk := withPkg) (a' := pkgUpTo 19 p)
        (fun r => [ln "ExternalRef" (externalRefText r)] ++ opt "ExternalRefComment" r.comment)
        (fun q => q.externalRefs) (fun y q => { q with externalRefs := y }) p.externalRefs
        (fun _ r hr => reads_externalRef _ _ r (h3 r hr))
        (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)
    |>.app rMany(withPkg, "PackageAttributionText", p.attributionTexts, attributionTexts, pkgUpTo 20 p)
    |>.app rOpt(withPkg, "PrimaryPackagePurpose", p.primaryPackagePurpose, primaryPackagePurpose,
        pkgUpTo 21 p)
    |>.app rOpt(withPkg, "ReleaseDate", p.releaseDate, releaseDate, pkgUpTo 22 p)
    |>.app rOpt(withPkg, "BuiltDate", p.builtDate, builtDate, pkgUpTo 23 p)
    |>.app rOpt(withPkg, "ValidUntilDate", p.validUntilDate, validUntilDate, pkgUpTo 24 p)
    ).congr rfl

/-! ### Files -/

theorem step_FileChecksum (st : St) (q : File) (c : Checksum) (n : Nat) (h : checksumOk c = true) :
    step (withFile st q) n ⟨"FileChecksum", checksumText c⟩ =
      withFile st { q with checksums := q.checksums ++ [c] } := by
  have e : ∀ v : String, step (withFile st q) n ⟨"FileChecksum", v⟩ =
      (match checksumOf v.toList with
        | some c => withFile st { q with checksums := q.checksums ++ [c] }
        | none => (withFile st q).warn n s!"malformed FileChecksum `{v}`; it is not read") :=
    fun _ => rfl
  rw [e, checksumOf_checksumText c h]

/-- The lines of a file without those of its annotations. -/
def fileHead (f : File) : List Line :=
  [ln "FileName" f.fileName, ln "SPDXID" f.spdxId] ++ many "FileType" f.fileTypes ++
  many "FileChecksum" (f.checksums.map checksumText) ++
  opt "LicenseConcluded" f.licenseConcluded ++ many "LicenseInfoInFile" f.licenseInfoInFiles ++
  opt "LicenseComments" f.licenseComments ++ opt "FileCopyrightText" f.copyrightText ++
  opt "FileComment" f.comment ++ opt "FileNotice" f.noticeText ++
  many "FileContributor" f.fileContributors ++ many "FileAttributionText" f.attributionTexts ++
  many "FileDependency" f.fileDependencies

theorem fileLines_eq (f : File) :
    fileLines f = fileHead f ++ annotationLines f.spdxId f.annotations := rfl

def fileUpTo (k : Nat) (f : File) : File :=
  { spdxId := f.spdxId, fileName := f.fileName,
    fileTypes := if 1 ≤ k then f.fileTypes else [],
    checksums := if 2 ≤ k then f.checksums else [],
    licenseConcluded := if 3 ≤ k then f.licenseConcluded else none,
    licenseInfoInFiles := if 4 ≤ k then f.licenseInfoInFiles else [],
    licenseComments := if 5 ≤ k then f.licenseComments else none,
    copyrightText := if 6 ≤ k then f.copyrightText else none,
    comment := if 7 ≤ k then f.comment else none,
    noticeText := if 8 ≤ k then f.noticeText else none,
    fileContributors := if 9 ≤ k then f.fileContributors else [],
    attributionTexts := if 10 ≤ k then f.attributionTexts else [],
    fileDependencies := if 11 ≤ k then f.fileDependencies else [] }

/-- A file as tag-value reads it: its annotations come later. -/
def fileRead (f : File) : File := { f with annotations := [] }

theorem reads_fileHead (st : St) (f : File) (h : ∀ c ∈ f.checksums, checksumOk c = true) :
    Reads st (fileHead f) (withFile (flush st) (fileRead f)) := by
  have start : Reads st [ln "FileName" f.fileName, ln "SPDXID" f.spdxId]
      (withFile (flush st) (fileUpTo 0 f)) :=
    (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _))).congr rfl
  exact (start
    |>.app rMany(withFile, "FileType", f.fileTypes, fileTypes, fileUpTo 1 f)
    |>.app (reads_many (mk := withFile) (a' := fileUpTo 2 f) "FileChecksum" checksumText
        (fun q => q.checksums) (fun y q => { q with checksums := y }) f.checksums
        (fun _ c n hc => step_FileChecksum _ _ c n (h c hc))
        (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)
    |>.app rOpt(withFile, "LicenseConcluded", f.licenseConcluded, licenseConcluded, fileUpTo 3 f)
    |>.app rMany(withFile, "LicenseInfoInFile", f.licenseInfoInFiles, licenseInfoInFiles, fileUpTo 4 f)
    |>.app rOpt(withFile, "LicenseComments", f.licenseComments, licenseComments, fileUpTo 5 f)
    |>.app rOpt(withFile, "FileCopyrightText", f.copyrightText, copyrightText, fileUpTo 6 f)
    |>.app rOpt(withFile, "FileComment", f.comment, comment, fileUpTo 7 f)
    |>.app rOpt(withFile, "FileNotice", f.noticeText, noticeText, fileUpTo 8 f)
    |>.app rMany(withFile, "FileContributor", f.fileContributors, fileContributors, fileUpTo 9 f)
    |>.app rMany(withFile, "FileAttributionText", f.attributionTexts, attributionTexts, fileUpTo 10 f)
    |>.app rMany(withFile, "FileDependency", f.fileDependencies, fileDependencies, fileUpTo 11 f)
    ).congr rfl

/-! ### Snippets -/

theorem filterMap_eq_flatMap {α β : Type} (f : α → Option β) (l : List α) :
    l.filterMap f = l.flatMap fun x => (f x).toList := by
  induction l with
  | nil => rfl
  | cons x xs ih => cases h : f x <;> simp [h, ih]

theorem reads_range (st : St) (q : Snippet) (r : Range) (h : rangeOk q.snippetFromFile r = true) :
    Reads (withSnippet st q) (rangeLine r).toList
      (withSnippet st { q with ranges := q.ranges ++ [r] }) := by
  obtain ⟨byte, v, hl, hr⟩ := rangeLine_rangeOf _ r h
  rw [hl]
  refine Reads.single fun n => ?_
  cases byte with
  | true =>
    have e : step (withSnippet st q) n ⟨"SnippetByteRange", v⟩ =
        (match rangeOf true q.snippetFromFile v.toList with
          | some r => withSnippet st { q with ranges := q.ranges ++ [r] }
          | none => (withSnippet st q).warn n
              s!"malformed {("SnippetByteRange" : String)} `{v}`; it is not read") := rfl
    show step (withSnippet st q) n ⟨"SnippetByteRange", v⟩ = _
    rw [e, hr]
  | false =>
    have e : step (withSnippet st q) n ⟨"SnippetLineRange", v⟩ =
        (match rangeOf false q.snippetFromFile v.toList with
          | some r => withSnippet st { q with ranges := q.ranges ++ [r] }
          | none => (withSnippet st q).warn n
              s!"malformed {("SnippetLineRange" : String)} `{v}`; it is not read") := rfl
    show step (withSnippet st q) n ⟨"SnippetLineRange", v⟩ = _
    rw [e, hr]

/-- The lines of a snippet without those of its annotations. -/
def snippetHead (s : Snippet) : List Line :=
  [ln "SnippetSPDXID" s.spdxId, ln "SnippetFromFileSPDXID" s.snippetFromFile] ++
  s.ranges.filterMap rangeLine ++
  opt "SnippetLicenseConcluded" s.licenseConcluded ++
  many "LicenseInfoInSnippet" s.licenseInfoInSnippets ++
  opt "SnippetLicenseComments" s.licenseComments ++ opt "SnippetCopyrightText" s.copyrightText ++
  opt "SnippetComment" s.comment ++ opt "SnippetName" s.name ++
  many "SnippetAttributionText" s.attributionTexts

theorem snippetLines_eq (s : Snippet) :
    snippetLines s = snippetHead s ++ annotationLines s.spdxId s.annotations := rfl

def snippetUpTo (k : Nat) (s : Snippet) : Snippet :=
  { spdxId := s.spdxId, snippetFromFile := s.snippetFromFile,
    ranges := if 1 ≤ k then s.ranges else [],
    licenseConcluded := if 2 ≤ k then s.licenseConcluded else none,
    licenseInfoInSnippets := if 3 ≤ k then s.licenseInfoInSnippets else [],
    licenseComments := if 4 ≤ k then s.licenseComments else none,
    copyrightText := if 5 ≤ k then s.copyrightText else none,
    comment := if 6 ≤ k then s.comment else none,
    name := if 7 ≤ k then s.name else none,
    attributionTexts := if 8 ≤ k then s.attributionTexts else [] }

/-- A snippet as tag-value reads it: its annotations come later. -/
def snippetRead (s : Snippet) : Snippet := { s with annotations := [] }

theorem reads_snippetHead (st : St) (s : Snippet)
    (h : ∀ r ∈ s.ranges, rangeOk s.snippetFromFile r = true) :
    Reads st (snippetHead s) (withSnippet (flush st) (snippetRead s)) := by
  have start : Reads st [ln "SnippetSPDXID" s.spdxId, ln "SnippetFromFileSPDXID" s.snippetFromFile]
      (withSnippet (flush st) (snippetUpTo 0 s)) :=
    (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _))).congr rfl
  have ranges : Reads (withSnippet (flush st) (snippetUpTo 0 s)) (s.ranges.filterMap rangeLine)
      (withSnippet (flush st) (snippetUpTo 1 s)) := by
    rw [filterMap_eq_flatMap]
    exact reads_flatMapInv (mk := withSnippet) (fun q => q.snippetFromFile = s.snippetFromFile)
      (fun r => (rangeLine r).toList) (fun q => q.ranges) (fun y q => { q with ranges := y }) s.ranges
      (fun q r hq hr => reads_range _ q r (by rw [hq]; exact h r hr))
      (fun _ _ hq => hq) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl rfl
  exact (start
    |>.app ranges
    |>.app rOpt(withSnippet, "SnippetLicenseConcluded", s.licenseConcluded, licenseConcluded,
        snippetUpTo 2 s)
    |>.app rMany(withSnippet, "LicenseInfoInSnippet", s.licenseInfoInSnippets, licenseInfoInSnippets,
        snippetUpTo 3 s)
    |>.app rOpt(withSnippet, "SnippetLicenseComments", s.licenseComments, licenseComments,
        snippetUpTo 4 s)
    |>.app rOpt(withSnippet, "SnippetCopyrightText", s.copyrightText, copyrightText, snippetUpTo 5 s)
    |>.app rOpt(withSnippet, "SnippetComment", s.comment, comment, snippetUpTo 6 s)
    |>.app rOpt(withSnippet, "SnippetName", s.name, name, snippetUpTo 7 s)
    |>.app rMany(withSnippet, "SnippetAttributionText", s.attributionTexts, attributionTexts,
        snippetUpTo 8 s)
    ).congr rfl

/-! ### Extracted licenses -/

def licenseUpTo (k : Nat) (l : ExtractedLicensingInfo) : ExtractedLicensingInfo :=
  { licenseId := l.licenseId,
    extractedText := if 1 ≤ k then l.extractedText else none,
    name := if 2 ≤ k then l.name else none,
    seeAlsos := if 3 ≤ k then l.seeAlsos else [],
    comment := if 4 ≤ k then l.comment else none }

theorem reads_license (st : St) (l : ExtractedLicensingInfo) :
    Reads st (licenseLines l) (withLicense (flush st) l) := by
  have start : Reads st [ln "LicenseID" l.licenseId] (withLicense (flush st) (licenseUpTo 0 l)) :=
    (Reads.cons (fun _ => rfl) (Reads.nil _)).congr rfl
  exact (start
    |>.app rOpt(withLicense, "ExtractedText", l.extractedText, extractedText, licenseUpTo 1 l)
    |>.app rOpt(withLicense, "LicenseName", l.name, name, licenseUpTo 2 l)
    |>.app rMany(withLicense, "LicenseCrossReference", l.seeAlsos, seeAlsos, licenseUpTo 3 l)
    |>.app rOpt(withLicense, "LicenseComment", l.comment, comment, licenseUpTo 4 l)
    ).congr rfl

/-! ### Annotations, reviews, relationships -/

/-- The lines of one annotation of the element `target`. -/
def annLines (target : String) (a : Annotation) : List Line :=
  [ln "Annotator" a.annotator, ln "AnnotationDate" a.annotationDate,
   ln "AnnotationType" a.annotationType, ln "SPDXREF" target,
   ln "AnnotationComment" a.comment]

theorem annotationLines_eq (target : String) (anns : List Annotation) :
    annotationLines target anns = anns.flatMap (annLines target) := rfl

theorem reads_ann (st : St) (target : String) (a : Annotation) :
    Reads st (annLines target a) (withAnn (flush st) (target, a)) :=
  (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl)
    (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _)))))).congr rfl

theorem reads_review (st : St) (r : Review) (h : r.reviewer.isSome = true) :
    Reads st (reviewLines r) (withReview (flush st) r) := by
  obtain ⟨reviewer, date, comment⟩ := r
  cases reviewer with
  | none => simp at h
  | some v =>
    have start : Reads st [ln "Reviewer" v, ln "ReviewDate" date]
        (withReview (flush st) { reviewer := some v, reviewDate := date }) :=
      (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _))).congr rfl
    exact start.app
      rOpt(withReview, "ReviewComment", comment, comment, ⟨some v, date, comment⟩)

theorem reads_relationship (st : St) (r : Relationship)
    (h : (isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement) = true) :
    Reads st (relationshipLines r) (withRel (flush st) r) := by
  have e1 : ∀ n, step st n ⟨"Relationship", relationshipText r⟩ =
      withRel (flush st) { r with comment := none } := by
    intro n
    have e : ∀ v : String, step st n ⟨"Relationship", v⟩ =
        (match relationshipOf v.toList with
          | some r => { flush st with cur := .relationship r }
          | none => (flush st).warn n s!"malformed Relationship `{v}`") := fun _ => rfl
    rw [e, relationshipOf_text r h]
    rfl
  exact (Reads.single e1).app rOpt(withRel, "RelationshipComment", r.comment, comment, r)

/-! ### The document's own fields -/

theorem step_ExternalDocumentRef (st : St) (d : Doc) (r : ExternalDocumentRef) (n : Nat)
    (h : (isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) = true) :
    step (withDoc st d) n ⟨"ExternalDocumentRef", externalDocumentRefText r⟩ =
      withDoc st { d with externalDocumentRefs := d.externalDocumentRefs ++ [r] } := by
  have e : ∀ v : String, step (withDoc st d) n ⟨"ExternalDocumentRef", v⟩ =
      (match externalDocumentRefOf v.toList with
        | some r => withDoc st { d with externalDocumentRefs := d.externalDocumentRefs ++ [r] }
        | none => (withDoc st d).warn n s!"malformed ExternalDocumentRef `{v}`") := fun _ => rfl
  rw [e, externalDocumentRefOf_text r h]

/-- The lines of the document's own fields. -/
def headerLines (d : Doc) : List Line :=
  [ln "SPDXVersion" d.spdxVersion, ln "DataLicense" d.dataLicense, ln "SPDXID" d.spdxId,
   ln "DocumentName" d.name, ln "DocumentNamespace" d.documentNamespace] ++
  many "ExternalDocumentRef" (d.externalDocumentRefs.map externalDocumentRefText) ++
  opt "DocumentComment" d.comment ++
  opt "LicenseListVersion" d.creationInfo.licenseListVersion ++
  many "Creator" d.creationInfo.creators ++ opt "Created" d.creationInfo.created ++
  opt "CreatorComment" d.creationInfo.comment

def docUpTo (k : Nat) (d : Doc) : Doc :=
  { spdxVersion := d.spdxVersion, dataLicense := d.dataLicense, spdxId := d.spdxId, name := d.name,
    documentNamespace := d.documentNamespace,
    externalDocumentRefs := if 1 ≤ k then d.externalDocumentRefs else [],
    comment := if 2 ≤ k then d.comment else none,
    creationInfo :=
      { licenseListVersion := if 3 ≤ k then d.creationInfo.licenseListVersion else none,
        creators := if 4 ≤ k then d.creationInfo.creators else [],
        created := if 5 ≤ k then d.creationInfo.created else none,
        comment := if 6 ≤ k then d.creationInfo.comment else none } }

/-- The document as the header gives it: without its elements. -/
def docRead (d : Doc) : Doc :=
  { d with documentDescribes := [], annotations := [], revieweds := [],
           hasExtractedLicensingInfos := [], packages := [], files := [], snippets := [],
           relationships := [] }

theorem reads_header (st : St) (d : Doc)
    (h : ∀ r ∈ d.externalDocumentRefs,
      (isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) = true) :
    Reads (withDoc st emptyDoc) (headerLines d) (withDoc st (docRead d)) := by
  have start : Reads (withDoc st emptyDoc)
      [ln "SPDXVersion" d.spdxVersion, ln "DataLicense" d.dataLicense, ln "SPDXID" d.spdxId,
       ln "DocumentName" d.name, ln "DocumentNamespace" d.documentNamespace]
      (withDoc st (docUpTo 0 d)) :=
    (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl)
      (Reads.cons (fun _ => rfl) (Reads.cons (fun _ => rfl) (Reads.nil _)))))).congr rfl
  exact (start
    |>.app (reads_many (mk := withDoc) (a' := docUpTo 1 d) "ExternalDocumentRef"
        externalDocumentRefText (fun q => q.externalDocumentRefs)
        (fun y q => { q with externalDocumentRefs := y }) d.externalDocumentRefs
        (fun _ r n hr => step_ExternalDocumentRef _ _ r n (h r hr))
        (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)
    |>.app rOpt(withDoc, "DocumentComment", d.comment, comment, docUpTo 2 d)
    |>.app (reads_opt (mk := withDoc) (a' := docUpTo 3 d) "LicenseListVersion"
        d.creationInfo.licenseListVersion
        (fun y q => { q with creationInfo := { q.creationInfo with licenseListVersion := y } })
        (fun _ _ => rfl) rfl rfl)
    |>.app (reads_manyS (mk := withDoc) (a' := docUpTo 4 d) "Creator"
        (fun q => q.creationInfo.creators)
        (fun y q => { q with creationInfo := { q.creationInfo with creators := y } })
        d.creationInfo.creators
        (fun _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ => rfl) rfl rfl)
    |>.app (reads_opt (mk := withDoc) (a' := docUpTo 5 d) "Created" d.creationInfo.created
        (fun y q => { q with creationInfo := { q.creationInfo with created := y } })
        (fun _ _ => rfl) rfl rfl)
    |>.app (reads_opt (mk := withDoc) (a' := docUpTo 6 d) "CreatorComment" d.creationInfo.comment
        (fun y q => { q with creationInfo := { q.creationInfo with comment := y } })
        (fun _ _ => rfl) rfl rfl)
    ).congr rfl

end Bomsmith.Spdx2.TagValue
