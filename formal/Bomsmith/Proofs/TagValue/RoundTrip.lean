import Bomsmith.Proofs.TagValue.Finish

/-!
P1 E1: `readLines_writeLines`. Writing an SPDX 2.3 document as tag-value and
reading it back gives what tag-value holds of it (`tvNorm`), without warnings,
for the documents `tvOk` accepts.

The statement speaks about the lines of a file; splitting text at line feeds
(`readText`, `writeText`) is outside it.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

/-! ### The tags `toLines` writes -/

/-- Every tag is one the lexer reads back. -/
def Tags (ls : List Line) : Prop := ∀ l ∈ ls, tagOk l.tag = true

theorem Tags.nil : Tags [] := fun _ h => by simp at h

theorem Tags.cons {t v : String} {ls : List Line} (h : tagOk t = true) (h' : Tags ls) :
    Tags (ln t v :: ls) := by
  intro l hl
  rcases List.mem_cons.1 hl with rfl | hl
  · exact h
  · exact h' l hl

theorem Tags.app {a b : List Line} (ha : Tags a) (hb : Tags b) : Tags (a ++ b) := by
  intro l hl
  rcases List.mem_append.1 hl with hl | hl
  · exact ha l hl
  · exact hb l hl

theorem Tags.opt {t : String} {v : Option String} (h : tagOk t = true) : Tags (opt t v) := by
  intro l hl
  cases v with
  | none => simp [TagValue.opt] at hl
  | some v =>
    have : l = ⟨t, v⟩ := by simpa [TagValue.opt] using hl
    rw [this]; exact h

theorem Tags.many {t : String} {vs : List String} (h : tagOk t = true) : Tags (many t vs) := by
  intro l hl
  obtain ⟨v, _, rfl⟩ := List.mem_map.1 hl
  exact h

theorem Tags.flatMap {α : Type} {l : List α} {f : α → List Line} (h : ∀ x, Tags (f x)) :
    Tags (l.flatMap f) := by
  intro x hx
  obtain ⟨a, _, ha⟩ := List.mem_flatMap.1 hx
  exact h a x ha

theorem tags_ranges (rs : List Range) : Tags (rs.filterMap rangeLine) := by
  intro l hl
  obtain ⟨r, _, hr⟩ := List.mem_filterMap.1 hl
  unfold rangeLine at hr
  split at hr
  · cases hr; show tagOk "SnippetByteRange" = true; decide
  · split at hr
    · cases hr; show tagOk "SnippetLineRange" = true; decide
    · cases hr

local macro "tags" : tactic =>
  `(tactic| repeat' first
    | apply Tags.app
    | apply Tags.cons
    | apply Tags.opt
    | apply Tags.many
    | (apply Tags.flatMap; intro _)
    | exact Tags.nil
    | exact tags_ranges _
    | (show tagOk _ = true; decide))

theorem tags_annotationLines (t : String) (anns : List Annotation) :
    Tags (annotationLines t anns) := by
  unfold annotationLines; tags

theorem tags_reviewLines (r : Review) : Tags (reviewLines r) := by
  unfold reviewLines; tags

theorem tags_relationshipLines (r : Relationship) : Tags (relationshipLines r) := by
  unfold relationshipLines; tags

theorem tags_licenseLines (l : ExtractedLicensingInfo) : Tags (licenseLines l) := by
  unfold licenseLines; tags

theorem tags_packageLines (p : Package) : Tags (packageLines p) := by
  unfold packageLines
  refine Tags.app ?_ (tags_annotationLines _ _)
  tags

theorem tags_fileLines (f : File) : Tags (fileLines f) := by
  unfold fileLines
  refine Tags.app ?_ (tags_annotationLines _ _)
  tags

theorem tags_snippetLines (s : Snippet) : Tags (snippetLines s) := by
  unfold snippetLines
  refine Tags.app ?_ (tags_annotationLines _ _)
  tags

theorem tags_blocks (bs : List Block) : Tags (bs.flatMap Block.lines) := by
  apply Tags.flatMap
  intro b
  cases b with
  | pkg p => exact fun l hl => tags_packageLines p l (by rw [packageLines_eq]; exact List.mem_append_left _ hl)
  | file f => exact fun l hl => tags_fileLines f l (by rw [fileLines_eq]; exact List.mem_append_left _ hl)
  | snippet s =>
    exact fun l hl => tags_snippetLines s l (by rw [snippetLines_eq]; exact List.mem_append_left _ hl)
  | license x => exact tags_licenseLines x
  | ann t a => show Tags (annLines t a); unfold annLines; tags
  | review r => exact tags_reviewLines r
  | rel r => exact tags_relationshipLines r

theorem tags_toLines (d : Doc) : Tags (toLines d) := by
  rw [toLines_eq]
  refine Tags.app ?_ (tags_blocks _)
  unfold headerLines
  tags

/-! ### What `tvOk` gives -/

theorem ne_empty_of_isWord {s : String} (h : isWord s = true) : s ≠ "" := by
  intro e
  rw [e] at h
  exact absurd h (by decide)

/-- `tvOk`, one condition at a time. -/
structure Parts (d : Doc) : Prop where
  values : ∀ l ∈ toLines d, valueOk l.value = true
  words : ∀ x ∈ d.spdxId :: (d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
    d.snippets.map (·.spdxId)), isWord x = true
  nodup : (d.spdxId :: (d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
    d.snippets.map (·.spdxId))).Nodup
  docRefs : ∀ r ∈ d.externalDocumentRefs,
    (isWord r.externalDocumentId && isWord r.spdxDocument && r.checksum.all checksumOk) = true
  describes : ∀ x ∈ d.documentDescribes, isWord x = true
  reviews : ∀ r ∈ d.revieweds, r.reviewer.isSome = true
  pkgs : ∀ p ∈ d.packages,
    (p.checksums.all checksumOk && p.packageVerificationCode.all verificationCodeOk &&
      p.hasFiles.all isWord &&
      p.externalRefs.all fun r =>
        isWord r.referenceCategory && isWord r.referenceType && isWord r.referenceLocator) = true
  files : ∀ f ∈ d.files, f.checksums.all checksumOk = true
  snippets : ∀ s ∈ d.snippets, s.ranges.all (rangeOk s.snippetFromFile) = true
  rels : ∀ r ∈ d.relationships,
    (isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement) = true

theorem parts_of_tvOk (d : Doc) (h : tvOk d = true) : Parts d := by
  simp only [tvOk, Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨hA, hB⟩, hC⟩, hD⟩, hE⟩, hF⟩, hG⟩, hH⟩, hI⟩, hJ⟩ := h
  exact
    { values := fun l hl => List.all_eq_true.1 hA l hl
      words := List.all_eq_true.1 hB
      nodup := nodup_of_length_eraseDups _ (eq_of_beq hC)
      docRefs := List.all_eq_true.1 hD
      describes := List.all_eq_true.1 hE
      reviews := List.all_eq_true.1 hF
      pkgs := List.all_eq_true.1 hG
      files := List.all_eq_true.1 hH
      snippets := List.all_eq_true.1 hI
      rels := List.all_eq_true.1 hJ }

theorem idsOk_of_parts (d : Doc) (h : Parts d) : IdsOk d := by
  have hw := h.words
  obtain ⟨hdoc, hrest⟩ := List.nodup_cons.1 h.nodup
  obtain ⟨hpf, hs, hpfs⟩ := List.nodup_append.1 hrest
  obtain ⟨hp, hf, hpf'⟩ := List.nodup_append.1 hpf
  have mp : ∀ p ∈ d.packages, p.spdxId ∈ d.packages.map (·.spdxId) :=
    fun p hp => List.mem_map.2 ⟨p, hp, rfl⟩
  have mf : ∀ f ∈ d.files, f.spdxId ∈ d.files.map (·.spdxId) :=
    fun f hf => List.mem_map.2 ⟨f, hf, rfl⟩
  have ms : ∀ s ∈ d.snippets, s.spdxId ∈ d.snippets.map (·.spdxId) :=
    fun s hs => List.mem_map.2 ⟨s, hs, rfl⟩
  have inP : ∀ p ∈ d.packages, p.spdxId ∈ d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
      d.snippets.map (·.spdxId) :=
    fun p hp => List.mem_append_left _ (List.mem_append_left _ (mp p hp))
  have inF : ∀ f ∈ d.files, f.spdxId ∈ d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
      d.snippets.map (·.spdxId) :=
    fun f hf => List.mem_append_left _ (List.mem_append_right _ (mf f hf))
  have inS : ∀ s ∈ d.snippets, s.spdxId ∈ d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++
      d.snippets.map (·.spdxId) :=
    fun s hs => List.mem_append_right _ (ms s hs)
  exact
    { pkgs := hp
      files := hf
      snippets := hs
      doc_pkg := fun p hp e => hdoc (e ▸ inP p hp)
      doc_file := fun f hf e => hdoc (e ▸ inF f hf)
      doc_snippet := fun s hs e => hdoc (e ▸ inS s hs)
      pkg_file := fun p hp f hf => hpf' _ (mp p hp) _ (mf f hf)
      pkg_snippet := fun p hp s hs => hpfs _ (List.mem_append_left _ (mp p hp)) _ (ms s hs)
      file_snippet := fun f hf s hs => hpfs _ (List.mem_append_right _ (mf f hf)) _ (ms s hs)
      doc_ne := ne_empty_of_isWord (hw _ (List.mem_cons_self))
      pkg_ne := fun p hp => ne_empty_of_isWord (hw _ (List.mem_cons_of_mem _ (inP p hp)))
      file_ne := fun f hf => ne_empty_of_isWord (hw _ (List.mem_cons_of_mem _ (inF f hf)))
      snippet_ne := fun s hs => ne_empty_of_isWord (hw _ (List.mem_cons_of_mem _ (inS s hs))) }

theorem pkgOk_of_parts (d : Doc) (h : Parts d) (p : Package) (hp : p ∈ d.packages) : PkgOk p := by
  have := h.pkgs p hp
  simp only [Bool.and_eq_true] at this
  obtain ⟨⟨⟨h1, h2⟩, _⟩, h4⟩ := this
  refine ⟨List.all_eq_true.1 h1, fun c hc => ?_, List.all_eq_true.1 h4⟩
  rw [hc] at h2
  exact h2

theorem blocks_ok (d : Doc) (h : Parts d) : ∀ b ∈ blocks d, b.Ok := by
  have wdoc : isWord d.spdxId = true := h.words _ List.mem_cons_self
  have wpkg : ∀ p ∈ d.packages, isWord p.spdxId = true := fun p hp =>
    h.words _ (List.mem_cons_of_mem _ (List.mem_append_left _ (List.mem_append_left _
      (List.mem_map.2 ⟨p, hp, rfl⟩))))
  have hfile : ∀ f ∈ d.files, ∀ b ∈ fileBlocks f, b.Ok := by
    intro f hf b hb
    simp only [fileBlocks, List.mem_cons, List.mem_map] at hb
    rcases hb with rfl | ⟨a, _, rfl⟩
    · exact List.all_eq_true.1 (h.files f hf)
    · trivial
  have hrel : ∀ r ∈ d.relationships ++ hasFilesRels d, (Block.rel r).Ok := by
    intro r hr
    rcases List.mem_append.1 hr with hr | hr
    · exact h.rels r hr
    · simp only [hasFilesRels, List.mem_flatMap, List.mem_map] at hr
      obtain ⟨p, hp, f, hf, rfl⟩ := hr
      have := h.pkgs p hp
      simp only [Bool.and_eq_true] at this
      obtain ⟨⟨⟨_, _⟩, h3⟩, _⟩ := this
      show (isWord p.spdxId && isWord "CONTAINS" && isWord f) = true
      rw [wpkg p hp, List.all_eq_true.1 h3 f hf]
      decide
  intro b hb
  simp only [blocks, List.mem_append, List.mem_map, List.mem_flatMap] at hb
  rcases hb with ((((((⟨a, _, rfl⟩ | ⟨r, hr, rfl⟩) | ⟨r, hr, rfl⟩) | ⟨f, hf, hb⟩) | ⟨x, hx, hb | ⟨f, hf, hb⟩⟩) |
    ⟨s, hs, hb⟩) | ⟨l, _, rfl⟩) | ⟨r, hr, rfl⟩
  · trivial
  · exact h.reviews r hr
  · simp only [describesRels, List.mem_map, List.mem_filter] at hr
    obtain ⟨x, ⟨hx, _⟩, rfl⟩ := hr
    show (isWord d.spdxId && isWord "DESCRIBES" && isWord x) = true
    rw [wdoc, h.describes x hx]
    decide
  · exact hfile f (mem_orphans hf) b hb
  · simp only [pkgBlocks, List.mem_cons, List.mem_map] at hb
    rcases hb with rfl | ⟨a, _, rfl⟩
    · exact pkgOk_of_parts d h x.1 (fst_mem_of_mem_zipIdx hx)
    · trivial
  · exact hfile f (mem_owned hf) b hb
  · simp only [snippetBlocks, List.mem_cons, List.mem_map] at hb
    rcases hb with rfl | ⟨a, _, rfl⟩
    · exact List.all_eq_true.1 (h.snippets s hs)
    · trivial
  · trivial
  · exact hrel r (List.mem_append.2 hr)

/-! ### The round trip -/

theorem ofLines_toLines (d : Doc) (h : Parts d) (ns : List (Nat × Line))
    (hns : ns.map (·.2) = toLines d) : ofLines ns = (tvNorm d, []) := by
  obtain ⟨st', hr, hf⟩ := reads_blocks (blocks d) (blocks_ok d h) (withDoc {} (docRead d))
  have hrun : runN {} ns = st' :=
    ((reads_header {} d h.docRefs).app hr).lines (toLines_eq d).symm ns hns
  have h0 : flush (withDoc {} (docRead d)) =
      ⟨docRead d, .header, none, [], [], [], [], [], [], [], [], []⟩ := rfl
  show finish (runN {} ns) = _
  rw [hrun, ← finish_flush, hf, h0, foldl_absorb _ _ rfl, finish_mk]
  simp only [List.append_nil, List.reverse_reverse, pkgsOf_blocks, filesOf_blocks, snippetsOf_blocks,
    licensesOf_blocks, annsOf_blocks, reviewsOf_blocks, relsOf_blocks, impliedOf_blocks,
    List.reverse_nil]
  exact finish_doc d (idsOk_of_parts d h)

/-- E1 (tag-value): writing a document and reading it back gives what
tag-value holds of it, without warnings. -/
theorem readLines_writeLines (d : Doc) (h : tvOk d = true) :
    readLines (writeLines d) = (tvNorm d, []) := by
  have hp := parts_of_tvOk d h
  obtain ⟨hw, hl⟩ := lexLines_renderLines (toLines d)
    (fun l hl => ⟨tags_toLines d l hl, hp.values l hl⟩)
  unfold readLines writeLines
  generalize lexLines (renderLines (toLines d)) = x at hw hl
  obtain ⟨ls, w⟩ := x
  dsimp only at hw hl ⊢
  subst hw
  rw [ofLines_toLines d hp ls hl]
  rfl

end Bomsmith.Spdx2.TagValue
