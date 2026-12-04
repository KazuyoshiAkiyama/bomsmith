import Bomsmith.Proofs.TagValue.Blocks

/-!
P1 E1: the document layer of tag-value. The lines `toLines` writes are the
document's own fields followed by blocks, one per element; reading a block
adds its element to the reader's state (`absorb`), and `finish` puts the
document together.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

/-- What `toLines` writes after the document's own fields: one block per
element, an annotation being a block of its own. -/
inductive Block where
  | pkg (p : Package)
  | file (f : File)
  | snippet (s : Snippet)
  | license (l : ExtractedLicensingInfo)
  | ann (target : String) (a : Annotation)
  | review (r : Review)
  | rel (r : Relationship)

def Block.lines : Block → List Line
  | .pkg p => pkgHead p
  | .file f => fileHead f
  | .snippet s => snippetHead s
  | .license l => licenseLines l
  | .ann t a => annLines t a
  | .review r => reviewLines r
  | .rel r => relationshipLines r

/-- The reader's state after the lines of a block, started from `s`. -/
def Block.reading (s : St) : Block → St
  | .pkg p => withPkg s (pkgRead p)
  | .file f => withFile s (fileRead f)
  | .snippet x => withSnippet s (snippetRead x)
  | .license l => withLicense s l
  | .ann t a => withAnn s (t, a)
  | .review r => withReview s r
  | .rel r => withRel s r

/-- The conditions of `tvOk` on one block. -/
def Block.Ok : Block → Prop
  | .pkg p => PkgOk p
  | .file f => ∀ c ∈ f.checksums, checksumOk c = true
  | .snippet s => ∀ r ∈ s.ranges, rangeOk s.snippetFromFile r = true
  | .license _ => True
  | .ann _ _ => True
  | .review r => r.reviewer.isSome = true
  | .rel r =>
    (isWord r.spdxElementId && isWord r.relationshipType && isWord r.relatedSpdxElement) = true

theorem reads_block (st : St) (b : Block) (h : b.Ok) : Reads st b.lines (b.reading (flush st)) := by
  cases b with
  | pkg p => exact reads_pkgHead st p h
  | file f => exact reads_fileHead st f h
  | snippet s => exact reads_snippetHead st s h
  | license l => exact reads_license st l
  | ann t a => exact reads_ann st t a
  | review r => exact reads_review st r h
  | rel r => exact reads_relationship st r h

/-- Reading a block and closing it. -/
def absorb (s : St) (b : Block) : St := flush (b.reading s)

theorem flush_flush (st : St) : flush (flush st) = flush st := by
  obtain ⟨doc, cur, owner, pk, fi, sn, li, an, rv, rl, im, w⟩ := st
  cases cur <;> rfl

theorem reads_blocks (bs : List Block) (h : ∀ b ∈ bs, b.Ok) (st : St) :
    ∃ st', Reads st (bs.flatMap Block.lines) st' ∧ flush st' = bs.foldl absorb (flush st) := by
  induction bs generalizing st with
  | nil => exact ⟨st, Reads.nil st, rfl⟩
  | cons b bs ih =>
    obtain ⟨st', hr, hf⟩ := ih (fun x hx => h x (List.mem_cons_of_mem _ hx)) (b.reading (flush st))
    exact ⟨st', (reads_block st b (h b (by simp))).app hr, hf⟩

/-! ### The state after a list of blocks -/

def pkgsOf (bs : List Block) : List Package :=
  bs.filterMap fun | .pkg p => some (pkgRead p) | _ => none

def filesOf (bs : List Block) : List File :=
  bs.filterMap fun | .file f => some (fileRead f) | _ => none

def snippetsOf (bs : List Block) : List Snippet :=
  bs.filterMap fun | .snippet s => some (snippetRead s) | _ => none

def licensesOf (bs : List Block) : List ExtractedLicensingInfo :=
  bs.filterMap fun | .license l => some l | _ => none

def annsOf (bs : List Block) : List (String × Annotation) :=
  bs.filterMap fun | .ann t a => some (t, a) | _ => none

def reviewsOf (bs : List Block) : List Review :=
  bs.filterMap fun | .review r => some r | _ => none

def relsOf (bs : List Block) : List Relationship :=
  bs.filterMap fun | .rel r => some r | _ => none

/-- The owner a package gives to the files after it. -/
def ownerOfPkg (p : Package) : Option String := if p.spdxId == "" then none else some p.spdxId

/-- The package the next file belongs to, after the blocks. -/
def ownerAfter (o : Option String) : List Block → Option String
  | [] => o
  | .pkg p :: bs => ownerAfter (ownerOfPkg p) bs
  | _ :: bs => ownerAfter o bs

/-- What a file adds to `implied` under the owner `o`. -/
def impliedBy (o : Option String) (f : File) : List (String × String) :=
  match o with
  | some o => if f.spdxId == "" then [] else [(o, f.spdxId)]
  | none => []

/-- The (package, file) pairs the blocks give, in order. -/
def impliedOf (o : Option String) : List Block → List (String × String)
  | [] => []
  | .pkg p :: bs => impliedOf (ownerOfPkg p) bs
  | .file f :: bs => impliedBy o f ++ impliedOf o bs
  | _ :: bs => impliedOf o bs

theorem foldl_absorb (bs : List Block) (s : St) (hs : s.cur = .header) :
    bs.foldl absorb s =
      { doc := s.doc, cur := .header, owner := ownerAfter s.owner bs,
        packages := (pkgsOf bs).reverse ++ s.packages,
        files := (filesOf bs).reverse ++ s.files,
        snippets := (snippetsOf bs).reverse ++ s.snippets,
        licenses := (licensesOf bs).reverse ++ s.licenses,
        annotations := (annsOf bs).reverse ++ s.annotations,
        reviews := (reviewsOf bs).reverse ++ s.reviews,
        relationships := (relsOf bs).reverse ++ s.relationships,
        implied := (impliedOf s.owner bs).reverse ++ s.implied,
        warnings := s.warnings } := by
  induction bs generalizing s with
  | nil =>
    obtain ⟨doc, cur, owner, pk, fi, sn, li, an, rv, rl, im, w⟩ := s
    simp only at hs
    subst hs
    rfl
  | cons b bs ih =>
    rw [List.foldl_cons, ih (absorb s b) (by cases b <;> rfl)]
    obtain ⟨doc, cur, owner, pk, fi, sn, li, an, rv, rl, im, w⟩ := s
    cases b with
    | pkg p =>
      simp [absorb, Block.reading, withPkg, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf, ownerOfPkg, pkgRead]
    | file f =>
      cases owner <;>
      simp [absorb, Block.reading, withFile, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf, impliedBy, fileRead] <;> split <;> simp
    | snippet x =>
      simp [absorb, Block.reading, withSnippet, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf]
    | license l =>
      simp [absorb, Block.reading, withLicense, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf]
    | ann t a =>
      simp [absorb, Block.reading, withAnn, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf]
    | review r =>
      simp [absorb, Block.reading, withReview, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf]
    | rel r =>
      simp [absorb, Block.reading, withRel, flush, pkgsOf, filesOf, snippetsOf, licensesOf, annsOf,
        reviewsOf, relsOf, ownerAfter, impliedOf]

/-! ### The blocks of a document -/

def fileBlocks (f : File) : List Block := .file f :: f.annotations.map (.ann f.spdxId)

def pkgBlocks (p : Package) : List Block := .pkg p :: p.annotations.map (.ann p.spdxId)

def snippetBlocks (s : Snippet) : List Block := .snippet s :: s.annotations.map (.ann s.spdxId)

/-- The blocks `toLines` writes, in its order. -/
def blocks (d : Doc) : List Block :=
  d.annotations.map (.ann d.spdxId) ++ d.revieweds.map .review ++ (describesRels d).map .rel ++
  (orphans d).flatMap fileBlocks ++
  (d.packages.zipIdx.flatMap fun x => pkgBlocks x.1 ++ (owned d x.2).flatMap fileBlocks) ++
  d.snippets.flatMap snippetBlocks ++ d.hasExtractedLicensingInfos.map .license ++
  (d.relationships ++ hasFilesRels d).map .rel

theorem flatMap_map' {α β γ : Type} (f : α → β) (g : β → List γ) (l : List α) :
    (l.map f).flatMap g = l.flatMap fun x => g (f x) := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem flatMap_flatMap' {α β γ : Type} (f : α → List β) (g : β → List γ) (l : List α) :
    (l.flatMap f).flatMap g = l.flatMap fun x => (f x).flatMap g := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem lines_annBlocks (t : String) (anns : List Annotation) :
    (anns.map (Block.ann t)).flatMap Block.lines = annotationLines t anns := by
  rw [flatMap_map', annotationLines_eq]; rfl

theorem lines_fileBlocks (f : File) : (fileBlocks f).flatMap Block.lines = fileLines f := by
  rw [fileBlocks, List.flatMap_cons, lines_annBlocks, fileLines_eq]; rfl

theorem lines_pkgBlocks (p : Package) : (pkgBlocks p).flatMap Block.lines = packageLines p := by
  rw [pkgBlocks, List.flatMap_cons, lines_annBlocks, packageLines_eq]; rfl

theorem lines_snippetBlocks (s : Snippet) : (snippetBlocks s).flatMap Block.lines = snippetLines s := by
  rw [snippetBlocks, List.flatMap_cons, lines_annBlocks, snippetLines_eq]; rfl

theorem toLines_eq (d : Doc) : toLines d = headerLines d ++ (blocks d).flatMap Block.lines := by
  have hp : (fun x : Package × Nat => packageLines x.1 ++ (owned d x.2).flatMap fileLines) =
      fun x => (pkgBlocks x.1 ++ (owned d x.2).flatMap fileBlocks).flatMap Block.lines := by
    funext x
    rw [List.flatMap_append, lines_pkgBlocks, flatMap_flatMap']
    simp only [lines_fileBlocks]
  have e : toLines d = headerLines d ++ (annotationLines d.spdxId d.annotations ++
      (d.revieweds.flatMap reviewLines ++ ((describesRels d).flatMap relationshipLines ++
      ((orphans d).flatMap fileLines ++
      ((d.packages.zipIdx.flatMap fun x => packageLines x.1 ++ (owned d x.2).flatMap fileLines) ++
      (d.snippets.flatMap snippetLines ++ (d.hasExtractedLicensingInfos.flatMap licenseLines ++
      (d.relationships ++ hasFilesRels d).flatMap relationshipLines))))))) := by
    simp only [toLines, headerLines, List.append_assoc]
  rw [e, hp]
  simp only [blocks, List.flatMap_append, flatMap_map', flatMap_flatMap',
    lines_fileBlocks, lines_snippetBlocks, List.append_assoc]
  rfl

/-! ### What the blocks of a document hold -/

theorem zipIdx_flatMap_fst {α β : Type} (G : α → List β) (l : List α) (k : Nat) :
    (l.zipIdx k).flatMap (fun x => G x.1) = l.flatMap G := by
  induction l generalizing k with
  | nil => rfl
  | cons x xs ih => simp [List.zipIdx_cons, ih]

theorem zipIdx_flatMap_snd {α β : Type} (G : Nat → List β) (l : List α) (k : Nat) :
    (l.zipIdx k).flatMap (fun x => G x.2) = (List.range' k l.length).flatMap G := by
  induction l generalizing k with
  | nil => rfl
  | cons x xs ih => simp [List.zipIdx_cons, ih, List.range'_succ]

theorem filterMap_map' {α β γ : Type} (f : α → β) (g : β → Option γ) (l : List α) :
    (l.map f).filterMap g = l.filterMap fun x => g (f x) := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [List.filterMap_cons, ih]

theorem filterMap_flatMap' {α β γ : Type} (f : α → List β) (g : β → Option γ) (l : List α) :
    (l.flatMap f).filterMap g = l.flatMap fun x => (f x).filterMap g := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [List.filterMap_append, ih]

theorem filterMap_none' {α β : Type} (l : List α) :
    l.filterMap (fun _ => (none : Option β)) = [] := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem filterMap_some' {α β : Type} (f : α → β) (l : List α) :
    l.filterMap (fun x => some (f x)) = l.map f := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem flatMap_nil' {α β : Type} (l : List α) : l.flatMap (fun _ => ([] : List β)) = [] := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem flatMap_singleton'' {α β : Type} (f : α → β) (l : List α) :
    l.flatMap (fun x => [f x]) = l.map f := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

theorem pkgsOf_blocks (d : Doc) : pkgsOf (blocks d) = d.packages.map pkgRead := by
  simp only [pkgsOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append]
  rw [zipIdx_flatMap_fst (fun p => [pkgRead p]), flatMap_singleton'']

theorem filesOf_blocks (d : Doc) :
    filesOf (blocks d) = (orphans d ++ (List.range d.packages.length).flatMap (owned d)).map fileRead := by
  simp only [filesOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append, flatMap_singleton'']
  rw [zipIdx_flatMap_snd (fun i => (owned d i).map fileRead), List.map_append, List.map_flatMap,
    List.range_eq_range']

theorem snippetsOf_blocks (d : Doc) : snippetsOf (blocks d) = d.snippets.map snippetRead := by
  simp only [snippetsOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append, flatMap_singleton'']

theorem licensesOf_blocks (d : Doc) : licensesOf (blocks d) = d.hasExtractedLicensingInfos := by
  simp only [licensesOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append, List.filterMap_some]

theorem reviewsOf_blocks (d : Doc) : reviewsOf (blocks d) = d.revieweds := by
  simp only [reviewsOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append, List.filterMap_some]

theorem relsOf_blocks (d : Doc) :
    relsOf (blocks d) = describesRels d ++ (d.relationships ++ hasFilesRels d) := by
  simp only [relsOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', flatMap_nil', List.append_nil,
    List.nil_append, List.filterMap_some]

/-- The annotations of a document with the element each is about, in the
order written. -/
def annsDoc (d : Doc) : List (String × Annotation) :=
  d.annotations.map (fun a => (d.spdxId, a)) ++
  (orphans d).flatMap (fun f => f.annotations.map fun a => (f.spdxId, a)) ++
  (d.packages.zipIdx.flatMap fun x =>
    (x.1.annotations.map fun a => (x.1.spdxId, a)) ++
      (owned d x.2).flatMap fun f => f.annotations.map fun a => (f.spdxId, a)) ++
  d.snippets.flatMap fun s => s.annotations.map fun a => (s.spdxId, a)

theorem annsOf_blocks (d : Doc) : annsOf (blocks d) = annsDoc d := by
  simp only [annsOf, blocks, List.filterMap_append, filterMap_map', filterMap_flatMap', pkgBlocks,
    fileBlocks, snippetBlocks, List.filterMap_cons, filterMap_none', List.append_nil,
    filterMap_some']
  rfl

/-! ### The files that follow a package -/

theorem ownerAfter_append (o : Option String) (a b : List Block) :
    ownerAfter o (a ++ b) = ownerAfter (ownerAfter o a) b := by
  induction a generalizing o with
  | nil => rfl
  | cons x xs ih => cases x <;> simp [ownerAfter, ih]

theorem impliedOf_append (o : Option String) (a b : List Block) :
    impliedOf o (a ++ b) = impliedOf o a ++ impliedOf (ownerAfter o a) b := by
  induction a generalizing o with
  | nil => rfl
  | cons x xs ih => cases x <;> simp [impliedOf, ownerAfter, ih]

/-- Neither a package nor a file. -/
def Block.plain : Block → Bool
  | .pkg _ => false
  | .file _ => false
  | _ => true

theorem implied_plain (o : Option String) (bs : List Block) (h : ∀ b ∈ bs, b.plain = true) :
    impliedOf o bs = [] ∧ ownerAfter o bs = o := by
  induction bs with
  | nil => exact ⟨rfl, rfl⟩
  | cons x xs ih =>
    have hx := h x (by simp)
    have := ih (fun b hb => h b (List.mem_cons_of_mem _ hb))
    cases x <;> simp_all [impliedOf, ownerAfter, Block.plain]

theorem plain_map {α : Type} (f : α → Block) (hf : ∀ x, (f x).plain = true) (l : List α) :
    ∀ b ∈ l.map f, b.plain = true := by
  intro b hb
  obtain ⟨x, _, rfl⟩ := List.mem_map.1 hb
  exact hf x

theorem implied_fileBlocks (o : Option String) (fs : List File) :
    impliedOf o (fs.flatMap fileBlocks) = fs.flatMap (impliedBy o) ∧
      ownerAfter o (fs.flatMap fileBlocks) = o := by
  induction fs with
  | nil => exact ⟨rfl, rfl⟩
  | cons f fs ih =>
    obtain ⟨h1, h2⟩ := implied_plain o (f.annotations.map (Block.ann f.spdxId))
      (plain_map _ (fun _ => rfl) _)
    have e : (f :: fs).flatMap fileBlocks =
        Block.file f :: (f.annotations.map (Block.ann f.spdxId) ++ fs.flatMap fileBlocks) := by
      simp [fileBlocks]
    rw [e]
    simp only [impliedOf, ownerAfter, impliedOf_append, ownerAfter_append, h1, h2, ih.1, ih.2,
      List.nil_append, List.flatMap_cons]
    refine ⟨?_, ?_⟩ <;> first | trivial | rfl

theorem implied_pkgs (d : Doc) (l : List (Package × Nat)) (o : Option String) :
    impliedOf o (l.flatMap fun x => pkgBlocks x.1 ++ (owned d x.2).flatMap fileBlocks) =
      l.flatMap fun x => (owned d x.2).flatMap (impliedBy (ownerOfPkg x.1)) := by
  induction l generalizing o with
  | nil => rfl
  | cons x l ih =>
    obtain ⟨h1, h2⟩ := implied_plain (ownerOfPkg x.1) (x.1.annotations.map (Block.ann x.1.spdxId))
      (plain_map _ (fun _ => rfl) _)
    obtain ⟨h3, _⟩ := implied_fileBlocks (ownerOfPkg x.1) (owned d x.2)
    have e : pkgBlocks x.1 ++ (owned d x.2).flatMap fileBlocks =
        Block.pkg x.1 :: (x.1.annotations.map (Block.ann x.1.spdxId) ++
          (owned d x.2).flatMap fileBlocks) := by
      simp [pkgBlocks]
    rw [List.flatMap_cons, impliedOf_append, ih, e]
    simp only [impliedOf, impliedOf_append, h1, h2, h3, List.nil_append, List.flatMap_cons]

/-- The (package, file) pairs of the files written after a package. -/
def impliedDoc (d : Doc) : List (String × String) :=
  d.packages.zipIdx.flatMap fun x => (owned d x.2).flatMap (impliedBy (ownerOfPkg x.1))

theorem plain_snippetBlocks (l : List Snippet) : ∀ b ∈ l.flatMap snippetBlocks, b.plain = true := by
  intro b hb
  obtain ⟨s, _, hs⟩ := List.mem_flatMap.1 hb
  simp only [snippetBlocks, List.mem_cons, List.mem_map] at hs
  rcases hs with rfl | ⟨a, _, rfl⟩ <;> rfl

theorem impliedOf_blocks (d : Doc) : impliedOf none (blocks d) = impliedDoc d := by
  obtain ⟨a1, a2⟩ := implied_plain none (d.annotations.map (Block.ann d.spdxId))
    (plain_map _ (fun _ => rfl) _)
  obtain ⟨r1, r2⟩ := implied_plain none (d.revieweds.map Block.review) (plain_map _ (fun _ => rfl) _)
  obtain ⟨d1, d2⟩ := implied_plain none ((describesRels d).map Block.rel)
    (plain_map _ (fun _ => rfl) _)
  obtain ⟨o1, o2⟩ := implied_fileBlocks none (orphans d)
  have o1' : impliedOf none ((orphans d).flatMap fileBlocks) = [] := by
    rw [o1]; exact flatMap_nil' _
  have hs : ∀ o, impliedOf o (d.snippets.flatMap snippetBlocks) = [] :=
    fun o => (implied_plain o _ (plain_snippetBlocks _)).1
  have hl : ∀ o, impliedOf o (d.hasExtractedLicensingInfos.map Block.license) = [] :=
    fun o => (implied_plain o _ (plain_map _ (fun _ => rfl) _)).1
  have hr : ∀ o, impliedOf o ((d.relationships ++ hasFilesRels d).map Block.rel) = [] :=
    fun o => (implied_plain o _ (plain_map _ (fun _ => rfl) _)).1
  simp only [blocks, impliedOf_append, ownerAfter_append, a1, a2, r1, r2, d1, d2, o1', o2, hs, hl, hr,
    implied_pkgs, List.nil_append, List.append_nil]
  rfl

end Bomsmith.Spdx2.TagValue
