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

end Bomsmith.Spdx2.TagValue
