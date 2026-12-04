import Bomsmith.Proofs.TagValue.Doc

/-!
P1 E1: putting the document together. `finish` gives each element the
annotations whose `SPDXREF` names it; with distinct SPDX identifiers these are
the element's own annotations. `readLines_writeLines` follows.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

/-! ### `eraseDups` -/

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

/-! ### Lists with distinct keys -/

section keys

variable {α β κ : Type} [BEq κ] [LawfulBEq κ]

theorem flatMap_congr' {l : List α} {F G : α → List β} (h : ∀ x ∈ l, F x = G x) :
    l.flatMap F = l.flatMap G := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    rw [List.flatMap_cons, List.flatMap_cons, h x (by simp),
      ih (fun y hy => h y (List.mem_cons_of_mem _ hy))]

theorem flatMap_filter' (P : α → Bool) (F : α → List β) (xs : List α) :
    (xs.filter P).flatMap F = xs.flatMap fun y => if P y then F y else [] := by
  induction xs with
  | nil => rfl
  | cons y ys ih => cases h : P y <;> simp [h, ih]

/-- No member has the key. -/
theorem flatMap_key_ne (key : α → κ) (g : α → List β) (xs : List α) (k : κ)
    (h : ∀ y ∈ xs, key y ≠ k) : (xs.flatMap fun y => if key y == k then g y else []) = [] := by
  rw [flatMap_congr' (G := fun _ => []) (fun y hy => by simp [h y hy])]
  exact flatMap_nil' _

/-- Exactly one member has the key of `x`: `x` itself. -/
theorem flatMap_key_eq (key : α → κ) (g : α → List β) (xs : List α) (x : α)
    (hn : (xs.map key).Nodup) (hx : x ∈ xs) :
    (xs.flatMap fun y => if key y == key x then g y else []) = g x := by
  induction xs with
  | nil => simp at hx
  | cons y ys ih =>
    rw [List.map_cons, List.nodup_cons] at hn
    obtain ⟨hy, hn⟩ := hn
    rcases List.mem_cons.1 hx with rfl | hx
    · rw [List.flatMap_cons,
        flatMap_key_ne key g ys (key x) (fun z hz e => hy (e ▸ List.mem_map.2 ⟨z, hz, rfl⟩))]
      simp
    · have hne : key y ≠ key x := fun e => hy (e ▸ List.mem_map.2 ⟨x, hx, rfl⟩)
      rw [List.flatMap_cons, ih hn hx]
      simp [hne]

/-- The same in a filtered list. -/
theorem flatMap_filter_key (key : α → κ) (g : α → List β) (xs : List α) (x : α) (P : α → Bool)
    (hn : (xs.map key).Nodup) (hx : x ∈ xs) :
    ((xs.filter P).flatMap fun y => if key y == key x then g y else []) =
      if P x then g x else [] := by
  rw [flatMap_filter', flatMap_congr' (G := fun y => if key y == key x then (if P y then g y else [])
    else []) (fun y _ => by cases P y <;> cases key y == key x <;> rfl)]
  exact flatMap_key_eq key (fun y => if P y then g y else []) xs x hn hx

end keys

/-! ### The annotations of one element -/

/-- The annotations whose target is `k`. -/
def sel (k : String) (l : List (String × Annotation)) : List Annotation :=
  l.filterMap fun ta => if ta.1 == k then some ta.2 else none

theorem annotationsOf_eq (anns : List (String × Annotation)) (k : String) (hk : k ≠ "") :
    annotationsOf anns k = sel k anns := by
  have hk' : (k == "") = false := by simpa using hk
  simp only [annotationsOf, hk', Bool.false_eq_true, ite_false, sel]
  induction anns with
  | nil => rfl
  | cons x xs ih => by_cases h : x.1 = k <;> simp_all

theorem sel_append (k : String) (a b : List (String × Annotation)) :
    sel k (a ++ b) = sel k a ++ sel k b := List.filterMap_append

theorem sel_flatMap {α : Type} (k : String) (f : α → List (String × Annotation)) (l : List α) :
    sel k (l.flatMap f) = l.flatMap fun x => sel k (f x) := filterMap_flatMap' _ _ _

theorem sel_tag (t k : String) (anns : List Annotation) :
    sel k (anns.map fun a => (t, a)) = if t == k then anns else [] := by
  simp only [sel, filterMap_map']
  cases h : t == k
  · simp [filterMap_none']
  · simp

theorem sel_annsDoc (d : Doc) (k : String) :
    sel k (annsDoc d) =
      (if d.spdxId == k then d.annotations else []) ++
      ((orphans d).flatMap fun f => if f.spdxId == k then f.annotations else []) ++
      (d.packages.zipIdx.flatMap fun x =>
        (if x.1.spdxId == k then x.1.annotations else []) ++
          (owned d x.2).flatMap fun f => if f.spdxId == k then f.annotations else []) ++
      d.snippets.flatMap fun s => if s.spdxId == k then s.annotations else [] := by
  simp only [annsDoc, sel_append, sel_flatMap, sel_tag]

/-- What `tvOk` says of the SPDX identifiers. -/
structure IdsOk (d : Doc) : Prop where
  pkgs : (d.packages.map (·.spdxId)).Nodup
  files : (d.files.map (·.spdxId)).Nodup
  snippets : (d.snippets.map (·.spdxId)).Nodup
  doc_pkg : ∀ p ∈ d.packages, p.spdxId ≠ d.spdxId
  doc_file : ∀ f ∈ d.files, f.spdxId ≠ d.spdxId
  doc_snippet : ∀ s ∈ d.snippets, s.spdxId ≠ d.spdxId
  pkg_file : ∀ p ∈ d.packages, ∀ f ∈ d.files, p.spdxId ≠ f.spdxId
  pkg_snippet : ∀ p ∈ d.packages, ∀ s ∈ d.snippets, p.spdxId ≠ s.spdxId
  file_snippet : ∀ f ∈ d.files, ∀ s ∈ d.snippets, f.spdxId ≠ s.spdxId
  doc_ne : d.spdxId ≠ ""
  pkg_ne : ∀ p ∈ d.packages, p.spdxId ≠ ""
  file_ne : ∀ f ∈ d.files, f.spdxId ≠ ""
  snippet_ne : ∀ s ∈ d.snippets, s.spdxId ≠ ""

theorem mem_orphans {d : Doc} {f : File} (h : f ∈ orphans d) : f ∈ d.files :=
  (List.mem_filter.1 h).1

theorem mem_owned {d : Doc} {i : Nat} {f : File} (h : f ∈ owned d i) : f ∈ d.files :=
  (List.mem_filter.1 h).1

theorem fst_mem_of_mem_zipIdx {α : Type} {l : List α} {x : α × Nat} (h : x ∈ l.zipIdx) : x.1 ∈ l := by
  obtain ⟨a, i⟩ := x
  obtain ⟨_, hx⟩ := List.mem_zipIdx' h
  show a ∈ l
  rw [hx]
  exact List.getElem_mem _

theorem sel_pkg (d : Doc) (h : IdsOk d) (p : Package) (hp : p ∈ d.packages) :
    sel p.spdxId (annsDoc d) = p.annotations := by
  have h1 : (d.spdxId == p.spdxId) = false := by simpa using (h.doc_pkg p hp).symm
  have h2 : ((orphans d).flatMap fun f => if f.spdxId == p.spdxId then f.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _
      (fun f hf => (h.pkg_file p hp f (mem_orphans hf)).symm)
  have h3 : (d.packages.zipIdx.flatMap fun x =>
        (if x.1.spdxId == p.spdxId then x.1.annotations else []) ++
          (owned d x.2).flatMap fun f => if f.spdxId == p.spdxId then f.annotations else []) =
      p.annotations := by
    rw [flatMap_congr' (G := fun x => if x.1.spdxId == p.spdxId then x.1.annotations else [])
      (fun x _ => by
        rw [flatMap_key_ne (·.spdxId) (·.annotations) _ _
          (fun f hf => (h.pkg_file p hp f (mem_owned hf)).symm)]
        simp)]
    rw [zipIdx_flatMap_fst (fun q : Package => if q.spdxId == p.spdxId then q.annotations else [])]
    exact flatMap_key_eq (·.spdxId) (·.annotations) d.packages p h.pkgs hp
  have h4 : (d.snippets.flatMap fun s => if s.spdxId == p.spdxId then s.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun s hs => (h.pkg_snippet p hp s hs).symm)
  rw [sel_annsDoc, h2, h3, h4]
  simp [h1]

theorem sel_snippet (d : Doc) (h : IdsOk d) (s : Snippet) (hs : s ∈ d.snippets) :
    sel s.spdxId (annsDoc d) = s.annotations := by
  have h1 : (d.spdxId == s.spdxId) = false := by simpa using (h.doc_snippet s hs).symm
  have h2 : ((orphans d).flatMap fun f => if f.spdxId == s.spdxId then f.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun f hf => h.file_snippet f (mem_orphans hf) s hs)
  have h3 : (d.packages.zipIdx.flatMap fun x =>
        (if x.1.spdxId == s.spdxId then x.1.annotations else []) ++
          (owned d x.2).flatMap fun f => if f.spdxId == s.spdxId then f.annotations else []) = [] := by
    rw [flatMap_congr' (G := fun _ => []) (fun x hx => by
      rw [flatMap_key_ne (·.spdxId) (·.annotations) _ _
        (fun f hf => h.file_snippet f (mem_owned hf) s hs)]
      have := h.pkg_snippet x.1 (fst_mem_of_mem_zipIdx hx) s hs
      simp [this])]
    exact flatMap_nil' _
  have h4 : (d.snippets.flatMap fun x => if x.spdxId == s.spdxId then x.annotations else []) =
      s.annotations := flatMap_key_eq (·.spdxId) (·.annotations) d.snippets s h.snippets hs
  rw [sel_annsDoc, h2, h3, h4]
  simp [h1]

theorem sel_doc (d : Doc) (h : IdsOk d) : sel d.spdxId (annsDoc d) = d.annotations := by
  have h2 : ((orphans d).flatMap fun f => if f.spdxId == d.spdxId then f.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun f hf => h.doc_file f (mem_orphans hf))
  have h3 : (d.packages.zipIdx.flatMap fun x =>
        (if x.1.spdxId == d.spdxId then x.1.annotations else []) ++
          (owned d x.2).flatMap fun f => if f.spdxId == d.spdxId then f.annotations else []) = [] := by
    rw [flatMap_congr' (G := fun _ => []) (fun x hx => by
      rw [flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun f hf => h.doc_file f (mem_owned hf))]
      have := h.doc_pkg x.1 (fst_mem_of_mem_zipIdx hx)
      simp [this])]
    exact flatMap_nil' _
  have h4 : (d.snippets.flatMap fun x => if x.spdxId == d.spdxId then x.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun s hs => h.doc_snippet s hs)
  rw [sel_annsDoc, h2, h3, h4]
  simp

theorem sel_file (d : Doc) (h : IdsOk d) (f : File) (hf : f ∈ d.files) :
    sel f.spdxId (annsDoc d) = f.annotations := by
  have h1 : (d.spdxId == f.spdxId) = false := by simpa using (h.doc_file f hf).symm
  have h2 : ((orphans d).flatMap fun g => if g.spdxId == f.spdxId then g.annotations else []) =
      if (ownerOf d f).isNone then f.annotations else [] :=
    flatMap_filter_key (·.spdxId) (·.annotations) d.files f (fun g => (ownerOf d g).isNone) h.files hf
  have h3 : (d.packages.zipIdx.flatMap fun x =>
        (if x.1.spdxId == f.spdxId then x.1.annotations else []) ++
          (owned d x.2).flatMap fun g => if g.spdxId == f.spdxId then g.annotations else []) =
      (List.range' 0 d.packages.length).flatMap fun i =>
        if ownerOf d f == some i then f.annotations else [] := by
    rw [flatMap_congr' (G := fun x => if ownerOf d f == some x.2 then f.annotations else [])
      (fun x hx => by
        have hne := h.pkg_file x.1 (fst_mem_of_mem_zipIdx hx) f hf
        have hk := flatMap_filter_key (·.spdxId) (·.annotations) d.files f
          (fun g => ownerOf d g == some x.2) h.files hf
        rw [show owned d x.2 = d.files.filter (fun g => ownerOf d g == some x.2) from rfl, hk]
        simp [hne])]
    exact zipIdx_flatMap_snd (fun i => if ownerOf d f == some i then f.annotations else [])
      d.packages 0
  have h4 : (d.snippets.flatMap fun s => if s.spdxId == f.spdxId then s.annotations else []) = [] :=
    flatMap_key_ne (·.spdxId) (·.annotations) _ _ (fun s hs => (h.file_snippet f hf s hs).symm)
  rw [sel_annsDoc, h2, h3, h4]
  cases ho : ownerOf d f with
  | none =>
    have hr : ((List.range' 0 d.packages.length).flatMap fun i =>
        if (none : Option Nat) == some i then f.annotations else []) = [] := by
      rw [flatMap_congr' (G := fun _ => []) (fun i _ => by simp)]
      exact flatMap_nil' _
    rw [hr]
    simp [h1]
  | some j =>
    have hj : j < d.packages.length := (List.findIdx?_eq_some_iff_getElem.1 ho).1
    have hr : ((List.range' 0 d.packages.length).flatMap fun i =>
        if some j == some i then f.annotations else []) = f.annotations := by
      rw [flatMap_congr' (G := fun i => if i == j then f.annotations else []) (fun i _ => by
        by_cases e : i = j
        · subst e; simp
        · have e' : j ≠ i := fun h => e h.symm
          simp [e, e'])]
      exact flatMap_key_eq (fun i : Nat => i) (fun _ => f.annotations) _ j
        (by simpa using List.nodup_range' (s := 0) (n := d.packages.length))
        (by simp [List.mem_range'_1]; omega)
    rw [hr]
    simp [h1]

/-- The files in the order tag-value writes them. -/
def filesNorm (d : Doc) : List File :=
  orphans d ++ (List.range d.packages.length).flatMap (owned d)

theorem mem_filesNorm {d : Doc} {f : File} (h : f ∈ filesNorm d) : f ∈ d.files := by
  rcases List.mem_append.1 h with h | h
  · exact mem_orphans h
  · obtain ⟨_, _, h⟩ := List.mem_flatMap.1 h
    exact mem_owned h

theorem mem_filesNorm_of_mem {d : Doc} {f : File} (h : f ∈ d.files) : f ∈ filesNorm d := by
  cases ho : ownerOf d f with
  | none => exact List.mem_append_left _ (List.mem_filter.2 ⟨h, by simp [ho]⟩)
  | some j =>
    have hj : j < d.packages.length := (List.findIdx?_eq_some_iff_getElem.1 ho).1
    exact List.mem_append_right _
      (List.mem_flatMap.2 ⟨j, List.mem_range.2 hj, List.mem_filter.2 ⟨h, by simp [ho]⟩⟩)

/-- Every annotation is about the document or one of its elements. -/
theorem mem_annsDoc {d : Doc} {ta : String × Annotation} (h : ta ∈ annsDoc d) :
    ta.1 = d.spdxId ∨ (∃ p ∈ d.packages, ta.1 = p.spdxId) ∨ (∃ f ∈ d.files, ta.1 = f.spdxId) ∨
      ∃ s ∈ d.snippets, ta.1 = s.spdxId := by
  simp only [annsDoc, List.mem_append, List.mem_map, List.mem_flatMap] at h
  rcases h with ((⟨a, _, rfl⟩ | ⟨f, hf, a, _, rfl⟩) | ⟨x, hx, ⟨a, _, rfl⟩ | ⟨f, hf, a, _, rfl⟩⟩) |
    ⟨s, hs, a, _, rfl⟩
  · exact Or.inl rfl
  · exact Or.inr (Or.inr (Or.inl ⟨f, mem_orphans hf, rfl⟩))
  · exact Or.inr (Or.inl ⟨x.1, fst_mem_of_mem_zipIdx hx, rfl⟩)
  · exact Or.inr (Or.inr (Or.inl ⟨f, mem_owned hf, rfl⟩))
  · exact Or.inr (Or.inr (Or.inr ⟨s, hs, rfl⟩))

theorem annsDoc_ne (d : Doc) (h : IdsOk d) : ∀ ta ∈ annsDoc d, ta.1 ≠ "" := by
  intro ta hta
  rcases mem_annsDoc hta with e | ⟨p, hp, e⟩ | ⟨f, hf, e⟩ | ⟨s, hs, e⟩
  · rw [e]; exact h.doc_ne
  · rw [e]; exact h.pkg_ne p hp
  · rw [e]; exact h.file_ne f hf
  · rw [e]; exact h.snippet_ne s hs

/-- The annotations of the document itself: no target, or the document. -/
theorem filter_doc (an : List (String × Annotation)) (k : String) (h : ∀ ta ∈ an, ta.1 ≠ "") :
    (an.filter fun (t, _) => t == "" || t == k).map (·.2) = sel k an := by
  induction an with
  | nil => rfl
  | cons x xs ih =>
    have hx : (x.1 == "") = false := by simpa using h x (by simp)
    have ih := ih (fun ta hta => h ta (List.mem_cons_of_mem _ hta))
    obtain ⟨t, a⟩ := x
    simp only [sel] at ih ⊢
    by_cases e : t = k <;> simp_all

/-! ### `finish` -/

/-- A pair of `implied` as a relationship. -/
def containsRel : String × String → Relationship := fun (p, f) =>
  { spdxElementId := p, relatedSpdxElement := f, relationshipType := "CONTAINS" }

/-- `finish` on a closed state, with the lists in reading order. -/
def finishOf (doc : Doc) (pk : List Package) (fi : List File) (sn : List Snippet)
    (li : List ExtractedLicensingInfo) (an : List (String × Annotation)) (rv : List Review)
    (rl : List Relationship) (im : List (String × String)) (w : List Warning) :
    Doc × List Warning :=
  let packages := pk.map fun p =>
    { p with annotations := p.annotations ++ annotationsOf an p.spdxId }
  let files := fi.map fun f =>
    { f with annotations := f.annotations ++ annotationsOf an f.spdxId }
  let snippets := sn.map fun s =>
    { s with annotations := s.annotations ++ annotationsOf an s.spdxId }
  let ids := doc.spdxId :: "" :: (packages.map (·.spdxId) ++ files.map (·.spdxId) ++
    snippets.map (·.spdxId))
  let dangling := (an.filter fun (t, _) => !ids.contains t).map fun (t, _) =>
    ((0 : Nat), s!"annotation of `{t}`, which is not an element of this document; it is not read")
  let implied := im.map containsRel
  ({ doc with
      annotations := (an.filter fun (t, _) => t == "" || t == doc.spdxId).map (·.2),
      revieweds := rv,
      hasExtractedLicensingInfos := li,
      packages, files, snippets,
      relationships := rl ++ implied },
   w ++ dangling)

theorem finish_mk (doc : Doc) (owner : Option String) (pk : List Package) (fi : List File)
    (sn : List Snippet) (li : List ExtractedLicensingInfo) (an : List (String × Annotation))
    (rv : List Review) (rl : List Relationship) (im : List (String × String)) (w : List Warning) :
    finish ⟨doc, .header, owner, pk, fi, sn, li, an, rv, rl, im, w⟩ =
      finishOf doc pk.reverse fi.reverse sn.reverse li.reverse an.reverse rv.reverse rl.reverse
        im.reverse w.reverse := rfl

theorem finish_flush (st : St) : finish (flush st) = finish st := by
  simp only [finish, flush_flush]

/-- `finishOf` from what its parts come to. -/
theorem finishOf_eq (doc : Doc) (pk pk' : List Package) (fi fi' : List File) (sn sn' : List Snippet)
    (li : List ExtractedLicensingInfo) (an : List (String × Annotation)) (ann' : List Annotation)
    (rv : List Review) (rl rels' : List Relationship) (im : List (String × String))
    (hp : (pk.map fun p => { p with annotations := p.annotations ++ annotationsOf an p.spdxId }) = pk')
    (hf : (fi.map fun f => { f with annotations := f.annotations ++ annotationsOf an f.spdxId }) = fi')
    (hs : (sn.map fun s => { s with annotations := s.annotations ++ annotationsOf an s.spdxId }) = sn')
    (ha : (an.filter fun (t, _) => t == "" || t == doc.spdxId).map (·.2) = ann')
    (hd : ∀ ta ∈ an, (doc.spdxId :: "" :: (pk'.map (·.spdxId) ++ fi'.map (·.spdxId) ++
      sn'.map (·.spdxId))).contains ta.1 = true)
    (hr : rl ++ im.map containsRel = rels') :
    finishOf doc pk fi sn li an rv rl im [] =
      ({ doc with annotations := ann', revieweds := rv, hasExtractedLicensingInfos := li,
                  packages := pk', files := fi', snippets := sn', relationships := rels' }, []) := by
  subst hp hf hs ha hr
  have hdang : (an.filter fun (t, _) => !(doc.spdxId :: "" ::
      ((pk.map fun p => { p with annotations := p.annotations ++ annotationsOf an p.spdxId }).map
          (·.spdxId) ++
        (fi.map fun f => { f with annotations := f.annotations ++ annotationsOf an f.spdxId }).map
          (·.spdxId) ++
        (sn.map fun s => { s with annotations := s.annotations ++ annotationsOf an s.spdxId }).map
          (·.spdxId))).contains t) = [] := by
    apply List.filter_eq_nil_iff.2
    intro ta hta
    obtain ⟨t, a⟩ := ta
    have := hd (t, a) hta
    simp only [this, Bool.not_true, Bool.false_eq_true, not_false_eq_true]
  simp only [finishOf, hdang, List.map_nil, List.append_nil]

/-- The pairs of `implied` as relationships. -/
theorem implied_map (o : String) (fs : List File) :
    (fs.flatMap (impliedBy (some o))).map containsRel =
    fs.filterMap fun f =>
      if f.spdxId == "" then none
      else some { spdxElementId := o, relatedSpdxElement := f.spdxId,
                  relationshipType := "CONTAINS" } := by
  induction fs with
  | nil => rfl
  | cons f fs ih =>
    rw [List.flatMap_cons, List.map_append, ih, List.filterMap_cons]
    cases h : f.spdxId == "" <;> simp [impliedBy, h, containsRel]

theorem impliedDoc_map (d : Doc) : (impliedDoc d).map containsRel = impliedRels d := by
  rw [impliedDoc, List.map_flatMap, impliedRels]
  apply flatMap_congr'
  intro x _
  obtain ⟨p, i⟩ := x
  show List.map _ ((owned d i).flatMap (impliedBy (ownerOfPkg p))) = if p.spdxId == "" then [] else _
  cases h : p.spdxId == ""
  · simp only [ownerOfPkg, h, Bool.false_eq_true, ite_false]
    exact implied_map p.spdxId (owned d i)
  · have e : (owned d i).flatMap (impliedBy (ownerOfPkg p)) = [] := by
      rw [ownerOfPkg, h]; exact flatMap_nil' _
    rw [e]; rfl

/-- The state after the blocks of a document, finished. -/
theorem finish_doc (d : Doc) (h : IdsOk d) :
    finishOf (docRead d) (d.packages.map pkgRead) ((filesNorm d).map fileRead)
      (d.snippets.map snippetRead) d.hasExtractedLicensingInfos (annsDoc d) d.revieweds
      (describesRels d ++ (d.relationships ++ hasFilesRels d)) (impliedDoc d) [] =
    (tvNorm d, []) := by
  rw [finishOf_eq (docRead d) _ (d.packages.map fun p => { p with hasFiles := [] }) _ (filesNorm d)
    _ d.snippets _ _ d.annotations _ _
    (describesRels d ++ d.relationships ++ hasFilesRels d ++ impliedRels d)]
  · rfl
  · rw [List.map_map]
    apply List.map_congr_left
    intro p hp
    show ({ pkgRead p with annotations := [] ++ annotationsOf (annsDoc d) p.spdxId } : Package) = _
    rw [annotationsOf_eq _ _ (h.pkg_ne p hp), sel_pkg d h p hp]
    rfl
  · rw [List.map_map]
    refine (List.map_congr_left ?_).trans (List.map_id _)
    intro f hf
    show ({ fileRead f with annotations := [] ++ annotationsOf (annsDoc d) f.spdxId } : File) = _
    rw [annotationsOf_eq _ _ (h.file_ne f (mem_filesNorm hf)), sel_file d h f (mem_filesNorm hf)]
    rfl
  · rw [List.map_map]
    refine (List.map_congr_left ?_).trans (List.map_id _)
    intro s hs
    show ({ snippetRead s with annotations := [] ++ annotationsOf (annsDoc d) s.spdxId } : Snippet) = _
    rw [annotationsOf_eq _ _ (h.snippet_ne s hs), sel_snippet d h s hs]
    rfl
  · rw [filter_doc _ _ (annsDoc_ne d h)]
    exact sel_doc d h
  · intro ta hta
    simp only [List.contains_eq_mem, List.mem_cons, List.mem_append, List.mem_map, decide_eq_true_eq]
    rcases mem_annsDoc hta with e | ⟨p, hp, e⟩ | ⟨f, hf, e⟩ | ⟨s, hs, e⟩
    · exact Or.inl e
    · exact Or.inr (Or.inr (Or.inl (Or.inl ⟨_, ⟨p, hp, rfl⟩, e.symm⟩)))
    · exact Or.inr (Or.inr (Or.inl (Or.inr ⟨f, mem_filesNorm_of_mem hf, e.symm⟩)))
    · exact Or.inr (Or.inr (Or.inr ⟨s, hs, e.symm⟩))
  · rw [impliedDoc_map]
    simp only [List.append_assoc]

end Bomsmith.Spdx2.TagValue
