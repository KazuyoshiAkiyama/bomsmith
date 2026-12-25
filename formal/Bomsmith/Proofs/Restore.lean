import Bomsmith.RestoreSpdx3

namespace Bomsmith.Restore

open Bomsmith.Json

theorem applyAll_entries {α : Type} (apply : α → LossFile.Entry → Except String α) (a : α)
    (es : List LossFile.Entry) : (applyAll apply a es).2.map (·.entry) = es := by
  induction es generalizing a with
  | nil => rfl
  | cons e es ih => simp only [applyAll]; split <;> simp [ih]

theorem applyAll_applied {α : Type} (apply : α → LossFile.Entry → Except String α) (a : α)
    (es : List LossFile.Entry) :
    ((applyAll apply a es).2.filter (·.reasonNotApplied.isNone)).foldlM (fun a o => apply a o.entry) a =
      .ok (applyAll apply a es).1 := by
  induction es generalizing a with
  | nil => rfl
  | cons e es ih =>
    simp only [applyAll]
    split
    · rename_i b h
      simp only [Option.isNone_none, List.filter_cons_of_pos, List.foldlM_cons, h]
      exact ih b
    · simpa using ih a

theorem get?_setField (k : String) (v : Option JV) (j : JV) :
    (fields (setField k v j)).get? k = v := by
  have h : ((fields j).filter (·.1 != k)).find? (·.1 == k) = none := by
    simp [List.find?_eq_none]
  show ((((fields j).filter (·.1 != k)) ++ v.toList.map (k, ·)).find? (·.1 == k)).map (·.2) = v
  rw [List.find?_append, h]
  cases v <;> simp

theorem get?_setField_other {k k' : String} (h : k' ≠ k) (v : Option JV) (j : JV) :
    (fields (setField k v j)).get? k' = (fields j).get? k' := by
  have h1 : ∀ o : Obj, (o.filter (·.1 != k)).find? (·.1 == k') = o.find? (·.1 == k') := by
    intro o
    induction o with
    | nil => rfl
    | cons x o ih =>
      by_cases hx : x.1 = k
      · simp [hx, ih, Ne.symm h]
      · by_cases hy : x.1 = k' <;> simp [hx, hy, h, ih]
  cases v <;> simp [setField, fields, Obj.get?, List.find?_append, h1, Ne.symm h]

theorem getAt_setAt (ks : List String) (hk : ks ≠ []) (v : JV) (j : JV) :
    getAt ks (setAt ks (some v) j) = some v := by
  induction ks generalizing j with
  | nil => exact absurd rfl hk
  | cons k ks ih =>
    cases ks with
    | nil => simp [setAt, getAt, get?_setField]
    | cons k' ks => rw [setAt, getAt, get?_setField]; exact ih (by simp) _; simp

section
open Bomsmith.Rdf
open Spdx3To2 (isBNode)
open Spdx2To3 (creationInfoNode)

theorem mem_reachable {unplaced : List Term} {graph : List Triple} {t : Triple} (h : t ∈ graph) (hs : isBNode t.subject = false) :
    t ∈ reachable unplaced graph := by
  simp only [reachable, List.mem_filter]
  exact ⟨h, by simp [hs]⟩

theorem mem_shareCreationInfo {graph : List Triple} {t : Triple} (h : t ∈ graph)
    (hs : isBNode t.subject = false) (ho : isBNode t.object = false) : t ∈ shareCreationInfo graph := by
  simp only [shareCreationInfo, List.mem_filterMap]
  exact ⟨t, h, by simp [hs, ho]⟩

theorem mem_documentCreationInfo {documentIri : String} {graph : List Triple} {t : Triple} (h : t ∈ graph)
    (hs : isBNode t.subject = false) (ho : isBNode t.object = false) :
    t ∈ documentCreationInfo documentIri graph := by
  have ne {x : Term} {l : String} (hx : isBNode x = false) : (x == Term.bnode l) = false := by
    cases x <;> simp_all [isBNode]
  unfold documentCreationInfo
  split
  · split
    · exact h
    · simp only [List.mem_map, List.mem_filter]
      refine ⟨t, ⟨h, ?_⟩, ?_⟩
      · have : (t.subject == creationInfoNode) = false := ne hs
        simp [bne, this]
      · simp [ne hs, ne ho]
  · exact h

theorem mem_distinctTriples {t : Triple} {ts : List Triple} (h : t ∈ ts) : t ∈ distinctTriples ts := by
  suffices H : ∀ (ts : List Triple) (acc : Array Triple × Std.HashSet Triple), (∀ x ∈ acc.2, x ∈ acc.1) →
      ∀ x, x ∈ acc.1 ∨ x ∈ ts → x ∈ (ts.foldl (init := acc) fun acc t =>
        if acc.2.contains t then acc else (acc.1.push t, acc.2.insert t)).1 from
    Array.mem_toList_iff.mpr (H ts (#[], ∅) (by simp) t (.inr h))
  intro ts
  induction ts with
  | nil => intro acc _ x hx; simpa using hx
  | cons a ts ih =>
    intro acc hacc x hx
    rw [List.foldl_cons]
    split
    · rename_i hc
      refine ih acc hacc x ?_
      rcases hx with hx | hx
      · exact .inl hx
      · rcases List.mem_cons.mp hx with rfl | hx
        · exact .inl (hacc _ (Std.HashSet.mem_iff_contains.mpr hc))
        · exact .inr hx
    · refine ih _ ?_ x ?_
      · intro y hy
        rcases Std.HashSet.mem_insert.mp hy with hy | hy
        · simp [eq_of_beq hy]
        · exact Array.mem_push_of_mem _ (hacc y hy)
      · rcases hx with hx | hx
        · exact .inl (Array.mem_push_of_mem _ hx)
        · rcases List.mem_cons.mp hx with rfl | hx
          · exact .inl (by simp)
          · exact .inr hx

theorem mem_assemble {env : Spdx3Env} {changes : List Change} {c : Change} {t ty : Triple}
    (hc : c ∈ changes) (ht : t ∈ c.added) (hty : ty ∈ c.added) (hp : ty.predicate = rdfType)
    (hsub : ty.subject = t.subject) (hs : isBNode t.subject = false) (ho : isBNode t.object = false) :
    t ∈ assemble env changes := by
  unfold assemble
  refine mem_reachable (mem_shareCreationInfo (mem_documentCreationInfo ?_ hs ho) hs ho) hs
  have added {x : Triple} (hx : x ∈ c.added) : x ∈ changes.reverse.flatMap (·.added) :=
    List.mem_flatMap.2 ⟨c, List.mem_reverse.2 hc, hx⟩
  simp only [List.mem_filter, List.mem_append]
  refine ⟨Or.inr (mem_distinctTriples (added ht)), ?_⟩
  rw [Bool.or_eq_true]
  right
  rw [Std.HashSet.contains_ofList, List.contains_iff_mem, List.mem_map]
  exact ⟨ty, List.mem_filter.2 ⟨List.mem_append.2 (Or.inr (mem_distinctTriples (added hty))), by simp [hp]⟩, hsub⟩

end

end Bomsmith.Restore
