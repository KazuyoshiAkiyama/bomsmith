import Bomsmith.LossFile

namespace Bomsmith.LossFile

theorem mem_order_iff (es : List Entry) (e : Entry) : e ∈ order es ↔ e ∈ es := by
  simp only [order, List.mem_mergeSort]

theorem tally_getD (es : List Entry) (e : Entry) : (tally es).getD e 0 = es.count e := by
  suffices h : ∀ m : Std.HashMap Entry Nat,
      (es.foldl (fun m e => m.insert e (m.getD e 0 + 1)) m).getD e 0 = m.getD e 0 + es.count e by
    simpa [tally] using h ∅
  induction es with
  | nil => simp
  | cons x xs ih =>
    intro m
    rw [List.foldl_cons, ih, Std.HashMap.getD_insert, List.count_cons]
    by_cases h : x = e
    · subst h; simp; omega
    · simp [h]

theorem distinct_spec (es : List Entry) : (distinct es).Nodup ∧ ∀ e, e ∈ distinct es ↔ e ∈ es := by
  suffices h : ∀ (out : List Entry) (seen : Std.HashSet Entry), out.Nodup → (∀ e, e ∈ seen ↔ e ∈ out) →
      let r := (es.foldl (fun (s : List Entry × Std.HashSet Entry) e =>
        if s.2.contains e then (s.1, s.2) else (e :: s.1, s.2.insert e)) (out, seen)).1
      r.Nodup ∧ ∀ e, e ∈ r ↔ e ∈ out ∨ e ∈ es by
    have := h [] ∅ List.nodup_nil (by simp)
    simpa [distinct, (List.reverse_perm _).nodup_iff] using this
  induction es with
  | nil => intro out seen hn _; simpa using hn
  | cons x xs ih =>
    intro out seen hn hs
    simp only [List.foldl_cons]
    by_cases hx : seen.contains x
    · have hm : x ∈ out := (hs x).1 (by simpa using hx)
      simp only [hx, ite_true]
      refine ⟨(ih out seen hn hs).1, fun e => ?_⟩
      rw [(ih out seen hn hs).2 e, List.mem_cons]
      grind
    · have hm : x ∉ out := fun h => hx (by simpa using (hs x).2 h)
      have hs' : ∀ e, e ∈ seen.insert x ↔ e ∈ x :: out := by
        intro e; rw [Std.HashSet.mem_insert, List.mem_cons, hs e, beq_iff_eq, eq_comm]
      simp only [hx, Bool.false_eq_true, ite_false]
      have := ih (x :: out) (seen.insert x) (List.nodup_cons.2 ⟨hm, hn⟩) hs'
      refine ⟨this.1, fun e => ?_⟩
      rw [this.2 e, List.mem_cons, List.mem_cons]
      grind

theorem withCounts_perm (es : List Entry) :
    ((withCounts es).flatMap fun (e, n) => List.replicate n e).Perm es := by
  have ⟨hn, hm⟩ := distinct_spec es
  have key : ∀ (l : List Entry), l.Nodup → ∀ a,
      (l.flatMap fun e => List.replicate (es.count e) e).count a = if a ∈ l then es.count a else 0 := by
    intro l hl a
    induction l with
    | nil => simp
    | cons x xs ih =>
      have ⟨hx, hxs⟩ := List.nodup_cons.1 hl
      rw [List.flatMap_cons, List.count_append, ih hxs, List.count_replicate]
      by_cases h : x = a
      · subst h; simp [hx]
      · simp [h, Ne.symm h]
  rw [List.perm_iff_count]
  intro a
  have : ((withCounts es).flatMap fun (e, n) => List.replicate n e) =
      (distinct es).flatMap fun e => List.replicate (es.count e) e := by
    simp [withCounts, List.flatMap_map, tally_getD]
  rw [this, key _ hn a]
  split
  · rfl
  · rename_i h; exact (List.count_eq_zero.2 (mt (hm a).2 h)).symm

theorem withCounts_order_perm (es : List Entry) :
    ((withCounts (order es)).flatMap fun (e, n) => List.replicate n e).Perm es :=
  (withCounts_perm _).trans (by unfold order; exact List.mergeSort_perm _ _)

theorem withCounts_nodup (es : List Entry) : ((withCounts es).map (·.1)).Nodup := by
  simpa [withCounts, Function.comp_def] using (distinct_spec es).1

end Bomsmith.LossFile
