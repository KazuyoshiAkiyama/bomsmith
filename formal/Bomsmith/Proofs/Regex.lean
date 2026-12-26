import Bomsmith.Sparql.Regex

namespace Bomsmith.Regex

theorem not_none {s : List Char} : ¬ Matches .none s := by intro h; cases h

theorem seq_iff {a b : Regex} {s : List Char} :
    Matches (.seq a b) s ↔ ∃ u v, s = u ++ v ∧ Matches a u ∧ Matches b v := by
  constructor
  · intro h; cases h with | seq h k => exact ⟨_, _, rfl, h, k⟩
  · rintro ⟨u, v, rfl, h, k⟩; exact .seq h k

theorem alt_iff {a b : Regex} {s : List Char} : Matches (.alt a b) s ↔ Matches a s ∨ Matches b s := by
  constructor
  · intro h; cases h with
    | left h => exact .inl h
    | right h => exact .inr h
  · rintro (h | h)
    · exact .left h
    · exact .right h

theorem empty_iff {s : List Char} : Matches .empty s ↔ s = [] := by
  constructor
  · intro h; cases h; rfl
  · rintro rfl; exact .empty

theorem nullable_iff (r : Regex) : r.nullable = true ↔ Matches r [] := by
  induction r with
  | none => simp [nullable, not_none]
  | empty => simp [nullable, empty_iff]
  | char rs => simp only [nullable, Bool.false_eq_true, false_iff]; intro h; cases h
  | seq a b iha ihb =>
    simp only [nullable, Bool.and_eq_true, iha, ihb, seq_iff]
    constructor
    · rintro ⟨h, k⟩; exact ⟨[], [], rfl, h, k⟩
    · rintro ⟨u, v, e, h, k⟩
      obtain ⟨rfl, rfl⟩ := List.append_eq_nil_iff.1 e.symm
      exact ⟨h, k⟩
  | alt a b iha ihb => simp [nullable, iha, ihb, alt_iff]
  | star a _ => simp only [nullable, true_iff]; exact .done

theorem mkSeq_iff (a b : Regex) (s : List Char) : Matches (mkSeq a b) s ↔ Matches (.seq a b) s := by
  unfold mkSeq
  split
  · simp [seq_iff, not_none]
  · rename_i b
    rw [seq_iff]
    constructor
    · intro h; exact ⟨[], s, rfl, .empty, h⟩
    · rintro ⟨u, v, rfl, h, k⟩; cases h; exact k
  · rfl

theorem mkAlt_iff (a b : Regex) (s : List Char) : Matches (mkAlt a b) s ↔ Matches (.alt a b) s := by
  unfold mkAlt
  split <;> simp [alt_iff, not_none]

theorem star_cons {a : Regex} {c : Char} {s : List Char} :
    Matches (.star a) (c :: s) ↔ ∃ u v, s = u ++ v ∧ Matches a (c :: u) ∧ Matches (.star a) v := by
  constructor
  · intro h
    generalize hr : Regex.star a = r at h
    generalize hx : c :: s = x at h
    induction h with
    | @more a' u v h k _ ih =>
      cases hr
      cases u with
      | nil => exact ih rfl hx
      | cons d u =>
        simp only [List.cons_append, List.cons.injEq] at hx
        obtain ⟨rfl, rfl⟩ := hx
        exact ⟨u, v, rfl, h, k⟩
    | done => cases hx
    | _ => cases hr
  · rintro ⟨u, v, rfl, h, k⟩
    exact .more h k

theorem deriv_iff (c : Char) (r : Regex) : ∀ s, Matches (r.deriv c) s ↔ Matches r (c :: s) := by
  induction r with
  | none => simp [deriv, not_none]
  | empty => simp [deriv, not_none, empty_iff]
  | char rs =>
    intro s
    simp only [deriv]
    split
    · rename_i h
      rw [empty_iff]
      constructor
      · rintro rfl; exact .char h
      · intro h; cases h; rfl
    · rename_i h
      simp only [not_none, false_iff]
      intro k; cases k with | char k => exact h k
  | seq a b iha ihb =>
    intro s
    have split_seq : Matches (.seq a b) (c :: s) ↔
        (∃ u v, s = u ++ v ∧ Matches a (c :: u) ∧ Matches b v) ∨ (Matches a [] ∧ Matches b (c :: s)) := by
      rw [seq_iff]
      constructor
      · rintro ⟨u, v, e, h, k⟩
        cases u with
        | nil => simp only [List.nil_append] at e; subst e; exact .inr ⟨h, k⟩
        | cons d u =>
          simp only [List.cons_append, List.cons.injEq] at e
          obtain ⟨rfl, rfl⟩ := e
          exact .inl ⟨u, v, rfl, h, k⟩
      · rintro (⟨u, v, rfl, h, k⟩ | ⟨h, k⟩)
        · exact ⟨c :: u, v, rfl, h, k⟩
        · exact ⟨[], c :: s, rfl, h, k⟩
    rw [split_seq]
    simp only [deriv]
    split
    · rename_i h
      simp only [mkAlt_iff, alt_iff, mkSeq_iff, seq_iff, iha, ihb, (nullable_iff a).1 h, true_and]
    · rename_i h
      have : ¬ Matches a [] := fun k => h ((nullable_iff a).2 k)
      simp only [mkSeq_iff, seq_iff, iha, this, false_and, or_false]
  | alt a b iha ihb => intro s; simp only [deriv, mkAlt_iff, alt_iff, iha, ihb]
  | star a ih => intro s; simp only [deriv, mkSeq_iff, seq_iff, ih, star_cons]

theorem accepts_iff (r : Regex) (s : String) : r.accepts s = true ↔ Matches r s.toList := by
  unfold accepts
  generalize s.toList = l
  induction l generalizing r with
  | nil => exact nullable_iff r
  | cons c l ih => rw [List.foldl_cons, ih, deriv_iff]

end Bomsmith.Regex
