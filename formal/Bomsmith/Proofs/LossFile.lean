import Bomsmith.LossFile

namespace Bomsmith.LossFile

theorem mem_dedupSorted : ∀ (l : List Entry) (x : Entry), x ∈ dedupSorted l ↔ x ∈ l
  | [], _ => by simp [dedupSorted]
  | [_], _ => by simp [dedupSorted]
  | a :: b :: rest, x => by
    have ih := mem_dedupSorted (b :: rest) x
    by_cases hab : a = b
    · subst hab
      simp only [dedupSorted, beq_self_eq_true, ite_true, ih]
      simp
    · simp only [dedupSorted, beq_iff_eq, hab, ite_false, List.mem_cons, ih] at *

theorem mem_order_iff (es : List Entry) (e : Entry) : e ∈ order es ↔ e ∈ es := by
  simp only [order, List.mem_flatMap, mem_dedupSorted, List.mem_mergeSort, List.mem_filter,
    List.mem_eraseDups, List.mem_map, beq_iff_eq]
  constructor
  · rintro ⟨_, _, h, _⟩; exact h
  · intro h; exact ⟨e.location, ⟨e, h, rfl⟩, h, rfl⟩

end Bomsmith.LossFile
