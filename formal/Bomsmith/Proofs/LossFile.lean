import Bomsmith.LossFile

namespace Bomsmith.LossFile

theorem mem_order_iff (es : List Entry) (e : Entry) : e ∈ order es ↔ e ∈ es := by
  simp only [order, List.mem_flatMap, List.mem_mergeSort, List.mem_filter,
    List.mem_eraseDups, List.mem_map, beq_iff_eq]
  constructor
  · rintro ⟨_, _, h, _⟩; exact h
  · intro h; exact ⟨e.location, ⟨e, h, rfl⟩, h, rfl⟩

end Bomsmith.LossFile
