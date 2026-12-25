import Bomsmith.LossFile

namespace Bomsmith.LossFile

theorem mem_order_iff (es : List Entry) (e : Entry) : e ∈ order es ↔ e ∈ es := by
  simp only [order, List.mem_mergeSort]

end Bomsmith.LossFile
