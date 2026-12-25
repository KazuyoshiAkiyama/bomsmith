import Std.Data.HashSet

namespace Bomsmith

def distinct (seen : Std.HashSet String) : List String → Bool
  | [] => true
  | a :: l => !seen.contains a && distinct (seen.insert a) l

theorem distinct_iff (l : List String) (seen : Std.HashSet String) :
    distinct seen l = true ↔ l.Nodup ∧ ∀ a ∈ l, a ∉ seen := by
  induction l generalizing seen with
  | nil => simp [distinct]
  | cons a l ih =>
    simp only [distinct, Bool.and_eq_true, Bool.not_eq_true', ih, List.nodup_cons, List.mem_cons,
      forall_eq_or_imp, Std.HashSet.mem_insert, beq_iff_eq, not_or,
      ← Bool.not_eq_true, Std.HashSet.contains_iff_mem]
    constructor
    · rintro ⟨h1, h2, h3⟩
      exact ⟨⟨fun h => (h3 a h).1 rfl, h2⟩, h1, fun x hx => (h3 x hx).2⟩
    · rintro ⟨⟨h1, h2⟩, h3, h4⟩
      exact ⟨h3, h2, fun x hx => ⟨fun e => h1 (e ▸ hx), h4 x hx⟩⟩

theorem distinct_empty_iff (l : List String) : distinct ∅ l = true ↔ l.Nodup := by
  simp [distinct_iff]

end Bomsmith
