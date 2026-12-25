import Bomsmith.Restore

namespace Bomsmith.Restore

open Bomsmith.Json

/-- Every entry of the loss list has one outcome, in the order of the list. -/
theorem applyAll_entries {α : Type} (apply : α → LossFile.Entry → Except String α) (a : α)
    (es : List LossFile.Entry) : (applyAll apply a es).2.map (·.entry) = es := by
  induction es generalizing a with
  | nil => rfl
  | cons e es ih => simp only [applyAll]; split <;> simp [ih]

/-- The result is what the applied entries alone give: an entry with a reason changes nothing. -/
theorem applyAll_applied {α : Type} (apply : α → LossFile.Entry → Except String α) (a : α)
    (es : List LossFile.Entry) :
    ((applyAll apply a es).2.filter (·.reason.isNone)).foldlM (fun a o => apply a o.entry) a =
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

/-- A value that the restore puts at a path is the value at that path. -/
theorem getAt_setAt (ks : List String) (hk : ks ≠ []) (v : JV) (j : JV) :
    getAt ks (setAt ks (some v) j) = some v := by
  induction ks generalizing j with
  | nil => exact absurd rfl hk
  | cons k ks ih =>
    cases ks with
    | nil => simp [setAt, getAt, get?_setField]
    | cons k' ks => rw [setAt, getAt, get?_setField]; exact ih (by simp) _; simp

end Bomsmith.Restore
