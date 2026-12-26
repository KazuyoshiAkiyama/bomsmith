import Bomsmith.Json.Tree
import Bomsmith.Proofs.JsonLookup

namespace Bomsmith.Json

variable {ν α : Type} {key : String} {readData : Obj ν → R α}
  {fields : α → Option (JV ν) → Obj ν}

theorem Tree.readChildren_eq (o : Obj ν) :
    Tree.readChildren key readData o = optOf key (Obj.get? o key) (Tree.readArray key readData) := by
  induction o with
  | nil => simp [Tree.readChildren, Obj.get?, optOf]
  | cons kv o ih =>
    obtain ⟨k, v⟩ := kv
    rw [Tree.readChildren]
    by_cases h : (k == key) = true
    · simp [h, Obj.get?, optOf]
    · simp [h, ih, Obj.get?]

mutual
theorem Tree.read_write (hdata : ∀ a c, readData (fields a c) = .ok a)
    (hchildren : ∀ a c, Obj.get? (fields a c) key = c) :
    ∀ t : Tree α, Tree.read key readData (Tree.write fields t) = .ok t
  | .node a none => by
    rw [Tree.write, Tree.writeChildren, Tree.read, hdata, Tree.readChildren_eq, hchildren]; rfl
  | .node a (some ts) => by
    rw [Tree.write, Tree.writeChildren, Tree.read, hdata, Tree.readChildren_eq, hchildren, optOf,
      Tree.readArray, Tree.readList_writeList hdata hchildren ts]
    rfl
theorem Tree.readList_writeList (hdata : ∀ a c, readData (fields a c) = .ok a)
    (hchildren : ∀ a c, Obj.get? (fields a c) key = c) :
    ∀ ts : List (Tree α), Tree.readList key readData (Tree.writeList fields ts) = .ok ts
  | [] => by rw [Tree.writeList, Tree.readList]
  | t :: ts => by
    rw [Tree.writeList, Tree.readList, Tree.read_write hdata hchildren t,
      Tree.readList_writeList hdata hchildren ts]
    rfl
end

end Bomsmith.Json
