import Bomsmith.Json.Value

/-!
Lemmas for proving that reading a written JSON object gives back what was
written: looking a key up in a concatenation of fields, and reading
a field whose value was written by the matching writer.
-/

set_option linter.unusedSimpArgs false

namespace Bomsmith.Json

variable {ν : Type}

@[simp] theorem bind_ok {α β} (a : α) (f : α → R β) : (Except.ok a >>= f : R β) = f a := rfl
@[simp] theorem map_ok {α β} (a : α) (f : α → β) : (f <$> (Except.ok a : R α)) = .ok (f a) := rfl
@[simp] theorem mapError_ok {α} (a : α) (g : String → String) :
    (Except.ok a : R α).mapError g = .ok a := rfl
@[simp] theorem Except_map_ok {α β} (a : α) (f : α → β) : (Except.ok a : R α).map f = .ok (f a) := rfl

theorem get?_append (a b : Obj ν) (k : String) :
    Obj.get? (a ++ b) k = (Obj.get? a k).or (Obj.get? b k) := by
  simp only [Obj.get?, List.find?_append]
  cases List.find? (fun x => x.1 == k) a <;> rfl

theorem cat_cons (s : Obj ν) (ss : List (Obj ν)) : Obj.cat (s :: ss) = s ++ Obj.cat ss := rfl

@[simp] theorem get?_cat_nil (k : String) : Obj.get? (Obj.cat ([] : List (Obj ν))) k = none := rfl

@[simp] theorem get?_cat_wReq (k k' : String) (v : JV ν) (ss : List (Obj ν)) :
    Obj.get? (Obj.cat (wReq k v :: ss)) k' =
      if k == k' then some v else Obj.get? (Obj.cat ss) k' := by
  rw [cat_cons, get?_append]
  by_cases h : (k == k') = true
  · simp [Obj.get?, wReq, h]
  · simp [Obj.get?, wReq, h]

@[simp] theorem get?_cat_wOpt {α} (k k' : String) (f : α → JV ν) (x : Option α) (ss : List (Obj ν)) :
    Obj.get? (Obj.cat (wOpt k f x :: ss)) k' =
      if k == k' then (x.map f).or (Obj.get? (Obj.cat ss) k') else Obj.get? (Obj.cat ss) k' := by
  rw [cat_cons, get?_append]
  by_cases h : (k == k') = true <;> cases x <;> simp [Obj.get?, wOpt, h]

@[simp] theorem get?_cat_wList {α} (k k' : String) (f : α → JV ν) (xs : List α) (ss : List (Obj ν)) :
    Obj.get? (Obj.cat (wList k f xs :: ss)) k' =
      if k == k' then (if xs = [] then Obj.get? (Obj.cat ss) k' else some (.arr (xs.map f)))
      else Obj.get? (Obj.cat ss) k' := by
  rw [cat_cons, get?_append]
  by_cases h : (k == k') = true <;> cases xs <;> simp [Obj.get?, wList, h]

/-- `f` reads back what `g` writes. -/
class RoundTrip {α} (f : JV ν → R α) (g : α → JV ν) : Prop where
  rt : ∀ a, f (g a) = .ok a

@[simp] theorem reqOf_write {α} {k : String} {f : JV ν → R α} {g : α → JV ν} (a : α)
    [h : RoundTrip f g] : reqOf k (some (g a)) f = .ok a := by simp [reqOf, h.rt]

@[simp] theorem optOf_map {α} {k : String} {f : JV ν → R α} {g : α → JV ν} (x : Option α)
    [h : RoundTrip f g] : optOf k (x.map g) f = .ok x := by
  cases x <;> simp [optOf, h.rt]

theorem mapM_map_ok {α} {f : JV ν → R α} {g : α → JV ν} (h : ∀ a, f (g a) = .ok a) :
    ∀ xs : List α, (xs.map g).mapM f = .ok xs
  | [] => rfl
  | x :: xs => by simp [List.mapM_cons, h, mapM_map_ok h xs]

@[simp] theorem listOf_write {α} {k : String} {f : JV ν → R α} {g : α → JV ν} (xs : List α)
    [h : RoundTrip f g] :
    listOf k (if xs = [] then none else some (.arr (xs.map g))) f = .ok xs := by
  by_cases hx : xs = []
  · subst hx; simp [listOf]
  · simp [hx, listOf, asArr, mapM_map_ok h.rt]

@[simp] theorem listOf_arr {α} {k : String} {f : JV ν → R α} {g : α → JV ν} (xs : List α)
    [h : RoundTrip f g] : listOf k (some (.arr (xs.map g))) f = .ok xs := by
  simp [listOf, asArr, mapM_map_ok h.rt]

instance : RoundTrip (asAny (ν := ν)) ofAny := ⟨fun _ => rfl⟩

instance {α} {f : JV ν → R α} {g : α → JV ν} [h : RoundTrip f g] :
    RoundTrip (asList f) (arrOf g) :=
  ⟨fun xs => by simp [asList, arrOf, asArr, mapM_map_ok h.rt]⟩

instance : RoundTrip (asBool (ν := ν)) JV.bool := ⟨fun _ => rfl⟩
instance : RoundTrip asNat (JV.num ∘ Int.ofNat) := ⟨fun n => by simp [asNat]⟩

end Bomsmith.Json
