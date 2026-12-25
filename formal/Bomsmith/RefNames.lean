import Std.Data.HashMap

namespace Bomsmith

def firstSegment (s : String) : String := String.ofList (s.toList.takeWhile (· != ':'))

abbrev RefNames := Std.HashMap String (List String)

def RefNames.of (names : List String) : RefNames :=
  names.foldr (init := ∅) fun n m => m.alter (firstSegment n) fun ns => some (n :: ns.getD [])

def RefNames.hold (r : RefNames) (x : String) : Bool :=
  (r.getD (firstSegment x) []).any fun n => (n ++ ":").isPrefixOf x

theorem RefNames.mem_of (names : List String) (k n : String) :
    n ∈ (RefNames.of names).getD k [] ↔ n ∈ names ∧ firstSegment n = k := by
  induction names with
  | nil => simp [RefNames.of]
  | cons a l ih =>
    simp only [RefNames.of, List.foldr_cons] at ih ⊢
    rw [Std.HashMap.getD_alter]
    split
    · rename_i h
      have h := eq_of_beq h
      subst h
      simp only [Option.getD_some, List.mem_cons, ← Std.HashMap.getD_eq_getD_getElem?, ih]
      constructor
      · rintro (rfl | h)
        · exact ⟨.inl rfl, rfl⟩
        · exact ⟨.inr h.1, h.2⟩
      · rintro ⟨rfl | h, e⟩
        · exact .inl rfl
        · exact .inr ⟨h, e⟩
    · rename_i h
      rw [ih, List.mem_cons]
      constructor
      · exact fun h => ⟨.inr h.1, h.2⟩
      · rintro ⟨rfl | h', e⟩
        · exact absurd (beq_iff_eq.2 e) h
        · exact ⟨h', e⟩

theorem takeWhile_append_stop {α : Type} {p : α → Bool} {b : α} (hb : p b = false) (t : List α) :
    ∀ a : List α, (a ++ b :: t).takeWhile p = a.takeWhile p
  | [] => by simp [hb]
  | c :: a => by
    simp only [List.cons_append, List.takeWhile_cons]
    split
    · rw [takeWhile_append_stop hb t a]
    · rfl

theorem firstSegment_eq {n x : String} (h : (n ++ ":").isPrefixOf x) : firstSegment n = firstSegment x := by
  obtain ⟨t, ht⟩ := String.startsWith_string_iff.1 h
  have e : x.toList = n.toList ++ ':' :: t := by simpa using ht.symm
  rw [firstSegment, firstSegment, e, takeWhile_append_stop (by decide)]

theorem RefNames.hold_of (names : List String) (x : String) :
    (RefNames.of names).hold x = names.any fun n => (n ++ ":").isPrefixOf x := by
  rw [Bool.eq_iff_iff, RefNames.hold, List.any_eq_true, List.any_eq_true]
  constructor
  · rintro ⟨n, hn, h⟩
    exact ⟨n, ((RefNames.mem_of _ _ _).1 hn).1, h⟩
  · rintro ⟨n, hn, h⟩
    exact ⟨n, (RefNames.mem_of _ _ _).2 ⟨hn, firstSegment_eq h⟩, h⟩

end Bomsmith
