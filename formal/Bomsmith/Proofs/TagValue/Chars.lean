import Bomsmith.Spdx2.TagValue

/-!
P1 E1: facts about the character-list functions of `Spdx2/TagValue.lean`
(`stripPrefix`, `findSub`, `splitOn`, `joinWith`, `trim`, `splitOnce`,
`words`), used by the proofs of the tag-value round trip.
-/

namespace Bomsmith.Spdx2.TagValue

@[simp] theorem toList_S (c : Chars) : (S c).toList = c := String.toList_ofList

@[simp] theorem S_toList (s : String) : S s.toList = s := String.ofList_toList

/-! ### `stripPrefix` -/

theorem stripPrefix_eq_some {p s r : Chars} : stripPrefix p s = some r ↔ s = p ++ r := by
  induction p generalizing s with
  | nil => simp [stripPrefix]
  | cons a p ih =>
    cases s with
    | nil => simp [stripPrefix]
    | cons x xs =>
      by_cases h : a = x
      · subst h; simp [stripPrefix, ih]
      · simp only [stripPrefix, beq_iff_eq, h, ite_false, List.cons_append, List.cons.injEq,
          false_iff, reduceCtorEq]
        intro e; exact h e.1.symm

theorem stripPrefix_append (p r : Chars) : stripPrefix p (p ++ r) = some r :=
  stripPrefix_eq_some.2 rfl

/-- A match of `q` in `s ++ c :: t` ends inside `s` when `c` is not in `q`. -/
theorem stripPrefix_of_append_cons {q s t r : Chars} {c : Char} (hc : c ∉ q)
    (h : stripPrefix q (s ++ c :: t) = some r) : ∃ r', stripPrefix q s = some r' := by
  induction q generalizing s r with
  | nil => exact ⟨s, by simp [stripPrefix]⟩
  | cons y q ih =>
    cases s with
    | nil =>
      have hy : y ≠ c := fun e => hc (by simp [e])
      simp [stripPrefix, hy] at h
    | cons z s =>
      by_cases hz : y = z
      · subst hz
        simp only [List.cons_append, stripPrefix, beq_self_eq_true, ite_true] at h ⊢
        exact ih (fun m => hc (List.mem_cons_of_mem _ m)) h
      · simp [stripPrefix, hz] at h

/-! ### `findSub` -/

theorem findSub_cons_eq_none {p : Chars} {x : Char} {xs : Chars} :
    findSub p (x :: xs) = none ↔ stripPrefix p (x :: xs) = none ∧ findSub p xs = none := by
  simp only [findSub]
  split <;> simp_all

theorem findSub_isSome_of_eq {p : Chars} (a b : Chars) : (findSub p (a ++ p ++ b)).isSome = true := by
  induction a with
  | nil =>
    simp only [List.nil_append]
    cases h : p ++ b with
    | nil =>
      obtain ⟨hp, hb⟩ := List.append_eq_nil_iff.1 h
      subst hp
      simp [findSub, stripPrefix]
    | cons x xs =>
      have : stripPrefix p (x :: xs) = some b := stripPrefix_eq_some.2 h.symm
      simp [findSub, this]
  | cons a0 a ih =>
    simp only [List.cons_append, findSub]
    split
    · rfl
    · simpa using ih

/-- No occurrence in the whole, none in a part. -/
theorem findSub_none_of_infix {p : Chars} (a s b : Chars) (h : findSub p (a ++ s ++ b) = none) :
    findSub p s = none := by
  suffices hs : ∀ s : Chars, (findSub p s).isSome = true → ∃ a' b', s = a' ++ p ++ b' by
    cases hf : findSub p s with
    | none => rfl
    | some r =>
      obtain ⟨a', b', rfl⟩ := hs s (by simp [hf])
      have := findSub_isSome_of_eq (p := p) (a ++ a') (b' ++ b)
      simp [List.append_assoc] at this h
      simp [h] at this
  intro s
  induction s with
  | nil =>
    intro h
    cases hp : stripPrefix p [] with
    | none => simp [findSub, hp] at h
    | some r => exact ⟨[], r, by simpa using stripPrefix_eq_some.1 hp⟩
  | cons x xs ih =>
    intro h
    cases hp : stripPrefix p (x :: xs) with
    | some r => exact ⟨[], r, by simpa using stripPrefix_eq_some.1 hp⟩
    | none =>
      simp only [findSub, hp, Option.isSome_map] at h
      obtain ⟨a', b', rfl⟩ := ih h
      exact ⟨x :: a', b', by simp⟩

/-- The first occurrence in `v ++ p ++ rest` is the one written, when `v`
holds none and `p` does not overlap itself (its first character is not
repeated). -/
theorem findSub_append_self {c : Char} {q : Chars} (hc : c ∉ q) {v : Chars} (rest : Chars)
    (h : findSub (c :: q) v = none) :
    findSub (c :: q) (v ++ (c :: q) ++ rest) = some (v, rest) := by
  induction v with
  | nil =>
    have : stripPrefix (c :: q) (c :: (q ++ rest)) = some rest := stripPrefix_append (c :: q) rest
    simp [findSub, this]
  | cons x xs ih =>
    obtain ⟨h1, h2⟩ := findSub_cons_eq_none.1 h
    have hnone : stripPrefix (c :: q) (x :: (xs ++ (c :: q) ++ rest)) = none := by
      cases hs : stripPrefix (c :: q) (x :: (xs ++ (c :: q) ++ rest)) with
      | none => rfl
      | some r =>
        exfalso
        by_cases hx : c = x
        · subst hx
          simp only [stripPrefix, beq_self_eq_true, ite_true, List.append_assoc,
            List.cons_append] at hs h1
          obtain ⟨r', hr'⟩ := stripPrefix_of_append_cons hc hs
          simp [hr'] at h1
        · simp [stripPrefix, hx] at hs
    have ih' := ih h2
    show findSub (c :: q) (x :: (xs ++ (c :: q) ++ rest)) = some (x :: xs, rest)
    simp only [findSub, hnone, ih', Option.map_some]

/-! ### `splitOn` and `joinWith` -/

theorem splitOn_ne_nil (c : Char) (s : Chars) : splitOn c s ≠ [] := by
  cases s with
  | nil => simp [splitOn]
  | cons x xs =>
    simp only [splitOn]
    split
    · simp
    · split <;> simp

theorem splitOn_of_not_mem {c : Char} {s : Chars} (h : c ∉ s) : splitOn c s = [s] := by
  induction s with
  | nil => rfl
  | cons x xs ih =>
    have hx : x ≠ c := fun e => h (by simp [e])
    have := ih (fun m => h (List.mem_cons_of_mem _ m))
    simp [splitOn, hx, this]

theorem joinWith_splitOn (c : Char) (s : Chars) : joinWith c (splitOn c s) = s := by
  induction s with
  | nil => rfl
  | cons x xs ih =>
    by_cases hx : x = c
    · subst hx
      cases h : splitOn x xs with
      | nil => exact absurd h (splitOn_ne_nil _ _)
      | cons l ls =>
        rw [h] at ih
        simp [splitOn, h, joinWith, ih]
    · cases h : splitOn c xs with
      | nil => exact absurd h (splitOn_ne_nil _ _)
      | cons l ls =>
        rw [h] at ih
        cases ls with
        | nil => simp [splitOn, hx, h, joinWith] at ih ⊢; exact ih
        | cons m ms => simp [splitOn, hx, h, joinWith] at ih ⊢; exact ih

/-- Text put before the first separator joins the first part. -/
theorem splitOn_append_left {c : Char} {a b f : Chars} {r : List Chars} (h : c ∉ a)
    (hb : splitOn c b = f :: r) : splitOn c (a ++ b) = (a ++ f) :: r := by
  induction a with
  | nil => simpa using hb
  | cons x a ih =>
    have hx : x ≠ c := fun e => h (by simp [e])
    have := ih (fun m => h (List.mem_cons_of_mem _ m))
    simp [splitOn, hx, this]

/-- Add text to the last part. -/
def appendLast : List Chars → Chars → List Chars
  | [], b => [b]
  | [x], b => [x ++ b]
  | x :: y :: xs, b => x :: appendLast (y :: xs) b

/-- Text put after the last separator joins the last part. -/
theorem splitOn_append_right {c : Char} {a b : Chars} (h : c ∉ b) :
    splitOn c (a ++ b) = appendLast (splitOn c a) b := by
  induction a with
  | nil => simp [splitOn_of_not_mem h, splitOn, appendLast]
  | cons x a ih =>
    cases hs : splitOn c a with
    | nil => exact absurd hs (splitOn_ne_nil _ _)
    | cons l ls =>
      rw [hs] at ih
      by_cases hx : x = c
      · subst hx
        simp [splitOn, hs, ih, appendLast]
      · cases ls with
        | nil => simp [splitOn, hx, hs, ih, appendLast]
        | cons m ms => simp [splitOn, hx, hs, ih, appendLast]

theorem findSub_none_of_joinWith {p : Chars} {c : Char} {segs : List Chars}
    (h : findSub p (joinWith c segs) = none) : ∀ s ∈ segs, findSub p s = none := by
  induction segs with
  | nil => simp
  | cons x rest ih =>
    cases rest with
    | nil => simpa [joinWith] using h
    | cons y ys =>
      simp only [joinWith] at h
      intro s hs
      rcases List.mem_cons.1 hs with rfl | hs
      · exact findSub_none_of_infix [] s (c :: joinWith c (y :: ys)) (by simpa using h)
      · exact ih (findSub_none_of_infix (x ++ [c]) (joinWith c (y :: ys)) [] (by simpa using h)) s hs

/-! ### Trimming -/

theorem trimLeft_cons_of_not_ws {x : Char} {s : Chars} (h : isWs x = false) :
    trimLeft (x :: s) = x :: s := by
  simp [trimLeft, List.dropWhile, h]

theorem trimLeft_cons_of_ws {x : Char} {s : Chars} (h : isWs x = true) :
    trimLeft (x :: s) = trimLeft s := by
  simp [trimLeft, List.dropWhile, h]

/-- A list that does not start with white space (or is empty) is not trimmed. -/
theorem trimLeft_of_head {s : Chars} (h : (s.head?.map isWs).getD false = false) :
    trimLeft s = s := by
  cases s with
  | nil => rfl
  | cons x xs => exact trimLeft_cons_of_not_ws (by simpa using h)

theorem trimRight_of_getLast {s : Chars} (h : (s.getLast?.map isWs).getD false = false) :
    trimRight s = s := by
  unfold trimRight
  cases hr : s.reverse with
  | nil => simp [List.reverse_eq_nil_iff.1 hr]
  | cons y ys =>
    have hl : s.getLast? = some y := by
      rw [← List.head?_reverse, hr]; rfl
    rw [hl] at h
    have hy : isWs y = false := by simpa using h
    simp [List.dropWhile, hy, ← hr]

theorem dropWhile_append_singleton {p : Char → Bool} {l : Chars} {x : Char} (h : p x = false) :
    (l ++ [x]).dropWhile p = l.dropWhile p ++ [x] := by
  induction l with
  | nil => simp [List.dropWhile, h]
  | cons y ys ih =>
    by_cases hy : p y = true
    · simp [List.dropWhile, hy, ih]
    · simp [List.dropWhile, hy]

/-- Trimming keeps a first character that is not white space. -/
theorem trim_cons_of_not_ws {x : Char} {s : Chars} (h : isWs x = false) :
    ∃ t, trim (x :: s) = x :: t := by
  refine ⟨(s.reverse.dropWhile isWs).reverse, ?_⟩
  simp [trim, trimLeft_cons_of_not_ws h, trimRight, dropWhile_append_singleton h]

theorem trim_of_no_ws {s : Chars} (h : ∀ x ∈ s, isWs x = false) : trim s = s := by
  have h1 : trimLeft s = s := by
    cases s with
    | nil => rfl
    | cons x xs => exact trimLeft_cons_of_not_ws (h x (by simp))
  rw [trim, h1]
  apply trimRight_of_getLast
  cases hl : s.getLast? with
  | none => rfl
  | some y => simpa using h y (List.mem_of_getLast? hl)

/-! ### `splitOnce` -/

theorem splitOnce_append {c : Char} {a : Chars} (b : Chars) (h : c ∉ a) :
    splitOnce c (a ++ c :: b) = some (a, b) := by
  induction a with
  | nil => simp [splitOnce]
  | cons x a ih =>
    have hx : x ≠ c := fun e => h (by simp [e])
    simp [splitOnce, hx, ih (fun m => h (List.mem_cons_of_mem _ m))]

theorem splitOnce_eq_none {c : Char} {a : Chars} (h : c ∉ a) : splitOnce c a = none := by
  induction a with
  | nil => rfl
  | cons x a ih =>
    have hx : x ≠ c := fun e => h (by simp [e])
    simp [splitOnce, hx, ih (fun m => h (List.mem_cons_of_mem _ m))]

/-! ### `words` -/

theorem wordsAux_append_word {cur w rest : Chars} (hw : ∀ x ∈ w, isWs x = false) :
    wordsAux cur (w ++ rest) = wordsAux (w.reverse ++ cur) rest := by
  induction w generalizing cur with
  | nil => rfl
  | cons x w ih =>
    have hx : isWs x = false := hw x (by simp)
    simp [wordsAux, hx, ih (fun y m => hw y (List.mem_cons_of_mem _ m))]

/-- A word followed by white space is the first word. -/
theorem words_word_ws {w rest : Chars} {c : Char} (hc : isWs c = true)
    (hw : ∀ x ∈ w, isWs x = false) (hne : w ≠ []) :
    words (w ++ c :: rest) = w :: words rest := by
  have hr : w.reverse ≠ [] := by simpa using hne
  simp [words, wordsAux_append_word hw, wordsAux, hc, hne]

theorem words_word {w : Chars} (hw : ∀ x ∈ w, isWs x = false) (hne : w ≠ []) : words w = [w] := by
  have hr : w.reverse ≠ [] := by simpa using hne
  have := wordsAux_append_word (cur := []) (rest := []) hw
  simp only [List.append_nil] at this
  simp [words, this, wordsAux, hne]

theorem words_nil : words [] = [] := rfl

end Bomsmith.Spdx2.TagValue
