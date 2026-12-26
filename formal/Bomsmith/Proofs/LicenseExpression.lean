import Bomsmith.Shacl.LicenseExpression

namespace Bomsmith.LicenseExpression

variable {names : Names}

inductive Open (names : Names) : Nat → List Token → Prop where
  | start : Open names 0 []
  | paren {n p} : Open names n p → Open names (n + 1) (p ++ [.openParen])
  | and {n p e} : Open names n p → IsExpression names e → Open names n (p ++ e ++ [.and])
  | or {n p e} : Open names n p → IsExpression names e → Open names n (p ++ e ++ [.or])

theorem Open.finish {n : Nat} {p : List Token} (h : Open names n p) : n = 0 → ∀ {e}, IsExpression names e →
    IsExpression names (p ++ e) := by
  induction h with
  | start => intro _ e he; exact he
  | paren _ _ => intro h; cases h
  | and _ ha ih => intro h e he; simpa using ih h (.and ha he)
  | or _ ha ih => intro h e he; simpa using ih h (.or ha he)

theorem Open.close {m : Nat} {p : List Token} (h : Open names m p) : ∀ n, m = n + 1 → ∀ {e}, IsExpression names e →
    ∃ q f, Open names n q ∧ IsExpression names f ∧ p ++ e ++ [.closeParen] = q ++ f := by
  induction h with
  | start => intro n h; cases h
  | @paren _ p hp _ =>
    intro n h e he
    cases h
    exact ⟨p, _, hp, .paren he, by simp⟩
  | and _ ha ih =>
    intro n h e he
    obtain ⟨q, f, hq, hf, e'⟩ := ih n h (.and ha he)
    exact ⟨q, f, hq, hf, by simpa using e'⟩
  | or _ ha ih =>
    intro n h e he
    obtain ⟨q, f, hq, hf, e'⟩ := ih n h (.or ha he)
    exact ⟨q, f, hq, hf, by simpa using e'⟩

theorem sound (k : Nat) : ∀ (ts : List Token), ts.length ≤ k → ∀ (n : Nat) (p : List Token), Open names n p →
    (operand names n ts = true → IsExpression names (p ++ ts)) ∧
      ∀ e, IsExpression names e → operator names n ts = true → IsExpression names (p ++ e ++ ts) := by
  induction k with
  | zero =>
    intro ts hk n p hp
    have : ts = [] := List.length_eq_zero_iff.1 (Nat.le_zero.1 hk)
    subst this
    refine ⟨fun h => by simp [operand] at h, fun e he h => ?_⟩
    simp only [operator, beq_iff_eq] at h
    simpa using hp.finish h he
  | succ k ih =>
    intro ts hk n p hp
    constructor
    · intro h
      unfold operand at h
      split at h
      · rename_i ts
        simpa using (ih ts (by simp at hk; omega) _ _ (.paren hp)).1 h
      · rename_i s a ts
        simp only [Bool.and_eq_true] at h
        simpa using (ih ts (by simp at hk; omega) _ _ hp).2 _ (.withAddition h.1.1 h.1.2) h.2
      · rename_i s ts _
        simp only [Bool.and_eq_true] at h
        simpa using (ih ts (by simp at hk; omega) _ _ hp).2 _ (.simple h.1) h.2
      · cases h
    · intro e he h
      unfold operator at h
      split at h
      · simp only [beq_iff_eq] at h
        simpa using hp.finish h he
      · rename_i ts
        simpa using (ih ts (by simp at hk; omega) _ _ (.and hp he)).1 h
      · rename_i ts
        simpa using (ih ts (by simp at hk; omega) _ _ (.or hp he)).1 h
      · rename_i ts
        simp only [Bool.and_eq_true, bne_iff_ne] at h
        obtain ⟨m, rfl⟩ := Nat.exists_eq_succ_of_ne_zero h.1
        obtain ⟨q, f, hq, hf, e'⟩ := hp.close m rfl he
        have := (ih ts (by simp at hk; omega) _ _ hq).2 f hf h.2
        rw [← e'] at this
        simpa using this
      · cases h

def Ends : List Token → Prop
  | [] | .and :: _ | .or :: _ | .closeParen :: _ => True
  | _ => False

theorem complete {e : List Token} (h : IsExpression names e) : ∀ (n : Nat) (rest : List Token), Ends rest →
    operand names n (e ++ rest) = operator names n rest := by
  induction h with
  | @simple s hs =>
    intro n rest hr
    simp only [List.cons_append, List.nil_append]
    unfold operand
    split
    · rename_i h; cases h
    · rename_i h; cases h; cases hr
    · rename_i h; cases h; simp [hs]
    · rename_i h; exact absurd rfl (h s rest)
  | withAddition hs ha => intro n rest _; simp [operand, hs, ha]
  | @and _ b _ _ iha ihb =>
    intro n rest hr
    rw [List.append_assoc, List.cons_append, iha n (.and :: (b ++ rest)) trivial]
    simp only [operator]
    exact ihb n rest hr
  | @or _ b _ _ iha ihb =>
    intro n rest hr
    rw [List.append_assoc, List.cons_append, iha n (.or :: (b ++ rest)) trivial]
    simp only [operator]
    exact ihb n rest hr
  | paren _ ih =>
    intro n rest _
    simp only [List.cons_append, List.append_assoc, List.nil_append]
    rw [operand, ih (n + 1) (.closeParen :: rest) trivial, operator]
    simp

theorem operand_iff (ts : List Token) : operand names 0 ts = true ↔ IsExpression names ts := by
  constructor
  · intro h; simpa using (sound ts.length ts (Nat.le_refl _) 0 [] .start).1 h
  · intro h
    have := complete h 0 [] trivial
    rw [List.append_nil] at this
    rw [this]; simp [operator]

theorem valid_iff (text : String) : valid text = true ↔ IsExpression spdxNames (tokens text) := operand_iff _

theorem problem_iff (text : String) : problem text = "" ↔ valid text = true := by
  unfold problem
  split
  · simp_all
  · rename_i h
    refine iff_of_false (fun e => ?_) h
    unfold reason at e
    simp only at e
    split at e
    · have := congrArg String.length e
      simp [String.length_append, toString] at this
    · exact absurd e (by decide)

end Bomsmith.LicenseExpression
