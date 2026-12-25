import Bomsmith.Spdx3.JsonLd

namespace Bomsmith.Spdx3.JsonLd

private theorem eq_trimmed_append (l : List Char) :
    ∃ k, l = (l.reverse.dropWhile (· == '0')).reverse ++ List.replicate k '0' := by
  have h : l.reverse.takeWhile (· == '0') = List.replicate (l.reverse.takeWhile (· == '0')).length '0' :=
    List.eq_replicate_iff.mpr ⟨rfl, fun c hc => by simpa using List.all_takeWhile |> List.all_eq_true.mp |> (· c hc)⟩
  refine ⟨(l.reverse.takeWhile (· == '0')).length, ?_⟩
  have h2 := congrArg List.reverse (List.takeWhile_append_dropWhile (p := (· == '0')) (l := l.reverse))
  rw [List.reverse_append, List.reverse_reverse, h, List.reverse_replicate] at h2
  exact h2.symm

/-- The text is in the lexical space of `xsd:decimal`, and its value is `mantissa / 10 ^ exponent`. -/
theorem decimalText_exact (n : Lean.JsonNumber) (h : n.exponent ≤ maxDecimalPlaces) :
    ∃ (whole fraction : List Char) (k : Nat), whole ≠ [] ∧
      (∀ c ∈ whole ++ fraction, c.isDigit) ∧
      (decimalText n).toList = (if n.mantissa < 0 then ['-'] else []) ++ whole ++
        (if fraction.isEmpty then [] else '.' :: fraction) ∧
      fraction.length + k = n.exponent ∧
      Nat.ofDigitChars 10 (whole ++ fraction ++ List.replicate k '0') 0 = n.mantissa.natAbs := by
  unfold decimalText
  rw [ite_eq_right (by omega)]
  dsimp only
  generalize hd : Nat.toDigits 10 n.mantissa.natAbs = digits
  generalize hp : List.replicate (n.exponent + 1 - digits.length) '0' ++ digits = padded
  have hlen : n.exponent < padded.length := by
    rw [← hp, List.length_append, List.length_replicate]; omega
  have hdigit : ∀ c ∈ padded, c.isDigit := by
    intro c hc
    rw [← hp, List.mem_append] at hc
    rcases hc with hc | hc
    · rw [List.eq_of_mem_replicate hc]; decide
    · exact Nat.isDigit_of_mem_toDigits (by decide) (by decide) (hd ▸ hc)
  obtain ⟨k, hk⟩ := eq_trimmed_append (padded.drop (padded.length - n.exponent))
  refine ⟨_, _, k, ?_, ?_, String.toList_ofList, ?_, ?_⟩
  · intro he
    have := congrArg List.length he
    rw [List.length_take] at this
    simp at this; omega
  · intro c hc
    rcases List.mem_append.mp hc with hc | hc
    · exact hdigit c (List.mem_of_mem_take hc)
    · exact hdigit c (List.mem_of_mem_drop (by rw [hk]; exact List.mem_append_left _ hc))
  · have := congrArg List.length hk
    rw [List.length_append, List.length_replicate, List.length_drop] at this
    omega
  · rw [List.append_assoc, ← hk, List.take_append_drop, ← hp, ← hd]
    simp [Nat.ofDigitChars_append, Nat.ofDigitChars_replicate_zero, Nat.ofDigitChars_toDigits]

end Bomsmith.Spdx3.JsonLd
