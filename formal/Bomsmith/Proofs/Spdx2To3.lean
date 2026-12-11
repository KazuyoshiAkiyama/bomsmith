import Bomsmith.Spdx2To3.Convert

/-!
T1 and T2 of the SPDX 2.3 to SPDX 3.0.1 conversion (approved on 2026-12-05).
-/

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Spdx2To3

/-- The guard of `rule`: what a rule makes of a field is a triple or a loss, or
the field carries no information. -/
theorem rule_informative (d : Doc) (i : Item) :
    (rule d i).triples ≠ [] ∨ (rule d i).losses ≠ [] ∨ NoInformation d i := by
  dsimp only [rule, NoInformation]
  split
  · right; left; simp
  · rename_i h
    by_cases h1 : (fieldRule d i).triples = []
    · by_cases h2 : (fieldRule d i).losses = []
      · right; right
        cases hn : noInformation i
        · exact absurd (by simp [h1, h2, hn]) h
        · rfl
      · right; left; exact h2
    · left; exact h1

/-- T1 (sound): every triple is of the structure or what a rule makes of a
field of the input. -/
theorem toSpdx3_sound (d : Doc) :
    ∀ t ∈ (toSpdx3 d).graph, t ∈ structural d ∨ ∃ i ∈ items d, t ∈ (rule d i).triples := by
  intro t h
  simp only [toSpdx3, List.mem_append, List.mem_flatMap] at h
  exact h

/-- T2 (complete): what a rule makes of a field is in the output, and no
field is dropped silently: it gives triples, or a declared loss, or is listed
as carrying no information. -/
theorem toSpdx3_complete (d : Doc) :
    ∀ i ∈ items d,
      (∀ t ∈ (rule d i).triples, t ∈ (toSpdx3 d).graph) ∧
      (∀ l ∈ (rule d i).losses, l ∈ (toSpdx3 d).losses) ∧
      ((rule d i).triples ≠ [] ∨ (rule d i).losses ≠ [] ∨ NoInformation d i) := by
  intro i hi
  refine ⟨fun t ht => ?_, fun l hl => ?_, rule_informative d i⟩
  · simp only [toSpdx3, List.mem_append, List.mem_flatMap]
    exact Or.inr ⟨i, hi, ht⟩
  · simp only [toSpdx3, List.mem_flatMap]
    exact ⟨i, hi, hl⟩

end Bomsmith.Stage1
