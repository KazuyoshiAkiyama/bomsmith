import Bomsmith.Spdx3ToCdx.Convert

/-! The theorems of `docs/p1/e5-contract.md` section 3. -/

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx3To2 (sortOn)

def ReadBack (g : Graph) (m : Nodes) (usesKept : Bool) (t : Triple) : Prop :=
  let c := Ctx.of (.of m usesKept)
  let names := (returned g c (documentFields c)).names
  let back := CdxToSpdx3.toSpdx3 (reverse c (documentFields c))
  renameTriple names t ∈ back.map (renameTriple (blankNames back (some CdxToSpdx3.creationInfo)))

theorem losses_complete (g : Graph) (m : Nodes) (usesKept : Bool) (t : Triple) (ht : t ∈ g) :
    t ∈ (convert g m usesKept).losses ∨ ReadBack g m usesKept t ∨
      ((t.predicate = P.element ∨ t.predicate = P.rootElement) ∧
        (returned g (.of (.of m usesKept)) (documentFields (.of (.of m usesKept)))).impliesMember
          (renameTriple (returned g (.of (.of m usesKept)) (documentFields (.of (.of m usesKept)))).names t) = true) := by
  by_cases h : (returned g (.of (.of m usesKept)) (documentFields (.of (.of m usesKept)))).holds t = true
  · right
    unfold Returned.holds at h
    simp only [Bool.or_eq_true] at h
    rcases h with h | h
    · left
      simp only [returned, Std.HashSet.contains_ofList] at h
      simpa [ReadBack, returned] using h
    · right
      refine ⟨?_, h⟩
      simp only [Returned.impliesMember, renameTriple, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
      exact h.2.elim (fun x => Or.inl x.1) (fun x => Or.inr x.1)
  · left
    exact List.mem_filter.2 ⟨ht, by simpa using h⟩

theorem losses_sound (g : Graph) (m : Nodes) (usesKept : Bool) (t : Triple) (ht : t ∈ (convert g m usesKept).losses) :
    t ∈ g ∧ ¬ ReadBack g m usesKept t := by
  have h := List.mem_filter.1 ht
  refine ⟨h.1, fun hb => ?_⟩
  have h2 := h.2
  simp only [Returned.holds, Bool.not_eq_true', Bool.or_eq_false_iff] at h2
  have := h2.1
  simp only [returned, Std.HashSet.contains_ofList] at this
  simp [ReadBack, returned] at hb
  simp_all

end Bomsmith.Spdx3ToCdx
