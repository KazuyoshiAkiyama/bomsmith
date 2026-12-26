import Bomsmith.LossList.Facts

/-! `docs/loss-list.md`, "Restoration". -/

namespace Bomsmith.LossList

structure Patch where
  removed : List Fact
  added : List Written

def factSet (ws : List Written) : Std.HashSet Fact := Std.HashSet.ofList (ws.map (·.fact))

def patch (input back : List Written) : Patch :=
  let inInput := factSet input
  let inBack := factSet back
  { removed := (back.map (·.fact)).filter (!inInput.contains ·), added := input.filter (!inBack.contains ·.fact) }

def Patch.apply (p : Patch) (back : List Written) : List Written :=
  let removed := Std.HashSet.ofList p.removed
  back.filter (!removed.contains ·.fact) ++ p.added

def holds (ws : List Written) (f : Fact) : Prop := f ∈ ws.map (·.fact)

theorem mem_factSet {ws : List Written} {f : Fact} : (factSet ws).contains f = true ↔ holds ws f := by
  simp [factSet, holds]

theorem apply_patch (input back : List Written) (f : Fact) :
    holds ((patch input back).apply back) f ↔ holds input f := by
  have hb := @mem_factSet back
  have hi := @mem_factSet input
  constructor
  · intro h
    simp only [holds, Patch.apply, patch, List.map_append, List.mem_append, List.mem_map, List.mem_filter] at h
    rcases h with ⟨w, ⟨hw, hr⟩, rfl⟩ | ⟨w, ⟨hw, _⟩, rfl⟩
    · by_cases hc : (factSet input).contains w.fact = true
      · exact hi.1 hc
      · exfalso
        simp at hr
        rcases hr with hr | hr
        · exact hr w hw rfl
        · exact hc (by simpa using hr)
    · exact List.mem_map.2 ⟨w, hw, rfl⟩
  · intro h
    obtain ⟨w, hw, rfl⟩ := List.mem_map.1 h
    simp only [holds, Patch.apply, List.map_append, List.mem_append]
    by_cases hc : (factSet back).contains w.fact = true
    · left
      obtain ⟨v, hv, he⟩ := List.mem_map.1 (hb.1 hc)
      refine List.mem_map.2 ⟨v, List.mem_filter.2 ⟨hv, ?_⟩, he⟩
      have := hi.2 h
      simp only [patch, Std.HashSet.contains_ofList, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
      intro hm
      have := (List.mem_filter.1 hm).2
      simp_all
    · right
      exact List.mem_map.2 ⟨w, List.mem_filter.2 ⟨hw, by simpa using hc⟩, rfl⟩

theorem mem_added (input back : List Written) (w : Written) :
    w ∈ (patch input back).added ↔ w ∈ input ∧ ¬ holds back w.fact := by
  simp only [patch, List.mem_filter, Bool.not_eq_true', and_congr_right_iff]
  intro _
  rw [← mem_factSet]; simp

end Bomsmith.LossList
