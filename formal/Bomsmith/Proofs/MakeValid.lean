import Bomsmith.Spdx3To2.MakeValid

/-!
`makeValid d` satisfies `Valid2` for every document `d`
(`docs/mapping/spdx2-spdx3.md` §10.2, I1 to I5 and I7).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

theorem keepNew_mem {α : Type} (key : α → String) :
    ∀ (l : List α) (used : Std.HashSet String), ∀ a ∈ dedupByKey key used l, a ∈ l ∧ key a ∉ used
  | [], _, a, h => by simp [dedupByKey] at h
  | b :: l, used, a, h => by
    unfold dedupByKey at h
    split at h
    · exact ⟨List.mem_cons_of_mem _ (keepNew_mem key l used a h).1, (keepNew_mem key l used a h).2⟩
    · rename_i hb
      rcases List.mem_cons.mp h with rfl | h
      · exact ⟨List.mem_cons_self, hb⟩
      · have := keepNew_mem key l (used.insert (key b)) a h
        exact ⟨List.mem_cons_of_mem _ this.1, fun hu => this.2 (Std.HashSet.mem_insert.2 (Or.inr hu))⟩

theorem keepNew_nodup {α : Type} (key : α → String) :
    ∀ (l : List α) (used : Std.HashSet String), ((dedupByKey key used l).map key).Nodup
  | [], _ => by simp [dedupByKey]
  | b :: l, used => by
    unfold dedupByKey
    split
    · exact keepNew_nodup key l used
    · rw [List.map_cons, List.nodup_cons]
      refine ⟨fun h => ?_, keepNew_nodup key l _⟩
      obtain ⟨a, ha, hk⟩ := List.mem_map.mp h
      exact (keepNew_mem key l _ a ha).2 (hk ▸ Std.HashSet.mem_insert_self)

theorem keepNew_covers {α : Type} (key : α → String) :
    ∀ (l : List α) (used : Std.HashSet String), ∀ a ∈ l,
      key a ∈ used ∨ key a ∈ (dedupByKey key used l).map key
  | [], _, a, h => by simp at h
  | b :: l, used, a, h => by
    unfold dedupByKey
    split
    · rename_i hb
      rcases List.mem_cons.mp h with rfl | h
      · exact Or.inl hb
      · exact keepNew_covers key l used a h
    · rcases List.mem_cons.mp h with rfl | h
      · exact Or.inr (by simp)
      · rcases keepNew_covers key l (used.insert (key b)) a h with hu | hk
        · rcases Std.HashSet.mem_insert.1 hu with e | hu
          · exact Or.inr (by simp [eq_of_beq e])
          · exact Or.inl hu
        · exact Or.inr (List.mem_cons_of_mem _ hk)

theorem externalRefTo_spec {d : Doc} {x : String} :
    externalRefTo (refNames d.externalDocumentRefs) x = true ↔ ExternalRefTo d x := by
  rw [externalRefTo, refNames, RefNames.hold_of, List.any_map]
  exact List.any_eq_true

theorem resolves_spec {d : Doc} {x : String} :
    resolves (.ofList (elementIds d)) (refNames d.externalDocumentRefs) x = true ↔ Stage1.Resolves d x := by
  rw [resolves, Bool.or_eq_true, externalRefTo_spec, Std.HashSet.contains_ofList, List.contains_iff_mem]
  rfl

theorem makeValid_I1 (d : Doc) : I1 (makeValid d) := by
  refine ⟨rfl, rfl, rfl, ?_, ?_, ?_, rfl, ?_⟩
  · show (if d.name = "" ∨ d.name = noAssertion then fallbackName else d.name) ≠ ""
    split
    · decide
    · rename_i h; exact fun e => h (Or.inl e)
  · show (if d.name = "" ∨ d.name = noAssertion then fallbackName else d.name) ≠ "NOASSERTION"
    split
    · decide
    · rename_i h; exact fun e => h (Or.inr e)
  · show (if d.documentNamespace = "" then fallbackNamespace else d.documentNamespace) ≠ ""
    split
    · decide
    · rename_i h; exact h
  · show (if d.creationInfo.creators = [] then [toolCreator] else d.creationInfo.creators) ≠ []
    split
    · simp
    · rename_i h; exact h

theorem makeValid_I2 (d : Doc) : I2 (makeValid d) := fun _ hx =>
  resolves_spec.1 (List.mem_filter.mp hx).2

theorem makeValid_I3 (d : Doc) : I3 (makeValid d) := by
  intro r hr
  have h := (List.mem_filter.mp hr).2
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h
  refine ⟨h.1.imp id resolves_spec.1, ?_⟩
  rcases h.2 with ((h | h) | h) | h
  · exact Or.inl h
  · exact Or.inr (Or.inl (resolves_spec.1 h))
  · exact Or.inr (Or.inr (Or.inl h))
  · exact Or.inr (Or.inr (Or.inr h))

theorem expressionsOk_spec {d : Doc} {es : List String}
    (h : expressionsOk (refNames d.externalDocumentRefs) es = true) :
    ∀ e ∈ es, ∀ o ∈ operands e, "DocumentRef-".isPrefixOf o → ExternalRefTo d o := by
  intro e he o ho hp
  have := List.all_eq_true.mp (List.all_eq_true.mp h e he) o ho
  simp only [Bool.or_eq_true, Bool.not_eq_true'] at this
  rcases this with h | h
  · rw [h] at hp; cases hp
  · exact externalRefTo_spec.1 h

theorem makeValid_I5 (d : Doc) : I5 (makeValid d) := by
  refine ⟨?_, keepNew_nodup _ _ _⟩
  show ((makeValid d).packages.map (·.spdxId) ++ (makeValid d).files.map (·.spdxId) ++
    (makeValid d).snippets.map (·.spdxId)).Nodup
  rw [List.nodup_append, List.nodup_append]
  refine ⟨⟨keepNew_nodup _ _ _, keepNew_nodup _ _ _, ?_⟩, keepNew_nodup _ _ _, ?_⟩
  · intro a ha b hb e
    obtain ⟨f, hf, rfl⟩ := List.mem_map.mp hb
    exact (keepNew_mem _ _ _ f hf).2 (Std.HashSet.mem_ofList.2 (List.contains_iff_mem.2 (e ▸ ha)))
  · intro a ha b hb e
    obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hb
    exact (keepNew_mem _ _ _ s hs).2 (Std.HashSet.mem_ofList.2 (List.contains_iff_mem.2 (e ▸ ha)))

theorem makeValid_I7 (d : Doc) : I7 (makeValid d) := by
  refine ⟨fun p hp => ?_, fun f hf => ?_, fun s hs => ?_⟩
  · have hm := (keepNew_mem _ _ _ p hp).1
    obtain ⟨hmap, hok⟩ := List.mem_filter.mp hm
    obtain ⟨q, _, rfl⟩ := List.mem_map.mp hmap
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
    refine ⟨?_, hok.1, rfl, ?_⟩
    · show (if q.name = "" then noAssertion else q.name) ≠ ""
      split
      · decide
      · rename_i h; exact h
    · show (if q.packageVerificationCode.isSome ∧ q.filesAnalyzed = some false then none
          else q.filesAnalyzed) = some false → q.packageVerificationCode = none
      split
      · intro h; cases h
      · rename_i h
        intro hf
        cases hv : q.packageVerificationCode with
        | none => rfl
        | some v => exact absurd ⟨by simp [hv], hf⟩ h
  · have hm := (keepNew_mem _ _ _ f hf).1
    obtain ⟨hmap, hok⟩ := List.mem_filter.mp hm
    obtain ⟨g, _, rfl⟩ := List.mem_map.mp hmap
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
    refine ⟨?_, hok.1.1, hok.1.2⟩
    show (if g.fileName = "" then noAssertion else g.fileName) ≠ ""
    split
    · decide
    · rename_i h; exact h
  · have hm := (keepNew_mem _ _ _ s hs).1
    have hok := (List.mem_filter.mp hm).2
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
    exact ⟨hok.1.1.1, hok.1.1.2, hok.1.2⟩

theorem makeValid_expressions (d : Doc) :
    licenseExpressions (makeValid d) =
      (makeValid d).packages.flatMap packageExpressions ++
      (makeValid d).files.flatMap fileExpressions ++
      (makeValid d).snippets.flatMap snippetExpressions := rfl

theorem makeValid_I4 (d : Doc) : I4 (makeValid d) := by
  refine ⟨fun e he o ho => ⟨fun hp => ?_, fun hp => ?_⟩, fun r hr => ?_⟩
  · have hmem : o ∈ (makeValid d).hasExtractedLicensingInfos.map (·.licenseId) := by
      have hin : (⟨o, some noAssertion, none, none, []⟩ : ExtractedLicensingInfo) ∈
          d.hasExtractedLicensingInfos.map fillLicense ++
          (((licenseExpressions (makeValid d)).flatMap operands).filter
            ("LicenseRef-".isPrefixOf ·)).map fun o =>
              ({ licenseId := o, extractedText := some noAssertion } : ExtractedLicensingInfo) := by
        refine List.mem_append_right _ (List.mem_map.mpr ⟨o, ?_, rfl⟩)
        exact List.mem_filter.mpr ⟨List.mem_flatMap.mpr ⟨e, he, ho⟩, hp⟩
      rcases keepNew_covers (·.licenseId) _ ∅ _ hin with h | h
      · simp at h
      · exact h
    exact hmem
  · rw [makeValid_expressions] at he
    rcases List.mem_append.mp he with he | he
    · rcases List.mem_append.mp he with he | he
      · obtain ⟨p, hp', hep⟩ := List.mem_flatMap.mp he
        have hok := (List.mem_filter.mp (keepNew_mem _ _ _ p hp').1).2
        simp only [Bool.and_eq_true] at hok
        exact expressionsOk_spec (d := makeValid d) hok.2 e hep o ho hp
      · obtain ⟨f, hf', hef⟩ := List.mem_flatMap.mp he
        have hok := (List.mem_filter.mp (keepNew_mem _ _ _ f hf').1).2
        simp only [Bool.and_eq_true] at hok
        exact expressionsOk_spec (d := makeValid d) hok.2 e hef o ho hp
    · obtain ⟨s, hs', hes⟩ := List.mem_flatMap.mp he
      have hok := (List.mem_filter.mp (keepNew_mem _ _ _ s hs').1).2
      simp only [Bool.and_eq_true] at hok
      exact expressionsOk_spec (d := makeValid d) hok.2 e hes o ho hp
  · exact of_decide_eq_true (List.mem_filter.mp hr).2

theorem makeValid_valid (d : Doc) : Valid2 (makeValid d) :=
  ⟨makeValid_I1 d, makeValid_I2 d, makeValid_I3 d, makeValid_I4 d, makeValid_I5 d, makeValid_I7 d⟩

end Bomsmith.Spdx3To2
