import Bomsmith.Spdx2.Project

/-!
W5b / W6: the theorems about the document-level projection to SPDX 2.3
(`docs/mapping/spdx2-spdx3.md` §10.2). The statements are reviewed by the
user before they count as final; proofs must not weaken them.

- I2 `DescribesClosed`: `documentDescribes` names only elements written here
  or elements of a listed other document.
- I3 `RefsClosed`: both ends of every relationship resolve (the related end
  may also be NONE or NOASSERTION).
- I6 `LossComplete`: every end of an SPDX 3 relationship is either written as
  a relationship or covered by a loss of that relationship, and every node of
  a type SPDX 2.3 cannot hold has a loss.
-/

namespace Bomsmith.Spdx2

open Bomsmith.Rdf

/-- I6. -/
def LossComplete (m : Nodes) (o : Output) : Prop :=
  (∀ n ∈ m.nodes, Ctx.isRel n = true → ∀ t ∈ n.values (coreT "to"),
      (∃ r ∈ o.doc.relationships, r.source = n.subject ∧ r.target = t) ∨
      ∃ l ∈ o.losses, l.subject = n.subject) ∧
  (∀ n ∈ m.nodes, (context m).unsupported n = true → ∃ l ∈ o.losses, l.subject = n.subject)


/-- What `project` writes, by definition. -/
theorem project_elements (m : Nodes) : (project m).doc.elements = (context m).elements := rfl

theorem project_refs (m : Nodes) :
    (project m).doc.externalDocumentRefs = (context m).exts.map (·.ref) := rfl

theorem project_describes (m : Nodes) :
    (project m).doc.documentDescribes = (context m).describes := rfl

theorem project_relationships (m : Nodes) :
    (project m).doc.relationships = (context m).outs.flatMap (·.1) := rfl

theorem project_losses (m : Nodes) :
    (project m).losses = (context m).outs.flatMap (·.2) ++ (context m).elementLosses := rfl

theorem here_resolves (m : Nodes) {e : Element} (he : e ∈ (context m).elements) :
    (project m).doc.Resolves (.here e.id) := by
  show e.id ∈ (project m).doc.elements.map (·.id)
  rw [project_elements]
  exact List.mem_map_of_mem he

/-- Every reference the projection makes resolves in the document, or is
NONE / NOASSERTION. -/
theorem ref_resolves (m : Nodes) {x : Term} {r : Ref} (h : (context m).ref? x = some r) :
    (project m).doc.Resolves r ∨ r = .none ∨ r = .noAssertion := by
  unfold Ctx.ref? at h
  split at h
  · cases h; left; trivial
  split at h
  · rename_i hw
    cases h
    left
    obtain ⟨n, hn⟩ := Option.isSome_iff_exists.mp hw
    have hmem := List.mem_of_find?_eq_some hn
    have hp := List.find?_some hn
    simp only [decide_eq_true_eq] at hp
    obtain ⟨hs, hk⟩ := hp
    obtain ⟨k, hk⟩ := Option.isSome_iff_exists.mp hk
    show (context m).localId x ∈ (project m).doc.elements.map (·.id)
    rw [project_elements, List.mem_map]
    refine ⟨{ id := (context m).localId n.subject, kind := k, source := n.subject }, ?_, by simp [hs]⟩
    unfold Ctx.elements
    rw [List.mem_filterMap]
    exact ⟨n, hmem, by simp [hk]⟩
  split at h
  · cases hk : Ctx.keyword? x with
    | some k =>
      rw [hk] at h
      simp only [Option.orElse_some] at h
      cases h
      unfold Ctx.keyword? at hk
      split at hk
      · split at hk
        · cases hk; right; left; rfl
        · split at hk
          · cases hk; right; right; rfl
          · cases hk
      · cases hk
    | none =>
      rw [hk] at h
      simp only [Option.orElse_none] at h
      left
      unfold Ctx.extRef? at h
      split at h
      · obtain ⟨e, he, hf⟩ := List.exists_of_findSome?_eq_some h
        have hr : ∃ l, r = .ext e.ref.id l := by
          simp only at hf
          split at hf
          · split at hf
            · cases hf; exact ⟨_, rfl⟩
            · split at hf
              · cases hf; exact ⟨_, rfl⟩
              · cases hf
          · split at hf
            · cases hf; exact ⟨_, rfl⟩
            · cases hf
        obtain ⟨l, rfl⟩ := hr
        show e.ref.id ∈ (project m).doc.externalDocumentRefs.map (·.id)
        rw [project_refs, List.map_map, List.mem_map]
        exact ⟨e, he, rfl⟩
      · cases h
  · cases h

theorem project_describes_closed (m : Nodes) : (project m).doc.DescribesClosed := by
  intro r hr
  rw [project_describes] at hr
  unfold Ctx.describes at hr
  split at hr
  · simp only [List.mem_map, List.mem_filter] at hr
    obtain ⟨e, ⟨he, -⟩, rfl⟩ := hr
    exact ⟨Ref.noConfusion, here_resolves m he⟩
  · unfold Ctx.rootRefs at hr
    simp only [List.mem_filter, List.mem_filterMap] at hr
    obtain ⟨⟨x, -, hx⟩, hl⟩ := hr
    rcases ref_resolves m hx with h | rfl | rfl
    · refine ⟨?_, h⟩
      rintro rfl
      simp [Ctx.linkable] at hl
    · simp [Ctx.linkable] at hl
    · simp [Ctx.linkable] at hl

theorem project_refs_closed (m : Nodes) : (project m).doc.RefsClosed := by
  intro rel hrel
  rw [project_relationships] at hrel
  unfold Ctx.outs at hrel
  simp only [List.mem_flatMap, List.mem_map, List.mem_filter] at hrel
  obtain ⟨_, ⟨n, -, rfl⟩, hn⟩ := hrel
  unfold Ctx.relOut at hn
  split at hn
  · simp at hn
  · split at hn
    · rename_i rf hf
      split at hn
      · simp at hn
      · rename_i hnn
        simp only [List.mem_filterMap, Option.map_eq_some_iff] at hn
        obtain ⟨t, -, rt, ht, rfl⟩ := hn
        refine ⟨?_, ref_resolves m ht⟩
        rcases ref_resolves m hf with h | h | h
        · exact h
        · exact absurd (Or.inl h) hnn
        · exact absurd (Or.inr h) hnn
    · simp at hn

/-- Every end of a relationship is written or covered by a loss of it. -/
theorem relOut_complete (c : Ctx) (n : Node) {t : Term} (ht : t ∈ n.values (coreT "to")) :
    (∃ r ∈ (c.relOut n).1, r.source = n.subject ∧ r.target = t) ∨
      ∃ l ∈ (c.relOut n).2, l.subject = n.subject := by
  -- The losses when the source cannot be written: one for the whole
  -- relationship, or one per end.
  have hall : ∀ (msg : String),
      ∃ l ∈ (if (n.values (coreT "to")).length > 1 then
          [({ pattern := Ctx.lossPattern, subject := n.subject, detail := msg } : Loss)]
        else (n.values (coreT "to")).map fun t =>
          ({ pattern := Ctx.lossPattern, subject := n.subject,
             detail := s!"relationship to {t.text}" } : Loss)), l.subject = n.subject := by
    intro msg
    split
    · exact ⟨_, List.mem_singleton_self _, rfl⟩
    · exact ⟨_, List.mem_map_of_mem ht, rfl⟩
  unfold Ctx.relOut
  split
  · right; exact ⟨_, List.mem_singleton_self _, rfl⟩
  · split
    · split
      · right; exact hall _
      · cases hr : c.ref? t with
        | some rt =>
          left
          exact ⟨_, List.mem_filterMap.mpr ⟨t, ht, by simp [hr]; rfl⟩, rfl, rfl⟩
        | none =>
          right
          refine ⟨_, List.mem_map_of_mem (List.mem_filter.mpr ⟨ht, by simp [hr]⟩), rfl⟩
    · right; exact hall _

theorem project_loss_complete (m : Nodes) : LossComplete m (project m) := by
  constructor
  · intro n hn hrel t ht
    have hout : (context m).relOut n ∈ (context m).outs := by
      unfold Ctx.outs
      exact List.mem_map_of_mem (List.mem_filter.mpr ⟨hn, hrel⟩)
    rcases relOut_complete (context m) n ht with ⟨r, hr, h⟩ | ⟨l, hl, h⟩
    · left
      exact ⟨r, by rw [project_relationships]; exact List.mem_flatMap.mpr ⟨_, hout, hr⟩, h⟩
    · right
      refine ⟨l, ?_, h⟩
      rw [project_losses]
      exact List.mem_append_left _ (List.mem_flatMap.mpr ⟨_, hout, hl⟩)
  · intro n hn hu
    have h : ∃ l ∈ (context m).elementLosses, l.subject = n.subject := by
      unfold Ctx.elementLosses
      exact ⟨_, List.mem_map.mpr ⟨n, List.mem_filter.mpr ⟨hn, hu⟩, rfl⟩, rfl⟩
    obtain ⟨l, hl, hs⟩ := h
    exact ⟨l, by rw [project_losses]; exact List.mem_append_right _ hl, hs⟩

/-- The P0 theorem: I2, I3 and I6 together. -/
theorem project_sound (m : Nodes) :
    let r := project m
    r.doc.DescribesClosed ∧ r.doc.RefsClosed ∧ LossComplete m r :=
  ⟨project_describes_closed m, project_refs_closed m, project_loss_complete m⟩

end Bomsmith.Spdx2
