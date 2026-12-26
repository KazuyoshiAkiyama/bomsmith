import Bomsmith.CdxToSpdx3.Rules
import Bomsmith.Proofs.JsonTree

namespace Bomsmith.CdxToSpdx3

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf

theorem toSpdx3_sound (c : Ctx) :
    ∀ t ∈ toSpdx3 c, t ∈ structural c ∨ ∃ i ∈ items c, t ∈ rule c i := by
  intro t h
  simpa [toSpdx3] using h

theorem toSpdx3_complete (c : Ctx) :
    ∀ i ∈ items c,
      heldElsewhere c i = true ∨
      ((written c i).holdsValue = true ∧ (written c i).triples ≠ [] ∧ ∀ t ∈ (written c i).triples, t ∈ toSpdx3 c) ∨
      (∀ t ∈ keep (i.iri c) i.keptName i.value, t ∈ toSpdx3 c) := by
  intro i hi
  have sub : ∀ t ∈ rule c i, t ∈ toSpdx3 c := fun t ht => by
    simp only [toSpdx3, List.mem_append, List.mem_flatMap]
    exact Or.inr ⟨i, hi, ht⟩
  cases hh : heldElsewhere c i with
  | true => exact Or.inl rfl
  | false =>
    right
    by_cases he : ((written c i).holdsValue && !(written c i).triples.isEmpty) = true
    · left
      have hr : rule c i = (written c i).triples := by simp [rule, hh, he]
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff] at he
      exact ⟨he.1, he.2, fun t ht => sub t (hr ▸ ht)⟩
    · right
      intro t ht
      apply sub
      simp [rule, hh, he, ht]

theorem items_cover (c : Ctx) :
    (∀ kv ∈ c.fields, ⟨.document, kv.1, kv.2⟩ ∈ items c) ∧
    (∀ kv ∈ c.metadata, ⟨.metadata, kv.1, kv.2⟩ ∈ items c) ∧
    (∀ x ∈ c.components, ∀ kv ∈ x.fields, ⟨.component x, kv.1, kv.2⟩ ∈ items c) := by
  refine ⟨fun kv h => ?_, fun kv h => ?_, fun x hx kv h => ?_⟩
  · simp only [items, itemsOf, List.mem_append, List.mem_map]
    exact Or.inl (Or.inl ⟨kv, h, rfl⟩)
  · simp only [items, itemsOf, List.mem_append, List.mem_map]
    exact Or.inl (Or.inr ⟨kv, h, rfl⟩)
  · simp only [items, itemsOf, List.mem_append, List.mem_flatMap, List.mem_map]
    exact Or.inr ⟨x, hx, kv, h, rfl⟩

/-- `q` is the component `o`, or a component below it. -/
inductive Within (o : O) : O → Prop where
  | self : Within o o
  | child {p q : O} : Within o p → .obj q ∈ listOf (p.get? "components") → Within o q

theorem mem_readList {vs : List V} {ts : List (Tree O)}
    (h : Tree.readList "components" (.ok : O → R O) vs = .ok ts) {v : V} (hv : v ∈ vs) :
    ∃ t ∈ ts, readTree v = .ok t := by
  induction vs generalizing ts with
  | nil => cases hv
  | cons w ws ih =>
    simp only [Tree.readList, bind, Except.bind, pure, Except.pure] at h
    split at h
    · cases h
    · rename_i t ht
      split at h
      · cases h
      · rename_i us hus
        cases h
        cases hv with
        | head => exact ⟨t, List.mem_cons_self, ht⟩
        | tail _ hm =>
          obtain ⟨u, hu, hr⟩ := ih hus hm
          exact ⟨u, List.mem_cons_of_mem _ hu, hr⟩

theorem readTree_obj {o : O} {t : Tree O} (h : readTree (.obj o) = .ok t) :
    t.data = o ∧ ∀ q, JV.obj q ∈ listOf (o.get? "components") → ∃ u ∈ t.children, readTree (.obj q) = .ok u := by
  simp only [readTree, Tree.read, Tree.readChildren_eq, bind, Except.bind, pure, Except.pure] at h
  cases hg : o.get? "components" with
  | none =>
    simp [hg, optOf] at h
    subst h
    exact ⟨rfl, fun q hq => by simp [listOf] at hq⟩
  | some v =>
    cases v with
    | arr vs =>
      cases hl : Tree.readList "components" (.ok : O → R O) vs with
      | error e => simp [hg, optOf, Tree.readArray, hl, Except.map, Except.mapError] at h
      | ok ts =>
        simp [hg, optOf, Tree.readArray, hl, Except.map, Except.mapError] at h
        subst h
        refine ⟨rfl, fun q hq => ?_⟩
        exact mem_readList hl (by simpa [listOf] using hq)
    | _ => simp [hg, optOf, Tree.readArray, Except.map, Except.mapError] at h

theorem flattenList_of_mem {ts : List (Tree O)} {t : Tree O} (h : t ∈ ts) (path : String) (m : Bool) (i : Nat) :
    ∃ p, ∀ r ∈ flatten p m t, r ∈ flattenList path m i ts := by
  induction ts generalizing i with
  | nil => cases h
  | cons u us ih =>
    simp only [flattenList, List.mem_append]
    cases h with
    | head => exact ⟨_, fun r hr => Or.inl hr⟩
    | tail _ hm =>
      obtain ⟨p, hp⟩ := ih hm (i + 1)
      exact ⟨p, fun r hr => Or.inr (hp r hr)⟩

theorem flatten_of_child {t u : Tree O} (h : u ∈ t.children) (p : String) (m : Bool) :
    ∃ p', ∀ r ∈ flatten p' m u, r ∈ flatten p m t := by
  cases t with
  | node o cs =>
    cases cs with
    | none => simp [Tree.children] at h
    | some ts =>
      obtain ⟨p', hp⟩ := flattenList_of_mem (by simpa [Tree.children] using h) (p ++ "/components/") m 0
      exact ⟨p', fun r hr => by simp only [flatten, flattenChildren]; exact List.mem_cons_of_mem _ (hp r hr)⟩

theorem data_mem_flatten (t : Tree O) (p : String) (m : Bool) : ∃ r ∈ flatten p m t, r.fields = t.data := by
  cases t with
  | node o cs => exact ⟨_, by simp only [flatten]; exact List.mem_cons_self, rfl⟩

theorem within_flatten {o q : O} (hw : Within o q) {t : Tree O} (ht : readTree (.obj o) = .ok t) (p : String) (m : Bool) :
    ∃ u p', readTree (.obj q) = .ok u ∧ ∀ r ∈ flatten p' m u, r ∈ flatten p m t := by
  induction hw with
  | self => exact ⟨t, p, ht, fun r hr => hr⟩
  | child _ hq ih =>
    obtain ⟨u, p', hu, hsub⟩ := ih
    obtain ⟨w, hw, hr⟩ := (readTree_obj hu).2 _ hq
    obtain ⟨p'', hp⟩ := flatten_of_child hw p' m
    exact ⟨w, p'', hr, fun r h => hsub r (hp r h)⟩

theorem nameComponents_raw (ns : String) (raw : List RawComponent) :
    (nameComponents ns raw).map (·.1) = raw := by
  have step : ∀ (raw : List RawComponent) acc,
      ((raw.foldl (nameStep ns) acc).1.reverse).map (·.1) = acc.1.reverse.map (·.1) ++ raw := by
    intro raw
    induction raw with
    | nil => intro acc; simp
    | cons r rs ih =>
      intro acc
      rw [List.foldl_cons, ih]
      have : (nameStep ns acc r).1.map (·.1) = r :: acc.1.map (·.1) := by
        unfold nameStep
        split
        · dsimp only
          split <;> simp
        · simp
      simp [List.map_reverse, this]
  simpa [nameComponents] using step raw ([], ∅)

/-- The components that the input holds: the one of `metadata`, the top-level ones, and all below them. -/
def InputComponent (fields q : O) : Prop :=
  ∃ o, Within o q ∧ ((objOf (fields.get? "metadata")).get? "component" = some (.obj o) ∨
    JV.obj o ∈ listOf (fields.get? "components"))

theorem components_cover (fields : O) (inputName : String)
    (readable : ∀ o, InputComponent fields o → ∃ t, readTree (.obj o) = .ok t) :
    ∀ q, InputComponent fields q → ∃ x ∈ (Ctx.of fields inputName).components, x.fields = q := by
  intro q ⟨o, hw, ho⟩
  obtain ⟨t, ht⟩ := readable o ⟨o, .self, ho⟩
  have hraw : ∃ r ∈ rawComponents fields, r.fields = q := by
    have finish : ∀ p m, ∃ r ∈ flatten p m t, r.fields = q := fun p m => by
      obtain ⟨u, p', hu, hsub⟩ := within_flatten hw ht p m
      obtain ⟨r, hr, hd⟩ := data_mem_flatten u p' m
      exact ⟨r, hsub r hr, hd.trans (readTree_obj hu).1⟩
    rcases ho with h | h
    · obtain ⟨r, hr, hq⟩ := finish "/metadata/component" true
      refine ⟨r, ?_, hq⟩
      simp only [rawComponents, h, ht, Except.toOption, Option.map, Option.getD, List.mem_append]
      exact Or.inl hr
    · have hm : t ∈ topComponents fields := by
        simp only [topComponents, List.mem_filterMap]
        exact ⟨_, h, by simp [ht, Except.toOption]⟩
      obtain ⟨p, hp⟩ := flattenList_of_mem hm "/components/" false 0
      obtain ⟨r, hr, hq⟩ := finish p false
      exact ⟨r, by simp only [rawComponents, List.mem_append]; exact Or.inr (hp r hr), hq⟩
  obtain ⟨r, hr, hq⟩ := hraw
  rw [← nameComponents_raw (namespaceOf fields inputName) (rawComponents fields), List.mem_map] at hr
  obtain ⟨⟨r', name, named⟩, hn, rfl⟩ := hr
  simp only [Ctx.of, List.mem_map]
  exact ⟨_, ⟨_, hn, rfl⟩, hq⟩

theorem heldElsewhere_cases (c : Ctx) (i : Item) (h : heldElsewhere c i = true) :
    (i.key = "bomFormat" ∧ i.value = .str "CycloneDX") ∨
    (i.key = "serialNumber" ∧ ∃ s, i.value = .str s ∧ isUuidUrn s = true ∧ c.nsBase = s ++ "#") ∨
    (i.key = "metadata" ∧ ∃ o, i.value = .obj o ∧ o ≠ []) ∨
    (i.key = "bom-ref" ∧ ∃ x s, i.owner = .component x ∧ i.value = .str s ∧ x.namedByRef = true ∧
      x.iri = c.nsBase ++ percentEncode s) := by
  obtain ⟨owner, key, value⟩ := i
  unfold heldElsewhere at h
  split at h <;> simp_all

end Bomsmith.CdxToSpdx3
