import Bomsmith.CdxToSpdx3.Rules
import Bomsmith.Proofs.JsonTree

namespace Bomsmith.CdxToSpdx3

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf Bomsmith.Model
open Bomsmith.Spdx2To3 (isA lit link)
open Bomsmith.Spdx2To3.Terms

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

inductive WithinBy (key : String) (o : O) : O → Prop where
  | self : WithinBy key o o
  | child {p q : O} : WithinBy key o p → .obj q ∈ listOf (p.get? key) → WithinBy key o q

abbrev Within : O → O → Prop := WithinBy "components"

theorem mem_readList {key : String} {vs : List V} {ts : List (Tree O)}
    (h : Tree.readList key (.ok : O → R O) vs = .ok ts) {v : V} (hv : v ∈ vs) :
    ∃ t ∈ ts, readTreeOf key v = .ok t := by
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

theorem readTree_obj {key : String} {o : O} {t : Tree O} (h : readTreeOf key (.obj o) = .ok t) :
    t.data = o ∧ ∀ q, JV.obj q ∈ listOf (o.get? key) → ∃ u ∈ t.children, readTreeOf key (.obj q) = .ok u := by
  simp only [readTreeOf, Tree.read, Tree.readChildren_eq, bind, Except.bind, pure, Except.pure] at h
  cases hg : o.get? key with
  | none =>
    simp [hg, optOf] at h
    subst h
    exact ⟨rfl, fun q hq => by simp [listOf] at hq⟩
  | some v =>
    cases v with
    | arr vs =>
      cases hl : Tree.readList key (.ok : O → R O) vs with
      | error e => simp [hg, optOf, Tree.readArray, hl, Except.map, Except.mapError] at h
      | ok ts =>
        simp [hg, optOf, Tree.readArray, hl, Except.map, Except.mapError] at h
        subst h
        refine ⟨rfl, fun q hq => ?_⟩
        exact mem_readList hl (by simpa [listOf] using hq)
    | _ => simp [hg, optOf, Tree.readArray, Except.map, Except.mapError] at h

theorem flattenList_of_mem {ts : List (Tree O)} {t : Tree O} (h : t ∈ ts) (key path : String) (m : Bool) (i : Nat) :
    ∃ p, ∀ r ∈ flatten key p m t, r ∈ flattenList key path m i ts := by
  induction ts generalizing i with
  | nil => cases h
  | cons u us ih =>
    simp only [flattenList, List.mem_append]
    cases h with
    | head => exact ⟨_, fun r hr => Or.inl hr⟩
    | tail _ hm =>
      obtain ⟨p, hp⟩ := ih hm (i + 1)
      exact ⟨p, fun r hr => Or.inr (hp r hr)⟩

theorem flatten_of_child {t u : Tree O} (h : u ∈ t.children) (key p : String) (m : Bool) :
    ∃ p', ∀ r ∈ flatten key p' m u, r ∈ flatten key p m t := by
  cases t with
  | node o cs =>
    cases cs with
    | none => simp [Tree.children] at h
    | some ts =>
      obtain ⟨p', hp⟩ := flattenList_of_mem (by simpa [Tree.children] using h) key s!"{p}/{key}/" m 0
      exact ⟨p', fun r hr => by simp only [flatten, flattenChildren]; exact List.mem_cons_of_mem _ (hp r hr)⟩

theorem data_mem_flatten (t : Tree O) (key p : String) (m : Bool) : ∃ r ∈ flatten key p m t, r.fields = t.data := by
  cases t with
  | node o cs => exact ⟨_, by simp only [flatten]; exact List.mem_cons_self, rfl⟩

theorem within_flatten {key : String} {o q : O} (hw : WithinBy key o q) {t : Tree O} (ht : readTreeOf key (.obj o) = .ok t) (p : String) (m : Bool) :
    ∃ u p', readTreeOf key (.obj q) = .ok u ∧ ∀ r ∈ flatten key p' m u, r ∈ flatten key p m t := by
  induction hw with
  | self => exact ⟨t, p, ht, fun r hr => hr⟩
  | child _ hq ih =>
    obtain ⟨u, p', hu, hsub⟩ := ih
    obtain ⟨w, hw, hr⟩ := (readTree_obj hu).2 _ hq
    obtain ⟨p'', hp⟩ := flatten_of_child hw key p' m
    exact ⟨w, p'', hr, fun r h => hsub r (hp r h)⟩

theorem nameAll_raw (ns : String) (seen : Std.HashSet String) (raw : List RawComponent) :
    (nameAll ns seen raw).1.reverse.map (·.1) = raw := by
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
  simpa [nameAll] using step raw ([], seen)

def InputComponent (fields q : O) : Prop :=
  ∃ o, Within o q ∧ ((objOf (fields.get? "metadata")).get? "component" = some (.obj o) ∨
    JV.obj o ∈ listOf (fields.get? "components"))

theorem components_cover (fields : O) (inputName : String)
    (readable : ∀ o, InputComponent fields o → ∃ t, readTree (.obj o) = .ok t) :
    ∀ q, InputComponent fields q → ∃ x ∈ (Ctx.of fields inputName).components, x.fields = q := by
  intro q ⟨o, hw, ho⟩
  obtain ⟨t, ht⟩ := readable o ⟨o, .self, ho⟩
  have hraw : ∃ r ∈ rawComponents fields, r.fields = q := by
    have finish : ∀ p m, ∃ r ∈ flatten "components" p m t, r.fields = q := fun p m => by
      obtain ⟨u, p', hu, hsub⟩ := within_flatten hw ht p m
      obtain ⟨r, hr, hd⟩ := data_mem_flatten u "components" p' m
      exact ⟨r, hsub r hr, hd.trans (readTree_obj hu).1⟩
    rcases ho with h | h
    · obtain ⟨r, hr, hq⟩ := finish "/metadata/component" true
      refine ⟨r, ?_, hq⟩
      simp only [rawComponents, h, ht, Except.toOption, Option.map, Option.getD, List.mem_append]
      exact Or.inl hr
    · have hm : t ∈ topComponents fields := by
        simp only [topComponents, topTrees, List.mem_filterMap]
        exact ⟨_, h, by simp [show readTreeOf "components" (.obj o) = .ok t from ht, Except.toOption]⟩
      obtain ⟨p, hp⟩ := flattenList_of_mem hm "components" "/components/" false 0
      obtain ⟨r, hr, hq⟩ := finish p false
      exact ⟨r, by simp only [rawComponents, List.mem_append]; exact Or.inr (hp r hr), hq⟩
  obtain ⟨r, hr, hq⟩ := hraw
  rw [← nameAll_raw (namespaceOf fields inputName) ∅ (rawComponents fields), List.mem_map] at hr
  obtain ⟨⟨r', name, named⟩, hn, rfl⟩ := hr
  simp only [Ctx.of, Ctx.within, List.mem_map]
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

def InputService (fields q : O) : Prop :=
  ∃ o, WithinBy "services" o q ∧ JV.obj o ∈ listOf (fields.get? "services")

theorem withOrderFreeName_fields (names : Std.HashMap String String) (r : RawComponent) :
    (withOrderFreeName names r).fields = r.fields := by
  unfold withOrderFreeName; split <;> rfl

theorem services_cover (fields : O) (inputName : String)
    (readable : ∀ o, InputService fields o → ∃ t, readTreeOf "services" (.obj o) = .ok t) :
    ∀ q, InputService fields q → ∃ x ∈ (Ctx.of fields inputName).services, x.fields = q := by
  intro q ⟨o, hw, ho⟩
  obtain ⟨t, ht⟩ := readable o ⟨o, .self, ho⟩
  have hm : t ∈ topTrees "services" fields := by
    simp only [topTrees, List.mem_filterMap]
    exact ⟨_, ho, by simp [ht, Except.toOption]⟩
  obtain ⟨p, hp⟩ := flattenList_of_mem hm "services" "/services/" false 0
  obtain ⟨u, p', hu, hsub⟩ := within_flatten hw ht p false
  obtain ⟨r, hr, hd⟩ := data_mem_flatten u "services" p' false
  have hraw : withOrderFreeName (orderFreeNamesOfTopServices fields) r ∈ rawServices fields :=
    List.mem_map_of_mem (hp r (hsub r hr))
  rw [← nameAll_raw (namespaceOf fields inputName)
    (nameAll (namespaceOf fields inputName) ∅ (rawComponents fields)).2 (rawServices fields), List.mem_map] at hraw
  obtain ⟨⟨r', name, named⟩, hn, hr'⟩ := hraw
  simp only [Ctx.of, Ctx.within, List.mem_map]
  refine ⟨_, ⟨_, hn, rfl⟩, ?_⟩
  simp only at hr' ⊢
  rw [hr', withOrderFreeName_fields]
  exact hd.trans (readTree_obj hu).1

theorem written_mem {c : Ctx} {key : String} {v : V} (h : (key, v) ∈ c.fields)
    (hk : heldElsewhere c ⟨.document, key, v⟩ = false) {t : Triple} (ht : t ∈ (documentRule c key v).triples) :
    t ∈ toSpdx3 c := by
  simp only [toSpdx3, List.mem_append, List.mem_flatMap]
  refine Or.inr ⟨⟨.document, key, v⟩, (items_cover c).1 (key, v) h, ?_⟩
  replace ht : t ∈ (written c ⟨.document, key, v⟩).triples := ht
  unfold rule
  generalize written c ⟨.document, key, v⟩ = w at ht ⊢
  simp only [hk, Bool.false_eq_true, ite_false]
  split
  · exact ht
  · exact List.mem_append_left _ ht

theorem services_kept (c : Ctx) (v : V) (h : ("services", v) ∈ c.fields) :
    ∀ x ∈ c.services, isA (.iri x.iri) C.package ∈ toSpdx3 c ∧
      (x.isNested = false → ∀ t ∈ keep x.iri "service" (.obj x.fields), t ∈ toSpdx3 c) := by
  intro x hx
  have sub : ∀ t ∈ serviceTriples c x, t ∈ toSpdx3 c := fun t ht =>
    written_mem h rfl (by
      show t ∈ (servicesRule c).triples
      unfold servicesRule
      split
      · simp_all
      · simp only [List.mem_append, List.mem_flatMap]
        exact Or.inl ⟨x, hx, ht⟩)
  refine ⟨sub _ (by simp [serviceTriples, element]), fun hn t ht => sub t ?_⟩
  simp [serviceTriples, hn, ht]

theorem dependencies_written (c : Ctx) (v : V) (h : ("dependencies", v) ∈ c.fields) (ds : List Dependency)
    (hr : readAs (asList Dependency.read) v = some ds) (d : Dependency) (hd : d ∈ ds)
    (frm : Target) (hf : c.target? d.ref = some frm) (ref : String) (href : ref ∈ d.dependsOn.getD [])
    (to : Target) (ht : c.target? ref = some to) :
    ∃ r, link (.iri r) P.«from» frm.iri ∈ toSpdx3 c ∧ link (.iri r) P.to to.iri ∈ toSpdx3 c ∧
      link (.iri r) P.relationshipType V.RelationshipType.dependsOn.iri ∈ toSpdx3 c := by
  have hto : to ∈ (d.dependsOn.getD []).filterMap c.target? := List.mem_filterMap.2 ⟨ref, href, ht⟩
  have h1 : (d.dependsOn.getD []).isEmpty = false := by
    cases hx : d.dependsOn.getD [] <;> simp_all
  have h2 : ((d.dependsOn.getD []).filterMap c.target?).isEmpty = false := by
    cases hx : (d.dependsOn.getD []).filterMap c.target? <;> simp_all
  have sub : ∀ t ∈ dependsOnTriples c frm.iri (d.dependsOn.getD [])
      (!(repeated (ds.filterMap fun d => (c.target? d.ref).map (·.iri))).contains frm.iri) ((firstCompleteness c).get? d.ref), t ∈ toSpdx3 c :=
    fun t hm => written_mem h rfl (by
      simp only [documentRule, dependenciesRule, hr, List.mem_flatMap]
      refine ⟨d, hd, ?_⟩
      simp only [dependencyTriples, hf, List.mem_append]
      exact Or.inl (Or.inr hm))
  refine ⟨c.generated ("relationship" :: frm.iri :: V.RelationshipType.dependsOn.iri ::
    ((d.dependsOn.getD []).filterMap c.target?).map (·.iri)), sub _ ?_, sub _ ?_, sub _ ?_⟩ <;>
    simp only [dependsOnTriples, h1, h2, relationship, relationshipIri, Bool.false_eq_true, ite_false, List.mem_append]
  · simp
  · exact Or.inr (Or.inl (Or.inr (List.mem_map.2 ⟨_, List.mem_map.2 ⟨to, hto, rfl⟩, rfl⟩)))
  · simp

theorem annotations_written (c : Ctx) (v : V) (h : ("annotations", v) ∈ c.fields) (xs : List Annotation)
    (hr : readAs (asList Annotation.read) v = some xs) (a : Annotation) (raw : V)
    (ha : (a, raw) ∈ xs.zip (listOf (some v))) (ref : String) (href : ref ∈ a.subjects)
    (s : Target) (hs : c.target? ref = some s) :
    ∃ i, isA (.iri i) C.annotation ∈ toSpdx3 c ∧ link (.iri i) P.subject s.iri ∈ toSpdx3 c ∧
      lit (.iri i) P.statement a.text ∈ toSpdx3 c := by
  have sub : ∀ t ∈ annotationTriples c (annotationParts c a raw), t ∈ toSpdx3 c := fun t hm =>
    written_mem h rfl (by
      simp only [documentRule, annotationsRule, hr, List.mem_flatMap, List.mem_map]
      exact ⟨_, ⟨(a, raw), ha, rfl⟩, hm⟩)
  have hmem : s ∈ (annotationParts c a raw).subjects.filterMap c.target? :=
    List.mem_filterMap.2 ⟨ref, href, hs⟩
  refine ⟨c.generated ("annotation" :: s.iri :: (annotationParts c a raw).key), sub _ ?_, sub _ ?_, sub _ ?_⟩ <;>
    simp only [annotationTriples, List.mem_flatMap] <;>
    refine ⟨s, hmem, ?_⟩ <;> simp [element, annotationParts]

theorem vulnerabilities_cover (fields : O) (inputName : String) :
    ∀ q, JV.obj q ∈ listOf (fields.get? "vulnerabilities") →
      ∃ x ∈ (Ctx.of fields inputName).vulnerabilities, x.fields = q := by
  intro q hq
  obtain ⟨i, hi⟩ := List.getElem?_of_mem hq
  have hraw : rawVulnerability (.obj q) i ∈ rawVulnerabilities fields := by
    simp only [rawVulnerabilities, List.mem_map]
    exact ⟨(.obj q, i), List.mem_zipIdx_iff_getElem?.2 hi, rfl⟩
  rw [← nameAll_raw (namespaceOf fields inputName) (nameAll (namespaceOf fields inputName)
    (nameAll (namespaceOf fields inputName) ∅ (rawComponents fields)).2 (rawServices fields)).2
    (rawVulnerabilities fields), List.mem_map] at hraw
  obtain ⟨⟨r', name, named⟩, hn, hr⟩ := hraw
  simp only [Ctx.of, Ctx.within, List.mem_map]
  exact ⟨_, ⟨_, hn, rfl⟩, congrArg RawComponent.fields hr⟩

theorem vulnerability_mem {c : Ctx} {v : V} (h : ("vulnerabilities", v) ∈ c.fields) {x : VulnerabilityElement}
    (hx : x ∈ c.vulnerabilities) {t : Triple} (ht : t ∈ vulnerabilityTriples c x) : t ∈ toSpdx3 c :=
  written_mem h rfl (by
    simp only [documentRule, vulnerabilitiesRule, List.mem_append, List.mem_flatMap]
    exact Or.inl ⟨x, hx, ht⟩)

theorem vulnerabilities_kept (c : Ctx) (v : V) (h : ("vulnerabilities", v) ∈ c.fields) :
    ∀ x ∈ c.vulnerabilities, isA (.iri x.iri) Class.security_Vulnerability.iri ∈ toSpdx3 c ∧
      ∀ t ∈ keep x.iri "vulnerability" (.obj x.fields), t ∈ toSpdx3 c := fun x hx =>
  ⟨vulnerability_mem h hx (by simp [vulnerabilityTriples, element]),
   fun t ht => vulnerability_mem h hx (by simp [vulnerabilityTriples, ht])⟩

theorem affects_silent (c : Ctx) (iri : String) (v : Vulnerability)
    (hv : vexStatus? v = none ∨ vexStatus? v = some .affected)
    (h : ∀ a ∈ v.affects.getD [], listOf a.versions ≠ [] ∧ ∀ x ∈ listOf a.versions,
      strOf (objOf (some x)) "status" = some "unaffected" ∨ strOf (objOf (some x)) "status" = some "unknown") :
    affectsTriples c iri v = [] := by
  have silent : (v.affects.getD []).filter (statesRelationship v) = [] := by
    refine List.filter_eq_nil_iff.2 fun a ha => ?_
    obtain ⟨hne, hall⟩ := h a ha
    have hn : noVersionIsAffected a = true := by
      simp only [noVersionIsAffected, Bool.and_eq_true, List.all_eq_true]
      refine ⟨by simpa using hne, fun x hx => ?_⟩
      rcases hall x hx with e | e <;> simp [e]
    rcases hv with e | e <;> simp [statesRelationship, e, hn]
  rcases hv with e | e <;> simp [affectsTriples, silent, e]

theorem affects_written (c : Ctx) (v : V) (h : ("vulnerabilities", v) ∈ c.fields) (x : VulnerabilityElement)
    (hx : x ∈ c.vulnerabilities) (y : Vulnerability) (hr : (Vulnerability.readObj x.fields).toOption = some y)
    (a : Affected) (ha : a ∈ y.affects.getD []) (hs : statesRelationship y a = true) (to : Target) (hto : c.target? a.ref = some to) :
    match vexStatus? y with
    | some status => ∃ r, isA (.iri r) status.toClass.iri ∈ toSpdx3 c ∧ link (.iri r) P.«from» x.iri ∈ toSpdx3 c ∧
        link (.iri r) P.relationshipType status.toRelationshipType.iri ∈ toSpdx3 c ∧
        link (.iri r) P.to to.iri ∈ toSpdx3 c
    | none => ∃ r, isA (.iri r) C.relationship ∈ toSpdx3 c ∧ link (.iri r) P.«from» to.iri ∈ toSpdx3 c ∧
        link (.iri r) P.relationshipType V.RelationshipType.hasAssociatedVulnerability.iri ∈ toSpdx3 c ∧
        link (.iri r) P.to x.iri ∈ toSpdx3 c := by
  have ht : to ∈ ((y.affects.getD []).filter (statesRelationship y)).filterMap (c.target? ·.ref) :=
    List.mem_filterMap.2 ⟨a, List.mem_filter.2 ⟨ha, hs⟩, hto⟩
  have sub : ∀ t ∈ affectsTriples c x.iri y, t ∈ toSpdx3 c := fun t hm =>
    vulnerability_mem h hx (by simp only [vulnerabilityTriples, hr, List.mem_append]; exact Or.inr (Or.inr hm))
  unfold affectsTriples at sub
  cases hv : vexStatus? y with
  | none =>
    simp only [hv, List.mem_append, List.mem_flatMap] at sub
    refine ⟨relationshipIri c to.iri V.RelationshipType.hasAssociatedVulnerability [x.iri], ?_, ?_, ?_, ?_⟩ <;>
      exact sub _ (Or.inr ⟨to, ht, by simp [relationship, element]⟩)
  | some status =>
    have hne : (((y.affects.getD []).filter (statesRelationship y)).filterMap (c.target? ·.ref)).isEmpty = false := by
      cases hx : ((y.affects.getD []).filter (statesRelationship y)).filterMap (c.target? ·.ref) with
      | nil => rw [hx] at ht; cases ht
      | cons => rfl
    simp only [hv, hne, List.mem_append, Bool.false_eq_true, ite_false] at sub
    refine ⟨relationshipIri c x.iri status.toRelationshipType ((((y.affects.getD []).filter (statesRelationship y)).filterMap (c.target? ·.ref)).map (·.iri)), ?_, ?_, ?_, ?_⟩ <;>
      refine sub _ (Or.inr (Or.inl ?_)) <;> simp only [relationship, element, List.mem_append]
    · simp
    · simp
    · simp
    · exact Or.inl (Or.inr (List.mem_map.2 ⟨_, List.mem_map.2 ⟨to, ht, rfl⟩, rfl⟩))

end Bomsmith.CdxToSpdx3
