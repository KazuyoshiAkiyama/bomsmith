import Bomsmith.Sparql.Eval

namespace Bomsmith.Sparql

open Bomsmith.Rdf

theorem mem_groupBy (key : Triple → Term) (g : Graph) (k : Term) (x : Triple) :
    x ∈ (groupBy key g).getD k [] ↔ x ∈ g ∧ key x = k := by
  induction g with
  | nil => simp [groupBy]
  | cons t g ih =>
    simp only [groupBy, List.foldr_cons] at ih ⊢
    rw [Std.HashMap.getD_insert]
    by_cases h : key t = k
    · subst h
      simp only [beq_self_eq_true, ↓reduceIte, List.mem_cons, ih]
      constructor
      · rintro (rfl | ⟨h, e⟩)
        · exact ⟨.inl rfl, rfl⟩
        · exact ⟨.inr h, e⟩
      · rintro ⟨rfl | h, e⟩
        · exact .inl rfl
        · exact .inr ⟨h, e⟩
    · simp only [beq_iff_eq, h, ↓reduceIte, ih, List.mem_cons]
      constructor
      · rintro ⟨h, e⟩; exact ⟨.inr h, e⟩
      · rintro ⟨rfl | h', e⟩
        · exact absurd e h
        · exact ⟨h', e⟩

theorem mapping_append (a b : Bindings) : Bindings.mapping (a ++ b) = Mapping.merge a.mapping b.mapping := by
  funext v; simp [Bindings.mapping, Mapping.merge, List.lookup_append]

theorem mapping_cons (v : String) (t : Term) (b : Bindings) :
    Bindings.mapping ((v, t) :: b) = Mapping.set b.mapping v t := by
  funext w
  simp only [Bindings.mapping, Mapping.set, List.lookup_cons]
  by_cases h : w = v
  · simp [h]
  · simp [h, beq_false_of_ne h]

theorem mapping_filter (vs : List String) (b : Bindings) :
    Bindings.mapping (b.filter (vs.contains ·.1)) = Mapping.only vs b.mapping := by
  funext w
  induction b with
  | nil => simp [Bindings.mapping, Mapping.only]
  | cons x b ih =>
    obtain ⟨v, t⟩ := x
    simp only [Bindings.mapping, Mapping.only] at ih ⊢
    by_cases hv : v ∈ vs
    · rw [List.filter_cons_of_pos (by simpa using hv), List.lookup_cons, List.lookup_cons]
      by_cases h : w = v
      · subst h; simp [hv]
      · simp only [beq_false_of_ne h, ih]
    · rw [List.filter_cons_of_neg (by simpa using hv), ih, List.lookup_cons]
      by_cases h : w = v
      · subst h; simp [hv]
      · simp only [beq_false_of_ne h]

theorem agree_iff (a b : Bindings) : a.agree b = true ↔ Mapping.Compatible a.mapping b.mapping := by
  simp only [Bindings.agree, List.all_eq_true, Mapping.Compatible, Bindings.mapping]
  constructor
  · intro h v s t hs ht
    have hm : ∃ u, (v, u) ∈ a := by
      clear h
      induction a with
      | nil => simp at hs
      | cons x a ih =>
        obtain ⟨w, u⟩ := x
        rw [List.lookup_cons] at hs
        by_cases e : v = w
        · subst e; exact ⟨u, List.mem_cons_self⟩
        · simp only [beq_false_of_ne e] at hs
          obtain ⟨u', hu⟩ := ih hs
          exact ⟨u', List.mem_cons_of_mem _ hu⟩
    obtain ⟨u, hu⟩ := hm
    have := h _ hu
    simp only [hs, ht] at this
    exact eq_of_beq this
  · intro h x _
    split
    · rename_i s t hs ht
      exact beq_iff_eq.2 (h x.1 s t hs ht)
    · rfl

theorem Slot.unify_sound {b c : Bindings} {x : Term} {s : Slot} (h : s.unify b x = some c) :
    Mapping.Le b.mapping c.mapping ∧ s.inst c.mapping = some x ∧
      ∀ v, c.mapping v ≠ none → b.mapping v ≠ none ∨ v ∈ s.vars := by
  cases s with
  | term t =>
    simp only [Slot.unify] at h
    split at h <;> cases h
    rename_i e
    exact ⟨fun _ _ h => h, by simp [Slot.inst, e], fun v hv => .inl hv⟩
  | var v =>
    simp only [Slot.unify] at h
    split at h
    · rename_i t ht
      split at h <;> cases h
      rename_i e
      exact ⟨fun _ _ h => h, by simpa [Slot.inst, Bindings.mapping, e] using ht, fun v hv => .inl hv⟩
    · rename_i hn
      cases h
      rw [mapping_cons]
      refine ⟨fun w t hw => ?_, by simp [Slot.inst, Mapping.set], fun w hw => ?_⟩
      · by_cases e : w = v
        · subst e; simp only [Bindings.mapping] at hw; rw [hn] at hw; cases hw
        · simpa [Mapping.set, e] using hw
      · by_cases e : w = v
        · exact .inr (by simp [Slot.vars, e])
        · exact .inl (by simpa [Mapping.set, e] using hw)

theorem Slot.unify_complete {b : Bindings} {x : Term} {s : Slot} {μ : Mapping}
    (hb : Mapping.Le b.mapping μ) (hs : s.inst μ = some x) :
    ∃ c, s.unify b x = some c ∧ Mapping.Le c.mapping μ := by
  cases s with
  | term t =>
    simp only [Slot.inst, Option.some.injEq] at hs
    exact ⟨b, by simp [Slot.unify, hs], hb⟩
  | var v =>
    simp only [Slot.inst] at hs
    cases hl : b.lookup v with
    | some t =>
      have := hb v t hl
      rw [hs] at this; cases this
      exact ⟨b, by simp [Slot.unify, hl], hb⟩
    | none =>
      refine ⟨(v, x) :: b, by simp [Slot.unify, hl], ?_⟩
      rw [mapping_cons]
      intro w t hw
      by_cases e : w = v
      · subst e; simp [Mapping.set] at hw; rw [hs, hw]
      · exact hb w t (by simpa [Mapping.set, e] using hw)

theorem Verb.unify_sound {b c : Bindings} {p : String} {s : Verb} (h : s.unify b p = some c) :
    Mapping.Le b.mapping c.mapping ∧ s.Allows c.mapping p ∧
      ∀ v, c.mapping v ≠ none → b.mapping v ≠ none ∨ v ∈ s.vars := by
  cases s with
  | anyOf iris =>
    simp only [Verb.unify] at h
    split at h <;> cases h
    rename_i e
    exact ⟨fun _ _ h => h, e, fun v hv => .inl hv⟩
  | var v => exact Slot.unify_sound (s := .var v) h

theorem Verb.unify_complete {b : Bindings} {p : String} {s : Verb} {μ : Mapping}
    (hb : Mapping.Le b.mapping μ) (hs : s.Allows μ p) :
    ∃ c, s.unify b p = some c ∧ Mapping.Le c.mapping μ := by
  cases s with
  | anyOf iris => exact ⟨b, by simp only [Verb.Allows] at hs; simp [Verb.unify, hs], hb⟩
  | var v => exact Slot.unify_complete (s := .var v) hb hs

theorem Mapping.Le.trans {a b c : Mapping} (h : a.Le b) (k : b.Le c) : a.Le c := fun v t e => k v t (h v t e)

theorem Slot.inst_mono {m μ : Mapping} (h : m.Le μ) {s : Slot} {x : Term} (e : s.inst m = some x) :
    s.inst μ = some x := by
  cases s with
  | term t => exact e
  | var v => exact h v x e

theorem Verb.allows_mono {m μ : Mapping} (h : m.Le μ) {s : Verb} {p : String} (e : s.Allows m p) :
    s.Allows μ p := by
  cases s with
  | anyOf iris => exact e
  | var v => exact h v _ e

theorem TriplePattern.matches_mono {m μ : Mapping} (h : m.Le μ) {t : TriplePattern} {x : Triple}
    (e : t.MatchesTriple m x) : t.MatchesTriple μ x :=
  ⟨Slot.inst_mono h e.1, Verb.allows_mono h e.2.1, Slot.inst_mono h e.2.2⟩

theorem TriplePattern.unify_sound {b c : Bindings} {t : TriplePattern} {x : Triple} (h : t.unify b x = some c) :
    Mapping.Le b.mapping c.mapping ∧ t.MatchesTriple c.mapping x ∧
      ∀ v, c.mapping v ≠ none → b.mapping v ≠ none ∨ v ∈ t.vars := by
  simp only [TriplePattern.unify, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨e, h₁, d, h₂, h₃⟩ := h
  obtain ⟨l₁, i₁, d₁⟩ := Slot.unify_sound h₁
  obtain ⟨l₂, i₂, d₂⟩ := Verb.unify_sound h₂
  obtain ⟨l₃, i₃, d₃⟩ := Slot.unify_sound h₃
  refine ⟨(l₁.trans l₂).trans l₃, ⟨Slot.inst_mono (l₂.trans l₃) i₁, Verb.allows_mono l₃ i₂, i₃⟩, fun v hv => ?_⟩
  simp only [TriplePattern.vars, List.mem_append]
  rcases d₃ v hv with h | h
  · rcases d₂ v h with h | h
    · rcases d₁ v h with h | h
      · exact .inl h
      · exact .inr (.inl (.inl h))
    · exact .inr (.inl (.inr h))
  · exact .inr (.inr h)

theorem TriplePattern.unify_complete {b : Bindings} {t : TriplePattern} {x : Triple} {μ : Mapping}
    (hb : Mapping.Le b.mapping μ) (h : t.MatchesTriple μ x) :
    ∃ c, t.unify b x = some c ∧ Mapping.Le c.mapping μ := by
  obtain ⟨c₁, e₁, l₁⟩ := Slot.unify_complete hb h.1
  obtain ⟨c₂, e₂, l₂⟩ := Verb.unify_complete l₁ h.2.1
  obtain ⟨c₃, e₃, l₃⟩ := Slot.unify_complete l₂ h.2.2
  exact ⟨c₃, by simp [TriplePattern.unify, e₁, e₂, e₃], l₃⟩

theorem mem_candidates {g : Graph} {b : Bindings} {t : TriplePattern} {x : Triple} :
    (x ∈ (index g).candidates b t → x ∈ g) ∧
      ((t.unify b x).isSome → x ∈ g → x ∈ (index g).candidates b t) := by
  have key {s : Slot} {y u : Term} {b c : Bindings} (h : s.unify b y = some c) (e : s.inst b.mapping = some u) : y = u := by
    obtain ⟨l, i, _⟩ := Slot.unify_sound h
    have := Slot.inst_mono l e
    rw [i] at this; exact Option.some.inj this
  unfold Index.candidates
  split
  · rename_i s o hs
    simp only [index, mem_groupBy]
    refine ⟨And.left, fun hu hx => ⟨hx, ?_⟩⟩
    obtain ⟨c, hc⟩ := Option.isSome_iff_exists.1 hu
    simp only [TriplePattern.unify, Option.bind_eq_bind, Option.bind_eq_some_iff] at hc
    obtain ⟨_, h₁, _⟩ := hc
    exact key h₁ hs
  · rename_i o _ ho
    simp only [index, mem_groupBy]
    refine ⟨And.left, fun hu hx => ⟨hx, ?_⟩⟩
    obtain ⟨c, hc⟩ := Option.isSome_iff_exists.1 hu
    simp only [TriplePattern.unify, Option.bind_eq_bind, Option.bind_eq_some_iff] at hc
    obtain ⟨e, h₁, d, h₂, h₃⟩ := hc
    exact key h₃ (Slot.inst_mono ((Slot.unify_sound h₁).1.trans (Verb.unify_sound h₂).1) ho)
  · exact ⟨id, fun _ h => h⟩

theorem Mapping.ext_le {m μ : Mapping} (h : m.Le μ) (k : ∀ v, μ v ≠ none → m v ≠ none) : m = μ := by
  funext v
  cases e : m v with
  | some t => exact (h v t e).symm
  | none =>
    cases e' : μ v with
    | none => rfl
    | some t => exact absurd e (k v (by simp [e']))

theorem bgp_iff (g : Graph) (ts : List TriplePattern) : ∀ (b : Bindings) (μ : Mapping),
    (∃ c ∈ (index g).bgp ts b, c.mapping = μ) ↔
      Mapping.Le b.mapping μ ∧ (∀ v, μ v ≠ none → b.mapping v ≠ none ∨ v ∈ ts.flatMap (·.vars)) ∧
        ∀ t ∈ ts, ∃ x ∈ g, t.MatchesTriple μ x := by
  induction ts with
  | nil =>
    intro b μ
    simp only [Index.bgp, List.mem_singleton, exists_eq_left, List.flatMap_nil, List.not_mem_nil, or_false,
      false_implies, implies_true, and_true]
    constructor
    · rintro rfl; exact ⟨fun _ _ h => h, fun _ h => h⟩
    · rintro ⟨h, k⟩; exact Mapping.ext_le h k
  | cons t ts ih =>
    intro b μ
    simp only [Index.bgp, List.mem_flatMap (f := (index g).bgp ts), List.mem_filterMap]
    constructor
    · rintro ⟨c, ⟨d, ⟨x, hx, hd⟩, hc⟩, rfl⟩
      obtain ⟨l, m, dom⟩ := TriplePattern.unify_sound hd
      obtain ⟨l', dom', all⟩ := (ih d c.mapping).1 ⟨c, hc, rfl⟩
      refine ⟨l.trans l', fun v hv => ?_, fun u hu => ?_⟩
      · rcases dom' v hv with h | h
        · rcases dom v h with h | h
          · exact .inl h
          · exact .inr (List.mem_flatMap.2 ⟨t, List.mem_cons_self, h⟩)
        · obtain ⟨u, hu, hv⟩ := List.mem_flatMap.1 h
          exact .inr (List.mem_flatMap.2 ⟨u, List.mem_cons_of_mem _ hu, hv⟩)
      · rcases List.mem_cons.1 hu with rfl | hu
        · exact ⟨x, mem_candidates.1 hx, TriplePattern.matches_mono l' m⟩
        · exact all u hu
    · rintro ⟨l, dom, all⟩
      obtain ⟨x, hx, m⟩ := all t List.mem_cons_self
      obtain ⟨d, hd, ld⟩ := TriplePattern.unify_complete l m
      obtain ⟨lb, md, _⟩ := TriplePattern.unify_sound hd
      have bound : ∀ v ∈ t.vars, d.mapping v ≠ none := by
        intro v hv
        have slot {s : Slot} {y : Term} (h : s.inst d.mapping = some y) (hv : v ∈ s.vars) : d.mapping v ≠ none := by
          cases s <;> simp_all [Slot.vars, Slot.inst]
        simp only [TriplePattern.vars, List.mem_append] at hv
        rcases hv with (hv | hv) | hv
        · exact slot md.1 hv
        · cases hw : t.verb with
          | anyOf _ => rw [hw] at hv; simp [Verb.vars] at hv
          | var w =>
            have := md.2.1
            rw [hw] at hv this
            simp only [Verb.vars, List.mem_singleton] at hv
            subst hv
            simp only [Verb.Allows] at this
            simp [this]
        · exact slot md.2.2 hv
      obtain ⟨c, hc, e⟩ := (ih d μ).2 ⟨ld, fun v hv => by
        rcases dom v hv with h | h
        · obtain ⟨u, hu⟩ := Option.ne_none_iff_exists'.1 h
          exact .inl (by simp [lb v u hu])
        · obtain ⟨u, hu, hv⟩ := List.mem_flatMap.1 h
          rcases List.mem_cons.1 hu with rfl | hu
          · exact .inl (bound v hv)
          · exact .inr (List.mem_flatMap.2 ⟨u, hu, hv⟩), fun u hu => all u (List.mem_cons_of_mem _ hu)⟩
      exact ⟨c, ⟨d, ⟨x, mem_candidates.2 (by simp [hd]) hx, hd⟩, hc⟩, e⟩

theorem MatchesTriple_congr {m μ : Mapping} {t : TriplePattern} {x : Triple} (h : ∀ v ∈ t.vars, m v = μ v)
    (e : t.MatchesTriple m x) : t.MatchesTriple μ x := by
  have slot {s : Slot} (hs : ∀ v ∈ s.vars, m v = μ v) : s.inst μ = s.inst m := by
    cases s <;> simp_all [Slot.vars, Slot.inst]
  simp only [TriplePattern.vars, List.mem_append] at h
  refine ⟨slot (fun v hv => h v (.inl (.inl hv))) ▸ e.1, ?_, slot (fun v hv => h v (.inr hv)) ▸ e.2.2⟩
  have hv := fun v hv => h v (.inl (.inr hv))
  have k := e.2.1
  cases hw : t.verb with
  | anyOf iris => rw [hw] at k; exact k
  | var w => rw [hw] at k hv; exact (hv w (by simp [Verb.vars])).symm.trans k

theorem join_bgp_iff (g : Graph) (env : Env) (ts : List TriplePattern) (m b : Bindings) (μ : Mapping) :
    (∃ c ∈ (if m.agree b then (index g).bgp ts (m ++ b) else []), c.mapping = μ) ↔
      ∃ n, (Pattern.bgp ts).Solution g env b.mapping n ∧ Mapping.Compatible m.mapping n ∧ μ = Mapping.merge m.mapping n := by
  constructor
  · rintro ⟨c, hc, rfl⟩
    split at hc
    · rename_i ha
      have ha := (agree_iff m b).1 ha
      obtain ⟨le, dom, all⟩ := (bgp_iff g ts (m ++ b) c.mapping).1 ⟨c, hc, rfl⟩
      rw [mapping_append] at le dom
      have lm : Mapping.Le m.mapping c.mapping := fun v t h => le v t (by simp [Mapping.merge, h])
      have lb : Mapping.Le b.mapping c.mapping := fun v t h => le v t (by
        cases e : m.mapping v with
        | none => simp [Mapping.merge, e, h]
        | some s => simp [Mapping.merge, e, ha v s t e h])
      let n : Mapping := fun v => if b.mapping v ≠ none ∨ v ∈ ts.flatMap (·.vars) then c.mapping v else none
      have ln : Mapping.Le n c.mapping := fun v t h => by
        simp only [n] at h; split at h
        · exact h
        · cases h
      refine ⟨n, ⟨fun v t h => ?_, fun v hv => ?_, fun t ht => ?_⟩, fun v s t hs ht => ?_, ?_⟩
      · simp only [n, h, ne_eq, reduceCtorEq, not_false_eq_true, true_or, ↓reduceIte]; exact lb v t h
      · simp only [n] at hv; split at hv
        · assumption
        · exact absurd rfl hv
      · obtain ⟨x, hx, k⟩ := all t ht
        refine ⟨x, hx, MatchesTriple_congr (fun v hv => ?_) k⟩
        simp only [n]; rw [ite_eq_left (.inr (List.mem_flatMap.2 ⟨t, ht, hv⟩))]
      · exact Option.some.inj ((lm v s hs).symm.trans (ln v t ht))
      · funext v
        cases e : m.mapping v with
        | some s => simp [Mapping.merge, e, lm v s e]
        | none =>
          simp only [Mapping.merge, e, Option.none_or, n]
          split
          · rfl
          · rename_i h
            cases hc' : c.mapping v with
            | none => rfl
            | some t =>
              have := dom v (by simp [hc'])
              simp only [Mapping.merge, e, Option.none_or] at this
              exact absurd this h
    · cases hc
  · rintro ⟨n, ⟨le, dom, all⟩, k, rfl⟩
    have ha : m.agree b = true := (agree_iff m b).2 fun v s t hs ht => k v s t hs (le v t ht)
    have ln : Mapping.Le n (Mapping.merge m.mapping n) := fun v t h => by
      cases e : m.mapping v with
      | none => simp [Mapping.merge, e, h]
      | some s => simp [Mapping.merge, e, k v s t e h]
    rw [ite_eq_left ha]
    refine (bgp_iff g ts (m ++ b) _).2 ⟨?_, fun v hv => ?_, fun t ht => ?_⟩
    · rw [mapping_append]
      intro v t h
      cases e : m.mapping v with
      | some s => simpa [Mapping.merge, e] using h
      | none => simp only [Mapping.merge, e, Option.none_or] at h ⊢; exact le v t h
    · rw [mapping_append]
      cases e : m.mapping v with
      | some s => exact .inl (by simp [Mapping.merge, e])
      | none =>
        simp only [Mapping.merge, e, Option.none_or] at hv ⊢
        exact dom v hv
    · obtain ⟨x, hx, h⟩ := all t ht
      exact ⟨x, hx, TriplePattern.matches_mono ln h⟩

theorem eval_iff (g : Graph) (env : Env) (p : Pattern) : ∀ (b : Bindings) (μ : Mapping),
    (∃ c ∈ p.eval (index g) env b, c.mapping = μ) ↔ p.Solution g env b.mapping μ := by
  induction p with
  | bgp ts => exact fun b μ => bgp_iff g ts b μ
  | join p q ihp ihq =>
    intro b μ
    by_cases hq : ∃ ts, q = .bgp ts
    · obtain ⟨ts, rfl⟩ := hq
      simp only [Pattern.eval, List.mem_flatMap]
      constructor
      · rintro ⟨c, ⟨m, hm, hc⟩, e⟩
        obtain ⟨n, hn, k, e⟩ := (join_bgp_iff g env ts m b μ).1 ⟨c, hc, e⟩
        exact ⟨m.mapping, n, (ihp b _).1 ⟨m, hm, rfl⟩, hn, k, e⟩
      · rintro ⟨m', n, hm', hn, k, e⟩
        obtain ⟨m, hm, rfl⟩ := (ihp b _).2 hm'
        obtain ⟨c, hc, e⟩ := (join_bgp_iff g env ts m b μ).2 ⟨n, hn, k, e⟩
        exact ⟨c, ⟨m, hm, hc⟩, e⟩
    rw [Pattern.eval.eq_3 (index g) env b p q fun ts h => hq ⟨ts, h⟩]
    simp only [Pattern.Solution, List.mem_flatMap, List.mem_map, List.mem_filter, agree_iff]
    constructor
    · rintro ⟨_, ⟨m, hm, n, ⟨hn, k⟩, rfl⟩, rfl⟩
      exact ⟨m.mapping, n.mapping, (ihp b _).1 ⟨m, hm, rfl⟩, (ihq b _).1 ⟨n, hn, rfl⟩, k, mapping_append m n⟩
    · rintro ⟨m', n', hm', hn', k, rfl⟩
      obtain ⟨m, hm, rfl⟩ := (ihp b _).2 hm'
      obtain ⟨n, hn, rfl⟩ := (ihq b _).2 hn'
      exact ⟨_, ⟨m, hm, n, ⟨hn, k⟩, rfl⟩, mapping_append m n⟩
  | union p q ihp ihq =>
    intro b μ
    simp only [Pattern.eval, Pattern.Solution, List.mem_append, ← ihp, ← ihq, or_and_right, exists_or]
  | filter e p ih =>
    intro b μ
    simp only [Pattern.eval, Pattern.Solution, List.mem_filter, ← ih]
    constructor
    · rintro ⟨c, ⟨h, k⟩, rfl⟩; exact ⟨⟨c, h, rfl⟩, k⟩
    · rintro ⟨⟨c, h, rfl⟩, k⟩; exact ⟨c, ⟨h, k⟩, rfl⟩
  | filterExists positive inner p ihi ih =>
    intro b μ
    simp only [Pattern.eval, Pattern.Solution, List.mem_filter, ← ih]
    have test (c : Bindings) : (!(inner.eval (index g) env (c ++ b)).isEmpty == positive) = true ↔
        ((∃ ν, inner.Solution g env (Mapping.merge c.mapping b.mapping) ν) ↔ positive = true) := by
      rw [← mapping_append]
      simp only [← ihi]
      cases h : inner.eval (index g) env (c ++ b) with
      | nil => cases positive <;> simp
      | cons d l =>
        have : ∃ ν, ∃ e ∈ d :: l, Bindings.mapping e = ν := ⟨_, d, List.mem_cons_self, rfl⟩
        cases positive <;> simp
    constructor
    · rintro ⟨c, ⟨h, k⟩, rfl⟩; exact ⟨⟨c, h, rfl⟩, (test c).1 k⟩
    · rintro ⟨⟨c, h, rfl⟩, k⟩; exact ⟨c, ⟨h, (test c).2 k⟩, rfl⟩
  | extend p v e ih =>
    intro b μ
    simp only [Pattern.eval, Pattern.Solution, List.mem_map]
    have same (c : Bindings) : Bindings.mapping (match e.eval env c.mapping with
        | some t => (v, t) :: c
        | none => c) = match e.eval env c.mapping with
        | some t => c.mapping.set v t
        | none => c.mapping := by
      split <;> simp [mapping_cons]
    constructor
    · rintro ⟨_, ⟨c, h, rfl⟩, rfl⟩; exact ⟨c.mapping, (ih b _).1 ⟨c, h, rfl⟩, same c⟩
    · rintro ⟨m, h', rfl⟩
      obtain ⟨c, h, rfl⟩ := (ih b m).2 h'
      exact ⟨_, ⟨c, h, rfl⟩, same c⟩
  | project vs p ih =>
    intro b μ
    simp only [Pattern.eval, Pattern.Solution, List.mem_map]
    constructor
    · rintro ⟨_, ⟨c, h, rfl⟩, rfl⟩; exact ⟨c.mapping, (ih b _).1 ⟨c, h, rfl⟩, mapping_filter vs c⟩
    · rintro ⟨m, h', rfl⟩
      obtain ⟨c, h, rfl⟩ := (ih b m).2 h'
      exact ⟨_, ⟨c, h, rfl⟩, mapping_filter vs c⟩

end Bomsmith.Sparql
