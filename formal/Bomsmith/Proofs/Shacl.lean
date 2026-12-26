import Bomsmith.Shacl.Eval
import Bomsmith.Proofs.Sparql

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

theorem mem_objects (g : Graph) (s : Term) (p : String) (o : Term) :
    o ∈ objects (index g) s p ↔ ⟨s, p, o⟩ ∈ g := by
  simp only [objects, index, List.mem_filterMap, mem_groupBy]
  constructor
  · rintro ⟨⟨s', p', o'⟩, ⟨h, e⟩, k⟩
    simp only at e k
    subst e
    split at k <;> cases k
    rename_i e; exact e ▸ h
  · intro h; exact ⟨_, ⟨h, rfl⟩, by simp⟩

theorem mem_reach (g : Graph) (ps : List String) : ∀ (at_ : List Term) (v : Term),
    v ∈ reach (index g) ps at_ ↔ ∃ a ∈ at_, Reaches g ps a v := by
  induction ps with
  | nil => intro at_ v; simp [reach, Reaches]
  | cons p ps ih =>
    intro at_ v
    simp only [reach, ih, List.mem_flatMap, mem_objects, Reaches]
    constructor
    · rintro ⟨m, ⟨a, h, k⟩, r⟩; exact ⟨a, h, m, k, r⟩
    · rintro ⟨a, h, m, k, r⟩; exact ⟨m, ⟨a, h, k⟩, r⟩

theorem dedupe_eq (l : List Term) : eraseDupsFast ∅ l = l.eraseDups := by
  have : (l.filter fun a => !(∅ : Std.HashSet Term).contains a) = l := by simp
  rw [eraseDupsFast_eq, this]

theorem nodup_eraseDups : ∀ (n : Nat) (l : List Term), l.length ≤ n → l.eraseDups.Nodup
  | _, [], _ => by simp
  | n + 1, a :: l, h => by
    rw [List.eraseDups_cons, List.nodup_cons]
    refine ⟨by simp [List.mem_eraseDups], nodup_eraseDups n _ ?_⟩
    have := List.length_filter_le (fun b => !b == a) l
    simp only [List.length_cons] at h
    omega

theorem mem_map_filter {α β : Type} {l : List α} {p : α → Bool} {f : α → β} {r : β} :
    r ∈ (l.filter p).map f ↔ ∃ v, v ∈ l ∧ p v = true ∧ r = f v := by
  simp only [List.mem_map, List.mem_filter, and_assoc]
  exact exists_congr fun v => and_congr_right fun _ => and_congr_right fun _ => eq_comm

theorem valueNodes_lists (w : World) (path : List String) (focus : Term) :
    ListsValueNodesOnce w path focus (valueNodes w.ready path focus) := by
  refine ⟨?_, fun v => ?_⟩
  · rw [valueNodes, dedupe_eq]; exact nodup_eraseDups _ _ (Nat.le_refl _)
  · rw [valueNodes, dedupe_eq, List.mem_eraseDups]
    simp [World.ready, mem_reach]

theorem mem_valueNodes (w : World) (path : List String) (focus v : Term) :
    v ∈ valueNodes w.ready path focus ↔ Reaches w.data path focus v := (valueNodes_lists w path focus).2 v

theorem lists_length {w : World} {path : List String} {focus : Term} {l : List Term} (h : ListsValueNodesOnce w path focus l) :
    l.length = (valueNodes w.ready path focus).length := by
  refine List.Perm.length_eq ?_
  refine (List.perm_ext_iff_of_nodup h.1 (valueNodes_lists w path focus).1).2 fun v => ?_
  rw [h.2, mem_valueNodes]

theorem instance_iff (w : World) (v : Term) (c : String) : w.ready.instance? v c = true ↔ w.Instance v c := by
  simp only [Ready.instance?, World.ready, List.any_eq_true, mem_groupBy, List.mem_filter, decide_eq_true_eq, World.Instance]
  constructor
  · rintro ⟨⟨s, p, o⟩, ⟨⟨h, rfl⟩, rfl⟩, k⟩
    split at k
    · rename_i t e
      simp only at e; subst e
      exact ⟨t, h, by simpa using k⟩
    · cases k
  · rintro ⟨t, h, k⟩; exact ⟨_, ⟨⟨h, rfl⟩, rfl⟩, by simpa using k⟩

theorem isEmpty_iff {α : Type} {P : α → Prop} {l : List α} (h : ∀ r, r ∈ l ↔ P r) : l.isEmpty = true ↔ ¬ ∃ r, P r := by
  cases l with
  | nil => simp only [List.isEmpty_nil, true_iff]; rintro ⟨r, k⟩; cases (h r).2 k
  | cons a l => simp only [List.isEmpty_cons, Bool.false_eq_true, false_iff]; exact fun k => k ⟨a, (h a).1 List.mem_cons_self⟩

theorem test_iff (w : World) (focus v : Term) (t : ValueTest) : t.holds w.ready focus v = true ↔ t.Holds w focus v := by
  cases t with
  | cls c => exact instance_iff w v c
  | isIn ts => simp [ValueTest.holds, ValueTest.Holds]
  | ask c m ps q =>
    simp only [ValueTest.holds, ValueTest.Holds, World.ready]
    have key := eval_iff w.data w.env q (bindings ps [("this", focus), ("value", v)])
    have : Bindings.mapping (bindings ps [("this", focus), ("value", v)]) = lookup (bindings ps [("this", focus), ("value", v)]) := rfl
    rw [this] at key
    simp only [← key]
    cases Pattern.eval (index w.data) w.env q (bindings ps [("this", focus), ("value", v)]) with
    | nil => simp
    | cons b l => simp only [List.isEmpty_cons, Bool.not_false, true_iff]; exact ⟨_, b, List.mem_cons_self, rfl⟩
  | _ => exact Iff.rfl

theorem quantity_iff (w : World) (path : List String) (focus : Term) (q : Quantity) :
    q.fails (valueNodes w.ready path focus) = true ↔ q.Fails w path focus := by
  cases q with
  | minCount n =>
    simp only [Quantity.fails, Quantity.Fails, decide_eq_true_eq]
    exact ⟨fun h => ⟨_, valueNodes_lists w path focus, h⟩, fun ⟨l, h, k⟩ => lists_length h ▸ k⟩
  | maxCount n =>
    simp only [Quantity.fails, Quantity.Fails, decide_eq_true_eq]
    exact ⟨fun h => ⟨_, valueNodes_lists w path focus, h⟩, fun ⟨l, h, k⟩ => lists_length h ▸ k⟩
  | hasValue t =>
    simp only [Quantity.fails, Quantity.Fails, Bool.not_eq_true', ← mem_valueNodes]
    simp

theorem mem_ite_singleton {c : Prop} [Decidable c] {r x : Result} : r ∈ (if c then [x] else []) ↔ c ∧ r = x := by
  split <;> simp_all

mutual
theorem shape_iff (w : World) : ∀ (s : Shape) (focus : Term) (r : Result),
    r ∈ s.check w.ready focus ↔ s.Reports w focus r
  | .mk info path cs, focus, r => by
    simp only [Shape.check, Shape.Reports]; exact each_iff w info path cs focus r

theorem each_iff (w : World) (info : Info) (path : List String) : ∀ (cs : List Constraint) (focus : Term) (r : Result),
    r ∈ checkEach w.ready info path (valueNodes w.ready path focus) cs focus ↔ reportsAny w info path cs focus r
  | [], _, _ => by simp [checkEach, reportsAny]
  | c :: cs, focus, r => by
    simp only [checkEach, reportsAny, List.mem_append, each_iff w info path cs focus r, constraint_iff w info path c focus r]

theorem constraint_iff (w : World) (info : Info) (path : List String) : ∀ (c : Constraint) (focus : Term) (r : Result),
    r ∈ c.check w.ready info path (valueNodes w.ready path focus) focus ↔ c.Reports w info path focus r
  | .value t, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_map_filter, mem_valueNodes, ← test_iff, Bool.not_eq_true', Bool.not_eq_true]
  | .quantity q, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_ite_singleton, quantity_iff]
  | .lessThanOrEquals p, focus, r => by
    have key (o : Term) : o ∈ objects w.ready.index focus p ↔ ⟨focus, p, o⟩ ∈ w.data := mem_objects w.data focus p o
    simp only [Constraint.check, Constraint.Reports, mem_map_filter, mem_valueNodes, List.any_eq_true, key, Bool.not_eq_true']
  | .select s, focus, r => by
    simp only [Constraint.check, Constraint.Reports, List.mem_map]
    have key := eval_iff w.data w.env s.query (bindings s.parameters [("this", focus)])
    constructor
    · rintro ⟨b, h, rfl⟩; exact ⟨_, (key _).1 ⟨b, h, rfl⟩, rfl⟩
    · rintro ⟨μ, h', rfl⟩
      obtain ⟨b, h, rfl⟩ := (key μ).2 h'
      exact ⟨b, h, rfl⟩
  | .property s, focus, r => by
    simp only [Constraint.check, Constraint.Reports, List.mem_flatMap, mem_valueNodes, shape_iff w s]
  | .not s, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_map_filter, mem_valueNodes, isEmpty_iff (shape_iff w s _)]
  | .and ss, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_map_filter, mem_valueNodes, any_iff w ss]
  | .or ss, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_map_filter, mem_valueNodes, all_iff w ss]
  | .qualifiedMin s n, focus, r => by
    simp only [Constraint.check, Constraint.Reports, mem_ite_singleton]
    refine and_congr_left fun _ => ?_
    have hl := valueNodes_lists w path focus
    have hm (v : Term) : v ∈ (valueNodes w.ready path focus).filter (fun v => (s.check w.ready v).isEmpty) ↔
        v ∈ valueNodes w.ready path focus ∧ ¬ ∃ r, s.Reports w v r := by
      rw [List.mem_filter, isEmpty_iff (shape_iff w s v)]
    constructor
    · intro h; exact ⟨_, hl, _, hl.1.filter _, hm, h⟩
    · rintro ⟨l, k, ok, nd, mem, h⟩
      have : ok.length = ((valueNodes w.ready path focus).filter fun v => (s.check w.ready v).isEmpty).length := by
        refine List.Perm.length_eq ((List.perm_ext_iff_of_nodup nd (hl.1.filter _)).2 fun v => ?_)
        rw [mem, hm, k.2, hl.2]
      omega

theorem any_iff (w : World) : ∀ (ss : List Shape) (v : Term), anyFails w.ready ss v = true ↔ failsOne w ss v
  | [], _ => by simp [anyFails, failsOne]
  | s :: ss, v => by
    have := isEmpty_iff (shape_iff w s v)
    simp only [anyFails, failsOne, Bool.or_eq_true, any_iff w ss v, Bool.not_eq_true', ← Bool.not_eq_true, this, Classical.not_not]

theorem all_iff (w : World) : ∀ (ss : List Shape) (v : Term), allFail w.ready ss v = true ↔ failsAll w ss v
  | [], _ => by simp [allFail, failsAll]
  | s :: ss, v => by
    have := isEmpty_iff (shape_iff w s v)
    simp only [allFail, failsAll, Bool.and_eq_true, all_iff w ss v, Bool.not_eq_true', ← Bool.not_eq_true, this, Classical.not_not]
end

theorem mem_instancesOf (g : Graph) (t : String) (f : Term) : f ∈ instancesOf (index g) t ↔ ⟨f, rdfType, .iri t⟩ ∈ g := by
  simp only [instancesOf, index, List.mem_filterMap, mem_groupBy]
  constructor
  · rintro ⟨⟨s, p, o⟩, ⟨h, e⟩, k⟩
    simp only at e k
    subst e
    split at k <;> cases k
    rename_i e; exact e ▸ h
  · intro h; exact ⟨_, ⟨h, rfl⟩, by simp⟩

theorem focuses_iff (w : World) (t : Target) (f : Term) : f ∈ t.focuses w.ready ↔ t.Selects w f := by
  cases t with
  | cls c =>
    have described : (!(w.ready.document.bySubject.getD f []).isEmpty) = true ↔ ∃ t ∈ w.document, t.subject = f := by
      simp only [World.ready, index]
      cases h : (groupBy (·.subject) w.document).getD f [] with
      | nil =>
        simp only [List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, false_iff]
        rintro ⟨t, ht⟩
        have := (mem_groupBy (·.subject) w.document f t).2 ht
        rw [h] at this; cases this
      | cons t l =>
        simp only [List.isEmpty_cons, Bool.not_false, true_iff]
        exact ⟨t, (mem_groupBy (·.subject) w.document f t).1 (h ▸ List.mem_cons_self)⟩
    simp only [Target.focuses, Target.Selects, List.mem_filter, described, List.mem_flatMap]
    rw [and_comm]
    refine and_congr_right fun _ => ?_
    simp only [World.ready, mem_instancesOf, World.Instance, List.mem_cons, List.mem_map, List.mem_filter]
    constructor
    · rintro ⟨t, rfl | ⟨⟨a, b⟩, ⟨h, e⟩, rfl⟩, k⟩
      · exact ⟨t, k, .inl rfl⟩
      · simp only [decide_eq_true_eq] at e; subst e; exact ⟨a, k, .inr h⟩
    · rintro ⟨t, k, rfl | h⟩
      · exact ⟨t, .inl rfl, k⟩
      · exact ⟨t, .inr ⟨(t, c), ⟨h, by simp⟩, rfl⟩, k⟩
  | subjectsOf p =>
    simp only [Target.focuses, Target.Selects, World.ready, index, List.mem_filterMap]
    constructor
    · rintro ⟨⟨s, q, o⟩, h, k⟩; simp only at k; split at k <;> cases k; rename_i e; exact ⟨o, e ▸ h⟩
    · rintro ⟨o, h⟩; exact ⟨_, h, by simp⟩
  | objectsOf p =>
    simp only [Target.focuses, Target.Selects, World.ready, index, List.mem_filterMap]
    constructor
    · rintro ⟨⟨s, q, o⟩, h, k⟩; simp only at k; split at k <;> cases k; rename_i e; exact ⟨s, e ▸ h⟩
    · rintro ⟨s, h⟩; exact ⟨_, h, by simp⟩

theorem report_iff (w : World) (rules : List Rule) (r : Result) : r ∈ report w rules ↔ Reported w rules r := by
  simp only [report, Reported, Rule.check, List.mem_flatMap, dedupe_eq, List.mem_eraseDups, focuses_iff, shape_iff]

end Bomsmith.Shacl
