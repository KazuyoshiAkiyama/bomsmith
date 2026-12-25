import Bomsmith.Spdx2To3.Convert

namespace Bomsmith.Spdx2To3

open Bomsmith.Convert Bomsmith.Spdx2.Json

theorem append_left_cancel {s t u : String} (h : s ++ t = s ++ u) : t = u := by
  have := congrArg String.toList h
  simp only [String.toList_append, List.append_cancel_left_eq] at this
  exact String.toList_inj.mp this

theorem hash8_length (f : List String) : (hash8 f).toList.length = 8 := by
  simp [hash8, hex8, hex16]
  omega

theorem toString_inj {m n : Nat} (h : toString m = toString n) : m = n := by
  have := congrArg (fun s : String => Nat.ofDigitChars 10 s.toList 0) h
  simpa [Nat.toString_eq_repr] using this

theorem nodup_eraseDups {α : Type _} [BEq α] [LawfulBEq α] : ∀ l : List α, l.eraseDups.Nodup
  | [] => by simp
  | a :: as => by
    rw [List.eraseDups_cons]
    exact List.nodup_cons.mpr ⟨by simp [List.mem_eraseDups], nodup_eraseDups _⟩
termination_by l => l.length
decreasing_by have := List.length_filter_le (fun b => !b == a) as; simp; omega

theorem actorOrder_total (a b : String × String) : (actorOrder a b || actorOrder b a) = true := by
  simp only [actorOrder, Bool.or_eq_true, decide_eq_true_eq]
  by_cases h1 : a.1 < b.1
  · exact Or.inl (Or.inl h1)
  by_cases h2 : b.1 < a.1
  · exact Or.inr (Or.inl h2)
  have e : a.1 = b.1 := Std.le_antisymm (Std.not_lt.mp h2) (Std.not_lt.mp h1)
  rcases (Std.le_total : a.2 ≤ b.2 ∨ b.2 ≤ a.2) with h | h
  · exact Or.inl (Or.inr ⟨e, h⟩)
  · exact Or.inr (Or.inr ⟨e.symm, h⟩)

theorem actorOrder_trans (a b c : String × String) :
    actorOrder a b = true → actorOrder b c = true → actorOrder a c = true := by
  simp only [actorOrder, decide_eq_true_eq]
  rintro (h | ⟨e, h⟩) (h' | ⟨e', h'⟩)
  · exact Or.inl (Std.lt_trans h h')
  · exact Or.inl (by rwa [← e'])
  · exact Or.inl (by rwa [e])
  · exact Or.inr ⟨e.trans e', Std.le_trans h h'⟩

theorem actorOrder_antisymm (a b : String × String) :
    actorOrder a b = true → actorOrder b a = true → a = b := by
  simp only [actorOrder, decide_eq_true_eq]
  rintro (h | ⟨e, h⟩) (h' | ⟨e', h'⟩)
  · exact absurd h' (Std.not_gt_of_lt h)
  · exact absurd (by rwa [e'] at h) (Std.lt_irrefl)
  · exact absurd (by rwa [e] at h') (Std.lt_irrefl)
  · exact Prod.ext e (Std.le_antisymm h h')

theorem self_mem_collidingActors (d : Doc) (k n e : String) : (n, e) ∈ collidingActors d k n e := by
  simp [collidingActors, collidingIn, List.mem_eraseDups]

theorem mem_collidingActors_iff (d : Doc) {k n e : String} (h : (k, n, e) ∈ actorKeys d)
    (x : String × String) : x ∈ collidingActors d k n e ↔
      ∃ y ∈ actorKeys d, y.1 = k ∧ hash8 [y.2.1, y.2.2] = hash8 [n, e] ∧ x = (y.2.1, y.2.2) := by
  simp only [collidingActors, collidingIn, actorDigits, List.filterMap_map, Function.comp_def,
    List.mem_eraseDups, List.mem_cons, List.mem_filterMap]
  constructor
  · rintro (rfl | ⟨⟨k', n', e'⟩, hy, hs⟩)
    · exact ⟨(k, n, e), h, rfl, rfl, rfl⟩
    · by_cases c : (k' == k && hash8 [n', e'] == hash8 [n, e]) = true
      · simp only [c, ite_true, Option.some.injEq] at hs
        simp only [Bool.and_eq_true, beq_iff_eq] at c
        exact ⟨_, hy, c.1, c.2, hs.symm⟩
      · simp [c] at hs
  · rintro ⟨⟨k', n', e'⟩, hy, rfl, hh, rfl⟩
    exact Or.inr ⟨_, hy, by simp [hh]⟩

theorem collidingActors_perm (d : Doc) {k n e n' e' : String} (h : (k, n, e) ∈ actorKeys d)
    (h' : (k, n', e') ∈ actorKeys d) (hh : hash8 [n, e] = hash8 [n', e']) :
    (collidingActors d k n e).Perm (collidingActors d k n' e') :=
  (List.perm_ext_iff_of_nodup (nodup_eraseDups _) (nodup_eraseDups _)).mpr fun x => by
    have a := mem_collidingActors_iff d h x
    have b := mem_collidingActors_iff d h' x
    rw [hh] at a
    exact a.trans b.symm

theorem length_filter_add {α : Type _} (p : α → Bool) :
    ∀ l : List α, (l.filter p).length + (l.filter fun x => !p x).length = l.length
  | [] => rfl
  | a :: l => by
    have := length_filter_add p l
    cases h : p a <;> simp [h] <;> omega

theorem nodup_suffixed (base : String) (n : Nat) (taken : List String) :
    (suffixed base n taken).Nodup := by
  refine List.Pairwise.filter _ (List.Pairwise.map _ (fun i j hij hs => hij ?_) List.nodup_range)
  have := append_left_cancel hs
  have := toString_inj this
  omega

theorem mem_suffixed {base : String} {n : Nat} {taken : List String} {x : String}
    (h : x ∈ suffixed base n taken) : (∃ j, x = base ++ "-" ++ toString (j + 1)) ∧ x ∉ taken := by
  simp only [suffixed, List.mem_filter, List.mem_map] at h
  obtain ⟨⟨j, _, rfl⟩, ht⟩ := h
  exact ⟨⟨j, rfl⟩, by simpa using ht⟩

theorem length_suffixed (base : String) (n : Nat) (taken : List String) :
    n ≤ (suffixed base n taken).length + taken.length := by
  let m := (List.range n).map fun j => base ++ "-" ++ toString (j + 1)
  have hm : m.Nodup := List.Pairwise.map _ (fun i j hij hs => hij (by
    have := toString_inj (append_left_cancel hs); omega)) List.nodup_range
  have split := length_filter_add (fun x => taken.contains x) m
  have drop : (m.filter fun x => taken.contains x).length ≤ taken.length :=
    List.Nodup.length_le_of_subset (List.Pairwise.filter _ hm) fun x hx => by
      simpa using (List.mem_filter.mp hx).2
  have : m.length = n := by simp [m]
  show n ≤ (m.filter fun x => !taken.contains x).length + taken.length
  omega

theorem actorKeys_kind {d : Doc} {x : String × String × String} (h : x ∈ actorKeys d) :
    x.1 = "Person" ∨ x.1 = "Organization" ∨ x.1 = "Tool" ∨ x.1 = "SoftwareAgent" := by
  simp only [actorKeys, List.mem_append, List.mem_flatMap, List.mem_map, List.mem_filter,
    List.mem_filterMap, List.mem_cons] at h
  grind

theorem kind_eq {ka kb : String} {ra rb : List Char}
    (ha : ka = "Person" ∨ ka = "Organization" ∨ ka = "Tool" ∨ ka = "SoftwareAgent")
    (hb : kb = "Person" ∨ kb = "Organization" ∨ kb = "Tool" ∨ kb = "SoftwareAgent")
    (h : ka.toList ++ '-' :: ra = kb.toList ++ '-' :: rb) : ka = kb ∧ ra = rb := by
  rcases ha with rfl | rfl | rfl | rfl <;> rcases hb with rfl | rfl | rfl | rfl <;> simp_all

abbrev actorFree (d : Doc) (k n e : String) : List String :=
  suffixed (actorBase k n e) ((collidingActors d k n e).length + (inputIds d).length) (inputIds d)

abbrev actorIndex (d : Doc) (k n e : String) : Nat :=
  ((collidingActors d k n e).mergeSort actorOrder).idxOf (n, e)

theorem actorTables_rivals (actors : List (String × String × String × String)) (taken : List String) (k h : String) :
    ((ActorTables.of actors taken).rivals.getD (k, h) []).Nodup ∧
      ∀ x, x ∈ (ActorTables.of actors taken).rivals.getD (k, h) [] ↔ (k, h, x) ∈ actors := by
  simp only [ActorTables.of]
  induction actors with
  | nil => simp
  | cons a l ih =>
    obtain ⟨k', h', y⟩ := a
    simp only [List.foldr_cons]
    generalize List.foldr _ _ l = m at ih ⊢
    split
    · rename_i hc
      refine ⟨ih.1, fun x => ?_⟩
      rw [ih.2 x, List.mem_cons]
      refine ⟨Or.inr, ?_⟩
      rintro (e | hx)
      · simp only [Prod.mk.injEq] at e
        obtain ⟨rfl, rfl, rfl⟩ := e
        exact (ih.2 x).mp (by simpa using hc)
      · exact hx
    · rename_i hc
      by_cases e : (k', h') = (k, h)
      · simp only [Prod.mk.injEq] at e
        obtain ⟨rfl, rfl⟩ := e
        simp only [Std.HashMap.getD_insert_self]
        refine ⟨List.nodup_cons.mpr ⟨by simpa using hc, ih.1⟩, fun x => ?_⟩
        rw [List.mem_cons, ih.2 x, List.mem_cons]
        simp
      · have ne : ((k', h') == (k, h)) = false := by simpa using e
        rw [Std.HashMap.getD_insert, ne]
        refine ⟨ih.1, fun x => ?_⟩
        rw [ite_eq_right (by simp), ih.2 x, List.mem_cons]
        refine ⟨Or.inr, ?_⟩
        rintro (e' | hx)
        · simp only [Prod.mk.injEq] at e'
          exact absurd (by rw [e'.1, e'.2.1]) e
        · exact hx

theorem mergeSort_actorOrder_eq {a b : List (String × String)} (h : a.Perm b) :
    a.mergeSort actorOrder = b.mergeSort actorOrder :=
  List.Perm.eq_of_pairwise (fun x y _ _ => actorOrder_antisymm x y)
    (List.pairwise_mergeSort actorOrder_trans actorOrder_total a)
    (List.pairwise_mergeSort actorOrder_trans actorOrder_total b)
    (((List.mergeSort_perm _ _).trans h).trans (List.mergeSort_perm _ _).symm)

theorem actorTables_id (actors : List (String × String × String × String)) (taken : List String)
    (k n e : String) : (ActorTables.of actors taken).id k n e = actorIdIn actors taken k n e := by
  have ⟨hn, hm⟩ := actorTables_rivals actors taken k (hash8 [n, e])
  simp only [ActorTables.id, actorIdIn]
  generalize (ActorTables.of actors taken).rivals.getD (k, hash8 [n, e]) [] = l at hn hm ⊢
  have perm : (if l.contains (n, e) then l else (n, e) :: l).Perm (collidingIn actors k n e) := by
    have mem (x : String × String) : x ∈ collidingIn actors k n e ↔ x = (n, e) ∨ x ∈ l := by
      rw [hm x]
      simp only [collidingIn, List.mem_eraseDups, List.mem_cons, List.mem_filterMap]
      refine or_congr Iff.rfl ⟨?_, fun h => ⟨_, h, by simp⟩⟩
      rintro ⟨⟨k', h', n', e'⟩, ha, hs⟩
      by_cases c : (k' == k && h' == hash8 [n, e]) = true
      · simp only [c, ite_true, Option.some.injEq] at hs
        simp only [Bool.and_eq_true, beq_iff_eq] at c
        rw [← hs, ← c.1, ← c.2]; exact ha
      · simp [c] at hs
    have nodup : (collidingIn actors k n e).Nodup := nodup_eraseDups _
    split
    · rename_i hc
      have hc : (n, e) ∈ l := by simpa using hc
      refine (List.perm_ext_iff_of_nodup hn nodup).mpr fun x => ?_
      rw [mem x]
      exact ⟨Or.inr, fun h => h.elim (fun h => h ▸ hc) id⟩
    · rename_i hc
      refine (List.perm_ext_iff_of_nodup (List.nodup_cons.mpr ⟨by simpa using hc, hn⟩) nodup).mpr fun x => ?_
      rw [mem x, List.mem_cons]
  have contains : (ActorTables.of actors taken).taken.contains (actorBase k n e) = taken.contains (actorBase k n e) := by
    simp [ActorTables.of]
  rw [mergeSort_actorOrder_eq perm, perm.length_eq, contains]
  rfl

theorem actor_iri (d : Doc) (kind cls name : String) (email : Option String) :
    (actor (Ctx.ofDoc d) kind cls name email).1 = (Ctx.ofDoc d).iri (actorId d kind name (email.getD "")) := by
  have h := actorTables_id (actorDigits d) (inputIds d) kind name (email.getD "")
  unfold actorId
  rw [← h]
  rfl

theorem actorId_cases (d : Doc) (k n e : String) :
    (actorId d k n e = actorBase k n e ∧ (collidingActors d k n e).length = 1 ∧
      actorBase k n e ∉ inputIds d) ∨
    ∃ hi : actorIndex d k n e < (actorFree d k n e).length,
      actorId d k n e = (actorFree d k n e)[actorIndex d k n e] := by
  have hm : (n, e) ∈ (collidingActors d k n e).mergeSort actorOrder :=
    (List.mergeSort_perm _ _).mem_iff.mpr (self_mem_collidingActors d k n e)
  have hi : actorIndex d k n e < (actorFree d k n e).length := by
    have := List.idxOf_lt_length_of_mem hm
    rw [(List.mergeSort_perm _ _).length_eq] at this
    have := length_suffixed (actorBase k n e)
      ((collidingActors d k n e).length + (inputIds d).length) (inputIds d)
    simp only [actorIndex, actorFree]
    omega
  have unfolded : actorId d k n e =
      if (collidingActors d k n e).length == 1 && !(inputIds d).contains (actorBase k n e) then
        actorBase k n e
      else (actorFree d k n e).getD (actorIndex d k n e) (actorBase k n e) := rfl
  rw [unfolded]
  split
  · rename_i hc
    simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hc
    exact Or.inl ⟨rfl, hc.1, by simpa using hc.2⟩
  · exact Or.inr ⟨hi, by simp [List.getD_eq_getElem?_getD, hi]⟩

theorem actorBase_toList (k n e : String) :
    (actorBase k n e).toList = "SPDXRef-Actor-".toList ++ (k.toList ++ '-' :: (hash8 [n, e]).toList) := by
  simp [actorBase, String.toList_append]

theorem actorId_toList (d : Doc) (k n e : String) :
    ∃ s : List Char, (actorId d k n e).toList = (actorBase k n e).toList ++ s ∧
      ((s = [] ∧ (collidingActors d k n e).length = 1) ∨
       (s ≠ [] ∧ ∃ hi : actorIndex d k n e < (actorFree d k n e).length,
          actorId d k n e = (actorFree d k n e)[actorIndex d k n e])) := by
  rcases actorId_cases d k n e with ⟨h, h1, _⟩ | ⟨hi, h⟩
  · exact ⟨[], by simp [h], Or.inl ⟨rfl, h1⟩⟩
  · obtain ⟨⟨j, hj⟩, _⟩ := mem_suffixed (List.getElem_mem hi)
    refine ⟨'-' :: (toString (j + 1)).toList, ?_, Or.inr ⟨by simp, hi, h⟩⟩
    rw [h, hj]
    simp [String.toList_append]

theorem actorId_inj (d : Doc) {a b : String × String × String} (ha : a ∈ actorKeys d)
    (hb : b ∈ actorKeys d) (h : actorId d a.1 a.2.1 a.2.2 = actorId d b.1 b.2.1 b.2.2) : a = b := by
  obtain ⟨ka, na, ea⟩ := a
  obtain ⟨kb, nb, eb⟩ := b
  obtain ⟨sa, hsa, ca⟩ := actorId_toList d ka na ea
  obtain ⟨sb, hsb, cb⟩ := actorId_toList d kb nb eb
  dsimp only at h
  have hl := congrArg String.toList h
  rw [hsa, hsb, actorBase_toList, actorBase_toList] at hl
  simp only [List.append_assoc, List.cons_append, List.append_cancel_left_eq] at hl
  obtain ⟨hk, hrest⟩ := kind_eq (actorKeys_kind ha) (actorKeys_kind hb) hl
  dsimp only at hk
  subst hk
  obtain ⟨hh, rfl⟩ := List.append_inj hrest (by rw [hash8_length, hash8_length])
  have hh : hash8 [na, ea] = hash8 [nb, eb] := String.toList_inj.mp hh
  have bmem : (nb, eb) ∈ collidingActors d ka na ea :=
    (mem_collidingActors_iff d ha _).mpr ⟨_, hb, rfl, hh.symm, rfl⟩
  rcases ca with ⟨rfl, one⟩ | ⟨ne, hia, ida⟩
  · rcases cb with ⟨-, -⟩ | ⟨ne, -⟩
    · obtain ⟨z, hz⟩ := List.length_eq_one_iff.mp one
      have := self_mem_collidingActors d ka na ea
      rw [hz] at this bmem
      simp only [List.mem_singleton] at this bmem
      rw [← bmem] at this
      simp only [Prod.mk.injEq] at this
      rw [this.1, this.2]
    · exact absurd rfl ne
  · rcases cb with ⟨rfl, -⟩ | ⟨-, hib, idb⟩
    · exact absurd rfl ne
    have perm := collidingActors_perm d ha hb hh
    have order := mergeSort_actorOrder_eq perm
    have free : actorFree d ka na ea = actorFree d ka nb eb := by
      simp only [actorFree, actorBase, hh, perm.length_eq]
    have hib' : actorIndex d ka nb eb < (actorFree d ka na ea).length := by rw [free]; exact hib
    have back : (actorFree d ka nb eb)[actorIndex d ka nb eb]'hib =
        (actorFree d ka na ea)[actorIndex d ka nb eb]'hib' := by simp only [free]
    have nodup : (actorFree d ka na ea).Nodup := nodup_suffixed _ _ _
    have same : actorIndex d ka na ea = actorIndex d ka nb eb :=
      nodup.getElem_inj.mp (ida.symm.trans (h.trans (idb.trans back)))
    have ma := List.getElem_idxOf (List.idxOf_lt_length_of_mem
      ((List.mergeSort_perm _ actorOrder).mem_iff.mpr (self_mem_collidingActors d ka na ea)))
    have mb := List.getElem_idxOf (List.idxOf_lt_length_of_mem
      ((List.mergeSort_perm _ actorOrder).mem_iff.mpr (self_mem_collidingActors d ka nb eb)))
    simp only [actorIndex] at same
    rw [order] at same
    simp only [order] at ma
    simp only [same] at ma
    have := ma.symm.trans mb
    simp only [Prod.mk.injEq] at this
    rw [this.1, this.2]

theorem actorId_fresh (d : Doc) (k n e : String) {i : String} (hi : i ∈ inputIds d) :
    actorId d k n e ≠ i := by
  rcases actorId_cases d k n e with ⟨h, -, hb⟩ | ⟨hx, h⟩
  · rw [h]; exact fun e => hb (e ▸ hi)
  · rw [h]; exact fun e => (mem_suffixed (List.getElem_mem hx)).2 (e ▸ hi)

end Bomsmith.Spdx2To3

namespace Bomsmith.Stage1

open Bomsmith.Spdx2.Json Bomsmith.Spdx2To3

/-- G2 (actor IRIs do not collide): in one document, two actors that the
conversion writes get one IRI only when they are one actor, and no actor name
gives the IRI of an identifier of the input. -/
theorem actorIri_unique (d : Doc) :
    (∀ a ∈ actorKeys d, ∀ b ∈ actorKeys d,
      (Ctx.ofDoc d).iri (actorId d a.1 a.2.1 a.2.2) = (Ctx.ofDoc d).iri (actorId d b.1 b.2.1 b.2.2) →
        a = b) ∧
    (∀ k n e : String, ∀ i ∈ inputIds d,
      (Ctx.ofDoc d).iri (actorId d k n e) ≠ (Ctx.ofDoc d).iri i) := by
  refine ⟨fun a ha b hb h => actorId_inj d ha hb (append_left_cancel h),
    fun k n e i hi h => actorId_fresh d k n e hi (append_left_cancel h)⟩

end Bomsmith.Stage1
