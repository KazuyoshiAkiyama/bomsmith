import Std.Data.String.ToNat
import Bomsmith.Spdx3.JsonLd

/-! What the JSON-LD reader gives: `docs/p1/jsonld-contract.md`. -/

namespace Bomsmith.Spdx3.JsonLd

open Bomsmith.Rdf

/-- Field `field` of an object, member `member` of its value. -/
structure Step where
  field : Nat
  member : Nat
  deriving DecidableEq, Repr

/-- The place of a node object: its index in `@graph`, and the steps down from there. -/
abbrev Place := List Step

abbrev Fields := List (String × Value)

/-- The member object of the property `k` of `kvs` at `s`. -/
def childAt (kvs : Fields) (s : Step) : Option Value := do
  let (k, v) ← kvs[s.field]?
  if isId k || isType k then none else (members v)[s.member]?

/-- `NodeAt kvs p o`: the node object `o` is at the place `p` below the node object `kvs`. -/
def NodeAt (kvs : Fields) : Place → Fields → Prop
  | [], o => o = kvs
  | s :: p, o => ∃ inner, childAt kvs s = some (.obj inner) ∧ NodeAt inner p o

def subjectAt (ctx : Context) (label : Place → String) (p : Place) (o : Fields) : Term :=
  match idOf o with
  | some s => nodeRef ctx s
  | none => .bnode (label p)

/-- The term of the member `x` of a property, where `x` is at the place `p`. -/
def termAt (ctx : Context) (label : Place → String) (c : Coercion) (p : Place) : Value → Option Term
  | .obj o => some (subjectAt ctx label p o)
  | x => scalar ctx c x

/-- The triples that a node object at the place `p` states itself. -/
inductive States (ctx : Context) (label : Place → String) (p : Place) (o : Fields) : Triple → Prop where
  | type {k v s} : (k, v) ∈ o → isType k = true → .str s ∈ members v →
      States ctx label p o ⟨subjectAt ctx label p o, rdfType, nodeRef ctx s⟩
  | property {s k v x t} : o[s.field]? = some (k, v) → childAt o s = some x →
      termAt ctx label (termOf ctx k).coercion (p ++ [s]) x = some t →
      States ctx label p o ⟨subjectAt ctx label p o, (termOf ctx k).iri, t⟩

mutual
def nodes (p : Place) (kvs : Fields) : List (Place × Fields) := (p, kvs) :: nodesOfFields p 0 kvs
termination_by (sizeOf kvs, 1)

def nodesOfFields (p : Place) (i : Nat) : Fields → List (Place × Fields)
  | [] => []
  | (k, v) :: kvs =>
    (if isId k || isType k then [] else match v with
      | .arr xs => nodesOfItems p i 0 xs
      | x => nodesOfItem p ⟨i, 0⟩ x) ++ nodesOfFields p (i + 1) kvs
termination_by kvs => (sizeOf kvs, 0)

def nodesOfItems (p : Place) (i j : Nat) : List Value → List (Place × Fields)
  | [] => []
  | x :: xs => nodesOfItem p ⟨i, j⟩ x ++ nodesOfItems p i (j + 1) xs
termination_by xs => (sizeOf xs, 0)

def nodesOfItem (p : Place) (s : Step) (x : Value) : List (Place × Fields) :=
  match x with
  | .obj o => nodes (p ++ [s]) o
  | _ => []
termination_by (sizeOf x, 2)
end

theorem nodesOfFields_cons (p : Place) (i : Nat) (k : String) (v : Value) (kvs : Fields) : nodesOfFields p i ((k, v) :: kvs) =
    (if isId k || isType k then [] else nodesOfItems p i 0 (members v)) ++ nodesOfFields p (i + 1) kvs := by
  cases v <;> simp [nodesOfFields, members, nodesOfItems]

theorem mem_nodesOfItems {p : Place} {i : Nat} {e : Place × Fields} : ∀ {xs : List Value} {j : Nat},
    e ∈ nodesOfItems p i j xs ↔ ∃ m x, xs[m]? = some x ∧ e ∈ nodesOfItem p ⟨i, j + m⟩ x
  | [], j => by simp [nodesOfItems]
  | x :: xs, j => by
    rw [nodesOfItems, List.mem_append, mem_nodesOfItems]
    constructor
    · rintro (h | ⟨m, y, hy, h⟩)
      · exact ⟨0, x, rfl, h⟩
      · exact ⟨m + 1, y, by simpa using hy, by rwa [Nat.add_assoc, Nat.add_comm 1 m] at h⟩
    · rintro ⟨m, y, hy, h⟩
      cases m with
      | zero => simp only [List.getElem?_cons_zero, Option.some.injEq] at hy; subst hy; exact .inl h
      | succ m => exact .inr ⟨m, y, by simpa using hy, by rwa [Nat.add_assoc, Nat.add_comm 1 m]⟩

theorem mem_nodesOfFields {p : Place} {e : Place × Fields} : ∀ {kvs : Fields} {i : Nat},
    e ∈ nodesOfFields p i kvs ↔ ∃ (s : Step) (x : Value), childAt kvs s = some x ∧ e ∈ nodesOfItem p ⟨i + s.field, s.member⟩ x
  | [], i => by simp [nodesOfFields, childAt]
  | (k, v) :: kvs, i => by
    rw [nodesOfFields_cons, List.mem_append, mem_nodesOfFields]
    constructor
    · rintro (h | ⟨s, x, hx, h⟩)
      · split at h
        · cases h
        · rename_i hk
          obtain ⟨m, x, hx, h⟩ := mem_nodesOfItems.1 h
          simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hk
          exact ⟨⟨0, m⟩, x, by simp [childAt, hk, hx], by simpa using h⟩
      · exact ⟨⟨s.field + 1, s.member⟩, x, by simpa [childAt] using hx, by rwa [Nat.add_assoc, Nat.add_comm 1] at h⟩
    · rintro ⟨⟨f, m⟩, x, hx, h⟩
      cases f with
      | zero =>
        left
        simp only [childAt, List.getElem?_cons_zero, Option.bind_eq_bind, Option.bind_some] at hx
        split at hx
        · cases hx
        · rename_i hk
          simp only [hk]
          exact mem_nodesOfItems.2 ⟨m, x, hx, by simpa using h⟩
      | succ f => exact .inr ⟨⟨f, m⟩, x, by simpa [childAt] using hx, by rwa [Nat.add_assoc, Nat.add_comm 1]⟩

theorem sizeOf_childAt {kvs : Fields} {s : Step} {x : Value} (h : childAt kvs s = some x) : sizeOf x < sizeOf kvs := by
  simp only [childAt, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨⟨k, v⟩, hk, h⟩ := h
  split at h
  · cases h
  · have h1 := List.sizeOf_lt_of_mem (List.mem_of_getElem? hk)
    have h2 := List.mem_of_getElem? h
    simp only [Prod.mk.sizeOf_spec] at h1
    cases v with
    | arr xs =>
      have := List.sizeOf_lt_of_mem h2
      simp only [members, Json.JV.arr.sizeOf_spec] at this h1
      omega
    | _ =>
      simp only [members, List.mem_singleton] at h2
      subst h2
      omega

theorem mem_nodes {p q : Place} {kvs o : Fields} : (q, o) ∈ nodes p kvs ↔ ∃ r, q = p ++ r ∧ NodeAt kvs r o := by
  rw [nodes, List.mem_cons, mem_nodesOfFields]
  constructor
  · rintro (h | ⟨s, x, hx, h⟩)
    · cases h
      exact ⟨[], by simp, rfl⟩
    · rw [nodesOfItem.eq_def] at h
      split at h
      · rename_i inner
        have := sizeOf_childAt hx
        obtain ⟨r, e, hr⟩ := mem_nodes.1 h
        exact ⟨s :: r, by simp [e], inner, hx, hr⟩
      · cases h
  · rintro ⟨r, rfl, h⟩
    cases r with
    | nil => cases h; simp
    | cons s r =>
      obtain ⟨inner, hx, h⟩ := h
      have := sizeOf_childAt hx
      refine .inr ⟨s, _, hx, ?_⟩
      rw [nodesOfItem.eq_def]
      exact mem_nodes.2 ⟨r, by simp, h⟩
termination_by sizeOf kvs
decreasing_by all_goals simp at this; omega

theorem step_of_mem_item {p q : Place} {s : Step} {x : Value} {o : Fields} (h : (q, o) ∈ nodesOfItem p s x) : ∃ r, q = p ++ s :: r := by
  rw [nodesOfItem.eq_def] at h
  split at h
  · obtain ⟨r, rfl, _⟩ := mem_nodes.1 h
    exact ⟨r, by simp⟩
  · cases h

theorem nodup_nodes (n : Nat) :
    (∀ (p : Place) (kvs : Fields), sizeOf kvs ≤ n → ((nodes p kvs).map (·.1)).Nodup) ∧
    (∀ (p : Place) (s : Step) (x : Value), sizeOf x ≤ n → ((nodesOfItem p s x).map (·.1)).Nodup) := by
  induction n with
  | zero =>
    constructor
    · intro p kvs h; cases kvs <;> simp at h
    · intro p s x h; cases x <;> simp at h
  | succ n ih =>
    have items : ∀ (p : Place) (i : Nat) (xs : List Value), sizeOf xs ≤ n + 1 → ∀ j, ((nodesOfItems p i j xs).map (·.1)).Nodup := by
      intro p i xs
      induction xs with
      | nil => intro _ j; simp [nodesOfItems]
      | cons x xs ihx =>
        intro h j
        simp only [List.cons.sizeOf_spec] at h
        rw [nodesOfItems, List.map_append, List.nodup_append]
        refine ⟨ih.2 _ _ _ (by omega), ihx (by omega) _, ?_⟩
        intro a ha b hb e
        subst e
        obtain ⟨⟨q, o⟩, ho, rfl⟩ := List.mem_map.1 ha
        obtain ⟨⟨q', o'⟩, ho', e⟩ := List.mem_map.1 hb
        obtain ⟨r, rfl⟩ := step_of_mem_item ho
        obtain ⟨m, y, _, hy⟩ := mem_nodesOfItems.1 ho'
        obtain ⟨r', rfl⟩ := step_of_mem_item hy
        simp only [List.append_cancel_left_eq, List.cons.injEq, Step.mk.injEq] at e
        omega
    have fields : ∀ (p : Place) (kvs : Fields), sizeOf kvs ≤ n + 1 → ∀ i, ((nodesOfFields p i kvs).map (·.1)).Nodup := by
      intro p kvs
      induction kvs with
      | nil => intro _ i; simp [nodesOfFields]
      | cons kv kvs ihk =>
        obtain ⟨k, v⟩ := kv
        intro h i
        simp only [List.cons.sizeOf_spec, Prod.mk.sizeOf_spec] at h
        rw [nodesOfFields_cons, List.map_append, List.nodup_append]
        refine ⟨?_, ihk (by omega) _, ?_⟩
        · split
          · simp
          · cases v with
            | arr xs => exact items _ _ _ (by simp only [members]; simp at h; omega) _
            | _ => simpa [members, nodesOfItems] using ih.2 _ _ _ (by omega)
        · intro a ha b hb e
          subst e
          split at ha
          · cases ha
          · obtain ⟨⟨q, o⟩, ho, rfl⟩ := List.mem_map.1 ha
            obtain ⟨⟨q', o'⟩, ho', e⟩ := List.mem_map.1 hb
            obtain ⟨m, y, _, hy⟩ := mem_nodesOfItems.1 ho
            obtain ⟨r, rfl⟩ := step_of_mem_item hy
            obtain ⟨s, y', _, hy'⟩ := mem_nodesOfFields.1 ho'
            obtain ⟨r', rfl⟩ := step_of_mem_item hy'
            simp only [List.append_cancel_left_eq, List.cons.injEq, Step.mk.injEq] at e
            omega
    have node : ∀ (p : Place) (kvs : Fields), sizeOf kvs ≤ n + 1 → ((nodes p kvs).map (·.1)).Nodup := by
      intro p kvs h
      rw [nodes, List.map_cons, List.nodup_cons]
      refine ⟨?_, fields p kvs h 0⟩
      intro hp
      obtain ⟨⟨q, o⟩, ho, e⟩ := List.mem_map.1 hp
      obtain ⟨s, x, _, hx⟩ := mem_nodesOfFields.1 ho
      obtain ⟨r, rfl⟩ := step_of_mem_item hx
      simp at e
    refine ⟨node, fun p s x h => ?_⟩
    rw [nodesOfItem.eq_def]
    split
    · exact node _ _ (by simp at h; omega)
    · simp

section Labels

variable (taken : Std.HashSet String)

def free (k : Nat) : Nat := freeLabel taken (taken.size + 1) k

def labelOf (k : Nat) : String := s!"g{k}"

/-- The counter of the reader after the nodes `ns`. -/
def after : Nat → List (Place × Fields) → Nat
  | k, [] => k
  | k, (_, o) :: ns => if (idOf o).isNone then after (free taken k + 1) ns else after k ns

/-- `label` names the nodes `ns` as the reader does from the counter `k` on. -/
def Agrees (label : Place → String) : Nat → List (Place × Fields) → Prop
  | _, [] => True
  | k, (p, o) :: ns =>
    if (idOf o).isNone then label p = labelOf (free taken k) ∧ Agrees label (free taken k + 1) ns else Agrees label k ns

theorem after_append (a b : List (Place × Fields)) : ∀ k, after taken k (a ++ b) = after taken (after taken k a) b := by
  induction a with
  | nil => intro k; rfl
  | cons e a ih => intro k; simp only [List.cons_append, after]; split <;> exact ih _

theorem agrees_append (label : Place → String) (a b : List (Place × Fields)) : ∀ k,
    Agrees taken label k (a ++ b) ↔ Agrees taken label k a ∧ Agrees taken label (after taken k a) b := by
  induction a with
  | nil => intro k; simp [Agrees, after]
  | cons e a ih =>
    intro k
    simp only [List.cons_append, Agrees, after]
    split
    · rw [ih, and_assoc]
    · exact ih _

theorem agrees_congr {label label' : Place → String} (ns : List (Place × Fields)) (h : ∀ e ∈ ns, label e.1 = label' e.1) :
    ∀ k, Agrees taken label k ns → Agrees taken label' k ns := by
  induction ns with
  | nil => intro k _; trivial
  | cons e ns ih =>
    intro k
    have hn := ih fun e he => h e (.tail _ he)
    simp only [Agrees]
    split
    · rintro ⟨h1, h2⟩
      exact ⟨by rw [← h e (.head _), h1], hn _ h2⟩
    · exact hn _

theorem labelOf_inj {a b : Nat} (h : labelOf a = labelOf b) : a = b := by
  have h := congrArg String.toList h
  simp only [labelOf, toString, String.toList_append, List.append_cancel_left_eq] at h
  simp only [String.toList_inj] at h
  exact Nat.repr_injective (by simpa using h)

theorem freeLabel_ge (fuel : Nat) : ∀ k, k ≤ freeLabel taken fuel k := by
  induction fuel with
  | zero => intro k; exact Nat.le_refl k
  | succ n ih => intro k; unfold freeLabel; split
                 · exact Nat.le_trans (Nat.le_succ k) (ih _)
                 · exact Nat.le_refl k

theorem freeLabel_mem (fuel : Nat) : ∀ k, labelOf (freeLabel taken fuel k) ∈ taken → ∀ m, m < fuel → labelOf (k + m) ∈ taken := by
  induction fuel with
  | zero => intro k _ m h; omega
  | succ n ih =>
    intro k h m hm
    unfold freeLabel at h
    split at h
    · rename_i hk
      cases m with
      | zero => exact Std.HashSet.mem_iff_contains.2 hk
      | succ m => have := ih (k + 1) h m (by omega); rwa [Nat.add_assoc, Nat.add_comm 1] at this
    · rename_i hk
      exact absurd (Std.HashSet.mem_iff_contains.1 h) hk

theorem free_not_mem (k : Nat) : labelOf (free taken k) ∉ taken := by
  intro h
  have all := freeLabel_mem taken _ _ h
  have nodup : ((List.range (taken.size + 1)).map fun m => labelOf (k + m)).Nodup :=
    List.pairwise_map.2 (List.nodup_range.imp fun h e => h (by have := labelOf_inj e; omega))
  have sub : ((List.range (taken.size + 1)).map fun m => labelOf (k + m)) ⊆ taken.toList := by
    intro s hs
    obtain ⟨m, hm, rfl⟩ := List.mem_map.1 hs
    exact Std.HashSet.mem_toList.2 (all m (List.mem_range.1 hm))
  have := nodup.length_le_of_subset sub
  simp only [List.length_map, List.length_range, Std.HashSet.length_toList] at this
  omega

theorem exists_label (ns : List (Place × Fields)) (hn : (ns.map (·.1)).Nodup) : ∀ k, ∃ label : Place → String,
    Agrees taken label k ns ∧
      (∀ e ∈ ns, idOf e.2 = none → ∃ m, k ≤ m ∧ label e.1 = labelOf m ∧ label e.1 ∉ taken) ∧
      ∀ e ∈ ns, ∀ e' ∈ ns, idOf e.2 = none → idOf e'.2 = none → label e.1 = label e'.1 → e.1 = e'.1 := by
  induction ns with
  | nil => intro k; exact ⟨fun _ => "", trivial, by simp, by simp⟩
  | cons e ns ih =>
    intro k
    simp only [List.map_cons, List.nodup_cons] at hn
    by_cases hid : idOf e.2 = none
    · obtain ⟨label, h1, h2, h3⟩ := ih hn.2 (free taken k + 1)
      have other : ∀ e' ∈ ns, e'.1 ≠ e.1 := fun e' he' h => hn.1 (h ▸ List.mem_map_of_mem he')
      let new : Place → String := fun p => if p = e.1 then labelOf (free taken k) else label p
      have old : ∀ e' ∈ ns, new e'.1 = label e'.1 := fun e' he' => by simp [new, other e' he']
      have head : new e.1 = labelOf (free taken k) := by simp [new]
      have ge := freeLabel_ge taken (taken.size + 1) k
      have apart : ∀ e' ∈ ns, idOf e'.2 = none → new e.1 ≠ new e'.1 := by
        intro e' he' hi h
        obtain ⟨m, hm, hl, _⟩ := h2 e' he' hi
        rw [head, old e' he', hl] at h
        have := labelOf_inj h
        omega
      refine ⟨new, ?_, ?_, ?_⟩
      · simp only [Agrees, hid, Option.isNone_none, ↓reduceIte]
        exact ⟨head, agrees_congr taken ns (fun e' he' => (old e' he').symm) _ h1⟩
      · intro e' he' hi
        rcases List.mem_cons.1 he' with rfl | he'
        · exact ⟨_, ge, head, head ▸ free_not_mem taken k⟩
        · obtain ⟨m, hm, hl, ht⟩ := h2 e' he' hi
          exact ⟨m, by simp only [free] at hm; omega, by rw [old e' he', hl], by rwa [old e' he']⟩
      · intro a ha b hb hia hib h
        rcases List.mem_cons.1 ha with ea | ha <;> rcases List.mem_cons.1 hb with eb | hb
        · rw [ea, eb]
        · exact absurd (ea ▸ h) (apart b hb hib)
        · exact absurd (eb ▸ h.symm) (apart a ha hia)
        · exact h3 a ha b hb hia hib (by rwa [old a ha, old b hb] at h)
    · obtain ⟨label, h1, h2, h3⟩ := ih hn.2 k
      refine ⟨label, ?_, ?_, ?_⟩
      · simp only [Agrees, Option.isNone_iff_eq_none, hid, ↓reduceIte]; exact h1
      · intro e' he' hi
        rcases List.mem_cons.1 he' with rfl | he'
        · exact absurd hi hid
        · exact h2 e' he' hi
      · intro a ha b hb hia hib h
        rcases List.mem_cons.1 ha with rfl | ha
        · exact absurd hia hid
        rcases List.mem_cons.1 hb with rfl | hb
        · exact absurd hib hid
        exact h3 a ha b hb hia hib h

end Labels

section Read

variable (ctx : Context) (taken : Std.HashSet String) (label : Place → String)

/-- What the fields `kvs`, which start at the field `i` of the node object at `p`, state about `s`. -/
def FieldsState (s : Term) (p : Place) (i : Nat) (kvs : Fields) (t : Triple) : Prop :=
  (∃ k v x, (k, v) ∈ kvs ∧ isType k = true ∧ .str x ∈ members v ∧ t = ⟨s, rdfType, nodeRef ctx x⟩) ∨
  ∃ (f : Step) (k : String) (v x : Value) (o : Term), kvs[f.field]? = some (k, v) ∧ childAt kvs f = some x ∧
    termAt ctx label (termOf ctx k).coercion (p ++ [⟨i + f.field, f.member⟩]) x = some o ∧ t = ⟨s, (termOf ctx k).iri, o⟩

theorem states_iff (p : Place) (o : Fields) (t : Triple) :
    States ctx label p o t ↔ FieldsState ctx label (subjectAt ctx label p o) p 0 o t := by
  constructor
  · rintro (⟨h, hk, hs⟩ | ⟨h, hc, ht⟩)
    · exact .inl ⟨_, _, _, h, hk, hs, rfl⟩
    · exact .inr ⟨_, _, _, _, _, h, hc, by simpa using ht, rfl⟩
  · rintro (⟨k, v, x, h, hk, hs, rfl⟩ | ⟨f, k, v, x, o, h, hc, ht, rfl⟩)
    · exact .type h hk hs
    · exact .property h hc (by simpa using ht)

/-- The triples of the nodes `ns`. -/
def NodesState (ns : List (Place × Fields)) (t : Triple) : Prop := ∃ e ∈ ns, States ctx label e.1 e.2 t

theorem nodesState_append (a b : List (Place × Fields)) (t : Triple) :
    NodesState ctx label (a ++ b) t ↔ NodesState ctx label a t ∨ NodesState ctx label b t := by
  simp [NodesState, or_and_right, exists_or]

theorem State.mem_add (st : State) (ts : List Triple) (t : Triple) : t ∈ (st.add ts).triples ↔ t ∈ st.triples ∨ t ∈ ts := by
  show t ∈ st.triples ++ ts ↔ _
  rw [← Array.mem_toList_iff, Array.toList_appendList, List.mem_append, Array.mem_toList_iff]

structure Correct (st st' : State) (ns : List (Place × Fields)) (own : Triple → Prop) : Prop where
  triples : ∀ t, t ∈ st'.triples ↔ t ∈ st.triples ∨ own t ∨ NodesState ctx label ns t
  nextBlank : st'.nextBlank = after taken st.nextBlank ns

theorem bind_ok_iff {α β : Type} {x : Except String α} {f : α → Except String β} {b : β} :
    x >>= f = .ok b ↔ ∃ a, x = .ok a ∧ f a = .ok b := by
  cases x <;> simp [Bind.bind, Except.bind]

/-- What the members `xs`, which start at the member `j`, state about `s`. -/
def ItemsState (s : Term) (d : TermDef) (p : Place) (i j : Nat) (xs : List Value) (t : Triple) : Prop :=
  ∃ m x o, xs[m]? = some x ∧ termAt ctx label d.coercion (p ++ [⟨i, j + m⟩]) x = some o ∧ t = ⟨s, d.iri, o⟩

theorem item_correct {s : Term} {d : TermDef} {x : Value} {st st' : State} (p : Place) (f : Step)
    (node : ∀ kvs, x = .obj kvs → ∀ {s' st'}, readNode ctx taken kvs st = .ok (s', st') →
      Agrees taken label st.nextBlank (nodes (p ++ [f]) kvs) →
      s' = subjectAt ctx label (p ++ [f]) kvs ∧ Correct ctx taken label st st' (nodes (p ++ [f]) kvs) fun _ => False)
    (h : readItem ctx taken s d x st = .ok st') (ha : Agrees taken label st.nextBlank (nodesOfItem p f x)) :
    Correct ctx taken label st st' (nodesOfItem p f x) fun t => ∃ o, termAt ctx label d.coercion (p ++ [f]) x = some o ∧ t = ⟨s, d.iri, o⟩ := by
  rw [readItem.eq_def] at h
  obtain ⟨⟨o, st1⟩, h1, h2⟩ := bind_ok_iff.1 h
  simp only [Except.ok.injEq] at h2
  subst h2
  rw [nodesOfItem.eq_def] at ha ⊢
  cases x with
  | obj kvs =>
    obtain ⟨rfl, hc⟩ := node kvs rfl h1 ha
    refine ⟨fun t => ?_, hc.nextBlank⟩
    rw [State.mem_add, hc.triples]
    simp only [termAt, Option.some.injEq, List.mem_singleton, false_or, exists_eq_left']
    exact ⟨fun h => by rcases h with (h | h) | h <;> simp [h], fun h => by rcases h with h | h | h <;> simp [h]⟩
  | _ =>
    simp only at h1
    split at h1
    · rename_i o' hs
      simp only [Except.ok.injEq, Prod.mk.injEq] at h1
      obtain ⟨rfl, rfl⟩ := h1
      refine ⟨fun t => ?_, rfl⟩
      rw [State.mem_add]
      simp [termAt, hs, NodesState]
    · cases h1

theorem readItem_scalar_nodes {x : Value} (h : ∀ kvs, x ≠ .obj kvs) (p : Place) (f : Step) : nodesOfItem p f x = [] := by
  rw [nodesOfItem.eq_def]
  cases x <;> first | rfl | exact absurd rfl (h _)

theorem items_correct {s : Term} {d : TermDef} (p : Place) (i : Nat) : ∀ (xs : List Value)
    (_ : ∀ x ∈ xs, ∀ {st st' : State} (f : Step), readItem ctx taken s d x st = .ok st' →
      Agrees taken label st.nextBlank (nodesOfItem p f x) →
      Correct ctx taken label st st' (nodesOfItem p f x) fun t => ∃ o, termAt ctx label d.coercion (p ++ [f]) x = some o ∧ t = ⟨s, d.iri, o⟩)
    (j : Nat) {st st' : State}, readItems ctx taken s d xs st = .ok st' →
    Agrees taken label st.nextBlank (nodesOfItems p i j xs) →
    Correct ctx taken label st st' (nodesOfItems p i j xs) (ItemsState ctx label s d p i j xs)
  | [], _, j, st, st', h, _ => by
    simp only [readItems, Except.ok.injEq] at h
    subst h
    exact ⟨fun t => by simp [ItemsState, NodesState, nodesOfItems], by simp [nodesOfItems, after]⟩
  | x :: xs, one, j, st, st', h, ha => by
    rw [readItems] at h
    obtain ⟨st1, h1, h2⟩ := bind_ok_iff.1 h
    rw [nodesOfItems, agrees_append] at ha
    have c1 := one x (.head _) _ h1 ha.1
    have c2 := items_correct p i xs (fun y hy => one y (.tail _ hy)) (j + 1) h2 (by rw [c1.nextBlank]; exact ha.2)
    rw [nodesOfItems]
    refine ⟨fun t => ?_, by rw [c2.nextBlank, c1.nextBlank, after_append]⟩
    rw [c2.triples, c1.triples, nodesState_append]
    have split : ItemsState ctx label s d p i j (x :: xs) t ↔
        (∃ o, termAt ctx label d.coercion (p ++ [⟨i, j⟩]) x = some o ∧ t = ⟨s, d.iri, o⟩) ∨ ItemsState ctx label s d p i (j + 1) xs t := by
      constructor
      · rintro ⟨m, y, o, hy, ho, rfl⟩
        cases m with
        | zero => simp only [List.getElem?_cons_zero, Option.some.injEq] at hy; subst hy; exact .inl ⟨o, ho, rfl⟩
        | succ m => exact .inr ⟨m, y, o, by simpa using hy, by rwa [Nat.add_assoc, Nat.add_comm 1 m], rfl⟩
      · rintro (⟨o, ho, rfl⟩ | ⟨m, y, o, hy, ho, rfl⟩)
        · exact ⟨0, x, o, rfl, ho, rfl⟩
        · exact ⟨m + 1, y, o, by simpa using hy, by rwa [Nat.add_assoc, Nat.add_comm 1 m] at ho, rfl⟩
    rw [split]
    exact ⟨by rintro ((h | h | h) | h | h) <;> simp [h], by rintro (h | (h | h) | h | h) <;> simp [h]⟩

theorem mem_typeTriples (s : Term) (v : Value) (t : Triple) :
    t ∈ typeTriples ctx s v ↔ ∃ x, .str x ∈ members v ∧ t = ⟨s, rdfType, nodeRef ctx x⟩ := by
  simp only [typeTriples, List.mem_filterMap]
  constructor
  · rintro ⟨y, hy, h⟩
    split at h
    · rename_i x; exact ⟨x, hy, by simpa using h.symm⟩
    · cases h
  · rintro ⟨x, hx, rfl⟩
    exact ⟨_, hx, rfl⟩

theorem fieldsState_cons (s : Term) (p : Place) (i : Nat) (k : String) (v : Value) (kvs : Fields) (t : Triple) :
    FieldsState ctx label s p i ((k, v) :: kvs) t ↔
      (isType k = true ∧ t ∈ typeTriples ctx s v) ∨
      ((isId k || isType k) = false ∧ ItemsState ctx label s (termOf ctx k) p i 0 (members v) t) ∨
      FieldsState ctx label s p (i + 1) kvs t := by
  constructor
  · rintro (⟨k', v', x, h, hk, hx, rfl⟩ | ⟨⟨f, m⟩, k', v', x, o, h, hc, ho, rfl⟩)
    · rcases List.mem_cons.1 h with e | h
      · cases e; exact .inl ⟨hk, (mem_typeTriples ctx s v _).2 ⟨x, hx, rfl⟩⟩
      · exact .inr (.inr (.inl ⟨k', v', x, h, hk, hx, rfl⟩))
    · cases f with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        simp only [childAt, List.getElem?_cons_zero, Option.bind_eq_bind, Option.bind_some] at hc
        split at hc
        · cases hc
        · rename_i hk
          exact .inr (.inl ⟨by simpa using hk, m, x, o, hc, by simpa using ho, rfl⟩)
      | succ f =>
        refine .inr (.inr (.inr ⟨⟨f, m⟩, k', v', x, o, by simpa using h, by simpa [childAt] using hc, ?_, rfl⟩))
        rwa [Nat.add_assoc, Nat.add_comm 1]
  · rintro (⟨hk, h⟩ | ⟨hk, m, x, o, hx, ho, rfl⟩ | ⟨k', v', x, h, hk, hx, rfl⟩ | ⟨⟨f, m⟩, k', v', x, o, h, hc, ho, rfl⟩)
    · obtain ⟨x, hx, rfl⟩ := (mem_typeTriples ctx s v t).1 h
      exact .inl ⟨k, v, x, .head _, hk, hx, rfl⟩
    · exact .inr ⟨⟨0, m⟩, k, v, x, o, rfl, by simp only [childAt, List.getElem?_cons_zero, Option.bind_eq_bind, Option.bind_some, hk]; exact hx, by simpa using ho, rfl⟩
    · exact .inl ⟨k', v', x, .tail _ h, hk, hx, rfl⟩
    · refine .inr ⟨⟨f + 1, m⟩, k', v', x, o, by simpa using h, by simpa [childAt] using hc, ?_, rfl⟩
      rwa [Nat.add_assoc, Nat.add_comm 1] at ho

def ReadsNodes (kvs : Fields) : Prop := ∀ (p : Place) {st st' : State} {s : Term}, readNode ctx taken kvs st = .ok (s, st') →
  Agrees taken label st.nextBlank (nodes p kvs) →
  s = subjectAt ctx label p kvs ∧ Correct ctx taken label st st' (nodes p kvs) fun _ => False

theorem values_correct {s : Term} {d : TermDef} (p : Place) (i : Nat) (v : Value)
    (node : ∀ kvs, .obj kvs ∈ members v → ReadsNodes ctx taken label kvs) {st st' : State}
    (h : (match v with | .arr xs => readItems ctx taken s d xs st | x => readItem ctx taken s d x st) = .ok st')
    (ha : Agrees taken label st.nextBlank (nodesOfItems p i 0 (members v))) :
    Correct ctx taken label st st' (nodesOfItems p i 0 (members v)) (ItemsState ctx label s d p i 0 (members v)) := by
  have h : readItems ctx taken s d (members v) st = .ok st' := by
    cases v with
    | arr xs => exact h
    | _ =>
      simp only at h
      exact (readItems.eq_def ..).trans (bind_ok_iff.2 ⟨st', h, readItems.eq_def ..⟩)
  refine items_correct ctx taken label p i (members v) (fun x hx st st' f hr hf => ?_) 0 h ha
  exact item_correct ctx taken label p f (fun kvs e s' st' hn hf => node kvs (e ▸ hx) _ hn hf) hr hf

theorem fields_correct {s : Term} (p : Place) : ∀ (kvs : Fields)
    (_ : ∀ k v, (k, v) ∈ kvs → ∀ o, .obj o ∈ members v → ReadsNodes ctx taken label o)
    (i : Nat) {st st' : State}, readFields ctx taken s kvs st = .ok st' →
    Agrees taken label st.nextBlank (nodesOfFields p i kvs) →
    Correct ctx taken label st st' (nodesOfFields p i kvs) (FieldsState ctx label s p i kvs)
  | [], _, i, st, st', h, _ => by
    simp only [readFields, Except.ok.injEq] at h
    subst h
    exact ⟨fun t => by simp [FieldsState, NodesState, nodesOfFields], by simp [nodesOfFields, after]⟩
  | (k, v) :: kvs, node, i, st, st', h, ha => by
    rw [readFields.eq_def] at h
    obtain ⟨st1, h1, h2⟩ := bind_ok_iff.1 h
    rw [nodesOfFields_cons, agrees_append] at ha
    have rest := fun ha => fields_correct p kvs (fun k v hv => node k v (.tail _ hv)) (i + 1) h2 ha
    have split := fieldsState_cons ctx label s p i k v kvs
    by_cases hid : isId k = true
    · have ht : isType k = false := by
        simp only [isId, isType, Bool.or_eq_true, beq_iff_eq, Bool.or_eq_false_iff, beq_eq_false_iff_ne] at hid ⊢
        rcases hid with rfl | rfl <;> decide
      simp only [hid, ↓reduceIte, Except.ok.injEq] at h1
      subst h1
      simp only [hid, Bool.true_or, ↓reduceIte] at ha
      have c := rest ha.2
      rw [nodesOfFields_cons]
      simp only [hid, Bool.true_or, ↓reduceIte, List.nil_append]
      exact ⟨fun t => by rw [c.triples, split]; simp [hid, ht], c.nextBlank⟩
    · by_cases ht : isType k = true
      · simp only [hid, ht, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at h1
        subst h1
        simp only [ht, Bool.or_true, ↓reduceIte] at ha
        have c := rest ha.2
        rw [nodesOfFields_cons]
        simp only [ht, Bool.or_true, ↓reduceIte, List.nil_append]
        exact ⟨fun t => by rw [c.triples, split, State.mem_add]; simp [ht, or_assoc], c.nextBlank⟩
      · simp only [hid, ht, Bool.false_eq_true, ↓reduceIte] at h1
        simp only [Bool.not_eq_true] at hid ht
        simp only [hid, ht, Bool.or_self, Bool.false_eq_true, ↓reduceIte] at ha
        have c1 := values_correct ctx taken label p i v (node k v (.head _)) h1 ha.1
        have c := rest (by rw [c1.nextBlank]; exact ha.2)
        rw [nodesOfFields_cons]
        simp only [hid, ht, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
        refine ⟨fun t => ?_, by rw [c.nextBlank, c1.nextBlank, after_append]⟩
        rw [c.triples, c1.triples, split, nodesState_append]
        simp only [hid, ht, Bool.or_self, Bool.false_eq_true, false_and, true_and, false_or]
        exact ⟨by rintro ((h | h | h) | h | h) <;> simp [h], by rintro (h | (h | h) | h | h) <;> simp [h]⟩

theorem sizeOf_member {v x : Value} (h : x ∈ members v) : sizeOf x ≤ sizeOf v := by
  cases v with
  | arr xs => have := List.sizeOf_lt_of_mem (show x ∈ xs from h); simp; omega
  | _ => simp only [members, List.mem_singleton] at h; subst h; exact Nat.le_refl _

theorem node_correct (n : Nat) : ∀ kvs, sizeOf kvs ≤ n → ReadsNodes ctx taken label kvs := by
  induction n with
  | zero => intro kvs h; cases kvs <;> simp at h
  | succ n ih =>
    intro kvs hn p st st' s h ha
    rw [readNode.eq_def] at h
    change readFields ctx taken (subject ctx taken kvs st).1 kvs (subject ctx taken kvs st).2 >>= _ = _ at h
    obtain ⟨st2, h1, h2⟩ := bind_ok_iff.1 h
    simp only [Except.ok.injEq, Prod.mk.injEq] at h2
    obtain ⟨rfl, rfl⟩ := h2
    rw [nodes] at ha ⊢
    have hs : (subject ctx taken kvs st).1 = subjectAt ctx label p kvs ∧ (subject ctx taken kvs st).2.triples = st.triples ∧
        (subject ctx taken kvs st).2.nextBlank = after taken st.nextBlank [(p, kvs)] ∧
        Agrees taken label (subject ctx taken kvs st).2.nextBlank (nodesOfFields p 0 kvs) := by
      simp only [Agrees] at ha
      cases e : idOf kvs with
      | some i => simp only [e, Option.isNone_some, Bool.false_eq_true, ↓reduceIte] at ha; simp [subject, subjectAt, e, after, ha]
      | none =>
        simp only [e, Option.isNone_none, ↓reduceIte] at ha
        refine ⟨?_, by simp [subject, e], by simp [subject, e, after, free], by simpa [subject, e, free] using ha.2⟩
        simp only [subject, subjectAt, e, ha.1]; rfl
    have c := fields_correct ctx taken label p kvs (fun k v hv o ho => ih o (by
      have h1 := List.sizeOf_lt_of_mem hv
      have h2 := sizeOf_member ho
      simp only [Prod.mk.sizeOf_spec, Json.JV.obj.sizeOf_spec] at h1 h2
      omega)) 0 h1 hs.2.2.2
    refine ⟨hs.1, fun t => ?_, ?_⟩
    · rw [c.triples, hs.2.1, hs.1, ← states_iff]
      simp [NodesState]
    · rw [c.nextBlank, hs.2.2.1, ← after_append]; rfl

theorem graph_correct : ∀ (xs : List Value) (j : Nat) {st st' : State}, readGraph ctx taken xs st = .ok st' →
    Agrees taken label st.nextBlank (nodesOfItems [] 0 j xs) →
    Correct ctx taken label st st' (nodesOfItems [] 0 j xs) fun _ => False
  | [], j, st, st', h, _ => by
    simp only [readGraph, Except.ok.injEq] at h
    subst h
    exact ⟨fun t => by simp [NodesState, nodesOfItems], by simp [nodesOfItems, after]⟩
  | x :: xs, j, st, st', h, ha => by
    cases x with
    | obj kvs =>
      rw [readGraph] at h
      obtain ⟨⟨s, st1⟩, h1, h2⟩ := bind_ok_iff.1 h
      rw [nodesOfItems, nodesOfItem.eq_def, agrees_append] at ha
      obtain ⟨_, c1⟩ := node_correct ctx taken label _ kvs (Nat.le_refl _) _ h1 ha.1
      have c2 := graph_correct xs (j + 1) h2 (by rw [c1.nextBlank]; exact ha.2)
      rw [nodesOfItems, nodesOfItem.eq_def]
      refine ⟨fun t => ?_, by rw [c2.nextBlank, c1.nextBlank, after_append]⟩
      rw [c2.triples, c1.triples, nodesState_append]
      simp [or_assoc]
    | _ => simp [readGraph] at h

end Read

/-- The node object `o` is at the place `p` of a document whose `@graph` is `graph`. -/
def InGraph (graph : List Value) : Place → Fields → Prop
  | [], _ => False
  | s :: p, o => s.field = 0 ∧ ∃ kvs, graph[s.member]? = some (.obj kvs) ∧ NodeAt kvs p o

theorem mem_graph {graph : List Value} {p : Place} {o : Fields} : (p, o) ∈ nodesOfItems [] 0 0 graph ↔ InGraph graph p o := by
  rw [mem_nodesOfItems]
  constructor
  · rintro ⟨m, x, hx, h⟩
    rw [nodesOfItem.eq_def] at h
    split at h
    · rename_i kvs
      obtain ⟨r, rfl, hr⟩ := mem_nodes.1 h
      exact ⟨rfl, kvs, by simpa using hx, hr⟩
    · cases h
  · cases p with
    | nil => intro h; cases h
    | cons s p =>
      obtain ⟨f, m⟩ := s
      rintro ⟨rfl, kvs, hx, h⟩
      refine ⟨m, _, hx, ?_⟩
      rw [nodesOfItem.eq_def]
      exact mem_nodes.2 ⟨p, by simp, h⟩

theorem mem_inputLabels {doc : Value} {l : String} (h : "_:" ++ l ∈ strings doc) : l ∈ inputLabels doc := by
  simp only [inputLabels, Std.HashSet.mem_ofList, List.contains_iff_mem, List.mem_filterMap]
  refine ⟨_, h, ?_⟩
  have h1 : ("_:" ++ l).startsWith "_:" = true := by
    rw [String.startsWith_string_iff]; simp [String.toList_append]
  have h2 : (("_:" ++ l).drop 2).copy = l := by
    apply String.toList_inj.1; simp [String.toList_copy_drop, String.toList_append]
  simp [h1, h2]

/-- The triples of a document are those that its node objects state. A node object with no
identifier has a blank node of its own, which no other node object and no text of the input has. -/
theorem readValue_correct {ctx : Context} {doc : Value} {ts : Array Triple} (h : readValue ctx doc = .ok ts) :
    ∃ kvs graph label, doc = .obj kvs ∧ kvs.lookup "@graph" = some (.arr graph) ∧
      (∀ p o p' o', InGraph graph p o → InGraph graph p' o' → idOf o = none → idOf o' = none → label p = label p' → p = p') ∧
      (∀ p o, InGraph graph p o → idOf o = none → "_:" ++ label p ∉ strings doc) ∧
      ∀ t, t ∈ ts ↔ ∃ p o, InGraph graph p o ∧ States ctx label p o t := by
  unfold readValue at h
  split at h
  · rename_i kvs
    split at h
    · rename_i graph hg
      cases e : readGraph ctx (inputLabels (.obj kvs)) graph {} with
      | error m => simp [e, Except.map] at h
      | ok st =>
        simp only [e, Except.map, Except.ok.injEq] at h
        subst h
        have hn : ((nodesOfItems [] 0 0 graph).map (·.1)).Nodup := by
          have := (nodup_nodes _).1 [] [("@graph", .arr graph)] (Nat.le_refl _)
          simp only [nodes, nodesOfFields_cons, nodesOfFields, members, List.append_nil, List.map_cons, List.nodup_cons,
            show (isId "@graph" || isType "@graph") = false by decide, Bool.false_eq_true, ↓reduceIte] at this
          exact this.2
        obtain ⟨label, ha, hf, hi⟩ := exists_label (inputLabels (.obj kvs)) _ hn 0
        have c := graph_correct ctx _ label graph 0 e ha
        refine ⟨kvs, graph, label, rfl, hg, ?_, ?_, fun t => ?_⟩
        · intro p o p' o' h h' ho ho' hl
          exact hi _ (mem_graph.2 h) _ (mem_graph.2 h') ho ho' hl
        · intro p o h ho hs
          obtain ⟨_, _, _, hm⟩ := hf _ (mem_graph.2 h) ho
          exact hm (mem_inputLabels hs)
        · rw [c.triples]
          simp only [Array.not_mem_empty, false_or, NodesState, Prod.exists, mem_graph]
    · cases h
    · cases h
  · cases h

end Bomsmith.Spdx3.JsonLd
