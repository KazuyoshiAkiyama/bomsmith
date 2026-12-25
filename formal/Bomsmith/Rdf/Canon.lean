import Bomsmith.Rdf.Graph

namespace Bomsmith.Rdf

def Term.fields : Term → List String
  | .iri s => ["I", s, "", ""]
  | .bnode b => ["B", b, "", ""]
  | .literal l d none => ["L", l, d, ""]
  | .literal l d (some lang) => ["T", l, d, lang]

def Term.ofFields : List String → Option Term
  | ["I", s, _, _] => some (.iri s)
  | ["B", b, _, _] => some (.bnode b)
  | ["L", l, d, _] => some (.literal l d none)
  | ["T", l, d, lang] => some (.literal l d (some lang))
  | _ => none

theorem Term.ofFields_fields (a : Term) : Term.ofFields a.fields = some a := by
  cases a with
  | iri s => simp [Term.fields, Term.ofFields]
  | bnode b => simp [Term.fields, Term.ofFields]
  | literal l d o => cases o <;> simp [Term.fields, Term.ofFields]

theorem Term.fields_inj {a b : Term} (h : a.fields = b.fields) : a = b :=
  Option.some.inj (by rw [← Term.ofFields_fields a, ← Term.ofFields_fields b, h])

def Triple.fields (t : Triple) : List String :=
  t.subject.fields ++ t.predicate :: t.object.fields

theorem Term.fields_length (a : Term) : a.fields.length = 4 := by
  cases a with
  | iri s => rfl
  | bnode b => rfl
  | literal l d o => cases o <;> rfl

theorem Triple.fields_inj {a b : Triple} (h : a.fields = b.fields) : a = b := by
  obtain ⟨s₁, p₁, o₁⟩ := a
  obtain ⟨s₂, p₂, o₂⟩ := b
  simp only [Triple.fields] at h
  obtain ⟨hs, hr⟩ := List.append_inj h (by rw [Term.fields_length, Term.fields_length])
  simp only [List.cons.injEq] at hr
  rw [Term.fields_inj hs, hr.1, Term.fields_inj hr.2]

def Triple.le (a b : Triple) : Bool := decide (a.fields ≤ b.fields)

def dedup : Graph → Graph
  | [] => []
  | t :: g => if t ∈ g then dedup g else t :: dedup g

theorem mem_dedup {t : Triple} : ∀ {g : Graph}, t ∈ dedup g ↔ t ∈ g
  | [] => Iff.rfl
  | u :: g => by
    unfold dedup
    split
    · rename_i hu
      rw [mem_dedup, List.mem_cons]
      exact ⟨Or.inr, fun h => h.elim (fun e => e ▸ hu) id⟩
    · rw [List.mem_cons, List.mem_cons, mem_dedup]

theorem nodup_dedup : ∀ (g : Graph), (dedup g).Nodup
  | [] => List.nodup_nil
  | u :: g => by
    unfold dedup
    split
    · exact nodup_dedup g
    · rename_i hu
      exact List.nodup_cons.mpr ⟨fun h => hu (mem_dedup.mp h), nodup_dedup g⟩

def canon (g : Graph) : Graph := (dedup g).mergeSort Triple.le

theorem mem_canon {t : Triple} {g : Graph} : t ∈ canon g ↔ t ∈ g := by
  rw [canon, List.mem_mergeSort, mem_dedup]

theorem canon_equiv (g : Graph) : Graph.Equiv (canon g) g := fun _ => mem_canon

theorem pairwise_canon (g : Graph) : (canon g).Pairwise fun a b => Triple.le a b = true := by
  refine List.pairwise_mergeSort (fun a b c hab hbc => ?_) (fun a b => ?_) _
  · simp only [Triple.le, decide_eq_true_eq] at hab hbc ⊢
    exact Std.le_trans hab hbc
  · simp only [Triple.le, Bool.or_eq_true, decide_eq_true_eq]
    exact Std.le_total

theorem canon_eq_of_equiv {g h : Graph} (e : Graph.Equiv g h) : canon g = canon h := by
  refine List.Perm.eq_of_pairwise (le := fun a b => Triple.le a b = true) (fun a b _ _ hab hba => ?_)
    (pairwise_canon g) (pairwise_canon h) ?_
  · simp only [Triple.le, decide_eq_true_eq] at hab hba
    exact Triple.fields_inj (Std.le_antisymm hab hba)
  · have ng : (canon g).Nodup := (List.mergeSort_perm _ _).nodup_iff.mpr (nodup_dedup g)
    have nh : (canon h).Nodup := (List.mergeSort_perm _ _).nodup_iff.mpr (nodup_dedup h)
    exact (List.perm_ext_iff_of_nodup ng nh).mpr fun t => by rw [mem_canon, mem_canon]; exact e t

def dropRepeats : Graph → Graph
  | a :: b :: g => if a = b then dropRepeats (b :: g) else a :: dropRepeats (b :: g)
  | g => g

theorem mem_dropRepeats {t : Triple} : ∀ {g : Graph}, t ∈ dropRepeats g ↔ t ∈ g
  | [] => Iff.rfl
  | [_] => Iff.rfl
  | a :: b :: g => by
    unfold dropRepeats
    split
    · rename_i h; subst h; rw [mem_dropRepeats]; simp
    · rw [List.mem_cons, mem_dropRepeats, List.mem_cons (a := t) (b := a)]

theorem Triple.le_trans {a b c : Triple} (h : Triple.le a b = true) (h' : Triple.le b c = true) :
    Triple.le a c = true := by
  simp only [Triple.le, decide_eq_true_eq] at *
  exact Std.le_trans h h'

theorem Triple.le_antisymm {a b : Triple} (h : Triple.le a b = true) (h' : Triple.le b a = true) :
    a = b := by
  simp only [Triple.le, decide_eq_true_eq] at h h'
  exact Triple.fields_inj (Std.le_antisymm h h')

theorem dropRepeats_sorted : ∀ {g : Graph}, g.Pairwise (fun a b => Triple.le a b = true) →
    (dropRepeats g).Pairwise fun a b => Triple.le a b = true ∧ a ≠ b
  | [], _ => List.Pairwise.nil
  | [_], _ => List.pairwise_singleton _ _
  | a :: b :: g, h => by
    have ⟨ha, hb⟩ := List.pairwise_cons.mp h
    unfold dropRepeats
    split
    · exact dropRepeats_sorted hb
    · rename_i ne
      refine List.pairwise_cons.mpr ⟨fun x hx => ?_, dropRepeats_sorted hb⟩
      have hx := mem_dropRepeats.mp hx
      refine ⟨ha x hx, fun e => ne ?_⟩
      subst e
      rcases List.mem_cons.mp hx with e | m
      · exact e
      · exact Triple.le_antisymm (ha b List.mem_cons_self) ((List.pairwise_cons.mp hb).1 a m)

def canonFast (g : Graph) : Graph := dropRepeats (g.mergeSort Triple.le)

/-- The compiled code runs `canonFast`, because `dedup` compares each triple with every later one. -/
@[csimp] theorem canon_eq_canonFast : @canon = @canonFast := by
  funext g
  have sorted : (g.mergeSort Triple.le).Pairwise fun a b => Triple.le a b = true :=
    List.pairwise_mergeSort (le := Triple.le) (fun _ _ _ => Triple.le_trans) (fun a b => by
      simp only [Triple.le, Bool.or_eq_true, decide_eq_true_eq]; exact Std.le_total) g
  have fast := dropRepeats_sorted sorted
  refine List.Perm.eq_of_pairwise (le := fun a b => Triple.le a b = true)
    (fun a b _ _ => Triple.le_antisymm) (pairwise_canon g) (fast.imp And.left) ?_
  refine (List.perm_ext_iff_of_nodup ((List.mergeSort_perm _ _).nodup_iff.mpr (nodup_dedup g))
    (fast.imp And.right)).mpr fun t => ?_
  rw [mem_dropRepeats, List.mem_mergeSort, List.mem_mergeSort, mem_dedup]

end Bomsmith.Rdf
