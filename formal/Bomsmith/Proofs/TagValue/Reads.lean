import Bomsmith.Proofs.TagValue.Fields

/-!
P1 E1: reading the lines of one element. `Reads st ls st'` says that the
reader, started in `st`, is in `st'` after the lines `ls`, whatever their line
numbers (so no warning is produced). The lemmas here read one field at a time;
`Blocks.lean` puts them together per element.
-/

namespace Bomsmith.Spdx2.TagValue

open Bomsmith.Spdx2.Json

theorem map_eq_flatMap_singleton {α β : Type} (f : α → β) (l : List α) :
    l.map f = l.flatMap fun x => [f x] := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp [ih]

/-- The reader's fold over numbered lines. -/
def runN (st : St) (ns : List (Nat × Line)) : St := ns.foldl (fun st (n, l) => step st n l) st

/-- Reading `ls` from `st` gives `st'`, whatever the line numbers. -/
def Reads (st : St) (ls : List Line) (st' : St) : Prop :=
  ∀ ns : List (Nat × Line), ns.map (·.2) = ls → runN st ns = st'

theorem Reads.nil (st : St) : Reads st [] st := by
  intro ns h
  have : ns = [] := by simpa using h
  subst this; rfl

/-- A line whose reading does not depend on its number. -/
theorem Reads.cons {st st' : St} {l : Line} {ls : List Line}
    (h : ∀ n, step st n l = step st 0 l) (h2 : Reads (step st 0 l) ls st') :
    Reads st (l :: ls) st' := by
  intro ns hns
  cases ns with
  | nil => simp at hns
  | cons x xs =>
    obtain ⟨n, l'⟩ := x
    simp only [List.map_cons, List.cons.injEq] at hns
    obtain ⟨rfl, hxs⟩ := hns
    show runN (step st n l') xs = st'
    rw [h n]
    exact h2 xs hxs

theorem Reads.single {st st' : St} {l : Line} (h : ∀ n, step st n l = st') : Reads st [l] st' := by
  have h0 := h 0
  subst h0
  exact Reads.cons h (Reads.nil _)

theorem Reads.app {st st' st'' : St} {a b : List Line} (h1 : Reads st a st')
    (h2 : Reads st' b st'') : Reads st (a ++ b) st'' := by
  intro ns hns
  obtain ⟨n1, n2, rfl, ha, hb⟩ := List.map_eq_append_iff.1 hns
  show List.foldl _ st (n1 ++ n2) = st''
  rw [List.foldl_append]
  have := h1 n1 ha
  unfold runN at this
  rw [this]
  exact h2 n2 hb

theorem Reads.congr {st st' st'' : St} {ls : List Line} (h : Reads st ls st') (e : st' = st'') :
    Reads st ls st'' := e ▸ h

theorem Reads.lines {st st' : St} {ls ls' : List Line} (h : Reads st ls st') (e : ls = ls') :
    Reads st ls' st' := e ▸ h

/-! ### One field of an element

`mk st a` is the reader's state while it reads the element `a`. -/

/-- An optional field: one line, or none. -/
theorem reads_opt {α : Type} {mk : St → α → St} {st : St} {a a' : α} (t : String)
    (x : Option String) (set : Option String → α → α)
    (hstep : ∀ v n, step (mk st a) n ⟨t, v⟩ = mk st (set (some v) a))
    (hnone : set none a = a) (ha' : set x a = a') : Reads (mk st a) (opt t x) (mk st a') := by
  subst ha'
  cases x with
  | none => rw [hnone]; exact Reads.nil _
  | some v => exact Reads.single (hstep v)

/-- An optional field written through `enc`. -/
theorem reads_optMap {α β : Type} {mk : St → α → St} {st : St} {a a' : α} (t : String)
    (enc : β → String) (x : Option β) (set : Option β → α → α)
    (hstep : ∀ b n, x = some b → step (mk st a) n ⟨t, enc b⟩ = mk st (set (some b) a))
    (hnone : set none a = a) (ha' : set x a = a') :
    Reads (mk st a) (opt t (x.map enc)) (mk st a') := by
  subst ha'
  cases x with
  | none => rw [hnone]; exact Reads.nil _
  | some b => exact Reads.single (fun n => hstep b n rfl)

/-- A list field: each member is read by the lines `g` writes for it, and is
added at the end. `P` is a property of the element that reading keeps. -/
theorem reads_flatMapInv {α β : Type} {mk : St → α → St} {st : St} {a a' : α} (P : α → Prop)
    (g : β → List Line) (get : α → List β) (set : List β → α → α) (bs : List β)
    (hstep : ∀ a b, P a → b ∈ bs → Reads (mk st a) (g b) (mk st (set (get a ++ [b]) a)))
    (hP : ∀ l a, P a → P (set l a))
    (hgs : ∀ l a, get (set l a) = l) (hss : ∀ l l' a, set l (set l' a) = set l a)
    (hsg : ∀ a, set (get a) a = a) (hPa : P a) (ha : get a = []) (ha' : set bs a = a') :
    Reads (mk st a) (bs.flatMap g) (mk st a') := by
  have key : ∀ (bs : List β) (a : α), P a →
      (∀ a b, P a → b ∈ bs → Reads (mk st a) (g b) (mk st (set (get a ++ [b]) a))) →
      Reads (mk st a) (bs.flatMap g) (mk st (set (get a ++ bs) a)) := by
    intro bs
    induction bs with
    | nil => intro a _ _; simpa [hsg] using Reads.nil (mk st a)
    | cons b bs ih =>
      intro a hPa hs
      have h1 := hs a b hPa (by simp)
      have h2 := ih (set (get a ++ [b]) a) (hP _ _ hPa)
        (fun a b ha hb => hs a b ha (List.mem_cons_of_mem _ hb))
      rw [hgs, hss, List.append_assoc] at h2
      simpa using h1.app h2
  have := key bs a hPa hstep
  rw [ha, List.nil_append, ha'] at this
  exact this

theorem reads_flatMap {α β : Type} {mk : St → α → St} {st : St} {a a' : α} (g : β → List Line)
    (get : α → List β) (set : List β → α → α) (bs : List β)
    (hstep : ∀ a b, b ∈ bs → Reads (mk st a) (g b) (mk st (set (get a ++ [b]) a)))
    (hgs : ∀ l a, get (set l a) = l) (hss : ∀ l l' a, set l (set l' a) = set l a)
    (hsg : ∀ a, set (get a) a = a) (ha : get a = []) (ha' : set bs a = a') :
    Reads (mk st a) (bs.flatMap g) (mk st a') :=
  reads_flatMapInv (fun _ => True) g get set bs (fun a b _ hb => hstep a b hb) (fun _ _ _ => trivial)
    hgs hss hsg trivial ha ha'

/-- A list field with one line per member. -/
theorem reads_many {α β : Type} {mk : St → α → St} {st : St} {a a' : α} (t : String)
    (enc : β → String) (get : α → List β) (set : List β → α → α) (bs : List β)
    (hstep : ∀ a b n, b ∈ bs → step (mk st a) n ⟨t, enc b⟩ = mk st (set (get a ++ [b]) a))
    (hgs : ∀ l a, get (set l a) = l) (hss : ∀ l l' a, set l (set l' a) = set l a)
    (hsg : ∀ a, set (get a) a = a) (ha : get a = []) (ha' : set bs a = a') :
    Reads (mk st a) (many t (bs.map enc)) (mk st a') := by
  have e : many t (bs.map enc) = bs.flatMap fun b => [ln t (enc b)] := by
    rw [many, List.map_map]
    exact map_eq_flatMap_singleton _ _
  rw [e]
  exact reads_flatMap _ get set bs (fun a b hb => Reads.single fun n => hstep a b n hb) hgs hss hsg
    ha ha'

/-- A list of strings with one line each. -/
theorem reads_manyS {α : Type} {mk : St → α → St} {st : St} {a a' : α} (t : String)
    (get : α → List String) (set : List String → α → α) (bs : List String)
    (hstep : ∀ a v n, step (mk st a) n ⟨t, v⟩ = mk st (set (get a ++ [v]) a))
    (hgs : ∀ l a, get (set l a) = l) (hss : ∀ l l' a, set l (set l' a) = set l a)
    (hsg : ∀ a, set (get a) a = a) (ha : get a = []) (ha' : set bs a = a') :
    Reads (mk st a) (many t bs) (mk st a') := by
  have := reads_many (mk := mk) (st := st) t id get set bs (fun a b n _ => hstep a b n) hgs hss hsg
    ha ha'
  simpa using this

end Bomsmith.Spdx2.TagValue
