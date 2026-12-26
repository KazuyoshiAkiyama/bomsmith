import Bomsmith.Sparql.Expr

/-!
The solutions of a pattern: SPARQL 1.1 section 18, with pre-binding from
SHACL 1.0 appendix A. J36 and J37 of B43 in `docs/open-questions.md` give the
two readings that this definition fixes.
-/

namespace Bomsmith.Sparql

open Bomsmith.Rdf

namespace Mapping

def Le (m μ : Mapping) : Prop := ∀ v t, m v = some t → μ v = some t

def Compatible (m μ : Mapping) : Prop := ∀ v s t, m v = some s → μ v = some t → s = t

def merge (m μ : Mapping) : Mapping := fun v => (m v).or (μ v)

def set (m : Mapping) (v : String) (t : Term) : Mapping := fun w => if w = v then some t else m w

def only (vs : List String) (m : Mapping) : Mapping := fun v => if v ∈ vs then m v else none

end Mapping

def Slot.inst (μ : Mapping) : Slot → Option Term
  | .var v => μ v
  | .term t => some t

def Slot.vars : Slot → List String
  | .var v => [v]
  | .term _ => []

def Verb.Allows (μ : Mapping) (p : String) : Verb → Prop
  | .var v => μ v = some (.iri p)
  | .anyOf iris => p ∈ iris

def Verb.vars : Verb → List String
  | .var v => [v]
  | .anyOf _ => []

def TriplePattern.vars (t : TriplePattern) : List String := t.subject.vars ++ t.verb.vars ++ t.object.vars

def TriplePattern.MatchesTriple (μ : Mapping) (t : TriplePattern) (x : Triple) : Prop :=
  t.subject.inst μ = some x.subject ∧ t.verb.Allows μ x.predicate ∧ t.object.inst μ = some x.object

def Pattern.Solution (g : Graph) (env : Env) : Pattern → (bound μ : Mapping) → Prop
  | .bgp ts, bound, μ =>
    bound.Le μ ∧ (∀ v, μ v ≠ none → bound v ≠ none ∨ v ∈ ts.flatMap (·.vars)) ∧
      ∀ t ∈ ts, ∃ x ∈ g, t.MatchesTriple μ x
  | .join a b, bound, μ =>
    ∃ m n, a.Solution g env bound m ∧ b.Solution g env bound n ∧ m.Compatible n ∧ μ = m.merge n
  | .union a b, bound, μ => a.Solution g env bound μ ∨ b.Solution g env bound μ
  | .filter e p, bound, μ => p.Solution g env bound μ ∧ e.holds env μ = true
  | .filterExists positive inner p, bound, μ =>
    p.Solution g env bound μ ∧ ((∃ ν, inner.Solution g env (μ.merge bound) ν) ↔ positive = true)
  | .extend p v e, bound, μ =>
    ∃ m, p.Solution g env bound m ∧ μ = match e.eval env m with
      | some t => m.set v t
      | none => m
  | .project vs p, bound, μ => ∃ m, p.Solution g env bound m ∧ μ = m.only vs

end Bomsmith.Sparql
