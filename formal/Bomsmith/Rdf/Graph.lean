/-!
RDF graphs (RDF 1.1 Concepts, https://www.w3.org/TR/rdf11-concepts/): terms,
triples and graphs as lists. Two graphs are equivalent when they have the
same triples; order and repetition do not matter.
-/

namespace Bomsmith.Rdf

/-- An RDF term. A literal keeps its lexical form, datatype IRI and language
tag (`rdf:langString` literals have one). -/
inductive Term where
  | iri (value : String)
  | bnode (label : String)
  | literal (lexical : String) (datatype : String) (lang : Option String)
  deriving DecidableEq, Repr, Inhabited, Hashable, Ord

namespace Term

/-- Subjects are IRIs or blank nodes (RDF 1.1 §3.1). -/
def IsSubject : Term → Prop
  | .literal .. => False
  | _ => True

instance : DecidablePred IsSubject := fun t => by
  cases t <;> simp [IsSubject] <;> infer_instance

def iri? : Term → Option String
  | .iri s => some s
  | _ => none

/-- The IRI, `_:label` or lexical form: to sort, hash and print. -/
def key : Term → String
  | .iri s => s
  | .bnode b => "_:" ++ b
  | .literal l _ _ => l

/-- The IRI of a node or the lexical form of a literal. -/
abbrev text := key

end Term

/-- A triple; the predicate is an IRI. -/
structure Triple where
  subject : Term
  predicate : String
  object : Term
  deriving DecidableEq, Repr, Inhabited, Hashable, Ord

/-- A graph: its triples, in any order, possibly repeated. -/
abbrev Graph := List Triple

namespace Graph

/-- Same triples, regardless of order and repetition. -/
def Equiv (g h : Graph) : Prop := ∀ t, t ∈ g ↔ t ∈ h

theorem Equiv.refl (g : Graph) : Equiv g g := fun _ => Iff.rfl

theorem Equiv.symm {g h : Graph} (e : Equiv g h) : Equiv h g := fun t => (e t).symm

theorem Equiv.trans {g h k : Graph} (e₁ : Equiv g h) (e₂ : Equiv h k) : Equiv g k :=
  fun t => (e₁ t).trans (e₂ t)

end Graph

end Bomsmith.Rdf
