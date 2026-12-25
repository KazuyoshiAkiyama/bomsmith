import Bomsmith.Generated.Model

/-!
Facts about the generated model, checked by the kernel. They fail to build
when a regenerated model breaks them.
-/

namespace Bomsmith.Model.Class

/-- Recognise a class by its IRI. -/
def ofIri? (s : String) : Option Class := all.find? (·.iri == s)

theorem mem_all (c : Class) : c ∈ all := by
  cases c <;> simp [all]

theorem ofIri?_iri (c : Class) : ofIri? c.iri = some c := by
  have h : ∀ c ∈ all, ofIri? c.iri = some c := by decide +kernel
  exact h c (mem_all c)

end Bomsmith.Model.Class
