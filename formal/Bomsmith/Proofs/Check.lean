import Bomsmith.Shacl.Check
import Bomsmith.Proofs.LicenseExpression
import Bomsmith.Proofs.Regex
import Bomsmith.Proofs.Shacl

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

theorem mem_relationEdges (g : Graph) (x : Triple) : x ∈ relationEdges (index g) ↔
    ∃ r kind a b, ⟨r, core "relationshipType", .iri kind⟩ ∈ g ∧ ⟨r, core "from", a⟩ ∈ g ∧ ⟨r, core "to", b⟩ ∈ g ∧
      x = ⟨a, "urn:bomsmith:rel:" ++ (kind.splitOn "/RelationshipType/").getLastD kind, b⟩ := by
  simp only [relationEdges, List.mem_flatMap]
  constructor
  · rintro ⟨⟨s, p, o⟩, ht, hx⟩
    split at hx
    · rename_i hp
      simp only at hp; subst hp
      split at hx
      · rename_i kind ho
        simp only at ho; subst ho
        simp only [List.mem_flatMap, List.mem_map, mem_objects] at hx
        obtain ⟨a, ha, b, hb, rfl⟩ := hx
        exact ⟨s, kind, a, b, ht, ha, hb, rfl⟩
      · cases hx
    · cases hx
  · rintro ⟨r, kind, a, b, ht, ha, hb, rfl⟩
    refine ⟨_, ht, ?_⟩
    simp only [↓reduceIte, List.mem_flatMap, List.mem_map, mem_objects]
    exact ⟨a, ha, b, hb, rfl⟩

theorem check_iff (p : Pack) (document : Graph) (r : Result) : r ∈ p.check document ↔
    Reported (world document p.sets) p.rules r ∧ r.isWaived (untypedExternalMapIris document) = false := by
  simp [Pack.check, report_iff]

end Bomsmith.Shacl
