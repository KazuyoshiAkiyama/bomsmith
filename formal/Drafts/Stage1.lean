import Bomsmith.Spdx2.TagValue
import Bomsmith.Spdx2.Document
import Bomsmith.Proofs.Spdx2To3
import Bomsmith.Spdx3To2.Types

/-!
The element-level mapping
between SPDX 2.3 and SPDX 3.0.1 (T1–T4, T6 of the plan).

What is fixed here, for E3 and E4 to implement:

* the type of the conversion `toSpdx3 : Doc → Out3` and its shape: the union,
  over the fields of the document (`items`), of what the mapping rule of each
  field produces (`rule`), plus the triples that hold the result together
  (`structural`);
* where a loss is located (`Loc`) and what equality the round trip is stated
  with (`≅`: arrays as sets, objects as maps);
* the invariants of a written SPDX 2.3 document on the JSON model (`Valid2`).
-/

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json

/-- The element-level extension of `Spdx2.project` (P0),
written to the JSON model; `none` only when a subject is a literal. -/
def toSpdx2 (g : Rdf.Graph) : Option Out2 := sorry

/-- What a document becomes when it goes to SPDX 3 and
back, said on the SPDX 2.3 side alone:
`PATCH_APPLIED` becomes `PATCH_FOR`; `downloadLocation: NONE` becomes
`NOASSERTION` and a `NONE`/`NOASSERTION` `homepage` goes (§3); `filesAnalyzed`
is recomputed (§8); `licenseInfoFromFiles`, `licenseComments`, `noticeText` and
the deprecated fields go; an external reference of an unknown type keeps the
category `OTHER`; … -/
def norm23 (d : Doc) : Doc := sorry

/-- A field of `d` is kept by `norm23`: the same place holds an equal value. -/
def Kept (d : Doc) (i : Item) : Prop := ∃ j ∈ items (norm23 d), j.loc = i.loc ∧ Equiv j.value i.value

/-- The enumerated values are those of the tables
(relationship types, purposes, file types, checksum algorithms), the dates are
dates and the license expressions follow Annex D. -/
def KnownValues (d : Doc) : Prop := sorry

/-- The documents the round trip is stated for: valid SPDX 2.3. -/
def WellFormed2 (d : Doc) : Prop := Valid2 d ∧ KnownValues d

/-- T3 (round trip): a valid SPDX 2.3 document converted to SPDX 3 and back
is `norm23` of itself, and the way back loses nothing. -/
theorem roundtrip_2_3_2 (d : Doc) (h : WellFormed2 d) :
    ∃ o, toSpdx2 (toSpdx3 d).graph = some o ∧ o.doc ≅ norm23 d ∧ o.losses = [] := by
  sorry

/-- T3, the losses: wherever `norm23` does not keep a field, a loss is declared
there (or the field carries no information). Together with T3: what does not
come back was declared. -/
theorem norm23_losses (d : Doc) (h : WellFormed2 d) :
    ∀ i ∈ items d, ¬ Kept d i → (∃ l ∈ (toSpdx3 d).losses, l.loc = i.loc) ∨ NoInformation d i := by
  sorry

/-- T4 (valid): whatever the SPDX 3 input, the SPDX 2.3 document written
satisfies I1–I5 and I7 (I6, the completeness of the losses, stays as in P0). -/
theorem toSpdx2_valid (g : Rdf.Graph) (o : Out2) (h : toSpdx2 g = some o) : Valid2 o.doc := by
  sorry

/-- T6: the result does not depend on the order of the triples. -/
theorem toSpdx2_respects_equiv (g g' : Rdf.Graph) (h : Rdf.Graph.Equiv g g') :
    (toSpdx2 g = none ↔ toSpdx2 g' = none) ∧
    ∀ o o', toSpdx2 g = some o → toSpdx2 g' = some o' → o.doc ≅ o'.doc := by
  sorry

end Bomsmith.Stage1
