import Bomsmith.Proofs.Seal
import Bomsmith.Spdx3To2.Convert

/-!
T4 and T6 of the conversion to SPDX 2.3. T4 is the guard: the document of
`toSpdx2` is `sealDoc` of the built one. T6 is the canonical order of the
triples: `toSpdx2 g` reads only `canon g`.
-/

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json

theorem Sub.weaken {y : JV} : ∀ {xs ys : List JV}, Sub xs ys → Sub xs (y :: ys)
  | _, _, .nil => .nil
  | _, _, .cons m s => .cons (.tail m) s.weaken

theorem SubKV.weaken {kw : String × JV} :
    ∀ {a b : List (String × JV)}, SubKV a b → SubKV a (kw :: b)
  | _, _, .nil => .nil
  | _, _, .cons m s => .cons (.tail m) s.weaken

mutual
theorem Equiv.refl : ∀ v : JV, Equiv v v
  | .null => .null
  | .bool b => .bool b
  | .num n => .num n
  | .str s => .str s
  | .arr xs => .arr (Sub.refl xs) (Sub.refl xs)
  | .obj kvs => .obj (SubKV.refl kvs) (SubKV.refl kvs)
theorem Sub.refl : ∀ xs : List JV, Sub xs xs
  | [] => .nil
  | x :: xs => .cons (.head (Equiv.refl x)) (Sub.refl xs).weaken
theorem SubKV.refl : ∀ kvs : List (String × JV), SubKV kvs kvs
  | [] => .nil
  | (_, v) :: kvs => .cons (.head (Equiv.refl v)) (SubKV.refl kvs).weaken
end

theorem DocEquiv.refl (d : Doc) : d ≅ d := Equiv.refl d.write

/-- T4 (valid): whatever the SPDX 3 input, the SPDX 2.3 document written
satisfies I1–I5 and I7 (I6, the completeness of the losses, stays as in P0). -/
theorem toSpdx2_valid (g : Rdf.Graph) (o : Out2) (h : toSpdx2 g = some o) : Valid2 o.doc := by
  unfold toSpdx2 Spdx3To2.convertGraph at h
  cases hd : Rdf.decode (Rdf.canon g) with
  | none => simp [hd] at h
  | some m =>
    simp only [hd, Option.map_some, Option.some.injEq] at h
    subst h
    exact Spdx3To2.sealDoc_valid _

/-- T6: the result does not depend on the order of the triples. -/
theorem toSpdx2_respects_equiv (g g' : Rdf.Graph) (h : Rdf.Graph.Equiv g g') :
    (toSpdx2 g = none ↔ toSpdx2 g' = none) ∧
    ∀ o o', toSpdx2 g = some o → toSpdx2 g' = some o' → o.doc ≅ o'.doc := by
  have e : toSpdx2 g = toSpdx2 g' := by
    unfold toSpdx2 Spdx3To2.convertGraph
    rw [Rdf.canon_eq_of_equiv h]
  refine ⟨by rw [e], fun o o' ho ho' => ?_⟩
  rw [e, ho'] at ho
  cases ho
  exact DocEquiv.refl _

end Bomsmith.Stage1
