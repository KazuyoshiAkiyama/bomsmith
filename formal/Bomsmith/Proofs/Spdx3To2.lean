import Bomsmith.Proofs.MakeValid
import Bomsmith.Spdx3To2.Convert

/-!
T4 and T6 of the conversion to SPDX 2.3. T4 is the validity step: the document of
`toSpdx2` is `makeValid` of the built one. T6 is the canonical order of the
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
satisfies I1–I5 and I7. -/
theorem toSpdx2_valid (g : Rdf.Graph) (o : Out2) (h : toSpdx2 g = some o) : Valid2 o.doc := by
  unfold toSpdx2 Spdx3To2.convertGraph at h
  cases hd : Rdf.decode (Rdf.canon g) with
  | none => simp [hd] at h
  | some m =>
    simp only [hd, Option.map_some, Option.some.injEq] at h
    subst h
    exact Spdx3To2.makeValid_valid _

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

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf

/-- Each node with an IRI that the conversion reads has a loss about that node, or the conversion of
the output to SPDX 3 gives a node with that IRI. -/
theorem convert_declares_iris (m : Nodes) (n : Node) (hn : n ∈ (convert m).nodes.nodes)
    (hi : isBNode n.subject = false) :
    (∃ t ∈ (toSpdx3 (convert m).doc).graph, t.subject = n.subject) ∨
    ∃ l ∈ (convert m).losses, l.subject = n.subject ∧ isAboutSubject kindsThatDeclareAnIri l := by
  simp only [convert] at hn ⊢
  generalize (build (relabelBlanks m)).losses ++ _ ++ externalIdLosses _ _ _ _ = declared
  by_cases hg : ∃ t ∈ (toSpdx3 (makeValid (build (relabelBlanks m)).doc)).graph, t.subject = n.subject
  · exact .inl hg
  refine .inr ?_
  by_cases hd : ∃ l ∈ declared, l.subject = n.subject ∧ isAboutSubject kindsThatDeclareAnIri l
  · obtain ⟨l, hl, h⟩ := hd
    exact ⟨l, List.mem_append_left _ hl, h⟩
  refine ⟨LossKind.nodeIri.at n.subject n.typeTerms, List.mem_append_right _ ?_, rfl, by
    simp [isAboutSubject, kindsThatDeclareAnIri, LossKind.at]⟩
  simp only [nodeIriLosses, List.mem_filterMap]
  refine ⟨n, hn, ite_eq_right ?_⟩
  simp only [hi, Bool.false_or, Bool.or_eq_true, Std.HashSet.contains_ofList, List.contains_iff_mem,
    List.mem_map, List.mem_filter, Bool.and_eq_true]
  rintro (⟨t, ht, h⟩ | ⟨⟨l, ⟨hl, hp⟩, h⟩, _⟩)
  · exact hg ⟨t, ht, h⟩
  · exact hd ⟨l, hl, h, hp⟩

end Bomsmith.Spdx3To2
