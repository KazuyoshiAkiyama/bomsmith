import Bomsmith.Distinct
import Bomsmith.Proofs.MakeValid

namespace Bomsmith.Stage1

open Bomsmith.Spdx2.Json Bomsmith.Spdx3To2

instance (d : Doc) : Decidable (I1 d) := by unfold I1; infer_instance

instance (d : Doc) (x : String) : Decidable (ExternalRefTo d x) := by
  unfold ExternalRefTo; infer_instance

instance (l : List String) : Decidable l.Nodup := decidable_of_iff _ (distinct_empty_iff l)

instance (d : Doc) : Decidable (I2 d) :=
  let ids := .ofList (elementIds d)
  decidable_of_iff (∀ x ∈ d.documentDescribes, resolves ids d.externalDocumentRefs x = true)
    (forall₂_congr fun _ _ => resolves_spec)

instance (d : Doc) : Decidable (I3 d) :=
  let ids := .ofList (elementIds d)
  decidable_of_iff (∀ r ∈ d.relationships,
      (r.spdxElementId = d.spdxId ∨ resolves ids d.externalDocumentRefs r.spdxElementId = true) ∧
      (r.relatedSpdxElement = d.spdxId ∨
        resolves ids d.externalDocumentRefs r.relatedSpdxElement = true ∨
        r.relatedSpdxElement = "NONE" ∨ r.relatedSpdxElement = "NOASSERTION"))
    (by simp only [ids, resolves_spec]; rfl)

instance (d : Doc) : Decidable (I4 d) :=
  let licenses := Std.HashSet.ofList (d.hasExtractedLicensingInfos.map (·.licenseId))
  decidable_of_iff ((∀ e ∈ licenseExpressions d, ∀ o ∈ operands e,
      ("LicenseRef-".isPrefixOf o → o ∈ licenses) ∧ ("DocumentRef-".isPrefixOf o → ExternalRefTo d o)) ∧
      ∀ r ∈ d.externalDocumentRefs, r.spdxDocument ≠ "")
    (by simp only [licenses, Std.HashSet.mem_ofList, List.contains_iff_mem]; rfl)

instance (d : Doc) : Decidable (I5 d) := by unfold I5; infer_instance

instance (d : Doc) : Decidable (I7 d) := by unfold I7; infer_instance

instance (d : Doc) : Decidable (Valid2 d) := by unfold Valid2; infer_instance

end Bomsmith.Stage1
