import Bomsmith.Distinct
import Bomsmith.Proofs.MakeValid

namespace Bomsmith.Stage1

open Bomsmith.Spdx2.Json Bomsmith.Spdx3To2

instance (d : Doc) : Decidable (I1 d) := by unfold I1; infer_instance

instance (l : List String) : Decidable l.Nodup := decidable_of_iff _ (distinct_empty_iff l)

instance (d : Doc) : Decidable (I2 d) :=
  let ids := .ofList (elementIds d)
  let refs := refNames d.externalDocumentRefs
  decidable_of_iff (∀ x ∈ d.documentDescribes, resolves ids refs x = true)
    (forall₂_congr fun _ _ => resolves_spec)

instance (d : Doc) : Decidable (I3 d) :=
  let ids := .ofList (elementIds d)
  let refs := refNames d.externalDocumentRefs
  decidable_of_iff (∀ r ∈ d.relationships,
      (r.spdxElementId = d.spdxId ∨ resolves ids refs r.spdxElementId = true) ∧
      (r.relatedSpdxElement = d.spdxId ∨
        resolves ids refs r.relatedSpdxElement = true ∨
        r.relatedSpdxElement = "NONE" ∨ r.relatedSpdxElement = "NOASSERTION"))
    (by simp only [ids, refs, resolves_spec]; rfl)

instance (d : Doc) : Decidable (I4 d) :=
  let licenses := Std.HashSet.ofList (d.hasExtractedLicensingInfos.map (·.licenseId))
  let refs := refNames d.externalDocumentRefs
  decidable_of_iff ((∀ e ∈ licenseExpressions d, ∀ o ∈ operands e,
      ("LicenseRef-".isPrefixOf o → o ∈ licenses) ∧ ("DocumentRef-".isPrefixOf o → externalRefTo refs o = true)) ∧
      ∀ r ∈ d.externalDocumentRefs, r.spdxDocument ≠ "")
    (by simp only [licenses, refs, externalRefTo_spec, Std.HashSet.mem_ofList, List.contains_iff_mem]; rfl)

instance (d : Doc) : Decidable (I5 d) := by unfold I5; infer_instance

instance (d : Doc) : Decidable (I7 d) := by unfold I7; infer_instance

instance (d : Doc) : Decidable (Valid2 d) := by unfold Valid2; infer_instance

end Bomsmith.Stage1
