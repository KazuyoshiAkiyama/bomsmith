import Bomsmith

/-! `lake test`: building this file checks the axioms of the main theorems. -/

open Bomsmith.Model in
#assert_standard_axioms Class.mem_all Class.ofIri?_iri

open Bomsmith.Rdf in
#assert_standard_axioms canon_equiv decode_encode canon_eq_canonFast decode_eq_decodeFast

open Bomsmith.Spdx2 in
#assert_standard_axioms project_sound ref_resolves project_describes_closed project_refs_closed
  project_loss_complete

open Bomsmith.Mapping in
#assert_standard_axioms Rel2.toSpdx3_inj Rel2.ofSpdx3_toSpdx3 Purpose2.ofSpdx3_toSpdx3
  RefTarget.toType2_ofType2 FileType2.ofSpdx3_toSpdx3 Rel2.ofSpdx3_toSpdx3_of_not_loss
  Hash2.ofSpdx3_toSpdx3 Hash2.ofSpdx3_eq_none

open Bomsmith.Mapping.Cdx in
#assert_standard_axioms ComponentType.toSpdx3_inj HashAlg.ofSpdx3_toSpdx3 HashAlg.ofSpdx3_eq_none
  RefType.sources_toSpdx3 Phase.ofSpdx3_eq_none Phase.ofSpdx3_toSpdx3 Aggregate.mem_all AnalysisState.mem_all
  Justification.mem_all Justification.ofSpdx3_toSpdx3

open Bomsmith.Spdx2.Json in
#assert_standard_axioms Doc.read_write

open Bomsmith.Cdx.Json in
#assert_standard_axioms Doc.read_write

open Bomsmith.Spdx2.TagValue in
#assert_standard_axioms lexLines_renderLines readLines_writeLines toLines_eq_toLinesFast
  orphans_eq_orphansFast impliedRels_eq_impliedRelsFast tvNorm_eq_tvNormFast tvOk_eq_tvOkFast

open Bomsmith.Stage1 in
#assert_standard_axioms toSpdx3_sound toSpdx3_complete

open Bomsmith.Stage1 in
#assert_standard_axioms actorIri_unique

open Bomsmith.Spdx2To3 in
#assert_standard_axioms actorTables_id actor_iri

open Bomsmith.Json in
#assert_standard_axioms loneSurrogateParts_eq_nil

open Bomsmith.Spdx3.JsonLd in
#assert_standard_axioms decimalText_exact

open Bomsmith.Stage1 in
#assert_standard_axioms toSpdx2_valid toSpdx2_respects_equiv

open Bomsmith.Spdx2To3 in
#assert_standard_axioms Terms.P.all_known registry_keys_nodup licenseInfo_exact

open Bomsmith.Spdx2To3 in
#assert_standard_axioms contributorText_splitContributor splitContributor_text_email splitContributor_text_name

open Bomsmith.Spdx3To2 in
#assert_standard_axioms contributorMisread_iff emailOf_isEmail

open Bomsmith.LossList in
#assert_standard_axioms apply_patch mem_added apply_entries lost_iff_listed

open Bomsmith.LossList in
example (input back : List Written) (explain) (f : Fact) :
    holds ((patchOf (entries (patch input back) back explain)).apply back) f ↔ holds input f :=
  apply_entries input back explain f

open Bomsmith.LossList in
example (input back : List Written) (explain) (w : Written) :
    (∃ e ∈ entries (patch input back) back explain, e.original = some w) ↔ w ∈ input ∧ ¬ holds back w.fact :=
  lost_iff_listed input back explain w

#assert_standard_axioms Bomsmith.Sparql.eval_iff Bomsmith.Regex.accepts_iff Bomsmith.Shacl.report_iff Bomsmith.Shacl.check_iff Bomsmith.Shacl.mem_relationEdges
#assert_standard_axioms Bomsmith.LicenseExpression.valid_iff Bomsmith.LicenseExpression.problem_iff

#assert_standard_axioms Bomsmith.Spdx3.JsonLd.readValue_correct

open Bomsmith.LossList in
def kindOf (value : Lean.Json) (returned : List String) : String :=
  ((Reasons.of []).explain spdx3Format (.ofList returned) ⟨"e", ["f"], false⟩ (some value) none).1

#guard kindOf (.str "a") [] == "not-returned"
#guard kindOf (.str "a") ["a"] == "other-form"
#guard kindOf (.arr #[.str "a", .str "b"]) ["a"] == "other-form"
#guard kindOf (.str "") [""] == "not-returned"
#guard kindOf (.bool true) [] == "other-form"

open Bomsmith.Sparql in
#guard utcTime? (.literal "2026-01-01T00:00:00Z" (Bomsmith.Sparql.xsd "dateTime") none) == some "2026-01-01T00:00:00Z"
open Bomsmith.Sparql in
#guard utcTime? (.literal "aaaaaaaaaaaaaaaaaaaZ" (Bomsmith.Sparql.xsd "dateTime") none) == none

#guard ({} : Bomsmith.Json.Limits).elements == 8388608
#guard (Bomsmith.Json.parseSbom "{\"@graph\": [1, 2]}" { elements := 2 }).isOk
#guard !(Bomsmith.Json.parseSbom "{\"@graph\": [1, 2, 3]}" { elements := 2 }).isOk
#guard !(Bomsmith.Json.parseSbom "{\"packages\": [1], \"files\": [2], \"snippets\": [3]}" { elements := 2 }).isOk
#guard !(Bomsmith.Json.parseSbom "{\"components\": [1], \"services\": [2], \"vulnerabilities\": [3]}" { elements := 2 }).isOk

open Bomsmith.Spdx3To2 in
#assert_standard_axioms sortOn_eq_sortOnFast Bomsmith.RefNames.hold_of convert_declares_iris

#assert_standard_axioms Bomsmith.CdxToSpdx3.toSpdx3_sound Bomsmith.CdxToSpdx3.toSpdx3_complete Bomsmith.CdxToSpdx3.items_cover Bomsmith.CdxToSpdx3.components_cover Bomsmith.CdxToSpdx3.heldElsewhere_cases Bomsmith.CdxToSpdx3.services_cover Bomsmith.CdxToSpdx3.services_kept Bomsmith.CdxToSpdx3.dependencies_written Bomsmith.CdxToSpdx3.annotations_written Bomsmith.CdxToSpdx3.vulnerabilities_cover Bomsmith.CdxToSpdx3.vulnerabilities_kept Bomsmith.CdxToSpdx3.affects_written Bomsmith.CdxToSpdx3.affects_silent
#assert_standard_axioms Bomsmith.Spdx3ToCdx.losses_complete Bomsmith.Spdx3ToCdx.losses_sound

def main : IO UInt32 := pure 0
