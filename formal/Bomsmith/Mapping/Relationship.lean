import Bomsmith.Generated.Model

/-!
The relationship table of `docs/mapping/spdx2-spdx3.md` §6 as data.

SPDX 2.3 relationship types are those of clause 11.1 (https://github.com/spdx/spdx-spec
tag `v2.3`); the SPDX 3 side can only name members of the generated
vocabularies (`Model.V`), so a row naming a type outside SPDX 3.0.1 does not
compile. One `match` arm per row of the table, in the table's order.
-/

namespace Bomsmith.Mapping

open Bomsmith.Model

/-- SPDX 2.3 relationship types (clause 11.1), spelled as in the JSON. -/
inductive Rel2 where
  | «AMENDS» | «ANCESTOR_OF» | «BUILD_DEPENDENCY_OF» | «BUILD_TOOL_OF» | «CONTAINED_BY»
  | «CONTAINS» | «COPY_OF» | «DATA_FILE_OF» | «DEPENDENCY_MANIFEST_OF» | «DEPENDENCY_OF»
  | «DEPENDS_ON» | «DESCENDANT_OF» | «DESCRIBED_BY» | «DESCRIBES» | «DEV_DEPENDENCY_OF»
  | «DEV_TOOL_OF» | «DISTRIBUTION_ARTIFACT» | «DOCUMENTATION_OF» | «DYNAMIC_LINK» | «EXAMPLE_OF»
  | «EXPANDED_FROM_ARCHIVE» | «FILE_ADDED» | «FILE_DELETED» | «FILE_MODIFIED» | «GENERATED_FROM»
  | «GENERATES» | «HAS_PREREQUISITE» | «METAFILE_OF» | «OPTIONAL_COMPONENT_OF»
  | «OPTIONAL_DEPENDENCY_OF» | «OTHER» | «PACKAGE_OF» | «PATCH_FOR» | «PATCH_APPLIED»
  | «PREREQUISITE_FOR» | «PROVIDED_DEPENDENCY_OF» | «REQUIREMENT_DESCRIPTION_FOR»
  | «RUNTIME_DEPENDENCY_OF» | «SPECIFICATION_FOR» | «STATIC_LINK» | «TEST_CASE_OF»
  | «TEST_DEPENDENCY_OF» | «TEST_OF» | «TEST_TOOL_OF» | «VARIANT_OF»
  deriving DecidableEq, Repr, Inhabited

/-- One row of §6 read from left to right: the SPDX 3 type, whether `from`
and `to` swap, and the lifecycle scope. -/
structure RelRule where
  type : V.RelationshipType
  swap : Bool
  scope : Option V.LifecycleScopeType
  deriving DecidableEq, Repr, Inhabited

open V.RelationshipType V.LifecycleScopeType in
/-- `docs/mapping/spdx2-spdx3.md` §6, one arm per row. -/
def Rel2.toSpdx3 : Rel2 → RelRule
  | .«AMENDS» => ⟨.«amendedBy», true, none⟩
  | .«ANCESTOR_OF» => ⟨.«ancestorOf», false, none⟩
  | .«BUILD_DEPENDENCY_OF» => ⟨.«dependsOn», true, some .«build»⟩
  | .«BUILD_TOOL_OF» => ⟨.«usesTool», true, some .«build»⟩
  | .«CONTAINED_BY» => ⟨.«contains», true, none⟩
  | .«CONTAINS» => ⟨.«contains», false, none⟩
  | .«COPY_OF» => ⟨.«copiedTo», true, none⟩
  | .«DATA_FILE_OF» => ⟨.«hasDataFile», true, none⟩
  | .«DEPENDENCY_MANIFEST_OF» => ⟨.«hasDependencyManifest», true, none⟩
  | .«DEPENDENCY_OF» => ⟨.«dependsOn», true, none⟩
  | .«DEPENDS_ON» => ⟨.«dependsOn», false, none⟩
  | .«DESCENDANT_OF» => ⟨.«descendantOf», false, none⟩
  | .«DESCRIBED_BY» => ⟨.«describes», true, none⟩
  | .«DESCRIBES» => ⟨.«describes», false, none⟩
  | .«DEV_DEPENDENCY_OF» => ⟨.«dependsOn», true, some .«development»⟩
  | .«DEV_TOOL_OF» => ⟨.«usesTool», true, some .«development»⟩
  | .«DISTRIBUTION_ARTIFACT» => ⟨.«hasDistributionArtifact», false, none⟩
  | .«DOCUMENTATION_OF» => ⟨.«hasDocumentation», true, none⟩
  | .«DYNAMIC_LINK» => ⟨.«hasDynamicLink», true, none⟩
  | .«EXAMPLE_OF» => ⟨.«hasExample», true, none⟩
  | .«EXPANDED_FROM_ARCHIVE» => ⟨.«expandsTo», true, none⟩
  | .«FILE_ADDED» => ⟨.«hasAddedFile», true, none⟩
  | .«FILE_DELETED» => ⟨.«hasDeletedFile», true, none⟩
  | .«FILE_MODIFIED» => ⟨.«modifiedBy», false, none⟩
  | .«GENERATED_FROM» => ⟨.«generates», true, none⟩
  | .«GENERATES» => ⟨.«generates», false, none⟩
  | .«HAS_PREREQUISITE» => ⟨.«hasPrerequisite», false, none⟩
  | .«METAFILE_OF» => ⟨.«hasMetadata», true, none⟩
  | .«OPTIONAL_COMPONENT_OF» => ⟨.«hasOptionalComponent», true, none⟩
  | .«OPTIONAL_DEPENDENCY_OF» => ⟨.«hasOptionalDependency», true, none⟩
  | .«OTHER» => ⟨.«other», false, none⟩
  | .«PACKAGE_OF» => ⟨.«packagedBy», true, none⟩
  | .«PATCH_FOR» => ⟨.«patchedBy», true, none⟩
  | .«PATCH_APPLIED» => ⟨.«patchedBy», true, none⟩
  | .«PREREQUISITE_FOR» => ⟨.«hasPrerequisite», true, none⟩
  | .«PROVIDED_DEPENDENCY_OF» => ⟨.«hasProvidedDependency», true, none⟩
  | .«REQUIREMENT_DESCRIPTION_FOR» => ⟨.«hasRequirement», true, none⟩
  | .«RUNTIME_DEPENDENCY_OF» => ⟨.«dependsOn», true, some .«runtime»⟩
  | .«SPECIFICATION_FOR» => ⟨.«hasSpecification», true, none⟩
  | .«STATIC_LINK» => ⟨.«hasStaticLink», false, none⟩
  | .«TEST_CASE_OF» => ⟨.«hasTestCase», true, none⟩
  | .«TEST_DEPENDENCY_OF» => ⟨.«dependsOn», true, some .«test»⟩
  | .«TEST_OF» => ⟨.«hasTest», true, none⟩
  | .«TEST_TOOL_OF» => ⟨.«usesTool», true, some .«test»⟩
  | .«VARIANT_OF» => ⟨.«hasVariant», true, none⟩

/-- All types, in the order of the table. -/
def Rel2.all : List Rel2 :=
  [.«AMENDS», .«ANCESTOR_OF», .«BUILD_DEPENDENCY_OF», .«BUILD_TOOL_OF», .«CONTAINED_BY»,
   .«CONTAINS», .«COPY_OF», .«DATA_FILE_OF», .«DEPENDENCY_MANIFEST_OF», .«DEPENDENCY_OF»,
   .«DEPENDS_ON», .«DESCENDANT_OF», .«DESCRIBED_BY», .«DESCRIBES», .«DEV_DEPENDENCY_OF»,
   .«DEV_TOOL_OF», .«DISTRIBUTION_ARTIFACT», .«DOCUMENTATION_OF», .«DYNAMIC_LINK», .«EXAMPLE_OF»,
   .«EXPANDED_FROM_ARCHIVE», .«FILE_ADDED», .«FILE_DELETED», .«FILE_MODIFIED», .«GENERATED_FROM»,
   .«GENERATES», .«HAS_PREREQUISITE», .«METAFILE_OF», .«OPTIONAL_COMPONENT_OF»,
   .«OPTIONAL_DEPENDENCY_OF», .«OTHER», .«PACKAGE_OF», .«PATCH_FOR», .«PATCH_APPLIED»,
   .«PREREQUISITE_FOR», .«PROVIDED_DEPENDENCY_OF», .«REQUIREMENT_DESCRIPTION_FOR»,
   .«RUNTIME_DEPENDENCY_OF», .«SPECIFICATION_FOR», .«STATIC_LINK», .«TEST_CASE_OF»,
   .«TEST_DEPENDENCY_OF», .«TEST_OF», .«TEST_TOOL_OF», .«VARIANT_OF»]

/-- The SPDX 2.3 type of an SPDX 3 relationship read back: the first row of
the table that produces it. -/
def Rel2.ofSpdx3 (r : RelRule) : Option Rel2 := Rel2.all.find? (·.toSpdx3 == r)

theorem Rel2.mem_all (a : Rel2) : a ∈ Rel2.all := by cases a <;> decide

/-- The table loses only the difference between `PATCH_FOR` and
`PATCH_APPLIED`: both become `patchedBy` with `from` and `to` swapped (as the
SPDX "Using SPDX" migration table says). Every other row is told apart. -/
theorem Rel2.toSpdx3_inj (a b : Rel2) (h : a.toSpdx3 = b.toSpdx3) :
    a = b ∨ (a = .«PATCH_FOR» ∨ a = .«PATCH_APPLIED») ∧ (b = .«PATCH_FOR» ∨ b = .«PATCH_APPLIED») := by
  revert h; cases a <;> cases b <;> decide

/-- Reading a row back gives the row, except `PATCH_APPLIED`, which comes back
as `PATCH_FOR`. -/
theorem Rel2.ofSpdx3_toSpdx3 (a : Rel2) :
    Rel2.ofSpdx3 a.toSpdx3 = some (if a = .«PATCH_APPLIED» then .«PATCH_FOR» else a) := by
  cases a <;> decide

/-- The types read with a declared loss (`spdx2-to-spdx3/relationship-type`,
§6): SPDX 3 cannot tell `PATCH_APPLIED` from
`PATCH_FOR`. -/
def Rel2.lossOnRead : Rel2 → Bool
  | .«PATCH_APPLIED» => true
  | _ => false

/-- Every type without a declared loss reads back as itself. -/
theorem Rel2.ofSpdx3_toSpdx3_of_not_loss (a : Rel2) (h : a.lossOnRead = false) :
    Rel2.ofSpdx3 a.toSpdx3 = some a := by
  revert h; cases a <;> decide

def keyword (s : String) : Bool := s == "NONE" || s == "NOASSERTION"

/-- A scope with no row for the type is dropped when the type has a row without one (row G26
of `docs/ambiguities.md`). -/
def relRows (type : String) (scope : Option String) : List Rel2 × Bool :=
  let base := Rel2.all.filter fun r => r != .«PATCH_APPLIED» && r.toSpdx3.type.iri == type
  let exact := base.filter fun r => (r.toSpdx3.scope.map (·.iri)) == scope
  if exact.isEmpty && scope.isSome then (base.filter (·.toSpdx3.scope.isNone), true)
  else (exact, false)

/-- Row G30 of `docs/ambiguities.md`: the row whose `spdxElementId` is not a keyword. -/
def pickRow (rows : List Rel2) (frm to : String) : Option (Rel2 × String × String) :=
  ((rows.filter (!·.toSpdx3.swap)) ++ (rows.filter (·.toSpdx3.swap))).findSome? fun r =>
    let (a, b) := if r.toSpdx3.swap then (to, frm) else (frm, to)
    if keyword a then none else some (r, a, b)

end Bomsmith.Mapping
