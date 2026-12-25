import Bomsmith.Spdx3To2.Finish

/-!
The tables of the rules that the conversion to SPDX 2.3 follows
(the generated tables of `docs/conversion-rules.md` section 11), read from the registries and from the function that
chooses the relationship type, so that they cannot drift from the code.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Model Bomsmith.Mapping Bomsmith.Stage1
open Bomsmith.Spdx2To3 (ctorName localName shortTerm)

structure Registry where
  kind : String
  rules : List RuleInfo

def backRegistries : List Registry :=
  [⟨"SpdxDocument", documentRules.map PropRule.info⟩,
   ⟨"software_Sbom (root)", sbomRules.map PropRule.info⟩,
   ⟨"CreationInfo (document)", (ciRules .document).map PropRule.info⟩,
   ⟨"CreationInfo (annotation)", (ciRules .annotation).map PropRule.info⟩,
   ⟨"NamespaceMap", namespaceEntryRules.map PropRule.info⟩,
   ⟨"ExternalMap", mapRules.map PropRule.info⟩,
   ⟨"software_Package", packageRules.map PropRule.info⟩,
   ⟨"software_File (written as a package)", filePackageRules.map PropRule.info⟩,
   ⟨"software_File (distribution file of a package)", distributionFileRules.map PropRule.info⟩,
   ⟨"software_File", fileRules.map PropRule.info⟩,
   ⟨"software_Snippet", snippetRules.map PropRule.info⟩,
   ⟨"PositiveIntegerRange", rangeChildRules.map PropRule.info⟩,
   ⟨"Hash", hashRules.map PropRule.info⟩,
   ⟨"PackageVerificationCode", pvcChildRules.map PropRule.info⟩,
   ⟨"ExternalIdentifier", identifierRules.map PropRule.info⟩,
   ⟨"ExternalRef", referenceRules.map PropRule.info⟩,
   ⟨"software_ContentIdentifier", contentRules.map PropRule.info⟩,
   ⟨"Relationship", relRules.map PropRule.info⟩,
   ⟨"CdxPropertiesExtension (of a relationship or an annotation)", extensionRules.map PropRule.info⟩,
   ⟨"CdxPropertyEntry", propertyEntryRules.map PropRule.info⟩,
   ⟨"Relationship (field of its owner)", foldedRules.map PropRule.info⟩,
   ⟨"Annotation", annRules.map PropRule.info⟩,
   ⟨"Annotation (license information of a package)", licenseInfoRules.map PropRule.info⟩,
   ⟨"Person, Organization, Tool, SoftwareAgent", (agentRules true).map PropRule.info⟩,
   ⟨"ExternalIdentifier (of an agent)", agentIdentifierRules.map PropRule.info⟩,
   ⟨"simplelicensing_LicenseExpression", expressionRules.map PropRule.info⟩,
   ⟨"DictionaryEntry", dictionaryEntryRules.map PropRule.info⟩,
   ⟨"expandedlicensing_ConjunctiveLicenseSet, expandedlicensing_DisjunctiveLicenseSet",
     setRules.map PropRule.info⟩,
   ⟨"expandedlicensing_OrLaterOperator", orLaterRules.map PropRule.info⟩,
   ⟨"expandedlicensing_WithAdditionOperator", withAdditionRules.map PropRule.info⟩,
   ⟨"expandedlicensing_CustomLicense", customLicenseRules.map PropRule.info⟩]

def propRow (kind : String) (r : RuleInfo) : String :=
  "\t".intercalate ["prop", kind, shortTerm r.predicate, r.target,
    if r.losses.isEmpty then "-" else ",".intercalate (r.losses.map LossKind.name)]

/-- Each SPDX 3 type and scope that has a row, with the SPDX 2.3 type and the swap that
`pickRow` chooses for it. -/
def relationshipTable : List (String × String × String × Bool) :=
  let keys : List (V.RelationshipType × Option V.LifecycleScopeType) :=
    (Rel2.all.map fun r => (r.toSpdx3.type, r.toSpdx3.scope)).eraseDups
  keys.filterMap fun (ty, scope) =>
    match pickRow (relRows ty.iri (scope.map (·.iri))).1 "A" "B" with
    | some (r, _, _) => some (localName ty.iri, (scope.map (localName ·.iri)).getD "-", ctorName r, r.toSpdx3.swap)
    | none => none

def relRow (r : String × String × String × Bool) : String :=
  "\t".intercalate ["rel", r.1, r.2.1, r.2.2.1, toString r.2.2.2]

def patternRow (k : LossKind) : String := "\t".intercalate ["pattern", k.pattern, k.meaning]

def rulesBackLines : List String :=
  backRegistries.flatMap (fun g => g.rules.map (propRow g.kind)) ++
  relationshipTable.map relRow ++
  LossKind.all.map patternRow

end Bomsmith.Spdx3To2
