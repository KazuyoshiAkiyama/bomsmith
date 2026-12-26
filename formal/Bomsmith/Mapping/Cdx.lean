import Bomsmith.Generated.Model

/-!
The enumeration tables of `docs/mapping/spdx3-cdx16.md` as data. The CycloneDX values are those of
`schema/bom-1.6.schema.json` (https://github.com/CycloneDX/specification commit `ad83dae`), in its
order.
-/

namespace Bomsmith.Mapping.Cdx

open Bomsmith.Model

inductive ComponentType where
  | «application» | «framework» | «library» | «container» | «platform» | «operating-system»
  | «device» | «device-driver» | «firmware» | «file» | «machine-learning-model» | «data»
  | «cryptographic-asset»
  deriving DecidableEq, Repr, Inhabited

def ComponentType.all : List ComponentType :=
  [.«application», .«framework», .«library», .«container», .«platform», .«operating-system»,
   .«device», .«device-driver», .«firmware», .«file», .«machine-learning-model», .«data»,
   .«cryptographic-asset»]

inductive ComponentTarget where
  | file
  | package (purpose : V.software_SoftwarePurpose)
  deriving DecidableEq, Repr, Inhabited

/-- §3. -/
def ComponentType.toSpdx3 : ComponentType → ComponentTarget
  | .«application» => .package .«application»
  | .«framework» => .package .«framework»
  | .«library» => .package .«library»
  | .«container» => .package .«container»
  | .«platform» => .package .«platform»
  | .«operating-system» => .package .«operatingSystem»
  | .«device» => .package .«device»
  | .«device-driver» => .package .«deviceDriver»
  | .«firmware» => .package .«firmware»
  | .«file» => .file
  | .«machine-learning-model» => .package .«model»
  | .«data» => .package .«data»
  | .«cryptographic-asset» => .package .«other»

theorem ComponentType.mem_all (a : ComponentType) : a ∈ ComponentType.all := by cases a <;> decide

theorem ComponentType.toSpdx3_inj (a b : ComponentType) (h : a.toSpdx3 = b.toSpdx3) : a = b := by
  revert h; cases a <;> cases b <;> decide

inductive HashAlg where
  | «MD5» | «SHA-1» | «SHA-256» | «SHA-384» | «SHA-512» | «SHA3-256» | «SHA3-384» | «SHA3-512»
  | «BLAKE2b-256» | «BLAKE2b-384» | «BLAKE2b-512» | «BLAKE3»
  deriving DecidableEq, Repr, Inhabited

def HashAlg.all : List HashAlg :=
  [.«MD5», .«SHA-1», .«SHA-256», .«SHA-384», .«SHA-512», .«SHA3-256», .«SHA3-384», .«SHA3-512»,
   .«BLAKE2b-256», .«BLAKE2b-384», .«BLAKE2b-512», .«BLAKE3»]

/-- §3, `hashes[]`. -/
def HashAlg.toSpdx3 : HashAlg → V.HashAlgorithm
  | .«MD5» => .«md5»
  | .«SHA-1» => .«sha1»
  | .«SHA-256» => .«sha256»
  | .«SHA-384» => .«sha384»
  | .«SHA-512» => .«sha512»
  | .«SHA3-256» => .«sha3_256»
  | .«SHA3-384» => .«sha3_384»
  | .«SHA3-512» => .«sha3_512»
  | .«BLAKE2b-256» => .«blake2b256»
  | .«BLAKE2b-384» => .«blake2b384»
  | .«BLAKE2b-512» => .«blake2b512»
  | .«BLAKE3» => .«blake3»

def HashAlg.ofSpdx3 (h : V.HashAlgorithm) : Option HashAlg := HashAlg.all.find? (·.toSpdx3 == h)

theorem HashAlg.mem_all (a : HashAlg) : a ∈ HashAlg.all := by cases a <;> decide

theorem HashAlg.ofSpdx3_toSpdx3 (a : HashAlg) : HashAlg.ofSpdx3 a.toSpdx3 = some a := by
  cases a <;> decide

theorem HashAlg.ofSpdx3_eq_none (h : V.HashAlgorithm) :
    HashAlg.ofSpdx3 h = none ↔
      h ∈ [.«adler32», .«crystalsDilithium», .«crystalsKyber», .«falcon», .«md2», .«md4», .«md6»,
           .«other», .«sha224», .«sha3_224»] := by
  cases h <;> decide

inductive RefType where
  | «vcs» | «issue-tracker» | «website» | «advisories» | «bom» | «mailing-list» | «social» | «chat»
  | «documentation» | «support» | «source-distribution» | «distribution» | «distribution-intake»
  | «license» | «build-meta» | «build-system» | «release-notes» | «security-contact» | «model-card»
  | «log» | «configuration» | «evidence» | «formulation» | «attestation» | «threat-model»
  | «adversary-model» | «risk-assessment» | «vulnerability-assertion» | «exploitability-statement»
  | «pentest-report» | «static-analysis-report» | «dynamic-analysis-report»
  | «runtime-analysis-report» | «component-analysis-report» | «maturity-report»
  | «certification-report» | «codified-infrastructure» | «quality-metrics» | «poam»
  | «electronic-signature» | «digital-signature» | «rfc-9116» | «other»
  deriving DecidableEq, Repr, Inhabited

def RefType.all : List RefType :=
  [.«vcs», .«issue-tracker», .«website», .«advisories», .«bom», .«mailing-list», .«social», .«chat»,
   .«documentation», .«support», .«source-distribution», .«distribution», .«distribution-intake»,
   .«license», .«build-meta», .«build-system», .«release-notes», .«security-contact», .«model-card»,
   .«log», .«configuration», .«evidence», .«formulation», .«attestation», .«threat-model»,
   .«adversary-model», .«risk-assessment», .«vulnerability-assertion», .«exploitability-statement»,
   .«pentest-report», .«static-analysis-report», .«dynamic-analysis-report»,
   .«runtime-analysis-report», .«component-analysis-report», .«maturity-report»,
   .«certification-report», .«codified-infrastructure», .«quality-metrics», .«poam»,
   .«electronic-signature», .«digital-signature», .«rfc-9116», .«other»]

/-- §3, the paragraph on the types of an external reference. -/
def RefType.toSpdx3 : RefType → V.ExternalRefType
  | .«vcs» => .«vcs»
  | .«issue-tracker» => .«issueTracker»
  | .«website» => .«altWebPage»
  | .«advisories» => .«securityAdvisory»
  | .«mailing-list» => .«mailingList»
  | .«social» => .«socialMedia»
  | .«chat» => .«chat»
  | .«documentation» => .«documentation»
  | .«support» => .«support»
  | .«source-distribution» => .«sourceArtifact»
  | .«distribution» => .«altDownloadLocation»
  | .«license» => .«license»
  | .«build-meta» => .«buildMeta»
  | .«build-system» => .«buildSystem»
  | .«release-notes» => .«releaseNotes»
  | .«security-contact» => .«securityPolicy»
  | .«attestation» => .«secureSoftwareAttestation»
  | .«threat-model» => .«securityThreatModel»
  | .«adversary-model» => .«securityAdversaryModel»
  | .«risk-assessment» => .«riskAssessment»
  | .«vulnerability-assertion» => .«vulnerabilityExploitabilityAssessment»
  | .«exploitability-statement» => .«vulnerabilityExploitabilityAssessment»
  | .«pentest-report» => .«securityPenTestReport»
  | .«static-analysis-report» => .«staticAnalysisReport»
  | .«dynamic-analysis-report» => .«dynamicAnalysisReport»
  | .«runtime-analysis-report» => .«runtimeAnalysisReport»
  | .«component-analysis-report» => .«componentAnalysisReport»
  | .«certification-report» => .«certificationReport»
  | .«quality-metrics» => .«qualityAssessmentReport»
  | .«rfc-9116» => .«securityPolicy»
  | .«bom» | .«distribution-intake» | .«model-card» | .«log» | .«configuration» | .«evidence»
  | .«formulation» | .«maturity-report» | .«codified-infrastructure» | .«poam»
  | .«electronic-signature» | .«digital-signature» | .«other» => .«other»

theorem RefType.mem_all (a : RefType) : a ∈ RefType.all := by cases a <;> decide

def RefType.sources (t : V.ExternalRefType) : List RefType := RefType.all.filter (·.toSpdx3 == t)

theorem RefType.sources_toSpdx3 (a : RefType) :
    RefType.sources a.toSpdx3 = [a] ↔
      a.toSpdx3 ∉ [.«other», .«securityPolicy», .«vulnerabilityExploitabilityAssessment»] := by
  cases a <;> decide

inductive Phase where
  | «design» | «pre-build» | «build» | «post-build» | «operations» | «discovery» | «decommission»
  deriving DecidableEq, Repr, Inhabited

def Phase.all : List Phase :=
  [.«design», .«pre-build», .«build», .«post-build», .«operations», .«discovery», .«decommission»]

/-- §2. -/
def Phase.toSpdx3 : Phase → Option V.software_SbomType
  | .«design» => some .«design»
  | .«pre-build» => some .«source»
  | .«build» => some .«build»
  | .«post-build» => some .«deployed»
  | .«operations» => some .«runtime»
  | .«discovery» => some .«analyzed»
  | .«decommission» => none

def Phase.ofSpdx3 (t : V.software_SbomType) : Option Phase := Phase.all.find? (·.toSpdx3 == some t)

theorem Phase.mem_all (a : Phase) : a ∈ Phase.all := by cases a <;> decide

theorem Phase.toSpdx3_ofSpdx3 (t : V.software_SbomType) :
    (Phase.ofSpdx3 t).bind Phase.toSpdx3 = some t := by
  cases t <;> decide

theorem Phase.ofSpdx3_toSpdx3 (a : Phase) :
    a.toSpdx3.bind Phase.ofSpdx3 = some a ↔ a ≠ .«decommission» := by
  cases a <;> decide

inductive Aggregate where
  | «complete» | «incomplete» | «incomplete_first_party_only»
  | «incomplete_first_party_proprietary_only» | «incomplete_first_party_opensource_only»
  | «incomplete_third_party_only» | «incomplete_third_party_proprietary_only»
  | «incomplete_third_party_opensource_only» | «unknown» | «not_specified»
  deriving DecidableEq, Repr, Inhabited

def Aggregate.all : List Aggregate :=
  [.«complete», .«incomplete», .«incomplete_first_party_only»,
   .«incomplete_first_party_proprietary_only», .«incomplete_first_party_opensource_only»,
   .«incomplete_third_party_only», .«incomplete_third_party_proprietary_only»,
   .«incomplete_third_party_opensource_only», .«unknown», .«not_specified»]

/-- §4. -/
def Aggregate.toSpdx3 : Aggregate → V.RelationshipCompleteness
  | .«complete» => .«complete»
  | .«unknown» | .«not_specified» => .«noAssertion»
  | .«incomplete» | .«incomplete_first_party_only» | .«incomplete_first_party_proprietary_only»
  | .«incomplete_first_party_opensource_only» | .«incomplete_third_party_only»
  | .«incomplete_third_party_proprietary_only» | .«incomplete_third_party_opensource_only» =>
    .«incomplete»

theorem Aggregate.mem_all (a : Aggregate) : a ∈ Aggregate.all := by cases a <;> decide

end Bomsmith.Mapping.Cdx
