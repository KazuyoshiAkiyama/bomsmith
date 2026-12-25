import Bomsmith.Spdx2.Document
import Bomsmith.Spdx2To3.Types

/-!
The approved shape of the conversion to SPDX 2.3 (T3, T4 and T6 of `docs/p1/stage1.md` section 6):
its result (`Out2`), the equality a round trip is stated with (`≅`: arrays as
sets, objects as maps), and the invariants of a written SPDX 2.3 document on
the JSON model (`Valid2`, `docs/mapping/spdx2-spdx3.md` §10.2).
-/

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json

structure Out2 where
  doc : Doc
  losses : List Spdx2.Loss

mutual
/-- JSON values that are equal when the order and repetition of array members
and the order of object fields are ignored. -/
inductive Equiv : JV → JV → Prop where
  | null : Equiv .null .null
  | bool (b : Bool) : Equiv (.bool b) (.bool b)
  | num (n : Int) : Equiv (.num n) (.num n)
  | str (s : String) : Equiv (.str s) (.str s)
  | arr {xs ys : List JV} : Sub xs ys → Sub ys xs → Equiv (.arr xs) (.arr ys)
  | obj {a b : List (String × JV)} : SubKV a b → SubKV b a → Equiv (.obj a) (.obj b)
/-- Every member of the first list has an equal in the second. -/
inductive Sub : List JV → List JV → Prop where
  | nil {ys : List JV} : Sub [] ys
  | cons {x : JV} {xs ys : List JV} : Mem x ys → Sub xs ys → Sub (x :: xs) ys
inductive Mem : JV → List JV → Prop where
  | head {x y : JV} {ys : List JV} : Equiv x y → Mem x (y :: ys)
  | tail {x y : JV} {ys : List JV} : Mem x ys → Mem x (y :: ys)
inductive SubKV : List (String × JV) → List (String × JV) → Prop where
  | nil {b : List (String × JV)} : SubKV [] b
  | cons {k : String} {v : JV} {a b : List (String × JV)} :
      MemKV k v b → SubKV a b → SubKV ((k, v) :: a) b
inductive MemKV : String → JV → List (String × JV) → Prop where
  | head {k : String} {v w : JV} {b : List (String × JV)} : Equiv v w → MemKV k v ((k, w) :: b)
  | tail {k : String} {v : JV} {kw : String × JV} {b : List (String × JV)} :
      MemKV k v b → MemKV k v (kw :: b)
end

/-- Two SPDX 2.3 documents with the same content. -/
def DocEquiv (d e : Doc) : Prop := Equiv d.write e.write

@[inherit_doc] infix:50 " ≅ " => DocEquiv

def elementIds (d : Doc) : List String :=
  d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++ d.snippets.map (·.spdxId)

/-- `DocumentRef-x:…` with `DocumentRef-x` defined. -/
def ExternalRefTo (d : Doc) (x : String) : Prop :=
  ∃ r ∈ d.externalDocumentRefs, (r.externalDocumentId ++ ":").isPrefixOf x

/-- The reference names something the document holds (string form of
`Spdx2.Document.Resolves`). -/
def Resolves (d : Doc) (x : String) : Prop := x ∈ elementIds d ∨ ExternalRefTo d x

/-- I1: the mandatory fields of the document (6.1–6.5, 6.8, 6.9). -/
def I1 (d : Doc) : Prop :=
  d.spdxVersion = "SPDX-2.3" ∧ d.dataLicense = "CC0-1.0" ∧ d.spdxId = "SPDXRef-DOCUMENT" ∧
  d.name ≠ "" ∧ d.name ≠ "NOASSERTION" ∧ d.documentNamespace ≠ "" ∧
  d.creationInfo.created.isSome ∧ d.creationInfo.creators ≠ []

/-- I2: `documentDescribes` names elements of the output or in a listed document. -/
def I2 (d : Doc) : Prop := ∀ x ∈ d.documentDescribes, Resolves d x

/-- I3: both ends of every relationship resolve; the related end may be `NONE`
or `NOASSERTION`. -/
def I3 (d : Doc) : Prop :=
  ∀ r ∈ d.relationships,
    (r.spdxElementId = d.spdxId ∨ Resolves d r.spdxElementId) ∧
    (r.relatedSpdxElement = d.spdxId ∨ Resolves d r.relatedSpdxElement ∨
      r.relatedSpdxElement = "NONE" ∨ r.relatedSpdxElement = "NOASSERTION")

/-- I4: every `LicenseRef-` used in an expression is defined in
`hasExtractedLicensingInfos`, every `DocumentRef-` used is defined, and every
definition has a namespace. -/
def I4 (d : Doc) : Prop :=
  (∀ e ∈ licenseExpressions d, ∀ o ∈ operands e,
    ("LicenseRef-".isPrefixOf o → o ∈ d.hasExtractedLicensingInfos.map (·.licenseId)) ∧
    ("DocumentRef-".isPrefixOf o → ExternalRefTo d o)) ∧
  ∀ r ∈ d.externalDocumentRefs, r.spdxDocument ≠ ""

/-- I5: the identifiers of the elements, and those of the extracted licenses,
do not repeat. -/
def I5 (d : Doc) : Prop :=
  (elementIds d).Nodup ∧ (d.hasExtractedLicensingInfos.map (·.licenseId)).Nodup

/-- I7: the mandatory fields of the elements (7.1, 7.2, 7.7–7.9, 8.1, 8.2, 8.4,
9.1–9.3). -/
def I7 (d : Doc) : Prop :=
  (∀ p ∈ d.packages, p.name ≠ "" ∧ p.spdxId ≠ "" ∧ p.downloadLocation.isSome ∧
    (p.filesAnalyzed = some false → p.packageVerificationCode = none)) ∧
  (∀ f ∈ d.files, f.fileName ≠ "" ∧ f.spdxId ≠ "" ∧ f.checksums ≠ []) ∧
  (∀ s ∈ d.snippets, s.spdxId ≠ "" ∧ s.snippetFromFile ≠ "" ∧ s.ranges ≠ [])

def Valid2 (d : Doc) : Prop := I1 d ∧ I2 d ∧ I3 d ∧ I4 d ∧ I5 d ∧ I7 d

end Bomsmith.Stage1
