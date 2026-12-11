import Bomsmith.Spdx2To3.Types

/-!
The loss patterns of the conversion (`docs/mapping/spdx2-spdx3.md` §3 to §7 and
`docs/p1/e3-contract.md` §5). A loss is built from a `LossKind`, so a pattern
outside this list cannot be written.
-/

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1

inductive LossKind where
  | noAssertion
  | filesAnalyzed
  | licenseInfoFromFiles
  | licenseComments
  | externalRefType
  | fileContentType
  | noticeText
  | deprecatedField
  | relationshipType
  | unresolvedReference
  | unknownValue
  | actor
  | licenseInfoJoined
  | snippetRange
  | unmappedField
  | unreadInput
  deriving DecidableEq, Repr

def LossKind.name : LossKind → String
  | .noAssertion => "no-assertion"
  | .filesAnalyzed => "files-analyzed"
  | .licenseInfoFromFiles => "license-info-from-files"
  | .licenseComments => "license-comments"
  | .externalRefType => "external-ref-type"
  | .fileContentType => "file-content-type"
  | .noticeText => "notice-text"
  | .deprecatedField => "deprecated-field"
  | .relationshipType => "relationship-type"
  | .unresolvedReference => "unresolved-reference"
  | .unknownValue => "unknown-value"
  | .actor => "actor"
  | .licenseInfoJoined => "license-info-joined"
  | .snippetRange => "snippet-range"
  | .unmappedField => "unmapped-field"
  | .unreadInput => "unread-input"

def LossKind.meaning : LossKind → String
  | .noAssertion => "A NONE or NOASSERTION keyword has no SPDX 3 property to sit in, so it is dropped."
  | .filesAnalyzed => "SPDX 3 has no property for filesAnalyzed, so the value false is dropped."
  | .licenseInfoFromFiles => "SPDX 3 has no property for licenseInfoFromFiles, so the list is dropped."
  | .licenseComments => "SPDX 3 has no property for licenseComments, so the text is dropped."
  | .externalRefType => "The external reference type is outside the mapping table or its category is not kept, so it is written as a plain external reference of type other."
  | .fileContentType => "A file has more than one content type and SPDX 3 keeps only the first."
  | .noticeText => "SPDX 3 has no property for noticeText, so the text is dropped."
  | .deprecatedField => "A deprecated SPDX 2.3 field has no SPDX 3 counterpart, so it is dropped."
  | .relationshipType => "The relationship type is outside the mapping table, or SPDX 3 cannot tell it from another type (PATCH_APPLIED and PATCH_FOR)."
  | .unresolvedReference => "A reference names no element of the document or of a listed external document, so what would point at it is dropped."
  | .unknownValue => "An enumerated value is outside the mapping table, so it is replaced by other or dropped."
  | .actor => "An actor string is not Person, Organization or Tool followed by a name, or is not allowed in this field, so it is dropped."
  | .licenseInfoJoined => "Several license expressions of one file or snippet are joined into one expression with AND."
  | .snippetRange => "A snippet range has no SPDX 3 form, is a second range of its kind, or names another file, so it is dropped."
  | .unmappedField => "No rule maps this field or its value has an unexpected type, so it is dropped."
  | .unreadInput => "The reader did not read this part of the input, so it is not converted."

def LossKind.all : List LossKind :=
  [.noAssertion, .filesAnalyzed, .licenseInfoFromFiles, .licenseComments, .externalRefType,
   .fileContentType, .noticeText, .deprecatedField, .relationshipType, .unresolvedReference,
   .unknownValue, .actor, .licenseInfoJoined, .snippetRange, .unmappedField, .unreadInput]

theorem LossKind.mem_all (k : LossKind) : k ∈ LossKind.all := by cases k <;> decide

/-- Every loss pattern, by its short name, with its meaning. -/
def lossPatterns : List (String × String) := LossKind.all.map fun k => (k.name, k.meaning)

def LossKind.pattern (k : LossKind) : String := "spdx2-to-spdx3/" ++ k.name

def LossKind.at (k : LossKind) (loc : Loc) (detail : String := "") : Loss23 :=
  { pattern := k.pattern, loc, detail }

/-- The short name of a pattern written by `LossKind.pattern`. -/
def shortName (pattern : String) : String :=
  match pattern.splitOn "/" with
  | [_, n] => n
  | _ => pattern

end Bomsmith.Spdx2To3
