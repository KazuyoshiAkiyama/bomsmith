import Bomsmith.Spdx2To3.Types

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
  | relationshipSource
  | spelling
  | unresolvedReference
  | unknownValue
  | actor
  | licenseInfoJoined
  | snippetRange
  | unmappedField
  | unreadInput
  | loneSurrogate
  | repeatedIdentifier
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
  | .relationshipSource => "relationship-source"
  | .spelling => "spelling"
  | .unresolvedReference => "unresolved-reference"
  | .unknownValue => "unknown-value"
  | .actor => "actor"
  | .licenseInfoJoined => "license-info-joined"
  | .snippetRange => "snippet-range"
  | .unmappedField => "unmapped-field"
  | .unreadInput => "unread-input"
  | .loneSurrogate => "lone-surrogate"
  | .repeatedIdentifier => "repeated-identifier"

def LossKind.meaning : LossKind → String
  | .noAssertion => "A NONE or NOASSERTION keyword has no SPDX 3 property to hold it, so it is dropped."
  | .filesAnalyzed => "SPDX 3 has no property for filesAnalyzed, so the value false is dropped."
  | .licenseInfoFromFiles => "A member of licenseInfoFromFiles is empty, holds the separator of the list, or names a DocumentRef- that the document does not list with a namespace, so the list would not come back from its annotation and is dropped."
  | .licenseComments => "SPDX 3 has no property for licenseComments, so the text is dropped."
  | .externalRefType => "The external reference type is outside the mapping table, so it is written as a plain external reference of type other, or it is in the table under another category, so it is written by its type and only the category is dropped."
  | .fileContentType => "A file has more than one content type and SPDX 3 keeps only the first."
  | .noticeText => "SPDX 3 has no property for noticeText, so the text is dropped."
  | .deprecatedField => "A deprecated SPDX 2.3 field has no SPDX 3 counterpart, so it is dropped."
  | .relationshipType => "The relationship type is outside the mapping table, or SPDX 3 cannot tell it from another type (PATCH_APPLIED and PATCH_FOR)."
  | .relationshipSource => "The conversion gives one relationship for a documentDescribes or hasFiles member and for a relationship entry, so the conversion to SPDX 2.3 adds a DESCRIBES relationship or a documentDescribes member that the input did not have, or drops hasFiles."
  | .spelling => "The conversion to SPDX 2.3 writes the value in the spelling that SPDX 2.3 gives it, so the original spelling, which is the detail, does not come back."
  | .unresolvedReference => "A reference names no element of the document or of a listed external document, so what would point at it is dropped."
  | .unknownValue => "An enumerated value is outside the mapping table, so it is replaced by other or dropped."
  | .actor => "An actor string is not Person, Organization or Tool followed by a name, or is not allowed in this field, so it is dropped."
  | .licenseInfoJoined => "Several license expressions of one file or snippet are joined into one expression with AND."
  | .snippetRange => "A snippet range has no SPDX 3 form, is a second range of its kind, names another file, or has a form that the conversion to SPDX 2.3 writes in another way, or a snippet is of a file of an external document, so the range or the snippet is dropped or rewritten."
  | .unmappedField => "No rule maps this field or its value has an unexpected type, so it is dropped."
  | .unreadInput => "The reader did not read this part of the input, so it is not converted."
  | .loneSurrogate => "The input has a Unicode escape from \\ud800 to \\udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text."
  | .repeatedIdentifier => "The input gives one identifier to more than one element, or one namespace to more than one external document reference, so the output has one node for them and does not say which value came from which one."

def LossKind.all : List LossKind :=
  [.noAssertion, .filesAnalyzed, .licenseInfoFromFiles, .licenseComments, .externalRefType,
   .fileContentType, .noticeText, .deprecatedField, .relationshipType, .relationshipSource, .spelling, .unresolvedReference,
   .unknownValue, .actor, .licenseInfoJoined, .snippetRange, .unmappedField, .unreadInput, .loneSurrogate,
   .repeatedIdentifier]

theorem LossKind.mem_all (k : LossKind) : k ∈ LossKind.all := by cases k <;> decide

def lossPatterns : List (String × String) := LossKind.all.map fun k => (k.name, k.meaning)

def LossKind.pattern (k : LossKind) : String := "spdx2-to-spdx3/" ++ k.name

def LossKind.at (k : LossKind) (loc : Loc) (detail : String := "") : Loss23 :=
  { pattern := k.pattern, loc, detail }

def kindName (pattern : String) : String :=
  match pattern.splitOn "/" with
  | [_, n] => n
  | _ => pattern

end Bomsmith.Spdx2To3
