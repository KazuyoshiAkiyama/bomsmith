import Bomsmith.Spdx3To2.Types

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1

/-- The loss patterns of the conversion to SPDX 2.3
(`docs/mapping/spdx2-spdx3.md` §8 and §10.1 name the first four). -/
inductive LossKind where
  | unsupportedElement
  | unsupportedProperty
  | relationshipType
  | generatedIdentifier
  | nodeIri
  | externalDocumentChecksum
  | unreadInput
  | loneSurrogate
  | invalidOutput
  deriving DecidableEq, Repr

def LossKind.name : LossKind → String
  | .unsupportedElement => "unsupported-element"
  | .unsupportedProperty => "unsupported-property"
  | .relationshipType => "relationship-type"
  | .generatedIdentifier => "generated-identifier"
  | .nodeIri => "node-iri"
  | .externalDocumentChecksum => "external-document-checksum"
  | .unreadInput => "unread-input"
  | .loneSurrogate => "lone-surrogate"
  | .invalidOutput => "invalid-output"

def LossKind.meaning : LossKind → String
  | .unsupportedElement => "SPDX 2.3 cannot hold this element, or a relationship has such an element at one end, so it is not written."
  | .unsupportedProperty => "SPDX 2.3 has no field for this property or for this value, or the field holds one value and the node has more, so the value is not written."
  | .relationshipType => "SPDX 2.3 has no relationship type for this SPDX 3 type and direction, so the relationship is not written."
  | .generatedIdentifier => "The IRI is outside the document namespace, or its local part is not an SPDX 2.3 identifier, so the element gets an identifier generated from a hash of the IRI."
  | .nodeIri => "SPDX 2.3 keeps no identifier for this node, or gives the document another one, so the IRI is not written."
  | .externalDocumentChecksum => "The input gives no checksum that SPDX 2.3 can write for an external document, so the reference is written without the checksum that SPDX 2.3 requires."
  | .unreadInput => "The JSON-LD reader does not read this part of the input, so nothing is converted."
  | .loneSurrogate => "The input has a Unicode escape from \\ud800 to \\udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text."
  | .invalidOutput => "The conversion removed or replaced a part of its own output that would make the document invalid. This is a defect of the conversion."

def LossKind.all : List LossKind :=
  [.unsupportedElement, .unsupportedProperty, .relationshipType, .generatedIdentifier,
   .nodeIri, .externalDocumentChecksum, .unreadInput, .loneSurrogate, .invalidOutput]

theorem LossKind.mem_all (k : LossKind) : k ∈ LossKind.all := by cases k <;> decide

def LossKind.pattern (k : LossKind) : String := "spdx3-to-spdx2/" ++ k.name

def LossKind.at (k : LossKind) (subject : Rdf.Term) (detail : String := "") : Spdx2.Loss :=
  { pattern := k.pattern, subject, detail }

/-- A value of the output that is not a copy of one property of the input. -/
structure Synthesized where
  loc : Loc
  value : String
  reason : String

end Bomsmith.Spdx3To2
