import Bomsmith.Rdf.Nodes

/-!
The document-level part of an SPDX 2.3 document (SPDX 2.3, clauses 6,
7.2, 8.2, 9.1 and 11.1; https://github.com/spdx/spdx-spec tag `v2.3`).
Only what the document-level mapping (`docs/mapping/spdx2-spdx3.md` §10)
decides is modelled: the document, what it describes, the external documents
it refers to, the elements it writes and the relationships between them.

Identifiers are kept structured (`Ref`) and become SPDX 2 strings only when
written out, so that the invariants talk about what a reference points at.
-/

namespace Bomsmith.Spdx2

/-- A reference to an element in an SPDX 2.3 document. -/
inductive Ref where
  /-- `SPDXRef-DOCUMENT` -/
  | doc
  /-- An element of this document: `SPDXRef-…` or `LicenseRef-…`. -/
  | here (id : String)
  /-- `DocumentRef-x:SPDXRef-…`: an external element. -/
  | ext (docRef : String) (id : String)
  /-- `NONE` (only as `relatedSpdxElement`) -/
  | none
  /-- `NOASSERTION` (only as `relatedSpdxElement`) -/
  | noAssertion
  deriving DecidableEq, Repr, Inhabited

def Ref.render : Ref → String
  | .doc => "SPDXRef-DOCUMENT"
  | .here id => id
  | .ext d id => s!"{d}:{id}"
  | .none => "NONE"
  | .noAssertion => "NOASSERTION"

inductive Kind where
  | package | file | snippet
  deriving DecidableEq, Repr, Inhabited

/-- An element written in the document; `source` is its SPDX 3 subject. -/
structure Element where
  id : String
  kind : Kind
  source : Rdf.Term
  deriving Repr, Inhabited

/-- `externalDocumentRefs[]` (6.6). -/
structure ExternalDocumentRef where
  id : String
  documentNamespace : String
  checksum : Option (String × String)
  deriving Repr, Inhabited

/-- `relationships[]` (11.1). -/
structure Relationship where
  spdxElementId : Ref
  relationshipType : String
  relatedSpdxElement : Ref
  /-- The SPDX 3 relationship it comes from, and the `to` it was made for. -/
  source : Rdf.Term
  target : Rdf.Term
  deriving Repr, Inhabited

structure Document where
  documentNamespace : String
  name : String
  created : Option String
  creators : List String
  documentDescribes : List Ref
  externalDocumentRefs : List ExternalDocumentRef
  elements : List Element
  relationships : List Relationship
  deriving Repr, Inhabited

/-- A loss: something of the SPDX 3 input that the document does not hold. -/
structure Loss where
  pattern : String
  subject : Rdf.Term
  detail : String
  property : Option String := none
  /-- The blank node that the loss is about, when `subject` is the document in its place. -/
  unplaced : Option Rdf.Term := none
  deriving Repr, Inhabited

structure Output where
  doc : Document
  losses : List Loss
  deriving Repr, Inhabited

namespace Document

/-- A reference names something the document holds: itself, one of its
elements, or an element of a document listed in `externalDocumentRefs`. -/
def Resolves (d : Document) : Ref → Prop
  | .doc => True
  | .here id => id ∈ d.elements.map (·.id)
  | .ext r _ => r ∈ d.externalDocumentRefs.map (·.id)
  | .none => False
  | .noAssertion => False

/-- I2: `documentDescribes` names only elements of this document or of a
listed external document (not the document itself, not NONE/NOASSERTION). -/
def DescribesClosed (d : Document) : Prop :=
  ∀ r ∈ d.documentDescribes, r ≠ .doc ∧ d.Resolves r

/-- I3: both ends of every relationship resolve; the related end may also be
NONE or NOASSERTION. -/
def RefsClosed (d : Document) : Prop :=
  ∀ rel ∈ d.relationships,
    d.Resolves rel.spdxElementId ∧
      (d.Resolves rel.relatedSpdxElement ∨ rel.relatedSpdxElement = .none ∨
        rel.relatedSpdxElement = .noAssertion)

end Document

end Bomsmith.Spdx2
