#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LossKind {
    UnsupportedElement,
    UnsupportedProperty,
    RelationshipType,
    GeneratedIdentifier,
    NodeIri,
    ExternalDocumentChecksum,
    UnreadInput,
    LoneSurrogate,
    InvalidOutput,
}

impl LossKind {
    pub(crate) const ALL: [LossKind; 9] = [
        LossKind::UnsupportedElement,
        LossKind::UnsupportedProperty,
        LossKind::RelationshipType,
        LossKind::GeneratedIdentifier,
        LossKind::NodeIri,
        LossKind::ExternalDocumentChecksum,
        LossKind::UnreadInput,
        LossKind::LoneSurrogate,
        LossKind::InvalidOutput,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            LossKind::UnsupportedElement => "unsupported-element",
            LossKind::UnsupportedProperty => "unsupported-property",
            LossKind::RelationshipType => "relationship-type",
            LossKind::GeneratedIdentifier => "generated-identifier",
            LossKind::NodeIri => "node-iri",
            LossKind::ExternalDocumentChecksum => "external-document-checksum",
            LossKind::UnreadInput => "unread-input",
            LossKind::LoneSurrogate => "lone-surrogate",
            LossKind::InvalidOutput => "invalid-output",
        }
    }

    pub(crate) const fn meaning(self) -> &'static str {
        match self {
            LossKind::UnsupportedElement => {
                "SPDX 2.3 cannot hold this element, or a relationship has such an element at one end, so it is not written."
            }
            LossKind::UnsupportedProperty => {
                "SPDX 2.3 has no field for this property or for this value, or the field holds one value and the node has more, so the value is not written."
            }
            LossKind::RelationshipType => {
                "SPDX 2.3 has no relationship type for this SPDX 3 type and direction, so the relationship is not written."
            }
            LossKind::GeneratedIdentifier => {
                "The IRI is outside the document namespace, or its local part is not an SPDX 2.3 identifier, so the element gets an identifier generated from a hash of the IRI."
            }
            LossKind::NodeIri => {
                "SPDX 2.3 keeps no identifier for this node, or gives the document another one, so the IRI is not written."
            }
            LossKind::ExternalDocumentChecksum => {
                "The input gives no checksum that SPDX 2.3 can write for an external document, so the reference is written without the checksum that SPDX 2.3 requires."
            }
            LossKind::UnreadInput => {
                "The JSON-LD reader does not read this part of the input, so nothing is converted."
            }
            LossKind::LoneSurrogate => {
                "The input has a Unicode escape from \\ud800 to \\udfff that is not part of a pair, which is no character, so U+FFFD takes its place. The original value shows the escape as text."
            }
            LossKind::InvalidOutput => {
                "The conversion removed or replaced a part of its own output that would make the document invalid. This is a defect of the conversion."
            }
        }
    }

    pub(crate) fn pattern(self) -> String {
        format!("spdx3-to-spdx2/{}", self.name())
    }
}
