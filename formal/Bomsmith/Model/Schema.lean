/-!
The shape of the generated model (`Bomsmith.Generated.Model`): node kinds and
SHACL property shapes as the official SPDX 3.0.1 model uses them.
-/

namespace Bomsmith.Model

/-- `sh:nodeKind` (SHACL 1.0 §4.8.2). -/
inductive NodeKind where
  | iri | blankNode | literal | blankNodeOrIri | iriOrLiteral | blankNodeOrLiteral
  deriving DecidableEq, Repr, Inhabited

/-- A SHACL property shape of the official model. Only the keys the model
uses are represented; the generator fails on any other. -/
structure PropertyShape where
  path : String
  class? : Option String := none
  datatype? : Option String := none
  minCount : Nat := 0
  maxCount? : Option Nat := none
  nodeKind? : Option NodeKind := none
  /-- `sh:in` -/
  allowed : List String := []
  pattern? : Option String := none
  /-- `sh:not [ sh:or ( [ sh:class C ] … ) ]`: classes a value must not have. -/
  notClasses : List String := []
  deriving Repr, Inhabited

/-- `owl:ObjectProperty` or `owl:DatatypeProperty`. -/
inductive PropertyKind where
  | object | datatype
  deriving DecidableEq, Repr, Inhabited

/-- A property of the model and its `rdfs:range`. -/
structure Property where
  iri : String
  kind : PropertyKind
  range : String
  deriving Repr, Inhabited

end Bomsmith.Model
