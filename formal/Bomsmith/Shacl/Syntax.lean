import Bomsmith.Model.Schema
import Bomsmith.Sparql.Syntax

/-! The part of SHACL 1.0 that the SPDX 3.0.1 model and the packs use. -/

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

inductive Severity where
  | violation | warning | info
  deriving Repr, Inhabited, DecidableEq, Hashable

structure Info where
  id : String
  severity : Severity := .violation
  message : Option String := none
  deriving Repr, Inhabited, DecidableEq

inductive ValueTest where
  | cls (iri : String)
  | datatype (iri : String)
  | nodeKind (kind : Model.NodeKind)
  | isIn (terms : List Term)
  | pattern (text : String)
  | minInclusive (bound : Term)
  | maxInclusive (bound : Term)
  | ask (component : String) (message : Option String) (parameters : List (String × Term)) (query : Pattern)
  deriving Repr, Inhabited

inductive Quantity where
  | minCount (n : Nat)
  | maxCount (n : Nat)
  | hasValue (term : Term)
  deriving Repr, Inhabited

structure Select where
  component : String
  message : Option String
  parameters : List (String × Term)
  query : Pattern
  deriving Repr, Inhabited

mutual
inductive Shape where
  | mk (info : Info) (path : List String) (constraints : List Constraint)
inductive Constraint where
  | value (test : ValueTest)
  | quantity (q : Quantity)
  | lessThanOrEquals (property : String)
  | select (s : Select)
  | property (s : Shape)
  | not (s : Shape)
  | and (ss : List Shape)
  | or (ss : List Shape)
  | qualifiedMin (s : Shape) (n : Nat)
end

instance : Inhabited Shape := ⟨.mk default [] []⟩

inductive Target where
  | cls (iri : String)
  | subjectsOf (property : String)
  | objectsOf (property : String)
  deriving Repr, Inhabited

structure Rule where
  targets : List Target
  shape : Shape
  deriving Inhabited

end Bomsmith.Shacl
