import Bomsmith.Rdf.Graph

/-! The fragment of SPARQL 1.1 that the packs use: `docs/p1/sparql-inventory.md`. -/

namespace Bomsmith.Sparql

open Bomsmith.Rdf

inductive Slot where
  | var (name : String)
  | term (value : Term)
  deriving Repr, Inhabited, DecidableEq

inductive Verb where
  | var (name : String)
  | anyOf (iris : List String)
  deriving Repr, Inhabited, DecidableEq

structure TriplePattern where
  subject : Slot
  verb : Verb
  object : Slot
  deriving Repr, Inhabited, DecidableEq

inductive Fn1 where
  | str | isLiteral | isIri | iri
  | host (name : String)
  deriving Repr, Inhabited, DecidableEq

inductive Fn2 where
  | strAfter | strStarts | contains | strDt | regex
  | host (name : String)
  deriving Repr, Inhabited, DecidableEq

inductive Expr where
  | var (name : String)
  | term (value : Term)
  | not (e : Expr)
  | and (a b : Expr)
  | or (a b : Expr)
  | eq (a b : Expr)
  | gt (a b : Expr)
  | isIn (e : Expr) (terms : List Term)
  | ite (c a b : Expr)
  | call1 (f : Fn1) (a : Expr)
  | call2 (f : Fn2) (a b : Expr)
  deriving Repr, Inhabited, DecidableEq

inductive Pattern where
  | bgp (triples : List TriplePattern)
  | join (a b : Pattern)
  | union (a b : Pattern)
  | filter (e : Expr) (p : Pattern)
  | filterExists (positive : Bool) (inner p : Pattern)
  | extend (p : Pattern) (v : String) (e : Expr)
  | project (vars : List String) (p : Pattern)
  deriving Repr, Inhabited, DecidableEq

end Bomsmith.Sparql
