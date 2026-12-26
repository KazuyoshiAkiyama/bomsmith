import Std.Data.HashMap.Lemmas
import Bomsmith.Sparql.Semantics

namespace Bomsmith.Sparql

open Bomsmith.Rdf

def groupBy (key : Triple → Term) (g : Graph) : Std.HashMap Term (List Triple) :=
  g.foldr (init := ∅) fun t m => m.insert (key t) (t :: m.getD (key t) [])

structure Index where
  all : List Triple
  bySubject : Std.HashMap Term (List Triple)
  byObject : Std.HashMap Term (List Triple)

def index (g : Graph) : Index := { all := g, bySubject := groupBy (·.subject) g, byObject := groupBy (·.object) g }

abbrev Bindings := List (String × Term)

def Bindings.mapping (b : Bindings) : Mapping := fun v => b.lookup v

def Slot.unify (b : Bindings) (x : Term) : Slot → Option Bindings
  | .term t => if t = x then some b else none
  | .var v =>
    match b.lookup v with
    | some t => if t = x then some b else none
    | none => some ((v, x) :: b)

def Verb.unify (b : Bindings) (p : String) : Verb → Option Bindings
  | .anyOf iris => if p ∈ iris then some b else none
  | .var v => (Slot.var v).unify b (.iri p)

def TriplePattern.unify (b : Bindings) (t : TriplePattern) (x : Triple) : Option Bindings := do
  t.object.unify (← t.verb.unify (← t.subject.unify b x.subject) x.predicate) x.object

def Index.candidates (ix : Index) (b : Bindings) (t : TriplePattern) : List Triple :=
  match t.subject.inst b.mapping, t.object.inst b.mapping with
  | some s, _ => ix.bySubject.getD s []
  | none, some o => ix.byObject.getD o []
  | none, none => ix.all

def Index.bgp (ix : Index) : List TriplePattern → Bindings → List Bindings
  | [], b => [b]
  | t :: ts, b => ((ix.candidates b t).filterMap (t.unify b)).flatMap (ix.bgp ts)

def Bindings.agree (a b : Bindings) : Bool := a.all fun (v, _) =>
  match a.lookup v, b.lookup v with
  | some s, some t => s == t
  | _, _ => true

def Pattern.eval (ix : Index) (env : Env) : Pattern → Bindings → List Bindings
  | .bgp ts, bound => ix.bgp ts bound
  -- The bindings of `a` select the triples of `b`, so the time does not grow with the graph.
  | .join a (.bgp ts), bound =>
    (a.eval ix env bound).flatMap fun m => if m.agree bound then ix.bgp ts (m ++ bound) else []
  | .join a b, bound =>
    let right := b.eval ix env bound
    (a.eval ix env bound).flatMap fun m => (right.filter (m.agree ·)).map (m ++ ·)
  | .union a b, bound => a.eval ix env bound ++ b.eval ix env bound
  | .filter e p, bound => (p.eval ix env bound).filter fun m => e.holds env (Bindings.mapping m)
  | .filterExists positive inner p, bound =>
    (p.eval ix env bound).filter fun m => !(inner.eval ix env (m ++ bound)).isEmpty == positive
  | .extend p v e, bound => (p.eval ix env bound).map fun m =>
    match e.eval env (Bindings.mapping m) with
    | some t => (v, t) :: m
    | none => m
  | .project vs p, bound => (p.eval ix env bound).map fun m => m.filter (vs.contains ·.1)

end Bomsmith.Sparql
