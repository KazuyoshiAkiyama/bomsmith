import Bomsmith.Shacl.Semantics
import Bomsmith.Sparql.Eval

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

structure Ready where
  world : World
  index : Index
  document : Index
  /-- The type triples alone: an element can be the subject of thousands of derived edges. -/
  types : Std.HashMap Term (List Triple)
  subClasses : Std.HashSet (String × String)

def World.ready (w : World) : Ready :=
  { world := w, index := Sparql.index w.data, document := Sparql.index w.document
    types := groupBy (·.subject) (w.data.filter (·.predicate = rdfType)), subClasses := .ofList w.subClasses }

def objects (ix : Index) (s : Term) (p : String) : List Term :=
  (ix.bySubject.getD s []).filterMap fun t => if t.predicate = p then some t.object else none

def reach (ix : Index) : List String → List Term → List Term
  | [], at_ => at_
  | p :: ps, at_ => reach ix ps (at_.flatMap (objects ix · p))

def valueNodes (r : Ready) (path : List String) (focus : Term) : List Term :=
  eraseDupsFast ∅ (reach r.index path [focus])

def Ready.instance? (r : Ready) (v : Term) (c : String) : Bool :=
  (r.types.getD v []).any fun x => match x.object with
    | .iri t => t == c || r.subClasses.contains (t, c)
    | _ => false

def ValueTest.holds (r : Ready) (focus v : Term) : ValueTest → Bool
  | .cls c => r.instance? v c
  | .datatype d => hasDatatype r.world.env d v
  | .nodeKind k => allows k v
  | .isIn ts => ts.contains v
  | .pattern p => matchesText r.world.env p v
  | .minInclusive b => atMost b v
  | .maxInclusive b => atMost v b
  | .ask _ _ ps q => !(q.eval r.index r.world.env (bindings ps [("this", focus), ("value", v)])).isEmpty

def Quantity.fails (values : List Term) : Quantity → Bool
  | .minCount n => values.length < n
  | .maxCount n => n < values.length
  | .hasValue t => !values.contains t

mutual
def Shape.check (w : Ready) : Shape → Term → List Result
  | .mk info path cs, focus => checkEach w info path (valueNodes w path focus) cs focus

def checkEach (w : Ready) (info : Info) (path : List String) (values : List Term) : List Constraint → Term → List Result
  | [], _ => []
  | c :: cs, focus => c.check w info path values focus ++ checkEach w info path values cs focus

def Constraint.check (w : Ready) (info : Info) (path : List String) (values : List Term) : Constraint → Term → List Result
  | .value t, focus => (values.filter (!t.holds w focus ·)).map fun v => t.result info focus path v
  | .quantity q, focus => if q.fails values then [info.result q.component focus path none] else []
  | .lessThanOrEquals p, focus =>
    (values.filter fun v => (objects w.index focus p).any fun o => !atMost v o).map fun v =>
      info.result "lessThanOrEquals" focus path (some v)
  | .select s, focus =>
    (s.query.eval w.index w.world.env (bindings s.parameters [("this", focus)])).map fun b =>
      s.result info focus path b.mapping
  | .property s, _ => values.flatMap (s.check w ·)
  | .not s, focus => (values.filter fun v => (s.check w v).isEmpty).map fun v => info.result "not" focus path (some v)
  | .and ss, focus => (values.filter (anyFails w ss ·)).map fun v => info.result "and" focus path (some v)
  | .or ss, focus => (values.filter (allFail w ss ·)).map fun v => info.result "or" focus path (some v)
  | .qualifiedMin s n, focus =>
    if (values.filter fun v => (s.check w v).isEmpty).length < n then [info.result "qualifiedMinCount" focus path none] else []

def anyFails (w : Ready) : List Shape → Term → Bool
  | [], _ => false
  | s :: ss, v => !(s.check w v).isEmpty || anyFails w ss v

def allFail (w : Ready) : List Shape → Term → Bool
  | [], _ => true
  | s :: ss, v => !(s.check w v).isEmpty && allFail w ss v
end

def instancesOf (ix : Index) (t : String) : List Term :=
  (ix.byObject.getD (.iri t) []).filterMap fun x => if x.predicate = rdfType then some x.subject else none

def Target.focuses (w : Ready) : Target → List Term
  | .cls c =>
    ((c :: (w.world.subClasses.filter (·.2 = c)).map (·.1)).flatMap (instancesOf w.index)).filter fun f =>
      !(w.document.bySubject.getD f []).isEmpty
  | .subjectsOf p => w.document.all.filterMap fun t => if t.predicate = p then some t.subject else none
  | .objectsOf p => w.document.all.filterMap fun t => if t.predicate = p then some t.object else none

def Rule.check (w : Ready) (rule : Rule) : List Result :=
  (eraseDupsFast ∅ (rule.targets.flatMap (·.focuses w))).flatMap (rule.shape.check w)

def report (w : World) (rules : List Rule) : List Result :=
  let r := w.ready
  rules.flatMap (·.check r)

end Bomsmith.Shacl
