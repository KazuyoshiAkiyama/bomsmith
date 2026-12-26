import Bomsmith.Rdf.Nodes
import Bomsmith.Shacl.Syntax
import Bomsmith.Sparql.Semantics

/-! Which results a validation reports: SHACL 1.0 sections 2 to 6. `docs/p1/shacl-contract.md` has the decisions. -/

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

structure World where
  document : Graph
  data : Graph
  subClasses : List (String × String)
  env : Env

structure Result where
  shape : String
  severity : Severity
  component : String
  focus : Term
  path : List String
  value : Option Term
  message : String
  deriving Repr, Inhabited, DecidableEq, Hashable

def Info.result (i : Info) (component : String) (focus : Term) (path : List String) (value : Option Term) : Result :=
  { shape := i.id, severity := i.severity, component, focus, path, value, message := i.message.getD "" }

def World.Instance (w : World) (v : Term) (c : String) : Prop :=
  ∃ t, ⟨v, rdfType, .iri t⟩ ∈ w.data ∧ (t = c ∨ (t, c) ∈ w.subClasses)

def Reaches (g : Graph) : List String → Term → Term → Prop
  | [], a, b => a = b
  | p :: ps, a, b => ∃ m, ⟨a, p, m⟩ ∈ g ∧ Reaches g ps m b

def allows : Model.NodeKind → Term → Bool
  | .iri, .iri _ | .blankNode, .bnode _ | .literal, .literal .. => true
  | .blankNodeOrIri, .iri _ | .blankNodeOrIri, .bnode _ => true
  | .iriOrLiteral, .iri _ | .iriOrLiteral, .literal .. => true
  | .blankNodeOrLiteral, .bnode _ | .blankNodeOrLiteral, .literal .. => true
  | _, _ => false

def lexicalForms : List (String × String) := [
  ("positiveInteger", "^\\+?0*[1-9][0-9]*$"),
  ("nonNegativeInteger", "^(\\+?[0-9]+|-0+)$"),
  ("integer", "^[+-]?[0-9]+$"),
  ("decimal", "^[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)$"),
  ("boolean", "^(true|false|1|0)$"),
  ("dateTimeStamp", "^-?([1-9][0-9]{3,}|0[0-9]{3})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T(([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\\.[0-9]+)?|24:00:00(\\.0+)?)(Z|[+-]((0[0-9]|1[0-3]):[0-5][0-9]|14:00))$")]

def isCalendarDay (time : String) : Bool :=
  match ((time.splitOn "T").headD "").splitOn "-" |>.reverse.map String.toNat? with
  | some day :: some month :: some year :: _ =>
    let leap := year % 4 = 0 ∧ (year % 100 ≠ 0 ∨ year % 400 = 0)
    day ≤ if month = 2 then (if leap then 29 else 28) else if month ∈ [4, 6, 9, 11] then 30 else 31
  | _ => false

def hasDatatype (env : Env) (d : String) : Term → Bool
  | .literal s d' _ => d' == d &&
    (match lexicalForms.find? (xsd ·.1 == d) with
    | some (_, form) => env.matchesPattern form s == some true
    | none => true) && (d != xsd "dateTimeStamp" || isCalendarDay s)
  | _ => false

def matchesText (env : Env) (pattern : String) : Term → Bool
  | .bnode _ => false
  | t => env.matchesPattern pattern t.text == some true

def atMost (a b : Term) : Bool :=
  match order a b with
  | some .gt | none => false
  | _ => true

def bindings (parameters : List (String × Term)) (more : List (String × Term)) : List (String × Term) := more ++ parameters

def ValueTest.component : ValueTest → String
  | .cls _ => "class"
  | .datatype _ => "datatype"
  | .nodeKind _ => "nodeKind"
  | .isIn _ => "in"
  | .pattern _ => "pattern"
  | .minInclusive _ => "minInclusive"
  | .maxInclusive _ => "maxInclusive"
  | .ask c _ _ _ => c

def lookup (l : List (String × Term)) : Mapping := fun v => l.lookup v

def ValueTest.Holds (w : World) (focus v : Term) : ValueTest → Prop
  | .cls c => w.Instance v c
  | .datatype d => hasDatatype w.env d v = true
  | .nodeKind k => allows k v = true
  | .isIn ts => v ∈ ts
  | .pattern p => matchesText w.env p v = true
  | .minInclusive b => atMost b v = true
  | .maxInclusive b => atMost v b = true
  | .ask _ _ ps q => ∃ μ, q.Solution w.data w.env (lookup (bindings ps [("this", focus), ("value", v)])) μ

def ListsValueNodesOnce (w : World) (path : List String) (focus : Term) (l : List Term) : Prop :=
  l.Nodup ∧ ∀ v, v ∈ l ↔ Reaches w.data path focus v

def Quantity.component : Quantity → String
  | .minCount _ => "minCount"
  | .maxCount _ => "maxCount"
  | .hasValue _ => "hasValue"

def Quantity.Fails (w : World) (path : List String) (focus : Term) : Quantity → Prop
  | .minCount n => ∃ l, ListsValueNodesOnce w path focus l ∧ l.length < n
  | .maxCount n => ∃ l, ListsValueNodesOnce w path focus l ∧ n < l.length
  | .hasValue t => ¬ Reaches w.data path focus t

def fill (template : String) (μ : Mapping) : String :=
  match template.splitOn "{" with
  | [] => ""
  | first :: rest => first ++ String.join (rest.map fun part =>
    match part.splitOn "}" with
    | name :: after@(_ :: _) =>
      ((μ (String.ofList (name.toList.drop 1))).map Term.text).getD "" ++ "}".intercalate after
    | _ => "{" ++ part)

def ValueTest.result (t : ValueTest) (i : Info) (focus : Term) (path : List String) (v : Term) : Result :=
  { i.result t.component focus path (some v) with
    message := match t with
      | .ask _ message ps _ => fill ((i.message.or message).getD "") (lookup (bindings ps [("this", focus), ("value", v)]))
      | _ => i.message.getD "" }

def Select.result (s : Select) (i : Info) (focus : Term) (path : List String) (μ : Mapping) : Result :=
  { i.result s.component focus path ((μ "value").or (if path.isEmpty then some focus else none)) with
    path := match μ "path" with
      | some (.iri p) => [p]
      | _ => path
    message := fill ((s.message.or i.message).getD "") μ }

mutual
def Shape.Reports (w : World) : Shape → Term → Result → Prop
  | .mk info path cs, focus, r => reportsAny w info path cs focus r

def reportsAny (w : World) (info : Info) (path : List String) : List Constraint → Term → Result → Prop
  | [], _, _ => False
  | c :: cs, focus, r => c.Reports w info path focus r ∨ reportsAny w info path cs focus r

def Constraint.Reports (w : World) (info : Info) (path : List String) : Constraint → Term → Result → Prop
  | .value t, focus, r => ∃ v, Reaches w.data path focus v ∧ ¬ t.Holds w focus v ∧
      r = t.result info focus path v
  | .quantity q, focus, r => q.Fails w path focus ∧ r = info.result q.component focus path none
  | .lessThanOrEquals p, focus, r => ∃ v, Reaches w.data path focus v ∧ (∃ o, ⟨focus, p, o⟩ ∈ w.data ∧ atMost v o = false) ∧
      r = info.result "lessThanOrEquals" focus path (some v)
  | .select s, focus, r => ∃ μ, s.query.Solution w.data w.env (lookup (bindings s.parameters [("this", focus)])) μ ∧
      r = s.result info focus path μ
  | .property s, focus, r => ∃ v, Reaches w.data path focus v ∧ s.Reports w v r
  | .not s, focus, r => ∃ v, Reaches w.data path focus v ∧ (¬ ∃ r, s.Reports w v r) ∧
      r = info.result "not" focus path (some v)
  | .and ss, focus, r => ∃ v, Reaches w.data path focus v ∧ failsOne w ss v ∧
      r = info.result "and" focus path (some v)
  | .or ss, focus, r => ∃ v, Reaches w.data path focus v ∧ failsAll w ss v ∧
      r = info.result "or" focus path (some v)
  | .qualifiedMin s n, focus, r => (∃ l, ListsValueNodesOnce w path focus l ∧
        ∃ ok : List Term, ok.Nodup ∧ (∀ v, v ∈ ok ↔ v ∈ l ∧ ¬ ∃ r, s.Reports w v r) ∧ ok.length < n) ∧
      r = info.result "qualifiedMinCount" focus path none

def failsOne (w : World) : List Shape → Term → Prop
  | [], _ => False
  | s :: ss, v => (∃ r, s.Reports w v r) ∨ failsOne w ss v

def failsAll (w : World) : List Shape → Term → Prop
  | [], _ => True
  | s :: ss, v => (∃ r, s.Reports w v r) ∧ failsAll w ss v
end

def Target.Selects (w : World) (focus : Term) : Target → Prop
  | .cls c => (∃ t ∈ w.document, t.subject = focus) ∧ w.Instance focus c
  | .subjectsOf p => ∃ o, ⟨focus, p, o⟩ ∈ w.document
  | .objectsOf p => ∃ s, ⟨s, p, focus⟩ ∈ w.document

def Reported (w : World) (rules : List Rule) (r : Result) : Prop :=
  ∃ rule ∈ rules, ∃ focus, (∃ t ∈ rule.targets, t.Selects w focus) ∧ rule.shape.Reports w focus r

end Bomsmith.Shacl
