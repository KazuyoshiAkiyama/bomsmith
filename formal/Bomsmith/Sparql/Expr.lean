import Bomsmith.Sparql.Syntax

/-! Expressions: SPARQL 1.1 section 17. `none` is an error. -/

namespace Bomsmith.Sparql

open Bomsmith.Rdf

abbrev Mapping := String → Option Term

def xsd (name : String) : String := "http://www.w3.org/2001/XMLSchema#" ++ name

structure Env where
  host1 : String → Term → Option Term
  host2 : String → Term → Term → Option Term
  matchesPattern : (pattern text : String) → Option Bool

namespace Term

def ofString (s : String) : Term := .literal s (xsd "string") none

def ofBool (b : Bool) : Term := .literal (if b then "true" else "false") (xsd "boolean") none

def string? : Term → Option String
  | .literal s d none => if d = xsd "string" then some s else none
  | _ => none

def bool? : Term → Option Bool
  | .literal s d none =>
    if d ≠ xsd "boolean" then none
    else if s = "true" ∨ s = "1" then some true
    else if s = "false" ∨ s = "0" then some false
    else none
  | _ => none

def integerTypes : List String :=
  ["integer", "nonNegativeInteger", "positiveInteger", "nonPositiveInteger", "negativeInteger",
    "long", "int", "short", "byte", "unsignedLong", "unsignedInt", "unsignedShort", "unsignedByte"].map xsd

def digits? (s : String) : Option Nat := if s.isEmpty then some 0 else if s.all Char.isDigit then s.toNat? else none

def decimal? (s : String) : Option Rat :=
  let (sign, body) := match s.toList with
    | '-' :: r => ((-1 : Rat), String.ofList r)
    | '+' :: r => (1, String.ofList r)
    | _ => (1, s)
  match body.splitOn "." with
  | [whole] => if whole.isEmpty then none else (digits? whole).map fun n => sign * n
  | [whole, fraction] =>
    if whole.isEmpty ∧ fraction.isEmpty then none
    else do
      let n ← digits? whole
      let f ← digits? fraction
      return sign * (n + f / (10 ^ fraction.length : Nat))
  | _ => none

def number? : Term → Option Rat
  | .literal s d none =>
    if d ∈ integerTypes then (if s.contains '.' then none else decimal? s)
    else if d = xsd "decimal" then decimal? s
    else none
  | _ => none

end Term

open Term

def truth (t : Term) : Option Bool :=
  match bool? t, string? t, number? t with
  | some b, _, _ => some b
  | _, some s, _ => some (!s.isEmpty)
  | _, _, some n => some (n != 0)
  | _, _, _ => match t with
    | .literal _ d none => if d = xsd "boolean" ∨ d = xsd "decimal" ∨ d ∈ integerTypes then some false else none
    | _ => none

def orElse : Option Bool → Option Bool → Option Bool
  | some true, _ => some true
  | _, some true => some true
  | some false, some false => some false
  | _, _ => none

def negate (b : Option Bool) : Option Bool := b.map (!·)

def andAlso (a b : Option Bool) : Option Bool := negate (orElse (negate a) (negate b))

def utcTime? : Term → Option String
  | .literal s d none =>
    let form := "0000-00-00T00:00:00Z".toList
    let hasForm := s.length = 20 ∧ (s.toList.zip form).all fun (c, k) => if k = '0' then c.isDigit else c == k
    if (d = xsd "dateTime" ∨ d = xsd "dateTimeStamp") ∧ hasForm ∧ (s.splitOn "T24").length = 1 then some s else none
  | _ => none

def equal (a b : Term) : Option Bool :=
  match number? a, number? b with
  | some x, some y => some (x == y)
  | _, _ =>
    if a = b then some true
    else match a, b with
      | .literal .., .literal .. =>
        match string? a, string? b, bool? a, bool? b, utcTime? a, utcTime? b with
        | some _, some _, _, _, _, _ => some false
        | _, _, some x, some y, _, _ => some (x == y)
        | _, _, _, _, some x, some y => some (x == y)
        | _, _, _, _, _, _ => none
      | _, _ => some false

def order (a b : Term) : Option Ordering :=
  match number? a, number? b, string? a, string? b, utcTime? a, utcTime? b with
  | some x, some y, _, _, _, _ => some (compareOfLessAndEq x y)
  | _, _, some x, some y, _, _ => some (compare x y)
  | _, _, _, _, some x, some y => some (compare x y)
  | _, _, _, _, _, _ => none

def greater (a b : Term) : Option Bool := (order a b).map (· == .gt)

def call1 (env : Env) (f : Fn1) (a : Term) : Option Term :=
  match f, a with
  | .str, .iri s => some (ofString s)
  | .str, .literal s _ _ => some (ofString s)
  | .str, .bnode _ => none
  | .isLiteral, .literal .. => some (ofBool true)
  | .isLiteral, _ => some (ofBool false)
  | .isIri, .iri _ => some (ofBool true)
  | .isIri, _ => some (ofBool false)
  | .iri, .iri s => some (.iri s)
  | .iri, t => (string? t).map .iri
  | .host name, t => env.host1 name t

def strAfter (s mark : String) : String :=
  if mark.isEmpty then s else match s.splitOn mark with
  | _ :: rest@(_ :: _) => mark.intercalate rest
  | _ => ""

def call2 (env : Env) (f : Fn2) (a b : Term) : Option Term :=
  match f with
  | .host name => env.host2 name a b
  | .strDt =>
    match string? a, b with
    | some s, .iri d => some (.literal s d none)
    | _, _ => none
  | .strAfter => do return ofString (strAfter (← string? a) (← string? b))
  | .strStarts => do return ofBool ((← string? a).startsWith (← string? b))
  | .contains => do return ofBool (((← string? a).splitOn (← string? b)).length > 1 || (← string? b).isEmpty)
  | .regex => do return ofBool (← env.matchesPattern (← string? b) (← string? a))

def Expr.eval (env : Env) (μ : Mapping) : Expr → Option Term
  | .var v => μ v
  | .term t => some t
  | .not e => (negate ((e.eval env μ).bind truth)).map ofBool
  | .and a b => (andAlso ((a.eval env μ).bind truth) ((b.eval env μ).bind truth)).map ofBool
  | .or a b => (orElse ((a.eval env μ).bind truth) ((b.eval env μ).bind truth)).map ofBool
  | .eq a b => do return ofBool (← equal (← a.eval env μ) (← b.eval env μ))
  | .gt a b => do return ofBool (← greater (← a.eval env μ) (← b.eval env μ))
  | .isIn e ts => do
    let t ← e.eval env μ
    return ofBool (← ts.foldr (fun u r => orElse (equal t u) r) (some false))
  | .ite c a b => do if ← truth (← c.eval env μ) then a.eval env μ else b.eval env μ
  | .call1 f a => do Sparql.call1 env f (← a.eval env μ)
  | .call2 f a b => do Sparql.call2 env f (← a.eval env μ) (← b.eval env μ)

def Expr.holds (env : Env) (μ : Mapping) (e : Expr) : Bool := (e.eval env μ).bind truth == some true

end Bomsmith.Sparql
