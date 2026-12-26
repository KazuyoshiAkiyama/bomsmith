import Lean.Data.Json

/-!
A JSON value with objects as association lists. Text ↔ value goes
through `Lean.Json` (`ofLean`, `toLean`).

The type of the numbers is a parameter: SPDX 2.3 has integers only,
CycloneDX has decimals too.
-/

namespace Bomsmith.Json

inductive JV (ν : Type := Int) where
  | null
  | bool (b : Bool)
  | num (n : ν)
  | str (s : String)
  | arr (xs : List (JV ν))
  | obj (kvs : List (String × JV ν))
  deriving Repr, Inhabited, BEq

abbrev Obj (ν : Type := Int) := List (String × JV ν)

variable {ν : Type}

/-- The value of the first field `k` of an object. -/
def Obj.get? (o : Obj ν) (k : String) : Option (JV ν) := (o.find? (·.1 == k)).map (·.2)

/-- The fields of an object, written one segment per field. -/
def Obj.cat (ss : List (Obj ν)) : Obj ν := ss.flatten

def wReq (k : String) (v : JV ν) : Obj ν := [(k, v)]

/-- An optional field is left out when absent. -/
def wOpt {α} (k : String) (f : α → JV ν) : Option α → Obj ν
  | some a => [(k, f a)]
  | none => []

/-- A list field is left out when empty. -/
def wList {α} (k : String) (f : α → JV ν) : List α → Obj ν
  | [] => []
  | xs => [(k, .arr (xs.map f))]

abbrev R := Except String

def asStr : JV ν → R String
  | .str s => .ok s
  | _ => .error "expected a string"

def asBool : JV ν → R Bool
  | .bool b => .ok b
  | _ => .error "expected a boolean"

def asNat : JV → R Nat
  | .num n => if 0 ≤ n then .ok n.toNat else .error "expected a non-negative integer"
  | _ => .error "expected an integer"

def asObj : JV ν → R (Obj ν)
  | .obj o => .ok o
  | _ => .error "expected an object"

def asArr : JV ν → R (List (JV ν))
  | .arr xs => .ok xs
  | _ => .error "expected an array"

def asAny : JV ν → R (JV ν) := .ok

def ofAny (v : JV ν) : JV ν := v

def asList {α} (f : JV ν → R α) (v : JV ν) : R (List α) := do (← asArr v).mapM f

def arrOf {α} (f : α → JV ν) (xs : List α) : JV ν := .arr (xs.map f)

/-- A required field, from the result of looking it up. -/
def reqOf {α} (k : String) (v? : Option (JV ν)) (f : JV ν → R α) : R α :=
  match v? with
  | some v => (f v).mapError (s!"{k}: " ++ ·)
  | none => .error s!"missing {k}"

/-- An optional field: absent is `none`. -/
def optOf {α} (k : String) (v? : Option (JV ν)) (f : JV ν → R α) : R (Option α) :=
  match v? with
  | some v => ((f v).map some).mapError (s!"{k}: " ++ ·)
  | none => .ok none

/-- A list field: absent is the empty list. -/
def listOf {α} (k : String) (v? : Option (JV ν)) (f : JV ν → R α) : R (List α) :=
  match v? with
  | some v => (do (← asArr v).mapM f).mapError (s!"{k}: " ++ ·)
  | none => .ok []

def rReq {α} (o : Obj ν) (k : String) (f : JV ν → R α) : R α := reqOf k (o.get? k) f

def rOpt {α} (o : Obj ν) (k : String) (f : JV ν → R α) : R (Option α) := optOf k (o.get? k) f

def rList {α} (o : Obj ν) (k : String) (f : JV ν → R α) : R (List α) := listOf k (o.get? k) f

partial def ofLeanWith (number : Lean.JsonNumber → R ν) : Lean.Json → R (JV ν)
  | .null => .ok .null
  | .bool b => .ok (.bool b)
  | .num n => .num <$> number n
  | .str s => .ok (.str s)
  | .arr xs => do return .arr (← xs.toList.mapM (ofLeanWith number))
  | .obj kvs => do
    return .obj (← kvs.toArray.toList.mapM fun ⟨k, v⟩ => do return (k, ← ofLeanWith number v))

def ofLean : Lean.Json → R JV :=
  ofLeanWith fun n => if n.exponent == 0 then .ok n.mantissa else .error s!"not an integer: {n}"

partial def toLeanWith (number : ν → Lean.JsonNumber) : JV ν → Lean.Json
  | .null => .null
  | .bool b => .bool b
  | .num n => .num (number n)
  | .str s => .str s
  | .arr xs => .arr (xs.map (toLeanWith number)).toArray
  | .obj kvs => Lean.Json.mkObj (kvs.map fun (k, v) => (k, toLeanWith number v))

def toLean : JV → Lean.Json := toLeanWith Lean.JsonNumber.fromInt

end Bomsmith.Json
