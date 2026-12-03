import Lean.Data.Json

/-!
P1 E1: a JSON value with objects as association lists, so that reading and
writing can be proved against each other with list lemmas. Text ↔ value goes
through `Lean.Json` (`ofLean`, `toLean`), which is not verified: like the
N-Triples parser of P0, it is a boundary.

Numbers are integers only; SPDX 2.3 has no other numbers.
-/

namespace Bomsmith.Json

inductive JV where
  | null
  | bool (b : Bool)
  | num (n : Int)
  | str (s : String)
  | arr (xs : List JV)
  | obj (kvs : List (String × JV))
  deriving Repr, Inhabited

abbrev Obj := List (String × JV)

/-- The value of the first field `k` of an object. -/
def Obj.get? (o : Obj) (k : String) : Option JV := (o.find? (·.1 == k)).map (·.2)

/-! ### Writing: an object is the concatenation of its fields -/

/-- The fields of an object, written one segment per field. -/
def Obj.cat (ss : List Obj) : Obj := ss.flatten

def wReq (k : String) (v : JV) : Obj := [(k, v)]

/-- An optional field is left out when absent. -/
def wOpt {α} (k : String) (f : α → JV) : Option α → Obj
  | some a => [(k, f a)]
  | none => []

/-- A list field is left out when empty. -/
def wList {α} (k : String) (f : α → JV) : List α → Obj
  | [] => []
  | xs => [(k, .arr (xs.map f))]

/-! ### Reading -/

abbrev R := Except String

def asStr : JV → R String
  | .str s => .ok s
  | _ => .error "expected a string"

def asBool : JV → R Bool
  | .bool b => .ok b
  | _ => .error "expected a boolean"

def asNat : JV → R Nat
  | .num n => if 0 ≤ n then .ok n.toNat else .error "expected a non-negative integer"
  | _ => .error "expected an integer"

def asObj : JV → R Obj
  | .obj o => .ok o
  | _ => .error "expected an object"

def asArr : JV → R (List JV)
  | .arr xs => .ok xs
  | _ => .error "expected an array"

/-- A required field, from the result of looking it up. -/
def reqOf {α} (k : String) (v? : Option JV) (f : JV → R α) : R α :=
  match v? with
  | some v => (f v).mapError (s!"{k}: " ++ ·)
  | none => .error s!"missing {k}"

/-- An optional field: absent is `none`. -/
def optOf {α} (k : String) (v? : Option JV) (f : JV → R α) : R (Option α) :=
  match v? with
  | some v => ((f v).map some).mapError (s!"{k}: " ++ ·)
  | none => .ok none

/-- A list field: absent is the empty list. -/
def listOf {α} (k : String) (v? : Option JV) (f : JV → R α) : R (List α) :=
  match v? with
  | some v => (do (← asArr v).mapM f).mapError (s!"{k}: " ++ ·)
  | none => .ok []

def rReq {α} (o : Obj) (k : String) (f : JV → R α) : R α := reqOf k (o.get? k) f

def rOpt {α} (o : Obj) (k : String) (f : JV → R α) : R (Option α) := optOf k (o.get? k) f

def rList {α} (o : Obj) (k : String) (f : JV → R α) : R (List α) := listOf k (o.get? k) f

/-! ### The text boundary (not verified) -/

partial def ofLean : Lean.Json → R JV
  | .null => .ok .null
  | .bool b => .ok (.bool b)
  | .num n =>
    if n.exponent == 0 then .ok (.num n.mantissa) else .error s!"not an integer: {n}"
  | .str s => .ok (.str s)
  | .arr xs => do return .arr (← xs.toList.mapM ofLean)
  | .obj kvs => do
    return .obj (← kvs.toArray.toList.mapM fun ⟨k, v⟩ => do return (k, ← ofLean v))

partial def toLean : JV → Lean.Json
  | .null => .null
  | .bool b => .bool b
  | .num n => .num (Lean.JsonNumber.fromInt n)
  | .str s => .str s
  | .arr xs => .arr (xs.map toLean).toArray
  | .obj kvs => Lean.Json.mkObj (kvs.map fun (k, v) => (k, toLean v))

end Bomsmith.Json
