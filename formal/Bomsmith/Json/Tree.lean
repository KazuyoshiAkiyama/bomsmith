import Bomsmith.Json.Value

namespace Bomsmith.Json

variable {ν α : Type}

inductive Tree (α : Type) where
  | node (data : α) (children : Option (List (Tree α)))
  deriving BEq, Repr, Inhabited

def Tree.data : Tree α → α | .node a _ => a

def Tree.children : Tree α → List (Tree α) | .node _ ts => ts.getD []

section Read

variable (key : String) (readData : Obj ν → R α)

mutual
def Tree.read : JV ν → R (Tree α)
  | .obj o => do return .node (← readData o) (← Tree.readChildren o)
  | _ => .error "expected an object"
def Tree.readChildren : Obj ν → R (Option (List (Tree α)))
  | [] => .ok none
  | (k, v) :: o =>
    if k == key then ((Tree.readArray v).map some).mapError (s!"{key}: " ++ ·) else Tree.readChildren o
def Tree.readArray : JV ν → R (List (Tree α))
  | .arr vs => Tree.readList vs
  | _ => .error "expected an array"
def Tree.readList : List (JV ν) → R (List (Tree α))
  | [] => .ok []
  | v :: vs => do return (← Tree.read v) :: (← Tree.readList vs)
end

end Read

section Write

variable (fields : α → Option (JV ν) → Obj ν)

mutual
def Tree.write : Tree α → JV ν
  | .node a ts => .obj (fields a (Tree.writeChildren ts))
def Tree.writeChildren : Option (List (Tree α)) → Option (JV ν)
  | none => none
  | some ts => some (.arr (Tree.writeList ts))
def Tree.writeList : List (Tree α) → List (JV ν)
  | [] => []
  | t :: ts => Tree.write t :: Tree.writeList ts
end

end Write

end Bomsmith.Json
