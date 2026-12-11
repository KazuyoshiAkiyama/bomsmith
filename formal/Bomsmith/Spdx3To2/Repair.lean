import Bomsmith.Spdx2To3.Types

/-!
What the guard changed. `repairs built guarded` compares two documents field by
field through `Stage1.items`, so it knows nothing about the steps of `sealDoc`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

/-- One change the guard made. -/
inductive Repair where
  | filled (loc : Loc) (value : String)
  | dropped (loc : Loc) (detail : String)
  deriving Repr

partial def jvBeq : JV → JV → Bool
  | .null, .null => true
  | .bool a, .bool b => a == b
  | .num a, .num b => a == b
  | .str a, .str b => a == b
  | .arr xs, .arr ys => xs.length == ys.length && (xs.zip ys).all fun (x, y) => jvBeq x y
  | .obj xs, .obj ys =>
    xs.length == ys.length && (xs.zip ys).all fun ((k, x), (l, y)) => k == l && jvBeq x y
  | _, _ => false

def sameItem (a b : Item) : Bool := a.loc == b.loc && jvBeq a.value b.value

def valueText : JV → String
  | .str s => s
  | v => (toLean v).compress

/-- The items only in the first list and the items only in the second, each
equal pair taken out once. -/
def cancel : List Item → List Item → List Item × List Item
  | [], gs => ([], gs)
  | b :: bs, g :: gs =>
    if sameItem b g then cancel bs gs
    else if gs.any (sameItem b) then
      let (bo, go) := cancel bs (g :: gs.eraseP (sameItem b))
      (bo, go)
    else
      let (bo, go) := cancel bs (g :: gs)
      (b :: bo, go)
  | b :: bs, [] =>
    let (bo, go) := cancel bs []
    (b :: bo, go)

/-- The element that owns the field, as the location of that element with no field. -/
def elementOf : Loc → Option Loc
  | .document _ => none
  | .package id _ => some (.package id "")
  | .file id _ => some (.file id "")
  | .snippet id _ => some (.snippet id "")
  | .license id _ => some (.license id "")
  | .relationship r => some (.relationship r)

/-- A value that SPDX 2.3 reads as absent. -/
def isBlank : JV → Bool
  | .str "" => true
  | .arr [] => true
  | _ => false

structure Acc where
  repairs : List Repair := []
  unmatched : List Item
  gone : List Loc := []

/-- A field of the built document with no equal in the guarded one. `kept`
holds the elements that the guarded document still has. -/
def Acc.step (kept : List Loc) (a : Acc) (b : Item) : Acc :=
  match a.unmatched.find? (·.loc == b.loc) with
  | some g =>
    let unmatched := a.unmatched.eraseP (·.loc == b.loc)
    if isBlank b.value then
      { a with unmatched, repairs := .filled g.loc (valueText g.value) :: a.repairs }
    else
      let detail := s!"value changed from {valueText b.value} to {valueText g.value}"
      { a with unmatched, repairs := .dropped b.loc detail :: a.repairs }
  | none =>
    match elementOf b.loc with
    | some e =>
      if kept.contains e then
        { a with repairs := .dropped b.loc s!"removed {valueText b.value}" :: a.repairs }
      else if a.gone.contains e then a
      else { a with repairs := .dropped e "element removed" :: a.repairs, gone := e :: a.gone }
    | none => { a with repairs := .dropped b.loc s!"removed {valueText b.value}" :: a.repairs }

/-- `built` is the document before the guard and `guarded` the one after it.
A field that only the guarded document has, or that the built document holds as
the empty string or the empty array, is `filled`. Any other difference is `dropped`; an element
that is gone gives one `dropped`. -/
def repairs (built guarded : Doc) : List Repair :=
  let (builtOnly, guardedOnly) := cancel (items built) (items guarded)
  let kept := (items guarded).filterMap (elementOf ·.loc)
  let a := builtOnly.foldl (Acc.step kept) { unmatched := guardedOnly }
  a.repairs.reverse ++ a.unmatched.map fun g => .filled g.loc (valueText g.value)

end Bomsmith.Spdx3To2
