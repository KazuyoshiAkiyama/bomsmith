import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Spdx2To3.Types

/-!
What the validity step changed. `validityChanges built valid` compares two documents field by
field through `Stage1.items`, so it knows nothing about the steps of `makeValid`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

inductive ValidityChange where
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

/-- The element that owns the field, as the location of that element with no field. -/
def elementOf : Loc → Option Loc
  | .document _ => none
  | .package id _ => some (.package id "")
  | .file id _ => some (.file id "")
  | .snippet id _ => some (.snippet id "")
  | .license id _ => some (.license id "")
  | .relationship r => some (.relationship r)

/-- A value that SPDX 2.3 reads as absent. -/
def isEmptyValue : JV → Bool
  | .str "" => true
  | .arr [] => true
  | _ => false

structure ValidItem where
  item : Item
  position : Nat

abbrev Unmatched := Std.HashMap Loc (List ValidItem)

/-- It always gives the map back: a caller that kept the old one would make each update copy it. -/
def Unmatched.take (u : Unmatched) (loc : Loc) (p : Item → Bool) : Option Item × Unmatched :=
  let there := u.getD loc []
  match there.find? (p ·.item) with
  | some g => (some g.item, u.insert loc (there.eraseP (p ·.item)))
  | none => (none, u)

def Unmatched.of (valid : List Item) : Unmatched :=
  valid.zipIdx.foldr (init := ∅) fun (item, position) u =>
    u.alter item.loc fun xs => some ({ item, position } :: xs.getD [])

/-- The items only in the first list and the items only in the second, each
equal pair taken out once. -/
def removeEqualPairs (built valid : List Item) : List Item × Unmatched :=
  let (only, unmatched) := built.foldl (init := (([] : List Item), Unmatched.of valid)) fun (only, u) b =>
    let (found, u) := u.take b.loc (sameItem b)
    (if found.isSome then only else b :: only, u)
  (only.reverse, unmatched)

structure Acc where
  validityChanges : List ValidityChange := []
  unmatched : Unmatched
  gone : Std.HashSet Loc := {}

/-- A field of the built document with no equal in the valid one. `kept`
holds the elements that the valid document still has. -/
def Acc.step (kept : Std.HashSet Loc) (a : Acc) (b : Item) : Acc :=
  let { validityChanges, unmatched, gone } := a
  let (found, unmatched) := unmatched.take b.loc fun _ => true
  let add (r : ValidityChange) : Acc := { validityChanges := r :: validityChanges, unmatched, gone }
  match found with
  | some g =>
    if isEmptyValue b.value then add (.filled g.loc (valueText g.value))
    else add (.dropped b.loc s!"value changed from {valueText b.value} to {valueText g.value}")
  | none =>
    match elementOf b.loc with
    | some e =>
      if kept.contains e then add (.dropped b.loc s!"removed {valueText b.value}")
      else if gone.contains e then { validityChanges, unmatched, gone }
      else { validityChanges := .dropped e "element removed" :: validityChanges, unmatched, gone := gone.insert e }
    | none => add (.dropped b.loc s!"removed {valueText b.value}")

/-- `built` is the document before the validity step and `valid` the one after it.
A field that only the valid document has, or that the built document holds as
the empty string or the empty array, is `filled`. Any other difference is `dropped`; an element
that is gone gives one `dropped`. -/
def validityChanges (built valid : Doc) : List ValidityChange :=
  let validItems := items valid
  let (builtOnly, unmatched) := removeEqualPairs (items built) validItems
  let kept := Std.HashSet.ofList (validItems.filterMap (elementOf ·.loc))
  let a := builtOnly.foldl (Acc.step kept) { unmatched }
  let left := (a.unmatched.toList.flatMap (·.2)).mergeSort fun x y => x.position ≤ y.position
  a.validityChanges.reverse ++ left.map fun g => .filled g.item.loc (valueText g.item.value)

end Bomsmith.Spdx3To2
