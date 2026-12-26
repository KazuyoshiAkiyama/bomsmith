import Lean.Data.Json
import Std.Data.HashSet
import Std.Data.HashMap

/-! `docs/loss-list.md`, "Facts". -/

namespace Bomsmith.LossList

open Lean (Json)

structure Place where
  element : String
  path : List String
  isArrayMember : Bool
  deriving DecidableEq, Hashable, Repr

inductive Value where
  | text (canonical : String)
  | link (element : String)
  deriving DecidableEq, Hashable, Repr

structure Fact where
  place : Place
  value : Value
  deriving DecidableEq, Hashable, Repr

structure Written where
  fact : Fact
  json : Json

partial def canonical : Json → Json
  | .arr xs =>
    let members := (xs.map fun x => let c := canonical x; (c.compress, c)).qsort (·.1 < ·.1)
    .arr ((members.foldl (init := (#[], (none : Option String))) fun (out, last) (text, c) =>
      if last == some text then (out, last) else (out.push c, some text)).1)
  | .obj kvs => Json.mkObj (kvs.toList.map fun (k, v) => (k, canonical v))
  | j => j

structure Format where
  identifierKeys : List String
  /-- An empty array says something in CycloneDX: `dependsOn` is then a dependency on nothing. -/
  emptyIsAbsent : Bool

partial def withoutEmpty : Json → Json
  | .arr xs => .arr (xs.map withoutEmpty)
  | .obj kvs => Json.mkObj ((kvs.toList.map fun (k, v) => (k, withoutEmpty v)).filter (·.2 != .arr #[]))
  | j => j

def Format.normal (f : Format) (j : Json) : Json := if f.emptyIsAbsent then withoutEmpty j else j

def Format.identifier? (f : Format) (j : Json) : Option String :=
  f.identifierKeys.findSome? fun k => match j.getObjVal? k with
    | .ok (.str s) => some s
    | _ => none

partial def identifiers (f : Format) (j : Json) : List String :=
  match j with
  | .arr xs => xs.toList.flatMap (identifiers f)
  | .obj kvs => (f.identifier? j).toList ++ kvs.toList.flatMap fun (_, v) => identifiers f v
  | _ => []

def usedOnce (xs : List String) : Std.HashSet String :=
  let counts := xs.foldl (init := (∅ : Std.HashMap String Nat)) fun m x => m.insert x (m.getD x 0 + 1)
  Std.HashSet.ofList (counts.toList.filterMap fun (x, n) => if n == 1 then some x else none)

def root : String := ""

mutual
partial def factsAt (f : Format) (elements : Std.HashSet String) (p : Place) (j : Json) : List Written :=
  match f.identifier? j with
  | some id =>
    if elements.contains id then ⟨⟨p, .link id⟩, j⟩ :: factsIn f elements id [] j else factsOfValue f elements p j
  | none => factsOfValue f elements p j

partial def factsOfValue (f : Format) (elements : Std.HashSet String) (p : Place) (j : Json) : List Written :=
  let whole := [⟨⟨p, .text (canonical j).compress⟩, j⟩]
  if p.isArrayMember then whole else
  match j with
  | .arr #[] => whole
  | .arr xs => xs.toList.flatMap (factsAt f elements { p with isArrayMember := true })
  | .obj kvs => if kvs.isEmpty then whole else factsIn f elements p.element p.path j
  | _ => whole

partial def factsIn (f : Format) (elements : Std.HashSet String) (element : String) (path : List String) (j : Json) :
    List Written :=
  ((j.getObj?.toOption.map (·.toList)).getD []).flatMap fun (k, v) => factsAt f elements ⟨element, path ++ [k], false⟩ v
end

def Format.elements (f : Format) (j : Json) : Std.HashSet String := (usedOnce (identifiers f j)).erase root

def facts (f : Format) (elements : Std.HashSet String) (j : Json) : List Written := factsIn f elements root [] j

partial def build (byElement : Std.HashMap String (List Written)) (fuel : Nat) (element : String) : Json :=
  if fuel == 0 then Json.mkObj [] else
  let valueOf (w : Written) : Json := match w.fact.value with
    | .link id => build byElement (fuel - 1) id
    | .text _ => w.json
  let rec object (rows : List (List String × Written)) : Json :=
    let keys := (rows.filterMap (·.1.head?)).eraseDups
    Json.mkObj (keys.map fun k =>
      let here := (rows.filter (·.1.head? == some k)).map fun (p, w) => (p.drop 1, w)
      let (ends, inner) := here.partition (·.1.isEmpty)
      (k, match ends with
        | [] => object inner
        | (_, w) :: _ => if w.fact.place.isArrayMember then .arr (ends.map (valueOf ·.2)).toArray else valueOf w))
  object ((byElement.getD element []).map fun w => (w.fact.place.path, w))

def document (ws : List Written) : Json :=
  let byElement := ws.foldr (init := (∅ : Std.HashMap String (List Written))) fun w m =>
    m.insert w.fact.place.element (w :: m.getD w.fact.place.element [])
  build byElement (byElement.size + 1) root

end Bomsmith.LossList
