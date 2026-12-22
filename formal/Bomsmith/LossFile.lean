import Lean.Data.Json
import Bomsmith.Spdx3.JsonLdWrite

namespace Bomsmith.LossFile

open Lean (Json)

structure Entry where
  kind : String
  location : String
  detail : String
  original : Option String := none
  deriving DecidableEq

def Entry.key (e : Entry) : String :=
  e.kind ++ "\x1f" ++ (e.original.getD "") ++ "\x1f" ++ e.detail

def dedupSorted : List Entry → List Entry
  | x :: y :: rest => if x == y then dedupSorted (y :: rest) else x :: dedupSorted (y :: rest)
  | l => l

def order (es : List Entry) : List Entry :=
  let locations := (es.map (·.location)).eraseDups
  locations.flatMap fun loc =>
    dedupSorted ((es.filter (·.location == loc)).mergeSort fun a b => a.key ≤ b.key)

def byKind (es : List Entry) : List (String × Nat) :=
  let kinds := ((es.map (·.kind)).eraseDups.toArray.qsort (· < ·)).toList
  kinds.map fun k => (k, (es.filter (·.kind == k)).length)

def Entry.toJson (e : Entry) : Json :=
  Json.mkObj ([("kind", Json.str e.kind), ("location", e.location), ("detail", e.detail)] ++
    (e.original.map fun o => [("original", Json.str o)]).getD [])

def keyOrder : List String :=
  ["version", "tool", "direction", "summary", "losses", "total", "byKind", "kind", "location",
   "detail", "original"]

def render (direction : String) (es : List Entry) : String :=
  let es := order es
  Spdx3.JsonLd.render keyOrder (Json.mkObj [
    ("version", (1 : Nat)), ("tool", "bomsmith"), ("direction", direction),
    ("summary", Json.mkObj [("total", es.length),
      ("byKind", Json.mkObj ((byKind es).map fun (k, n) => (k, Json.num n)))]),
    ("losses", Json.arr (es.map Entry.toJson).toArray)]) ++ "\n"

def summaryLine (direction : String) (es : List Entry) : String :=
  let es := order es
  s!"bomsmith: {direction}: {es.length} losses (" ++
    ", ".intercalate ((byKind es).map fun (k, n) => s!"{k} {n}") ++ ")"

structure Options where
  path : Option String := none
  failOnLoss : Bool := false

def emit (opts : Options) (direction : String) (es : List Entry) : IO UInt32 := do
  match opts.path with
  | some p =>
    if let some dir := (System.FilePath.mk p).parent then IO.FS.createDirAll dir
    IO.FS.writeFile p (render direction es)
  | none => unless es.isEmpty do IO.eprintln (summaryLine direction es)
  return if opts.failOnLoss && !es.isEmpty then 3 else 0

end Bomsmith.LossFile
