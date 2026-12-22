import Lean.Data.Json
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Convert.Sha256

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

def toolVersion : String := "0.0.1"

structure Format where
  format : String
  version : String
  serialization : String

def spdx2Json : Format := ⟨"SPDX", "2.3", "JSON"⟩
def spdx3JsonLd : Format := ⟨"SPDX", "3.0.1", "JSON-LD"⟩

def Format.toJson (f : Format) : Json :=
  Json.mkObj [("format", f.format), ("version", f.version), ("serialization", f.serialization)]

structure Header where
  direction : String
  source : Format
  target : Format
  inputId : String
  inputBytes : ByteArray
  outputId : String
  outputBytes : ByteArray

def docJson (id : String) (bytes : ByteArray) : Json :=
  Json.mkObj [("documentId", id), ("sha256", Convert.Sha256.digest bytes)]

def keyOrder : List String :=
  ["version", "tool", "toolVersion", "from", "to", "input", "output", "summary", "losses",
   "format", "serialization", "documentId", "sha256", "total", "byKind", "kind", "location",
   "detail", "original"]

def render (h : Header) (es : List Entry) : String :=
  let es := order es
  Spdx3.JsonLd.render keyOrder (Json.mkObj [
    ("version", (1 : Nat)), ("tool", "bomsmith"), ("toolVersion", toolVersion),
    ("from", h.source.toJson), ("to", h.target.toJson),
    ("input", docJson h.inputId h.inputBytes), ("output", docJson h.outputId h.outputBytes),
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

def emit (opts : Options) (h : Header) (es : List Entry) : IO UInt32 := do
  match opts.path with
  | some p =>
    if let some dir := (System.FilePath.mk p).parent then IO.FS.createDirAll dir
    IO.FS.writeFile p (render h es)
  | none => unless es.isEmpty do IO.eprintln (summaryLine h.direction es)
  return if opts.failOnLoss && !es.isEmpty then 3 else 0

end Bomsmith.LossFile
