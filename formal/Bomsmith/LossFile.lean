import Lean.Data.Json
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Convert.Sha256

namespace Bomsmith.LossFile

open Lean (Json)

inductive Action where
  | dropped
  | rewritten
  | merged
  | synthesized
  deriving DecidableEq, Hashable

def Action.name : Action → String
  | .dropped => "dropped"
  | .rewritten => "rewritten"
  | .merged => "merged"
  | .synthesized => "synthesized"

structure Entry where
  kind : String
  action : Action
  elementId : String
  field : String
  originalJson : Option String := none
  convertedJson : Option String := none
  restorable : Bool
  detail : String
  deriving DecidableEq, Hashable

def Entry.location (e : Entry) : String := e.elementId ++ "\x1f" ++ e.field

/-- `mergeSort` keeps the order of equal entries. -/
def order (es : List Entry) : List Entry :=
  let first : Std.HashMap String Nat := es.foldl (init := ∅) fun m e => m.insertIfNew e.location m.size
  let place (e : Entry) : Nat := first.getD e.location 0
  es.mergeSort fun a b => place a < place b || (place a == place b && a.kind ≤ b.kind)

def tally (es : List Entry) : Std.HashMap Entry Nat :=
  es.foldl (init := ∅) fun m e => m.insert e (m.getD e 0 + 1)

def distinct (es : List Entry) : List Entry :=
  (es.foldl (init := (([] : List Entry), (∅ : Std.HashSet Entry))) fun (out, seen) e =>
    if seen.contains e then (out, seen) else (e :: out, seen.insert e)).1.reverse

def withCounts (es : List Entry) : List (Entry × Nat) :=
  let counts := tally es
  (distinct es).map fun e => (e, counts.getD e 0)

def nodeId (n : Json) : Option Json := (n.getObjVal? "spdxId").toOption <|> (n.getObjVal? "@id").toOption

/-- `element` keeps the members of the fragment, because the graph lists every element of the document. -/
def asWritten (graph : Array Json) (fragment : Json) : Json :=
  match fragment with
  | .arr ns => .arr (ns.map fun n =>
    match nodeId n, n.getObj? with
    | some id, .ok kvs =>
      match graph.find? (nodeId · == some id) with
      | some w => Json.mkObj (kvs.toList.map fun (k, v) => (k, if k == "element" then v else (w.getObjVal? k).toOption.getD v))
      | none => n
    | _, _ => n)
  | j => j

def counted (es : List Entry) : List Entry := es.filter (·.action != .synthesized)

def byKind (es : List Entry) : List (String × Nat) :=
  let kinds := ((es.map (·.kind)).eraseDups.toArray.qsort (· < ·)).toList
  kinds.map fun k => (k, (es.filter (·.kind == k)).length)

def jsonOfText (t : String) : Json := (Json.parse t).toOption.getD (Json.str t)

def Entry.toJson (e : Entry) (count : Nat) : Json :=
  Json.mkObj ([("kind", Json.str e.kind), ("action", e.action.name), ("count", (count : Nat)),
    ("location", Json.mkObj [("elementId", e.elementId), ("field", e.field)])] ++
    (e.originalJson.map fun o => [("original", jsonOfText o)]).getD [] ++
    (e.convertedJson.map fun o => [("converted", jsonOfText o)]).getD [] ++
    [("restorable", Json.bool e.restorable), ("detail", Json.str e.detail)])

def formatVersion : Nat := 3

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
   "format", "serialization", "documentId", "sha256", "total", "byKind", "kind", "action", "count",
   "location", "elementId", "field", "original", "converted", "restorable", "detail"]

def render (h : Header) (es : List Entry) : String :=
  let es := order es
  Spdx3.JsonLd.render keyOrder (Json.mkObj [
    ("version", (formatVersion : Nat)), ("tool", "bomsmith"), ("toolVersion", toolVersion),
    ("from", h.source.toJson), ("to", h.target.toJson),
    ("input", docJson h.inputId h.inputBytes), ("output", docJson h.outputId h.outputBytes),
    ("summary", Json.mkObj [("total", (counted es).length),
      ("byKind", Json.mkObj ((byKind es).map fun (k, n) => (k, Json.num n)))]),
    ("losses", Json.arr ((withCounts es).map fun (e, n) => e.toJson n).toArray)]) ++ "\n"

def summaryLine (direction : String) (es : List Entry) : String :=
  let es := counted (order es)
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
  | none => unless (counted es).isEmpty do IO.eprintln (summaryLine h.direction es)
  return if opts.failOnLoss && !(counted es).isEmpty then 3 else 0

end Bomsmith.LossFile
