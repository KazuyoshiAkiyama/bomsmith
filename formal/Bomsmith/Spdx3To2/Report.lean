import Lean.Data.Json
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Spdx3To2.Convert
import Bomsmith.LossFile

/-!
The report of the conversion to SPDX 2.3. A loss is located in the input, at a
node. A synthesized value is located in the output, at a field. Both lists are
sorted by their text and hold no entry twice, so the bytes do not depend on the
order of the triples.
-/

namespace Bomsmith.Spdx3To2

open Lean (Json)
open Bomsmith.Rdf

def nodeJson (t : Term) : Json := Json.mkObj [("kind", "node"), ("id", t.key)]

def lossJson (l : Spdx2.Loss) : Json :=
  Json.mkObj [("pattern", l.pattern), ("location", nodeJson l.subject), ("detail", l.detail)]

def synthesizedJson (s : Synthesized) : Json :=
  Json.mkObj [("location", Spdx2To3.locToJson s.loc), ("value", s.value), ("reason", s.reason)]

def dedupSorted : List (String × Json) → List Json
  | [] => []
  | [x] => [x.2]
  | x :: y :: rest => if x.1 == y.1 then dedupSorted (y :: rest) else x.2 :: dedupSorted (y :: rest)

def sortedUnique (js : List Json) : List Json :=
  dedupSorted ((js.map fun j => (j.compress, j)).mergeSort fun a b => a.1 ≤ b.1)

def Result.reportLosses (r : Result) : List Json := sortedUnique (r.losses.map lossJson)

def Result.reportSynthesized (r : Result) : List Json :=
  sortedUnique (r.synthesized.map synthesizedJson)

def Result.reportJson (r : Result) : Json :=
  Json.mkObj [("losses", Json.arr r.reportLosses.toArray),
    ("synthesized", Json.arr r.reportSynthesized.toArray)]

def reportKeyOrder : List String :=
  ["losses", "synthesized", "pattern", "location", "detail", "value", "reason", "kind", "id", "field"]

def Result.reportText (r : Result) : String :=
  Spdx3.JsonLd.render reportKeyOrder r.reportJson ++ "\n"

def givesReason (k : LossKind) : Bool := k == .unsupportedElement || k == .invalidOutput

def Result.lossEntries (r : Result) (inputTriples : List Triple) : List LossFile.Entry :=
  let first : Std.HashMap Term Nat := inputTriples.zipIdx.foldl (init := {}) fun m (t, i) =>
    if m.contains t.subject then m else m.insert t.subject i
  let pos (l : Spdx2.Loss) := first.getD l.subject inputTriples.length
  (r.losses.mergeSort fun a b => pos a ≤ pos b).map fun l =>
    let k := LossKind.all.find? (·.pattern == l.pattern)
    let reason := k.any givesReason
    { kind := (k.map (·.name)).getD l.pattern, location := l.subject.key,
      detail := (k.map (·.meaning)).getD "" ++
        (if reason && !l.detail.isEmpty then " Reason: " ++ l.detail ++ "." else ""),
      original := if reason || l.detail.isEmpty then none else some l.detail }

end Bomsmith.Spdx3To2
