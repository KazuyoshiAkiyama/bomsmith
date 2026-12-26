import Lean.Data.Json
import Bomsmith.Json.Limits
import Bomsmith.Shacl.Check
import Bomsmith.Spdx3.JsonLd
import Bomsmith.Spdx3.JsonLdWrite

/-! `oracle check`: `docs/p1/shacl-contract.md`. -/

namespace Bomsmith.Shacl

open Lean (Json)
open Bomsmith.Rdf

def Severity.name : Severity → String
  | .violation => "violation"
  | .warning => "warning"
  | .info => "info"

def Result.toJson (r : Result) : Json :=
  .mkObj ([("shape", .str r.shape), ("severity", .str r.severity.name), ("component", .str r.component),
    ("focus", .str r.focus.key), ("path", .arr (r.path.map Json.str).toArray)] ++
    (r.value.map fun v => ("value", Json.str v.key)).toList ++ [("message", .str r.message)])

def eachOnce (rs : List Result) : List Result :=
  (rs.foldl (init := ((#[] : Array Result), (∅ : Std.HashSet Result))) fun (kept, seen) r =>
    if seen.contains r then (kept, seen) else (kept.push r, seen.insert r)).1.toList

def usage : String :=
  "usage: oracle check CONTEXT IN.spdx3.json REPORT.json [--pack ID]...   packs: " ++ ", ".intercalate (packs.map (·.id))

def run (ctxPath inPath reportPath : String) (chosen : List Pack) : IO UInt32 := do
  try
    let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
    let json ← IO.ofExcept (Bomsmith.Json.parseSbom (← IO.FS.readFile inPath))
    let document := (← IO.ofExcept (Spdx3.JsonLd.read ctx json)).toList
    let edges := relationEdgeBound (Sparql.index document)
    let limit := (Bomsmith.Json.Limits.elements {})
    if edges > limit then throw (.userError s!"the relationships have {edges} pairs of `from` and `to`, more than {limit}")
    let results := chosen.map fun p => (p, eachOnce (p.check document))
    let count (rs : List Result) (s : Severity) : Nat := (rs.filter (·.severity == s)).length
    let report := Json.mkObj [("packs", .arr (results.map fun (p, rs) => Json.mkObj [("id", .str p.id),
      ("violations", (count rs .violation : Nat)), ("warnings", (count rs .warning : Nat)),
      ("results", .arr (rs.map (·.toJson)).toArray)]).toArray)]
    IO.FS.writeFile reportPath (Spdx3.JsonLd.render
      ["packs", "id", "violations", "warnings", "results", "shape", "severity", "component", "focus", "path", "value", "message"] report ++ "\n")
    for (p, rs) in results do
      IO.println s!"{p.id}\tviolations={count rs .violation}\twarnings={count rs .warning}"
    return if results.any fun (_, rs) => count rs .violation != 0 then 1 else 0
  catch e => IO.eprintln s!"{inPath}: {e}"; return 2

def main (args : List String) : IO UInt32 := do
  match args with
  | ctx :: input :: report :: options =>
    let rec go : List String → Option (List Pack)
      | [] => some []
      | "--pack" :: id :: rest => do return (← packs.find? (·.id == id)) :: (← go rest)
      | _ => none
    match go options with
    | some extra => run ctx input report (if extra.isEmpty then packs.take 2 else extra)
    | none => IO.eprintln usage; return 2
  | _ => IO.eprintln usage; return 2

end Bomsmith.Shacl
