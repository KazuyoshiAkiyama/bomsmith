import Bomsmith.Restore
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Cli
import Bomsmith.Spdx3To2.Fuzz

/-!
`oracle restore`: read the output of a conversion and its loss list file, and write a part of
the input back.
-/

namespace Bomsmith.RestoreCli

open Lean (Json)
open Bomsmith.Json Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Restore

structure LossList where
  source : String
  target : String
  outputSha256 : String
  entries : List LossFile.Entry

def readEntry (j : Json) : Except String LossFile.Entry := do
  let location ← j.getObjVal? "location"
  let name ← j.getObjValAs? String "action"
  let some action := [LossFile.Action.dropped, .rewritten, .merged, .defaulted].find? (·.name == name)
    | throw s!"unknown action {name}"
  let text (k : String) := ((j.getObjVal? k).toOption).map Json.compress
  return { kind := ← j.getObjValAs? String "kind", action,
           elementId := ← location.getObjValAs? String "elementId",
           field := ← location.getObjValAs? String "field",
           originalJson := text "original", convertedJson := text "converted",
           restorable := ← j.getObjValAs? Bool "restorable", detail := ← j.getObjValAs? String "detail" }

def readLossList (text : String) : Except String LossList := do
  let j ← Json.parse text
  let version ← j.getObjValAs? Nat "version"
  unless version == 1 do throw s!"the version {version} of the loss list file is not known"
  let formatOf (k : String) := do (← j.getObjVal? k).getObjValAs? String "version"
  return { source := ← formatOf "from", target := ← formatOf "to",
           outputSha256 := ← (← j.getObjVal? "output").getObjValAs? String "sha256",
           entries := ← (← (← j.getObjVal? "losses").getArr?).toList.mapM readEntry }

def backWithStandIns (nodes : Array Json) (graph : List Rdf.Triple) (es : List LossFile.Entry) :
    Option Spdx3To2.Result :=
  Spdx3To2.convertGraph (graph ++ standIns (nodesById nodes) graph es)

def reportText (intact : Bool) (outcomes : List Outcome) (rest : List (String × Json)) : String :=
  let skipped := outcomes.filterMap fun o => o.reason.map fun reason => Json.mkObj
    [("kind", o.entry.kind), ("elementId", o.entry.elementId), ("field", o.entry.field), ("reason", reason)]
  Spdx3.JsonLd.render ["outputMatches", "applied", "notApplied", "kind", "elementId", "field", "reason",
      "synthesized", "losses", "location", "value", "pattern", "detail", "id"]
    (Json.mkObj ([("outputMatches", Json.bool intact), ("applied", Json.num (outcomes.length - skipped.length)),
      ("notApplied", Json.arr skipped.toArray)] ++ rest)) ++ "\n"

def usage : String := "usage: oracle restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json"

/-- Exit 2 when a file does not read, and 1 when the restored document is not of its format. -/
def run (ctxPath outputPath lossPath restoredPath reportPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  let text ← IO.FS.readFile outputPath
  let losses ← match readLossList (← IO.FS.readFile lossPath) with
    | .ok l => pure l
    | .error m => IO.eprintln s!"{lossPath}: {m}"; return 2
  let intact := Convert.Sha256.digest text.toUTF8 == losses.outputSha256
  unless intact do
    IO.eprintln s!"{outputPath}: warning: not the bytes that {lossPath} names; only entries that still match are applied"
  let finish (restored : Json) (outcomes : List Outcome) (rest : List (String × Json)) : IO Unit := do
    Spdx3To2.Cli.writeWithParents restoredPath (restored.pretty ++ "\n")
    Spdx3To2.Cli.writeWithParents reportPath (reportText intact outcomes rest)
    let skipped := outcomes.countP (·.reason.isSome)
    IO.println s!"applied={outcomes.length - skipped}\tnotApplied={skipped}"
  match losses.source, losses.target with
  | "2.3", "3.0.1" =>
    let read := do
      let j ← Json.parse text
      let graph ← Spdx3.JsonLd.read ctx j
      let nodes ← (← j.getObjVal? "@graph").getArr?
      let some r := backWithStandIns nodes graph.toList losses.entries | throw "a subject is a literal"
      return (nodes, r)
    match read with
    | .error m => IO.eprintln s!"{outputPath}: {m}"; return 2
    | .ok (nodes, r) =>
      let x := toSpdx2 (Env2.of intact nodes r) r losses.entries
      finish (toLean x.value) x.outcomes
        [("synthesized", Json.arr (Spdx3To2.sortedUnique (x.synthesized.map Spdx3To2.synthesizedJson)).toArray),
         ("losses", Json.arr r.reportLosses.toArray)]
      match Doc.read x.value with
      | .ok _ => return 0
      | .error m => IO.eprintln s!"{restoredPath}: not an SPDX 2.3 document: {m}"; return 1
  | s, t => IO.eprintln s!"{lossPath}: no restore for a conversion from {s} to {t}"; return 2

/-- `oracle restore-fuzz CONTEXT N SEED`: N random SPDX 2.3 documents, each converted to SPDX 3 and
restored from the output and the loss list. The comparison of the round trip then accepts only a
loss whose entry is not applied. -/
def fuzz (ctxPath : String) (n seed : Nat) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  IO.setRandSeed seed
  let mut differences := 0
  let mut applied := 0
  let mut reasons : Std.HashMap String Nat := {}
  let mut missing := 0
  for i in [0:n] do
    let d ← Spdx3To2.Fuzz.genDoc i
    let out := toSpdx3 d
    let nodes := ((Spdx3.JsonLd.write ctx out.graph).getObjValD "@graph").getArr?.toOption.getD #[]
    let entries := (Spdx2To3.Report.build d []).lossEntries d
      (fun ts => (LossFile.asWritten nodes ((Spdx3.JsonLd.write ctx ts).getObjValD "@graph")).compress) (fun _ => none)
    let some r := backWithStandIns nodes out.graph entries | throw (IO.userError "a subject is a literal")
    let x := toSpdx2 (Env2.of true nodes r) r (LossFile.order entries)
    applied := applied + x.outcomes.countP (·.reason.isNone)
    let skipped := x.outcomes.filter (·.reason.isSome)
    for o in skipped do
      let k := s!"{o.entry.kind} {o.reason.getD ""}"
      reasons := reasons.insert k (reasons.getD k 0 + 1)
    let left := (entries.zip out.losses).filterMap fun (e, l) =>
      if skipped.any (·.entry == e) then some l else none
    match Doc.read x.value with
    | .error m => differences := differences + 1; IO.println s!"document {i}: {m}"
    | .ok e =>
      missing := missing + (d.packages.length + d.files.length + d.snippets.length) -
        (e.packages.length + e.files.length + e.snippets.length)
      let us := (Spdx3To2.Roundtrip.compare .r8 d e left { r with doc := e, synthesized := x.synthesized }).filter
        (·.side != .backLoss)
      unless us.isEmpty do
        differences := differences + us.length
        if differences ≤ 20 then
          for u in us do IO.println s!"document {i}: {u.render}"
  for (k, c) in reasons.toArray.qsort (·.1 < ·.1) do IO.println s!"not-applied\t{c}\t{k}"
  IO.println s!"documents={n}\tapplied={applied}\telements-missing={missing}\tdifferences={differences}"
  return if differences == 0 then 0 else 1

end Bomsmith.RestoreCli
