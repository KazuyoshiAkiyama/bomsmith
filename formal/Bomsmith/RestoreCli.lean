import Bomsmith.RestoreSpdx3
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Cli
import Bomsmith.Spdx3To2.Fuzz

namespace Bomsmith.RestoreCli

open Lean (Json)
open Bomsmith.Json Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Restore

structure LossList where
  source : String
  target : String
  inputId : String
  outputSha256 : String
  entries : List (LossFile.Entry × Nat)

def readEntry (j : Json) : Except String (LossFile.Entry × Nat) := do
  let location ← j.getObjVal? "location"
  let name ← j.getObjValAs? String "action"
  let some action := [LossFile.Action.dropped, .rewritten, .merged, .synthesized].find? (·.name == name)
    | throw s!"unknown action {name}"
  let text (k : String) := ((j.getObjVal? k).toOption).map Json.compress
  let entry : LossFile.Entry :=
    { kind := ← j.getObjValAs? String "kind", action,
      elementId := ← location.getObjValAs? String "elementId",
      field := ← location.getObjValAs? String "field",
      originalJson := text "original", convertedJson := text "converted",
      restorable := ← j.getObjValAs? Bool "restorable", detail := ← j.getObjValAs? String "detail" }
  let count ← j.getObjValAs? Nat "count"
  if count == 0 then throw "an entry has the count 0"
  return (entry, count)

def readLossList (text : String) : Except String LossList := do
  let j ← Json.parse text
  let version ← j.getObjValAs? Nat "version"
  unless version == LossFile.formatVersion do throw s!"the version {version} of the loss list file is not known"
  let formatOf (k : String) := do (← j.getObjVal? k).getObjValAs? String "version"
  return { source := ← formatOf "from", target := ← formatOf "to",
           inputId := ← (← j.getObjVal? "input").getObjValAs? String "documentId",
           outputSha256 := ← (← j.getObjVal? "output").getObjValAs? String "sha256",
           entries := ← (← (← j.getObjVal? "losses").getArr?).toList.mapM readEntry }

def restore2 (outputMatches : Bool) (inputNamespace : String) (nodes : Array Json) (graph : List Rdf.Triple)
    (es : List LossFile.Entry) : Option (Spdx3To2.Result × Restored2) :=
  let parts := placeholders outputMatches (nodesById nodes) graph es
  (Spdx3To2.convertGraph (graph ++ parts.flatMap (·.2))).map fun r =>
    (r, toSpdx2 (Spdx2Env.of outputMatches inputNamespace nodes (parts.map (·.1)) r) r es)

def lossesOf (outcomes : List (Outcome × Nat)) : Nat := (outcomes.map (·.2)).sum

def reportText (outputMatches : Bool) (outcomes : List (Outcome × Nat)) (rest : List (String × Json)) : String :=
  let (applied, skipped) := outcomes.partition (·.1.reasonNotApplied.isNone)
  let skippedJson := skipped.map fun (o, n) => Json.mkObj
    [("kind", o.entry.kind), ("elementId", o.entry.elementId), ("field", o.entry.field), ("count", (n : Nat)),
     ("reason", o.reasonNotApplied.getD "")]
  Spdx3.JsonLd.render ["outputMatches", "applied", "notApplied", "kind", "elementId", "field", "count", "reason",
      "synthesized", "losses", "location", "value", "pattern", "detail", "id"]
    (Json.mkObj ([("outputMatches", Json.bool outputMatches), ("applied", (lossesOf applied : Nat)),
      ("notApplied", Json.arr skippedJson.toArray)] ++ rest)) ++ "\n"

def usage : String := "usage: oracle restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json"

def restoreFiles (ctxPath outputPath lossPath restoredPath reportPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  let text ← IO.FS.readFile outputPath
  let losses ← match readLossList (← IO.FS.readFile lossPath) with
    | .ok l => pure l
    | .error m => IO.eprintln s!"{lossPath}: {m}"; return 2
  let outputMatches := Convert.Sha256.digest text.toUTF8 == losses.outputSha256
  unless outputMatches do
    IO.eprintln s!"{outputPath}: warning: not the bytes that {lossPath} names; only entries that still match are applied"
  let entries := losses.entries.map (·.1)
  let finish (restored : String) (outcomes : List Outcome) (rest : List (String × Json)) : IO Unit := do
    let outcomes := outcomes.zip (losses.entries.map (·.2))
    Spdx3To2.Cli.writeWithParents restoredPath (restored ++ "\n")
    Spdx3To2.Cli.writeWithParents reportPath (reportText outputMatches outcomes rest)
    let (applied, skipped) := outcomes.partition (·.1.reasonNotApplied.isNone)
    IO.println s!"applied={lossesOf applied}\tnotApplied={lossesOf skipped}"
  match losses.source, losses.target with
  | "2.3", "3.0.1" =>
    let read := do
      let j ← Json.parse text
      let graph ← Spdx3.JsonLd.read ctx j
      let nodes ← (← j.getObjVal? "@graph").getArr?
      let some restored := restore2 outputMatches losses.inputId nodes graph.toList entries
        | throw "a subject is a literal"
      return restored
    match read with
    | .error m => IO.eprintln s!"{outputPath}: {m}"; return 2
    | .ok (r, x) =>
      finish (toLean x.value).pretty x.outcomes
        [("synthesized", Json.arr (Spdx3To2.sortedUnique (x.synthesized.map Spdx3To2.synthesizedJson)).toArray),
         ("losses", Json.arr r.reportLosses.toArray)]
      match Doc.read x.value with
      | .ok _ => return 0
      | .error m => IO.eprintln s!"{restoredPath}: not an SPDX 2.3 document: {m}"; return 1
  | "3.0.1", "2.3" =>
    match Json.parse text >>= ofLean >>= Doc.read with
    | .error m => IO.eprintln s!"{outputPath}: {m}"; return 2
    | .ok d =>
      let (graph, outcomes) := toSpdx3Document (Spdx3Env.of ctx outputMatches losses.inputId d entries) entries
      finish (Spdx3.JsonLd.render Spdx3.JsonLd.keyOrder (Spdx3.JsonLd.write ctx graph)) outcomes []
      return 0
  | s, t => IO.eprintln s!"{lossPath}: no restore for a conversion from {s} to {t}"; return 2

def run (ctxPath outputPath lossPath restoredPath reportPath : String) : IO UInt32 := do
  try restoreFiles ctxPath outputPath lossPath restoredPath reportPath
  catch e => IO.eprintln s!"{e}"; return 2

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
    let some (r, x) := restore2 true d.documentNamespace nodes out.graph (LossFile.order entries)
      | throw (IO.userError "a subject is a literal")
    applied := applied + x.outcomes.countP (·.reasonNotApplied.isNone)
    let skipped := x.outcomes.filter (·.reasonNotApplied.isSome)
    for o in skipped do
      let k := s!"{o.entry.kind} {o.reasonNotApplied.getD ""}"
      reasons := reasons.insert k (reasons.getD k 0 + 1)
    let left := (entries.zip out.losses).filterMap fun (e, l) =>
      if skipped.any (·.entry == e) then some l else none
    match Doc.read x.value with
    | .error m => differences := differences + 1; IO.println s!"document {i}: {m}"
    | .ok e =>
      missing := missing + (d.packages.length + d.files.length + d.snippets.length) -
        (e.packages.length + e.files.length + e.snippets.length)
      let us := (Spdx3To2.Roundtrip.compare .allowedLosses d e left { r with doc := e, synthesized := x.synthesized }).filter
        (·.side != .lossToSpdx2)
      unless us.isEmpty do
        differences := differences + us.length
        if differences ≤ 20 then
          for u in us do IO.println s!"document {i}: {u.render}"
  for (k, c) in reasons.toArray.qsort (·.1 < ·.1) do IO.println s!"not-applied\t{c}\t{k}"
  IO.println s!"documents={n}\tapplied={applied}\telements-missing={missing}\tdifferences={differences}"
  return if differences == 0 then 0 else 1

def changeGraph (g : Rdf.Graph) : IO Rdf.Graph := do
  let keep ← Spdx3To2.Fuzz.pick [100, 98, 90]
  let mut iris : Std.HashMap String String := {}
  let mut out := []
  for t in g do
    match t.subject, t.predicate == Rdf.rdfType with
    | .iri s, true =>
      if t.object == .iri Spdx2To3.Terms.C.package || t.object == .iri Spdx2To3.Terms.C.file then
        if ← Spdx3To2.Fuzz.chance 1 8 then iris := iris.insert s s!"urn:test:{iris.size}"
    | _, _ => pure ()
    let keptByTheConversion := match t.subject, t.object with
      | .iri s, .iri _ | .iri s, .literal .. => (s.splitOn "-Actor-").length > 1
      | _, _ => true
    if keptByTheConversion || t.predicate == Rdf.rdfType || t.predicate == Spdx2To3.Terms.P.rootElement || (← Spdx3To2.Fuzz.below 100) < keep then out := t :: out
  let extra ← if ← Spdx3To2.Fuzz.chance 1 2 then pure [] else
    let vulnerability := Rdf.Term.iri "https://example.org/other#v"
    pure (([⟨vulnerability, Rdf.rdfType, .iri "https://spdx.org/rdf/3.0.1/terms/Security/Vulnerability"⟩,
      ⟨vulnerability, Spdx2To3.Terms.P.creationInfo, Spdx2To3.creationInfoNode⟩,
      Spdx2To3.lit vulnerability Spdx2To3.Terms.P.name "CVE-1"] : List Rdf.Triple))
  return (out.reverse ++ extra).map (withIris iris)

def lossTexts (r : Spdx3To2.Result) : List String :=
  (r.losses.map fun l => s!"{l.pattern}\t{l.subject.key}\t{l.detail}").eraseDups

def matchesLoss (e : LossFile.Entry) (l : Spdx2.Loss) : Bool :=
  "spdx3-to-spdx2/" ++ e.kind == l.pattern && e.detail.endsWith s!"Detail: {l.detail}."

def fuzzSpdx3 (ctxPath : String) (n seed : Nat) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  IO.setRandSeed seed
  let mut differences := 0
  let mut applied := 0
  let mut reasons : Std.HashMap String Nat := {}
  let mut skippedDocuments := 0
  let mut newLosses := 0
  for i in [0:n] do
    let d ← if ← Spdx3To2.Fuzz.chance 1 2 then Spdx3To2.Fuzz.genDoc i else Spdx3To2.Fuzz.invalidDoc i
    let g ← changeGraph (toSpdx3 d).graph
    let some r := Spdx3To2.convertGraph g | throw (IO.userError "a subject is a literal")
    if r.synthesized.any (·.loc == .document "documentNamespace") then
      skippedDocuments := skippedDocuments + 1
      continue
    let inputId := ((g.find? fun t => t.predicate == Rdf.rdfType &&
      t.object == .iri Spdx2To3.Terms.C.spdxDocument).map (·.subject.key)).getD ""
    let entries := LossFile.order
      (r.lossEntries g fun ts => ((Spdx3.JsonLd.write ctx ts).getObjValD "@graph").compress)
    let (graph, outcomes) := toSpdx3Document (Spdx3Env.of ctx true inputId r.doc entries) entries
    let skipped := outcomes.filterMap fun o => o.reasonNotApplied.map (o.entry, ·)
    applied := applied + (outcomes.length - skipped.length)
    for (e, reason) in skipped do
      let k := s!"{e.kind} {e.field} {reason}"
      reasons := reasons.insert k (reasons.getD k 0 + 1)
    let some back := Spdx3To2.convertGraph graph | throw (IO.userError "a subject is a literal")
    let kept := { r with losses := r.losses.filter fun l => !skipped.any (matchesLoss ·.1 l) }
    let missing := (lossTexts kept).filter fun l => !(lossTexts back).contains l
    let extra := (lossTexts back).filter fun l => !(lossTexts r).contains l
    let fields := (Spdx3To2.Cli.differingFields r.doc back.doc).filter fun k =>
      !(k == "name" && back.synthesized.any (·.loc == .document "name"))
    unless extra.isEmpty do newLosses := newLosses + 1
    unless fields.isEmpty && missing.isEmpty do
      differences := differences + 1
      if differences ≤ 6 then
        IO.println s!"document {i}: fields {fields}"
        for l in missing.take 4 do IO.println s!"  missing {l}"
  for (k, c) in reasons.toArray.qsort (·.1 < ·.1) do IO.println s!"not-applied\t{c}\t{k}"
  IO.println s!"documents={n}\tskipped={skippedDocuments}\tapplied={applied}\tnew-losses={newLosses}\tdifferences={differences}"
  return if differences == 0 then 0 else 1

end Bomsmith.RestoreCli
