import Bomsmith.Json.Limits
import Bomsmith.Spdx2.TagValue
import Bomsmith.Spdx3.JsonLd
import Bomsmith.Json.Surrogates
import Bomsmith.Spdx3To2.Decide
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3To2.Rules

/-!
`oracle convert spdx3`: read SPDX 3.0.1 JSON-LD, write SPDX 2.3 and the report.
-/

namespace Bomsmith.Spdx3To2.Cli

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Stage1

structure Options where
  tv : Option String := none
  verify : Bool := false
  loss : LossFile.Options := {}

def Options.parse : List String → Option Options
  | [] => some {}
  | "--tv" :: f :: rest => (Options.parse rest).map ({ · with tv := some f })
  | "--verify" :: rest => (Options.parse rest).map ({ · with verify := true })
  | "--loss-list" :: f :: rest => (Options.parse rest).map fun o => { o with loss.path := some f }
  | "--fail-on-loss" :: rest => (Options.parse rest).map fun o => { o with loss.failOnLoss := true }
  | _ => none

def usage : String :=
  "usage: oracle convert spdx3 CONTEXT INPUT.spdx3.json OUTPUT.spdx.json REPORT.json [--tv FILE] [--verify] [--loss-list FILE] [--fail-on-loss]"

def differingFields (a b : Doc) : List String :=
  let fa := a.fields
  let fb := b.fields
  ((fa ++ fb).map (·.1)).eraseDups.filter fun k =>
    match Obj.get? fa k, Obj.get? fb k with
    | some x, some y => !jvBeq x y
    | none, none => false
    | _, _ => true

def writeWithParents (path text : String) : IO Unit := do
  if let some dir := (System.FilePath.mk path).parent then IO.FS.createDirAll dir
  IO.FS.writeFile path text

/-- The text comes back too: a pipe cannot be read a second time. -/
def readInput (ctx : Spdx3.JsonLd.Context) (path : String) : IO (Except String (Rdf.Graph × List (LossKind × String × Lean.Json) × String)) := do
  try
    let text ← IO.FS.readFile path
    return do
      let json ← parseSbom text
      let triples ← Spdx3.JsonLd.read ctx json
      let losses := (Spdx3.JsonLd.unread ctx json triples).map (LossKind.unreadInput, ·) ++
        (loneSurrogateParts text json).map (LossKind.loneSurrogate, ·)
      return (triples.toList, losses, text)
  catch e => return .error (toString e)

def verifyProblems (doc : Doc) (jsonText tvText : String) : List String :=
  let json :=
    match Lean.Json.parse jsonText >>= ofLean >>= Doc.read with
    | .error e => [s!"the written JSON does not read: {e}"]
    | .ok back =>
      if back == doc then []
      else [s!"the written JSON does not read back as the document; fields that differ: {differingFields doc back}"]
  let tv :=
    if !Spdx2.TagValue.tvOk doc then []
    else
      let back := (Spdx2.TagValue.readText tvText).1
      let want := Spdx2.TagValue.tvNorm doc
      if back == want then []
      else [s!"the written tag-value does not read back as tvNorm of the document; fields that differ: {differingFields want back}"]
  json ++ tv

/-- Write the tag-value text, or, when the document does not satisfy `tvOk`, remove any
file at that path and say so: such a text does not read back as the document. -/
def writeTagValue (path text : String) (ok : Bool) : IO Bool := do
  if ok then
    writeWithParents path text
    return true
  if ← System.FilePath.pathExists path then IO.FS.removeFile path
  IO.eprintln s!"{path}: the document cannot be written as tag-value"
  return false

/-- Exit 2 when the input does not read, and 1 when the document is not valid,
when the graph has a literal subject, when `--verify` finds a difference, or when
`--tv` is given and the document does not satisfy `tvOk`. -/
def run (ctxPath inPath outPath reportPath : String) (opts : Options) : IO UInt32 := do
  let ctx ← IO.ofExcept
    (Lean.Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  match ← readInput ctx inPath with
  | .error e => IO.eprintln s!"{inPath}: {e}"; return 2
  | .ok (graph, readerLosses, inputText) =>
    match (convertGraph graph).map (·.withUnread readerLosses) with
    | none => IO.eprintln s!"{inPath}: a subject is a literal"; return 1
    | some r =>
      let jsonText := (toLean r.doc.write).pretty ++ "\n"
      let tvText := Spdx2.TagValue.writeText r.doc
      writeWithParents outPath jsonText
      writeWithParents reportPath r.reportText
      let lossCode ← LossFile.emit opts.loss
        { direction := "spdx3-to-spdx2", source := LossFile.spdx3JsonLd, target := LossFile.spdx2Json,
          inputId := ((graph.find? fun t => t.predicate == Rdf.rdfType &&
              t.object == .iri Spdx2To3.Terms.C.spdxDocument).map (·.subject.key)).getD "",
          inputBytes := inputText.toUTF8,
          outputId := r.doc.documentNamespace, outputBytes := jsonText.toUTF8 }
        (r.lossEntries graph fun ts =>
          ((Spdx3.JsonLd.write ctx ts).getObjValD "@graph").compress)
      let tvOk := Spdx2.TagValue.tvOk r.doc
      let tvWritten ← match opts.tv with
        | some f => writeTagValue f tvText tvOk
        | none => pure true
      let valid2 := decide (Valid2 r.doc)
      IO.println s!"valid2={valid2}\ttvOk={tvOk}\tlosses={r.reportLosses.length}\tsynthesized={r.reportSynthesized.length}"
      let problems := if opts.verify then verifyProblems r.doc jsonText tvText else []
      for p in problems do IO.eprintln s!"{outPath}: {p}"
      return if valid2 && problems.isEmpty && tvWritten then lossCode else 1

/-- `oracle rules-to-spdx2`: the tables of the rules, as TSV. -/
def rulesToSpdx2 : IO UInt32 := do
  for l in rulesToSpdx2Lines do IO.println l
  return 0

end Bomsmith.Spdx3To2.Cli
