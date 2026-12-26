import Bomsmith.LossList.File
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3ToCdx.Report

/-! `docs/loss-list.md`, "Kinds". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Rdf

def cdxKinds : List Kind := [
  { name := "unsupported", meaning := "CycloneDX 1.6 has no place for this value." },
  { name := "node-iri", meaning := "The element has another IRI after the reverse conversion." },
  { name := "unread-input", meaning := "The conversion does not read this part of the input." },
  { name := "lone-surrogate", meaning := Spdx3To2.LossKind.loneSurrogate.meaning }]

def spdx2Kinds : List Kind := Spdx2To3.LossKind.all.map fun k => ⟨k.name, k.meaning⟩
def spdx3Kinds : List Kind := Spdx3To2.LossKind.all.map fun k => ⟨k.name, k.meaning⟩

def Direction.kinds (d : Direction) : List Kind :=
  (match d with
    | .spdx2ToSpdx3 => spdx2Kinds
    | .spdx3ToSpdx2 => spdx3Kinds
    | .cdxToSpdx3 => cdxKinds.filter (·.name == "lone-surrogate")
    | .spdx3ToCdx => cdxKinds) ++ [otherForm, otherValue, notReturned, synthesized]

def elementAndKeysAt (f : Format) (elements : Std.HashSet String) (input : Json) (pointer : String) : String × List String :=
  let rec go : List String → Json → String → List String → String × List String
    | [], _, element, keys => (element, keys)
    | k :: rest, j, element, keys =>
      let (element, keys) := match f.identifier? j with
        | some id => if elements.contains id then (id, []) else (element, keys)
        | none => (element, keys)
      match j with
      | .arr xs => go rest (xs.getD (k.toNat?.getD 0) .null) element keys
      | _ => go rest ((j.getObjVal? k).toOption.getD .null) element (keys ++ [k])
  go (placeOf root pointer).path input root []

def reasonsToSpdx3 (input : Json) (r : Spdx2To3.Report) : List Reason :=
  let elements := spdx2Format.elements input
  r.losses.flatMap fun l =>
    let kind := Spdx2To3.LossKind.all.find? (·.pattern == l.pattern)
    let reason (element field : String) : Reason :=
      { element, field := (field.splitOn "/").getLast?.getD field, kind := (kind.map (·.name)).getD l.pattern, detail := (kind.map (·.meaning)).getD ""
        namedStrings := l.detail :: (l.detail.splitOn ", ").flatMap fun s => s :: s.splitOn " " }
    match l.loc with
    | .loc (.document k) => [reason root k]
    | .loc (.relationship _) => [reason root "relationships"]
    | .loc loc => let (_, id, k) := Stage1.locParts loc; [reason id k]
    | .inputPath p =>
      let (element, keys) := elementAndKeysAt spdx2Format elements input p
      let named := ((Json.parse l.detail).toOption.map strings).getD []
      keys.map fun k => { reason element k with field := k, namedStrings := named }
    | _ => []

def withNestedBlankNodes (input : Graph) (lost : List (Term × Option String × String × String)) : List Reason :=
  let props := propertiesOf input
  let labels := contentLabels props
  let rec go : Nat → List (Term × Option String × String × String) → Std.HashSet Term → List Reason
    | 0, _, _ => []
    | n + 1, rows, seen =>
      let (parts, seen) := (rows.flatMap fun (t, p?, reason) => (props.getD t []).filterMap fun (p, o) =>
        if isBlank o && p?.getD p == p && (p?.isSome || p != Spdx2To3.Terms.P.creationInfo) then some (o, reason) else none).foldl
          (init := (([] : List (Term × Option String × String × String)), seen)) fun (parts, seen) (o, reason) =>
            if seen.contains o then (parts, seen) else ((o, none, reason) :: parts, seen.insert o)
      let here := rows.map fun (t, p?, kind, detail) =>
        { element := (labels.getD t t).key, field := (p?.map Spdx2To3.shortTerm).getD "", kind, detail }
      if parts.isEmpty then here else here ++ go n parts.reverse seen
  go ({} : Json.Limits).depth lost ∅

def reasonsToSpdx2 (input : Graph) (r : Spdx3To2.Result) : List Reason :=
  withNestedBlankNodes input (r.losses.map fun l =>
    let kind := Spdx3To2.LossKind.all.find? (·.pattern == l.pattern)
    (l.unplaced.getD l.subject, l.property, (kind.map (·.name)).getD l.pattern,
      (kind.map (·.meaning)).getD "" ++ if l.detail.isEmpty then "" else s!" Detail: {l.detail}."))

def reasonsToCdx (input : Graph) (o : Spdx3ToCdx.Out) : List Reason :=
  let reason (name : String) := (name, ((cdxKinds.find? (·.name == name)).map (·.meaning)).getD "")
  withNestedBlankNodes input ((o.losses.map fun t => (t.subject, some t.predicate, reason "unsupported")) ++
    o.otherIris.map fun (iri, _) => (.iri iri, none, reason "node-iri"))

structure Options where
  path : Option String := none
  failOnLoss : Bool := false

def summaryLine (f : File) : String :=
  s!"bomsmith: {f.direction.name}: {f.total} losses (" ++
    ", ".intercalate (f.lossCountsWithoutOtherForm.map fun (k, n) => s!"{k} {n}") ++ ")"

def emitFile (opts : Options) (ctx : Spdx3.JsonLd.Context) (c : Conversion) : IO UInt32 := do
  if opts.path.isNone && !opts.failOnLoss then
    unless !c.declaresLoss && c.unread.isEmpty do
      IO.eprintln s!"bomsmith: {c.direction.name}: the report lists losses. Use --loss-list FILE to keep the lost values."
    return 0
  let file ← IO.ofExcept (c.file ctx)
  match opts.path with
  | some p =>
    if let some dir := (System.FilePath.mk p).parent then IO.FS.createDirAll dir
    IO.FS.writeFile p file.text
  | none => unless file.total == 0 do IO.eprintln (summaryLine file)
  return if opts.failOnLoss && file.total != 0 then 3 else 0

def emit (opts : Options) (ctx : Spdx3.JsonLd.Context) (c : Conversion) : IO UInt32 := do
  try emitFile opts ctx c
  catch e => IO.eprintln s!"{e}"; return 2

def usage : String := "usage: oracle restore CONTEXT OUTPUT LOSSES.json RESTORED.json REPORT.json"

def restoreFiles (ctxPath outputPath lossPath restoredPath reportPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  let text ← IO.FS.readFile outputPath
  let file ← match File.ofText (← IO.FS.readFile lossPath) with
    | .ok f => pure f
    | .error m => IO.eprintln s!"{lossPath}: {m}"; return 2
  let back ← match (do discard (Bomsmith.Json.parseSbom text); file.direction.back ctx text) with
    | .ok b => pure b
    | .error m => IO.eprintln s!"{outputPath}: {m}"; return 2
  let outputMatches := Convert.Sha256.digest text.toUTF8 == file.outputSha256
  unless outputMatches do
    IO.eprintln s!"{outputPath}: warning: not the bytes that {lossPath} names, so the result can differ from the input"
  let restored ← match file.restore ctx outputMatches back with
    | .ok r => pure r
    | .error m => IO.eprintln s!"{lossPath}: {m}"; return 2
  let document ← match file.direction.source with
    | .spdx3 => IO.ofExcept ((Spdx3.JsonLd.read ctx restored.document).map fun g => Spdx3.JsonLd.write ctx (withContentLabels g.toList))
    | _ => pure restored.document
  let applied := file.losses.entries.length - restored.notApplied.length
  let write (path : String) (j : Json) (order : List String) : IO Unit := do
    if let some dir := (System.FilePath.mk path).parent then IO.FS.createDirAll dir
    IO.FS.writeFile path (Spdx3.JsonLd.render order j ++ "\n")
  write restoredPath document Spdx3.JsonLd.keyOrder
  let givesInputBack := file.isInput restored.document
  write reportPath (.mkObj [("outputMatches", .bool outputMatches), ("givesInputBack", .bool givesInputBack),
    ("applied", (applied : Nat)),
    ("notApplied", .arr (restored.notApplied.map (·.toJson)).toArray)]) (["outputMatches", "givesInputBack", "applied", "notApplied"] ++ keyOrder)
  IO.println s!"givesInputBack={givesInputBack}\tapplied={applied}\tnotApplied={restored.notApplied.length}"
  return 0

def run (ctxPath outputPath lossPath restoredPath reportPath : String) : IO UInt32 := do
  try restoreFiles ctxPath outputPath lossPath restoredPath reportPath
  catch e => IO.eprintln s!"{e}"; return 2

end Bomsmith.LossList
