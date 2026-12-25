import Lean.Data.Json
import Bomsmith.Spdx3.JsonLd
import Bomsmith.Spdx3To2.Cli
import Bomsmith.Spdx3To2.Decide
import Bomsmith.Spdx3To2.Fuzz
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3To2.Roundtrip

namespace Bomsmith.Spdx3To2.RoundtripCli

open Lean (Json)
open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Stage1 Bomsmith.Spdx3To2.Roundtrip

def readDoc (path : String) : IO (Except String Doc) := do
  try
    let text ← IO.FS.readFile path
    return parseSbom text >>= ofLean >>= Doc.read
  catch e => return .error s!"{path}: {e}"

def parseLoc (j : Json) : Except String (Option Loc) := do
  let str (k : String) := j.getObjValAs? String k
  match ← str "kind" with
  | "document" => return some (.document (← str "field"))
  | "package" => return some (.package (← str "id") (← str "field"))
  | "file" => return some (.file (← str "id") (← str "field"))
  | "snippet" => return some (.snippet (← str "id") (← str "field"))
  | "license" => return some (.license (← str "id") (← str "field"))
  | "relationship" =>
    return some (.relationship (Relationship.mk (← str "spdxElementId")
      (← str "relatedSpdxElement") (← str "relationshipType") none))
  | _ => return none

def entries (j : Json) (key : String) : Except String (List Json) :=
  (j.getObjValAs? (Array Json) key).map (·.toList)

def parseLosses23 (j : Json) : Except String (List Loss23) := do
  let mut out := []
  for l in ← entries j "losses" do
    if let some loc ← parseLoc (← l.getObjVal? "location") then
      out := out ++ [Loss23.mk (← l.getObjValAs? String "pattern") loc
        (← l.getObjValAs? String "detail")]
  return out

def parseNode (id : String) : Rdf.Term :=
  if id.startsWith "_:" then .bnode (String.ofList (id.toList.drop 2)) else .iri id

def parseResult (doc : Doc) (j : Json) : Except String Result := do
  let mut losses := []
  for l in ← entries j "losses" do
    let loc ← l.getObjVal? "location"
    let pattern ← l.getObjValAs? String "pattern"
    let id ← loc.getObjValAs? String "id"
    let detail ← l.getObjValAs? String "detail"
    losses := losses ++ [{ pattern, subject := parseNode id, detail }]
  let mut synthesized := []
  for s in ← entries j "synthesized" do
    match ← parseLoc (← s.getObjVal? "location") with
    | some loc =>
      synthesized := synthesized ++ [Synthesized.mk loc (← s.getObjValAs? String "value")
        (← s.getObjValAs? String "reason")]
    | none => throw "a synthesized value is not at a field"
  return { doc, losses, synthesized }

def readJson (path : String) : IO (Except String Json) := do
  try
    return Json.parse (← IO.FS.readFile path)
  catch e => return .error s!"{path}: {e}"

def printUndeclared (us : List Undeclared) : IO Unit :=
  for u in us do IO.println u.render

/-- `oracle compare-docs D E A.report.json B.report.json (strict|allowed-losses)`. -/
def compareDocs (dPath ePath aPath bPath modeText : String) : IO UInt32 := do
  let some mode := (match modeText with | "strict" => some Mode.strict | "allowed-losses" => some Mode.allowedLosses | _ => none)
    | IO.eprintln s!"the mode is strict or allowed-losses, not {modeText}"; return 2
  let rd ← readDoc dPath
  let re ← readDoc ePath
  let ja ← readJson aPath
  let jb ← readJson bPath
  match rd, re with
  | .error m, _ | _, .error m => IO.eprintln m; return 2
  | .ok d, .ok e =>
    match ja >>= parseLosses23, jb >>= parseResult e with
    | .error m, _ | _, .error m => IO.eprintln m; return 2
    | .ok a, .ok b =>
      let us := compare mode d e a b
      printUndeclared us
      IO.println s!"undeclared={us.length}"
      return if us.isEmpty then 0 else 1

/-- `oracle roundtrip INPUT.spdx.json [--allow-loss-to-spdx2]`. -/
def roundtrip (path : String) (allowLossToSpdx2 : Bool) : IO UInt32 := do
  match ← readDoc path with
  | .error m => IO.eprintln m; return 2
  | .ok d =>
    let out := toSpdx3 d
    match convertGraph out.graph with
    | none => IO.eprintln s!"{path}: a subject of the graph is a literal"; return 1
    | some r =>
      let us := compare .strict d r.doc out.losses r
      printUndeclared us
      let n := (us.filter fun u => !(allowLossToSpdx2 && u.side == .lossToSpdx2)).length
      let m := r.reportLosses.length
      IO.println s!"undeclared={n}\tlosses-to-spdx2={m}\tsynthesized-to-spdx2={r.reportSynthesized.length}"
      return if n == 0 && (m == 0 || allowLossToSpdx2) then 0 else 1

def bytesOf (g : Rdf.Graph) : Option String :=
  (convertGraph g).map fun r => (toLean r.doc.write).pretty

/-- `oracle to-spdx2-orders CONTEXT INPUT.spdx.json OUTPUT.spdx3.json` (R14 of
`docs/p1/e4-contract.md`). -/
def toSpdx2Orders (ctxPath inPath outPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  let d ← match ← readDoc inPath with
    | .error m => IO.eprintln m; return 2
    | .ok d => pure d
  let fromFile ← match parseSbom (← IO.FS.readFile outPath) >>= Spdx3.JsonLd.read ctx with
    | .error m => IO.eprintln s!"{outPath}: {m}"; return 2
    | .ok g => pure g.toList
  let memory := (toSpdx3 d).graph
  let results := [("the triples in memory", bytesOf memory),
    ("the same triples in reverse order", bytesOf memory.reverse),
    ("the triples read from the JSON-LD file", bytesOf fromFile)]
  let first := results.head!.2
  let differing := results.filter fun (_, b) => b != first
  if first.isNone then IO.eprintln s!"{inPath}: a subject of the graph is a literal"; return 1
  for (name, _) in differing do
    IO.println s!"{inPath}\tDIFFERS\t{name} give other SPDX 2.3 bytes than {results.head!.1}"
  if differing.isEmpty then IO.println s!"{inPath}\tOK\tthe three orders give the same SPDX 2.3 bytes"
  return if differing.isEmpty then 0 else 1

structure FuzzOptions where
  identity : Bool := false
  print : Nat := 5

def FuzzOptions.parse : List String → FuzzOptions → Option FuzzOptions
  | [], o => some o
  | "--identity" :: rest, o => FuzzOptions.parse rest { o with identity := true }
  | "--print" :: n :: rest, o => n.toNat?.bind fun k => FuzzOptions.parse rest { o with print := k }
  | _, _ => none

/-- A run of fewer documents than this does not fail on a case that no document holds. -/
def minDocumentsForCoverage : Nat := 500

/-- `oracle roundtrip-fuzz N SEED [--identity] [--print P]`: N random well-formed
documents, each converted to SPDX 3 and back and compared in mode `allowed-losses`. With
`--identity` the result is the input and no loss is declared, which checks the
generator and the comparison, not the conversion. The command prints the first
`P` failing documents in full (5 by default), then one line for each kind of
undeclared difference: `kind`, the side, the element kind, the field (or the loss
pattern, for the side `loss-to-spdx2`), and the count of documents that hold it, tab separated. The
`coverage` line counts the documents that hold each hard case. A run of
`minDocumentsForCoverage` documents or more fails when a count is 0. -/
def roundtripFuzz (n seed : Nat) (opts : FuzzOptions) : IO UInt32 := do
  IO.setRandSeed seed
  let mut skipped := 0
  let mut undeclared := 0
  let mut failing := 0
  let mut withLossToSpdx2 := 0
  let mut coverage : Std.HashMap String Nat := {}
  let mut kinds : Std.HashMap String Nat := {}
  for i in [0:n] do
    let d ← Fuzz.genDoc i
    if !decide (Valid2 d) then
      skipped := skipped + 1
      continue
    let out := toSpdx3 d
    for name in Fuzz.coverageCases d out.losses do coverage := coverage.insert name (coverage.getD name 0 + 1)
    let (us, lossToSpdx2) :=
      if opts.identity then (compare .allowedLosses d d out.losses { doc := d, losses := [], synthesized := [] }, false)
      else match convertGraph out.graph with
        | none => ([Undeclared.mk .resultOnly (.node "graph") "a subject of the graph is a literal" "graph" "literal subject"], false)
        | some r => (compare .allowedLosses d r.doc out.losses r, !r.losses.isEmpty)
    if lossToSpdx2 then withLossToSpdx2 := withLossToSpdx2 + 1
    unless us.isEmpty do
      undeclared := undeclared + us.length
      failing := failing + 1
      for k in (us.map fun u => s!"{u.side.name}\t{u.elementKind}\t{u.fieldOrLossPattern}").eraseDups do
        kinds := kinds.insert k (kinds.getD k 0 + 1)
      if failing ≤ opts.print then
        IO.println (Json.mkObj [("document", i), ("input", toLean d.write),
          ("differences", Json.arr ((us.take 20).map Undeclared.toJson).toArray),
          ("differences-total", us.length)]).compress
  IO.println ("coverage\t" ++ "\t".intercalate (Fuzz.coverageCaseNames.map fun c => s!"{c}={coverage.getD c 0}"))
  for (k, count) in kinds.toList.toArray.qsort (fun x y => x.2 > y.2 || (x.2 == y.2 && x.1 < y.1)) do
    IO.println s!"kind\t{k}\t{count}"
  IO.println s!"documents={n}\tskipped={skipped}\tundeclared={undeclared}\twith-loss-to-spdx2={withLossToSpdx2}"
  let tooManySkipped := skipped * 10 > n
  if tooManySkipped then IO.eprintln s!"more than a tenth of the documents ({skipped} of {n}) were skipped"
  let unreached := if n < minDocumentsForCoverage then [] else Fuzz.coverageCaseNames.filter (coverage.getD · 0 == 0)
  for c in unreached do IO.eprintln s!"no document holds the case {c}"
  if 2 * withLossToSpdx2 ≥ n then
    IO.eprintln s!"the conversion to SPDX 2.3 declared a loss on {withLossToSpdx2} of {n} documents, which is half or more"
  return if undeclared == 0 && !tooManySkipped && 2 * withLossToSpdx2 < n && unreached.isEmpty then 0 else 1

structure Failures where
  count : Std.HashMap String Nat := {}
  first : Std.HashMap String (List String) := {}

def Failures.add (f : Failures) (kind detail : String) : Failures :=
  { f with count := f.count.insert kind (f.count.getD kind 0 + 1),
           first := f.first.insert kind
             (let seen := f.first.getD kind []
              if seen.length < 3 then seen ++ [detail] else seen) }

def toSpdx2Bytes (r : Result) : String × String := ((toLean r.doc.write).pretty, r.reportText)

def firstLineDifference (a b : String) : String :=
  match ((a.splitOn "\n").zip (b.splitOn "\n")).find? (fun (x, y) => x != y) with
  | some (x, y) => s!"{x.trimAscii} / {y.trimAscii}"
  | none => "one text is longer"

/-- `oracle to-spdx2-fuzz N SEED`: N random graphs, each the conversion to SPDX 3 of a
random document with a random part of its triples removed or repeated. Each graph
is also converted with its triples in another order and with its blank node
labels in reverse order (R14). In a part of the graphs one blank node has a copy
beside it under the same property (R13); the command prints how many graphs got
one, by property and type of the owner. A run of `minDocumentsForCoverage` graphs or
more fails when no graph got one. -/
def toSpdx2Fuzz (n seed : Nat) : IO UInt32 := do
  IO.setRandSeed seed
  let kinds := ["invalid-output", "order-document", "order-report", "label-document", "label-report",
    "validity-changes", "no-result"]
  let mut f : Failures := {}
  let mut copies : Std.HashMap String Nat := {}
  let mut labelByCopy : Std.HashMap String Nat := {}
  for i in [0:n] do
    let d ← if ← Fuzz.chance 1 2 then Fuzz.genDoc i else Fuzz.invalidDoc i
    let (g, blankNodeCopy) ← Fuzz.copyBlankNode (← Fuzz.mutateGraph (toSpdx3 d).graph)
    let copied := blankNodeCopy.map fun c => s!"{c.property} of {c.ownerType}"
    if let some k := copied then copies := copies.insert k (copies.getD k 0 + 1)
    let copyText := (copied.map (s!", a copy under {·}")).getD ""
    let describe (m : String) := s!"graph {i} ({g.length} triples{copyText}): {m}"
    let nodes := Rdf.decode (Rdf.canon g)
    match nodes.map convert, convertGraph g.reverse, convertGraph (Fuzz.reverseLabels g) with
    | some r, some r', some r'' =>
      for l in r.losses.filter (·.pattern == LossKind.invalidOutput.pattern) do
        f := f.add "invalid-output" (describe s!"{l.subject.key} {l.detail}")
      let (doc, report) := toSpdx2Bytes r
      let (doc', report') := toSpdx2Bytes r'
      let (doc'', report'') := toSpdx2Bytes r''
      if doc != doc' then
        f := f.add "order-document" (describe s!"fields that differ: {Cli.differingFields r.doc r'.doc}")
      if report != report' then
        f := f.add "order-report" (describe s!"first lines that differ: {firstLineDifference report report'}")
      if doc != doc'' then
        let k := copied.getD "no copy"
        labelByCopy := labelByCopy.insert k (labelByCopy.getD k 0 + 1)
        f := f.add "label-document" (describe s!"fields that differ: {Cli.differingFields r.doc r''.doc}")
      if report != report'' then
        f := f.add "label-report" (describe s!"first lines that differ: {firstLineDifference report report''}")
      for m in nodes.toList do
        let x := (build m).doc
        let sealed := makeValid x
        let empty := (validityChanges x sealed).isEmpty
        let same := jvBeq x.write sealed.write
        if empty != same then
          f := f.add "validity-changes" (describe
            s!"validityChanges are {if empty then "empty" else "not empty"}, and the document after the validity step {if same then "equals" else "differs from"} the built one")
    | _, _, _ => f := f.add "no-result" (describe "a subject is a literal")
  let total := kinds.foldl (fun acc k => acc + f.count.getD k 0) 0
  for k in kinds do
    for detail in f.first.getD k [] do IO.println s!"{k}\t{detail}"
  let copyCount := copies.fold (fun acc _ c => acc + c) 0
  let line (m : Std.HashMap String Nat) :=
    "\t".intercalate ((m.toList.toArray.qsort (fun x y => x.1 < y.1)).toList.map fun (k, c) => s!"{k}={c}")
  IO.println ("copies\t" ++ line copies)
  IO.println ("label-document-by-copy\t" ++ line labelByCopy)
  IO.println (s!"graphs={n}\tcopies={copyCount}\t" ++
    "\t".intercalate (kinds.map fun k => s!"{k}={f.count.getD k 0}"))
  let noCopy := n ≥ minDocumentsForCoverage && copyCount == 0
  if noCopy then IO.eprintln s!"no graph of {n} holds a copied blank node"
  return if total == 0 && !noCopy then 0 else 1

end Bomsmith.Spdx3To2.RoundtripCli
