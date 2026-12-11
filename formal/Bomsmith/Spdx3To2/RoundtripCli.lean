import Lean.Data.Json
import Bomsmith.Spdx3.JsonLd
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3To2.Roundtrip

/-!
The commands that judge the conversion to SPDX 2.3: the comparison of one round
trip (`Roundtrip.lean`) on files and on a document, and the check that the
order of the triples does not change the result (R14).
-/

namespace Bomsmith.Spdx3To2.RoundtripCli

open Lean (Json)
open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Stage1 Bomsmith.Spdx3To2.Roundtrip

def readDoc (path : String) : IO (Except String Doc) := do
  try
    let text ← IO.FS.readFile path
    return Json.parse text >>= ofLean >>= Doc.read
  catch e => return .error s!"{path}: {e}"

/-! ### The reports

`oracle convert json` writes the report of the way there, and
`oracle convert spdx3` the report of the way back. -/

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

/-- The losses of the way there that sit at a field. A loss of the reader
boundary (an input path or line) sits at no field of the document. -/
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
    losses := losses ++ [Spdx2.Loss.mk (← l.getObjValAs? String "pattern")
      (parseNode (← loc.getObjValAs? String "id")) (← l.getObjValAs? String "detail")]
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

/-- `oracle compare-docs D E A.report.json B.report.json (r7|r8)`. -/
def compareDocs (dPath ePath aPath bPath modeText : String) : IO UInt32 := do
  let some mode := (match modeText with | "r7" => some Mode.r7 | "r8" => some Mode.r8 | _ => none)
    | IO.eprintln s!"the mode is r7 or r8, not {modeText}"; return 2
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

/-- `oracle roundtrip INPUT.spdx.json [--allow-back-loss]`. -/
def roundtrip (path : String) (allowBackLoss : Bool) : IO UInt32 := do
  match ← readDoc path with
  | .error m => IO.eprintln m; return 2
  | .ok d =>
    let out := toSpdx3 d
    match convertGraph out.graph with
    | none => IO.eprintln s!"{path}: a subject of the graph is a literal"; return 1
    | some r =>
      let us := compare .r7 d r.doc out.losses r
      printUndeclared us
      let n := (us.filter fun u => !(allowBackLoss && u.side == .backLoss)).length
      let m := r.reportLosses.length
      IO.println s!"undeclared={n}\tlosses-back={m}\tsynthesized-back={r.reportSynthesized.length}"
      return if n == 0 && (m == 0 || allowBackLoss) then 0 else 1

def bytesOf (g : Rdf.Graph) : Option String :=
  (convertGraph g).map fun r => (toLean r.doc.write).pretty

/-- `oracle back-orders CONTEXT INPUT.spdx.json OUTPUT.spdx3.json` (R14). -/
def backOrders (ctxPath inPath outPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  let d ← match ← readDoc inPath with
    | .error m => IO.eprintln m; return 2
    | .ok d => pure d
  let fromFile ← match (← readJson outPath) >>= Spdx3.JsonLd.read ctx with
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

end Bomsmith.Spdx3To2.RoundtripCli
