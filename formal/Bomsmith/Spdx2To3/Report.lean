import Bomsmith.Spdx2To3.Convert
import Bomsmith.Spdx2.TagValue
import Lean.Data.Json
import Std.Data.HashMap

/-!
The loss report of a conversion: the losses of `toSpdx3`, the losses at the
reader boundary (what the E1 readers did not read), and the nodes the
conversion made up. Reading and rendering are not part of the verified core.
-/

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Rdf

inductive ReportLoc where
  | loc (l : Loc)
  | inputPath (path : String)
  | inputLine (line : Nat)
  | structural
  deriving DecidableEq

structure ReportLoss where
  pattern : String
  loc : ReportLoc
  detail : String

/-- A node of the output that no input element names. -/
structure Synth where
  node : String
  types : List String
  origins : List ReportLoc

structure Report where
  losses : List ReportLoss
  synthesized : List Synth

/-! ## The reader boundary -/

def pointerEscape (k : String) : String := (k.replace "~" "~0").replace "/" "~1"

/-- The keys of the raw value that the written value lacks, as JSON Pointers
with the key. Arrays are compared by index. -/
partial def unreadKeys (path : String) (raw written : JV) : List (String × String) :=
  match raw, written with
  | .obj rs, .obj ws => rs.flatMap fun (k, rv) =>
    let p := path ++ "/" ++ pointerEscape k
    match Obj.get? ws k with
    | some wv => unreadKeys p rv wv
    | none => match rv with | .arr [] => [] | _ => [(p, k)]
  | .arr rs, .arr ws => (rs.zip ws).zipIdx.flatMap fun ((r, w), i) =>
    unreadKeys (path ++ "/" ++ toString i) r w
  | _, _ => []

/-- JSON input: what the model of the document left out of the raw value. -/
def jsonReaderLosses (raw : JV) (d : Doc) : List ReportLoss :=
  (unreadKeys "" raw d.write).map fun (p, k) =>
    { pattern := (if k == "artifactOfs" then LossKind.deprecatedField else LossKind.unreadInput).pattern,
      loc := .inputPath p, detail := k }

/-- Tag-value input: the warnings of the reader. -/
def tvReaderLosses (text : String) (warnings : List Spdx2.TagValue.Warning) : List ReportLoss :=
  let text := if text.startsWith "﻿" then (text.drop 1).toString else text
  let lines := text.splitOn "\n"
  warnings.map fun (n, m) =>
    let raw := (lines[n - 1]?).getD ""
    { pattern := (if "ArtifactOf".isPrefixOf raw then LossKind.deprecatedField else LossKind.unreadInput).pattern,
      loc := .inputLine n, detail := m }

/-! ## The report -/

def synthesizedNodes (d : Doc) (parts : List (ReportLoc × List Triple)) : List Synth :=
  let c := Ctx.ofDoc d
  let own : Std.HashSet String := Std.HashSet.ofList
    ([c.docIri] ++ d.packages.map (c.iri ·.spdxId) ++ d.files.map (c.iri ·.spdxId) ++
      d.snippets.map (c.iri ·.spdxId) ++ d.hasExtractedLicensingInfos.map (c.iri ·.licenseId))
  let m := parts.foldl (init := (∅ : Std.HashMap String (List ReportLoc × List String)))
    fun m (origin, ts) => ts.foldl (init := m) fun m t =>
      let k := t.subject.key
      if own.contains k then m
      else
        let (os, types) := m.getD k ([], [])
        let os := if os.contains origin then os else os ++ [origin]
        let types := match t.predicate == Rdf.rdfType, t.object with
          | true, .iri cls => if types.contains (shortTerm cls) then types else types ++ [shortTerm cls]
          | _, _ => types
        m.insert k (os, types)
  (m.toArray.qsort (fun a b => a.1 < b.1)).toList.map fun (node, os, types) =>
    { node, types := (types.toArray.qsort (· < ·)).toList, origins := os }

/-- The report of the conversion of `d`, with the losses of the reader boundary. -/
def Report.build (d : Doc) (reader : List ReportLoss) : Report :=
  let results := (items d).map fun i => (i, rule d i)
  { losses := results.flatMap (fun (_, e) => e.losses.map fun l =>
      { pattern := l.pattern, loc := .loc l.loc, detail := l.detail }) ++ reader,
    synthesized := synthesizedNodes d
      ((.structural, structural d) :: results.map fun (i, e) => (.loc i.loc, e.triples)) }

/-! ## JSON -/

open Lean in
def locToJson : Loc → Json
  | .document k => Json.mkObj [("kind", "document"), ("field", k)]
  | .package id k => Json.mkObj [("kind", "package"), ("id", id), ("field", k)]
  | .file id k => Json.mkObj [("kind", "file"), ("id", id), ("field", k)]
  | .snippet id k => Json.mkObj [("kind", "snippet"), ("id", id), ("field", k)]
  | .license id k => Json.mkObj [("kind", "license"), ("id", id), ("field", k)]
  | .relationship r => Json.mkObj [("kind", "relationship"), ("spdxElementId", r.spdxElementId),
      ("relationshipType", r.relationshipType), ("relatedSpdxElement", r.relatedSpdxElement)]

open Lean in
def ReportLoc.toJson : ReportLoc → Json
  | .loc l => locToJson l
  | .inputPath p => Json.mkObj [("kind", "input-path"), ("path", p)]
  | .inputLine n => Json.mkObj [("kind", "input-line"), ("line", n)]
  | .structural => Json.mkObj [("kind", "structure")]

/-- The keys of the report in the order a reader wants them. -/
def Report.keyOrder : List String :=
  ["losses", "synthesized", "pattern", "location", "detail", "node", "type", "from", "kind", "id"]

open Lean in
def Report.toJson (r : Report) : Json :=
  Json.mkObj [
    ("losses", Json.arr (r.losses.map fun l =>
      Json.mkObj [("pattern", l.pattern), ("location", l.loc.toJson), ("detail", l.detail)]).toArray),
    ("synthesized", Json.arr (r.synthesized.map fun s =>
      Json.mkObj [("node", s.node), ("type", Json.arr (s.types.map Json.str).toArray),
                  ("from", Json.arr (s.origins.map ReportLoc.toJson).toArray)]).toArray)]

end Bomsmith.Spdx2To3
