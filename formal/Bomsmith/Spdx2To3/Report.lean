import Bomsmith.Spdx2To3.Convert
import Bomsmith.Spdx2.TagValue
import Lean.Data.Json
import Std.Data.HashMap
import Bomsmith.LossFile

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Rdf

inductive ReportLoc where
  | loc (l : Loc)
  | inputPath (path : String)
  | inputLine (line : Nat)
  | input
  | structural
  deriving DecidableEq

structure ReportLoss where
  pattern : String
  loc : ReportLoc
  detail : String

structure SynthesizedNode where
  node : String
  types : List String
  origins : List ReportLoc

structure Report where
  losses : List ReportLoss
  synthesized : List SynthesizedNode

def pointerEscape (k : String) : String := (k.replace "~" "~0").replace "/" "~1"

structure UnreadKey where
  path : String
  key : String
  value : JV

partial def unreadKeys (path : String) (raw written : JV) : List UnreadKey :=
  match raw, written with
  | .obj rs, .obj ws => rs.flatMap fun (k, rv) =>
    let p := path ++ "/" ++ pointerEscape k
    match Obj.get? ws k with
    | some wv => unreadKeys p rv wv
    | none => match rv with | .arr [] => [] | _ => [{ path := p, key := k, value := rv }]
  | .arr rs, .arr ws => (rs.zip ws).zipIdx.flatMap fun ((r, w), i) =>
    unreadKeys (path ++ "/" ++ toString i) r w
  | _, _ => []

def jsonReaderLosses (raw : JV) (d : Doc) : List ReportLoss :=
  (unreadKeys "" raw d.write).map fun u =>
    { pattern := (if u.key == "artifactOfs" then LossKind.deprecatedField else LossKind.unreadInput).pattern,
      loc := .inputPath u.path, detail := (toLean u.value).compress }

def readerDropsTrailingText (value : List Char) (r : ExternalDocumentRef) : Bool :=
  r.checksum.isNone && (Spdx2.TagValue.words value).length > 2

def tvLineKey (d : Doc) (tag v : String) : String × String :=
  open Spdx2.TagValue in
  let cs := v.toList
  match tag with
  | "PackageChecksum" | "FileChecksum" => (tag, ((checksumOf cs).map checksumText).getD v)
  | "ExternalDocumentRef" =>
    match externalDocumentRefOf cs with
    | some r =>
      (tag, if readerDropsTrailingText cs r then v else externalDocumentRefText r)
    | none => (tag, v)
  | "ExternalRef" => (tag, ((externalRefOf cs).map externalRefText).getD v)
  | "Relationship" => (tag, ((relationshipOf cs).map relationshipText).getD v)
  | "DocumentDescribes" =>
    ("Relationship", relationshipText
      { spdxElementId := d.spdxId, relatedSpdxElement := v, relationshipType := "DESCRIBES" })
  | "PackageVerificationCode" => (tag, verificationCodeText (verificationCodeOf cs))
  | "SnippetByteRange" => (tag, (((rangeOf true "" cs).bind rangeLine).map (·.value)).getD v)
  | "SnippetLineRange" => (tag, (((rangeOf false "" cs).bind rangeLine).map (·.value)).getD v)
  | _ => (tag, v)

def tvReaderLosses (text : String) (d : Doc) (warnings : List Spdx2.TagValue.Warning) :
    List ReportLoss :=
  let text := if text.startsWith "﻿" then (text.drop 1).toString else text
  let lines := text.splitOn "\n"
  let rawLine (n : Nat) : String := ((lines[n - 1]?).getD "").trimAscii.toString
  let warned := warnings.map fun (n, m) =>
    if n == 0 then { pattern := LossKind.unreadInput.pattern, loc := .input, detail := m }
    else
      let raw := rawLine n
      { pattern := (if "ArtifactOf".isPrefixOf raw then LossKind.deprecatedField else LossKind.unreadInput).pattern,
        loc := .inputLine n, detail := m ++ ": " ++ raw }
  let written := (Spdx2.TagValue.toLines d).foldl
    (init := (∅ : Std.HashMap (String × String) Nat)) fun m l =>
    let k := tvLineKey d l.tag l.value
    m.insert k (m.getD k 0 + 1)
  let lexed := (Spdx2.TagValue.lexLines lines).1.filter fun (n, _) => !warnings.any (·.1 == n)
  let fromLastLine := lexed.reverse
  let (_, dropped) := fromLastLine.foldl (init := (written, ([] : List Nat))) fun (left, dropped) (n, l) =>
    let k := tvLineKey d l.tag l.value
    let c := left.getD k 0
    if c == 0 then (left, n :: dropped) else (left.insert k (c - 1), dropped)
  warned ++ dropped.map fun n =>
    { pattern := LossKind.unreadInput.pattern, loc := .inputLine n, detail := rawLine n }

def synthesizedNodes (d : Doc) (parts : List (ReportLoc × List Triple)) : List SynthesizedNode :=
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

def Report.build (d : Doc) (reader : List ReportLoss) : Report :=
  let c := Ctx.ofDoc d
  let results := (items d).map fun i => (i, ruleWith c i)
  { losses := results.flatMap (fun (_, e) => e.losses.map fun l =>
      { pattern := l.pattern, loc := .loc l.loc, detail := l.detail }) ++ reader,
    synthesized := synthesizedNodes d
      ((.structural, structural d) :: results.map fun (i, e) => (.loc i.loc, e.triples)) }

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
  | .input => Json.mkObj [("kind", "input")]
  | .structural => Json.mkObj [("kind", "structure")]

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

def ReportLoc.text : ReportLoc → String
  | .loc (.document k) => "document/" ++ k
  | .loc (.package id k) | .loc (.file id k) | .loc (.snippet id k) | .loc (.license id k) =>
    id ++ "/" ++ k
  | .loc (.relationship r) => s!"relationship {r.spdxElementId} {r.relationshipType} {r.relatedSpdxElement}"
  | .inputPath p => "input" ++ p
  | .inputLine n => s!"input line {n}"
  | .input => "input"
  | .structural => "structure"

def Report.lossEntries (r : Report) : List LossFile.Entry :=
  r.losses.map fun l =>
    let k := LossKind.all.find? (·.pattern == l.pattern)
    { kind := (k.map (·.name)).getD l.pattern, location := l.loc.text,
      detail := (k.map (·.meaning)).getD "",
      original := if l.detail.isEmpty then none else some l.detail }

end Bomsmith.Spdx2To3
