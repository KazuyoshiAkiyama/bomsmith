import Bomsmith.Spdx2To3.Convert
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Spdx2.TagValue
import Lean.Data.Json
import Std.Data.HashMap
import Bomsmith.Json.Surrogates

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Rdf

inductive ReportLoc where
  | loc (l : Loc)
  | inputPath (path : String)
  | inputLine (line : Nat)
  | input
  | structural
  deriving DecidableEq, Hashable

structure ReportLoss where
  pattern : String
  loc : ReportLoc
  detail : String
  /-- The place in `items` of the item at `loc`, because two elements can have one `SPDXID`. A loss that a
  relationship gives at `documentDescribes` has none. -/
  itemIndex : Option Nat := none

structure SynthesizedNode where
  node : String
  types : List String
  origins : List ReportLoc

structure Report where
  losses : List ReportLoss
  synthesized : List SynthesizedNode

structure UnreadKey (ν : Type) where
  path : String
  key : String
  value : JV ν

partial def unreadKeys {ν : Type} (path : String) (raw written : JV ν) : List (UnreadKey ν) :=
  match raw, written with
  | .obj rs, .obj ws => rs.flatMap fun (k, rv) =>
    let p := path ++ "/" ++ Spdx3.JsonLd.pointerEscape k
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

def surrogateLosses (text : String) (read : Lean.Json) : List ReportLoss :=
  (loneSurrogateParts text read).map fun (path, v) =>
    { pattern := LossKind.loneSurrogate.pattern, loc := .inputPath path, detail := v.compress }

def repeatedIdentifierLosses (d : Doc) : List ReportLoss :=
  let c := Ctx.ofDoc d
  let loss (path : String) (v : JV) : ReportLoss :=
    { pattern := LossKind.repeatedIdentifier.pattern, loc := .inputPath path, detail := (toLean v).compress }
  let elements : List (String × String × JV) :=
    d.packages.zipIdx.map (fun (p, i) => (s!"/packages/{i}", c.iri p.spdxId, p.write)) ++
    d.files.zipIdx.map (fun (f, i) => (s!"/files/{i}", c.iri f.spdxId, f.write)) ++
    d.snippets.zipIdx.map (fun (s, i) => (s!"/snippets/{i}", c.iri s.spdxId, s.write)) ++
    d.hasExtractedLicensingInfos.zipIdx.map fun (l, i) =>
      (s!"/hasExtractedLicensingInfos/{i}", c.iri l.licenseId, l.write)
  let firstWithIri : Std.HashMap String JV :=
    elements.foldl (init := {(c.docIri, .null)}) fun m (_, iri, v) => m.insertIfNew iri v
  let repeatedElements := elements.filterMap fun (path, iri, v) =>
    if firstWithIri[iri]?.any (· == v) then none else some (loss path v)
  let withChecksum : Std.HashSet String :=
    .ofList ((d.externalDocumentRefs.filter (·.checksum.isSome)).map (base ·.spdxDocument))
  repeatedElements ++ d.externalDocumentRefs.zipIdx.filterMap fun (e, i) =>
    if e.checksum.isNone && withChecksum.contains (base e.spdxDocument) then some (loss s!"/externalDocumentRefs/{i}" e.write) else none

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

/-- The numbers of the lines with text after `</text>`, which `lexStep` drops. -/
def linesWithDroppedText (lines : List String) : List Nat :=
  open Spdx2.TagValue in
  let (_, _, found) := lines.foldl (init := (({} : LexSt), 1, ([] : List Nat))) fun (st, n, found) l =>
    let next := lexStep { st with out := [] } n l
    let closes := !next.out.isEmpty &&
      (st.pending.isSome || (((splitOnce ':' l.toList).map (trimLeft ·.2)).bind (stripPrefix textOpen)).isSome)
    let dropped := closes && ((findSub textClose l.toList).any fun (_, rest) => !(trim rest).isEmpty)
    (next, n + 1, if dropped then n :: found else found)
  found.reverse

/-- The text of the value that starts on line `n`, up to the line with `</text>`. -/
def valueText (lines : Array String) (n : Nat) : String :=
  open Spdx2.TagValue in
  let first := (lines[n - 1]?).getD ""
  let opened := ((splitOnce ':' first.toList).map (trimLeft ·.2)).bind (stripPrefix textOpen)
  let isOpen (cs : List Char) := (findSub textClose cs).isNone
  if !opened.any isOpen then first
  else Id.run do
    let mut text := #[first]
    for l in lines[n:] do
      text := text.push l
      unless isOpen l.toList do break
    return "\n".intercalate text.toList

def tvReaderLosses (text : String) (d : Doc) (warnings : List Spdx2.TagValue.Warning) :
    List ReportLoss :=
  let text := if text.startsWith "﻿" then (text.drop 1).toString else text
  let lines := text.splitOn "\n"
  let lineArray := lines.toArray
  let warnedLines : Std.HashSet Nat := Std.HashSet.ofList (warnings.map (·.1))
  let rawLine (n : Nat) : String := (valueText lineArray n).trimAscii.toString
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
  let lexed := (Spdx2.TagValue.lexLines lines).1.filter fun (n, _) => !warnedLines.contains n
  let fromLastLine := lexed.reverse
  let (_, dropped) := fromLastLine.foldl (init := (written, ([] : List Nat))) fun (left, dropped) (n, l) =>
    let k := tvLineKey d l.tag l.value
    let c := left.getD k 0
    if c == 0 then (left, n :: dropped) else (left.insert k (c - 1), dropped)
  let droppedLines : Std.HashSet Nat := Std.HashSet.ofList dropped
  let withText := (linesWithDroppedText lines).filter fun n => !droppedLines.contains n && !warnedLines.contains n
  warned ++ (dropped ++ withText).map fun n =>
    { pattern := LossKind.unreadInput.pattern, loc := .inputLine n, detail := rawLine n }

def synthesizedNodes (d : Doc) (parts : List (ReportLoc × List Triple)) : List SynthesizedNode :=
  let c := Ctx.ofDoc d
  let own : Std.HashSet String := Std.HashSet.ofList
    ([c.docIri] ++ d.packages.map (c.iri ·.spdxId) ++ d.files.map (c.iri ·.spdxId) ++
      d.snippets.map (c.iri ·.spdxId) ++ d.hasExtractedLicensingInfos.map (c.iri ·.licenseId))
  let (m, _) := parts.foldl
    (init := ((∅ : Std.HashMap String (List ReportLoc × List String)), (∅ : Std.HashSet (String × ReportLoc))))
    fun acc (origin, ts) => ts.foldl (init := acc) fun (m, seen) t =>
      let k := t.subject.key
      if own.contains k then (m, seen)
      else
        let (os, types) := m.getD k ([], [])
        let os := if seen.contains (k, origin) then os else origin :: os
        let types := match t.predicate == Rdf.rdfType, t.object with
          | true, .iri cls => if types.contains (shortTerm cls) then types else types ++ [shortTerm cls]
          | _, _ => types
        (m.insert k (os, types), seen.insert (k, origin))
  (m.toArray.qsort (fun a b => a.1 < b.1)).toList.map fun (node, os, types) =>
    { node, types := (types.toArray.qsort (· < ·)).toList, origins := os.reverse }

def Report.build (d : Doc) (reader : List ReportLoss) : Report :=
  let c := Ctx.ofDoc d
  let results := (items d).map fun i => (i, ruleWith c i)
  { losses := results.zipIdx.flatMap (fun ((i, e), n) => e.losses.map fun l =>
      { pattern := l.pattern, loc := .loc l.loc, detail := l.detail, itemIndex := if l.loc == i.loc then some n else none }) ++ reader,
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

end Bomsmith.Spdx2To3
