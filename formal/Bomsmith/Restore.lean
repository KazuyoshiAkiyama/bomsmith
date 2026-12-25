import Bomsmith.LossFile
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3To2.Roundtrip

namespace Bomsmith.Restore

open Lean (Json)
open Bomsmith.Json Bomsmith.Stage1 Bomsmith.Spdx2.Json

structure Outcome where
  entry : LossFile.Entry
  reasonNotApplied : Option String

def applyAll {α : Type} (apply : α → LossFile.Entry → Except String α) :
    α → List LossFile.Entry → α × List Outcome
  | a, [] => (a, [])
  | a, e :: es =>
    match apply a e with
    | .ok b => let (r, os) := applyAll apply b es; (r, ⟨e, none⟩ :: os)
    | .error reason => let (r, os) := applyAll apply a es; (r, ⟨e, some reason⟩ :: os)

def fields : JV → Obj
  | .obj kvs => kvs
  | _ => []

def setField (k : String) (v : Option JV) (j : JV) : JV :=
  .obj ((fields j).filter (·.1 != k) ++ v.toList.map (k, ·))

def getAt : List String → JV → Option JV
  | [], j => some j
  | k :: ks, j => ((fields j).get? k).bind (getAt ks)

def setAt : List String → Option JV → JV → JV
  | [], v, j => v.getD j
  | [k], v, j => setField k v j
  | k :: ks, v, j => setField k (some (setAt ks v (((fields j).get? k).getD (.obj [])))) j

def equalOrListed (property : String) (written now : Json) : Bool :=
  let members (j : Json) : List Json := match j with | .arr xs => xs.toList | x => [x]
  now == written || (property == "element" && (members written).all (members now).contains)

def outputHoldsNodes (outputMatches : Bool) (output : Std.HashMap String Json) (converted : Json) : Bool :=
  let members (j : Json) : List Json := match j with | .arr xs => xs.toList | x => [x]
  (members converted).all fun n =>
    match LossFile.nodeId n, n.getObj? with
    | some id, .ok kvs => (output.get? id.compress).any fun w =>
      let writtenWhole := (kvs.get? "type").isSome
      let added := match w.getObj? with
        | .ok now => now.toList.any fun (k, _) => (kvs.get? k).isNone
        | .error _ => true
      (outputMatches || !writtenWhole || !added) &&
      kvs.toList.all fun (k, v) => match (w.getObjVal? k).toOption with
        | some x => equalOrListed k v x
        | none => false
    | _, _ => true

def holdsConverted (outputMatches : Bool) (output : Std.HashMap String Json) (e : LossFile.Entry) : Bool :=
  e.convertedJson.all fun c => (Json.parse c).toOption.any (outputHoldsNodes outputMatches output)

def nodesById (graph : Array Json) : Std.HashMap String Json :=
  graph.foldl (init := {}) fun m n => match LossFile.nodeId n with
    | some id => m.insert id.compress n
    | none => m

def locText (l : Loc) : String := (Spdx2To3.locToJson l).compress

structure Spdx2Env where
  outputMatches : Bool
  output : Std.HashMap String Json
  inputNamespace : Option String
  elements : Std.HashMap String Loc
  synthesized : Std.HashSet String
  nodeOfRelationshipText : Std.HashMap String String
  ids : Std.HashSet String
  placeholders : Std.HashSet (String × String)

def Spdx2Env.of (outputMatches : Bool) (inputNamespace : String) (graph : Array Json)
    (placeholders : List (String × String)) (r : Spdx3To2.Result) : Spdx2Env :=
  let c := Spdx2To3.Ctx.ofDoc r.doc
  { outputMatches, output := nodesById graph,
    inputNamespace := if Spdx2.trimEnd inputNamespace (· == '#') == r.doc.documentNamespace
      then some inputNamespace else none,
    elements := Std.HashMap.ofList (Spdx3To2.Roundtrip.elementIris r.doc),
    ids := Std.HashSet.ofList ((Spdx3To2.Roundtrip.elementIris r.doc).filterMap (Spdx3To2.Roundtrip.elementId? ·.2)),
    placeholders := Std.HashSet.ofList placeholders,
    synthesized := Std.HashSet.ofList (r.synthesized.map (locText ·.loc)),
    nodeOfRelationshipText := Std.HashMap.ofList (r.doc.relationships.filterMap fun x =>
      (c.relNode? x).map fun n => (Spdx3To2.Roundtrip.jvText x.write, n.iri)) }

open Spdx2To3 Spdx2To3.Terms in
def placeholders (outputMatches : Bool) (output : Std.HashMap String Json) (graph : List Rdf.Triple)
    (es : List LossFile.Entry) : List ((String × String) × List Rdf.Triple) :=
  let typed (cls : String) : Std.HashSet String := Std.HashSet.ofList (graph.filterMap fun t =>
    if t.predicate == Rdf.rdfType && t.object == .iri cls then some t.subject.key else none)
  let files := typed C.file
  let snippets := typed C.snippet
  let ranged : Std.HashSet String := Std.HashSet.ofList (graph.filterMap fun t =>
    if t.predicate == P.byteRange || t.predicate == P.lineRange then some t.subject.key else none)
  let usable := es.filter fun e => e.restorable && e.originalJson.isSome && holdsConverted outputMatches output e
  usable.filterMap fun e =>
    let part : Rdf.Term := .bnode ("placeholder " ++ e.elementId)
    if e.field == "checksums" && files.contains e.elementId then
      some ((e.elementId, e.field), [linkN (.iri e.elementId) P.verifiedUsing part, isA part C.hash,
        link part P.algorithm Mapping.Hash2.SHA1.toSpdx3.iri, lit part P.hashValue ("".pushn '0' 40)])
    else if e.field == "ranges" && snippets.contains e.elementId && !ranged.contains e.elementId then
      some ((e.elementId, e.field), [linkN (.iri e.elementId) P.byteRange part, isA part C.positiveIntegerRange,
        lit part P.beginIntegerRange "1" Xsd.positiveInteger, lit part P.endIntegerRange "1" Xsd.positiveInteger])
    else none

def arrayOf : Loc → Option String
  | .package .. => some "packages"
  | .file .. => some "files"
  | .snippet .. => some "snippets"
  | .license .. => some "hasExtractedLicensingInfos"
  | .document _ | .relationship _ => none

structure Parts where
  document : JV
  elements : Std.HashMap (String × String) JV

def elementArrays : List String := ["packages", "files", "snippets", "hasExtractedLicensingInfos"]

def idOf (x : JV) : Option String :=
  ["SPDXID", "licenseId"].findSome? fun k => match (fields x).get? k with
    | some (.str s) => some s
    | _ => none

def Parts.of (j : JV) : Parts :=
  { document := j,
    elements := Std.HashMap.ofList (elementArrays.flatMap fun k => match (fields j).get? k with
      | some (.arr xs) => xs.filterMap fun x => (idOf x).map fun id => ((k, id), x)
      | _ => []) }

def Parts.join (p : Parts) : JV :=
  elementArrays.foldl (init := p.document) fun j k => match (fields j).get? k with
    | some (.arr xs) =>
      setField k (some (.arr (xs.filterMap fun x => match idOf x with
        | some id => p.elements.get? (k, id)
        | none => some x))) j
    | _ => j

def Parts.holder (p : Parts) (l : Loc) : Option JV :=
  match arrayOf l with
  | some k => p.elements.get? (k, (locParts l).2.1)
  | none => some p.document

def Parts.modify (p : Parts) (l : Loc) (f : JV → JV) : Parts :=
  match arrayOf l with
  | some k => { p with elements := p.elements.modify (k, (locParts l).2.1) f }
  | none => { p with document := f p.document }

def Parts.erase (p : Parts) (l : Loc) : Parts :=
  match arrayOf l with
  | some k => { p with elements := p.elements.erase (k, (locParts l).2.1) }
  | none => p

def hasRequiredFields (l : Loc) (j : JV) : Bool :=
  match l with
  | .package .. => (Package.read j).isOk
  | .file .. => (File.read j).isOk
  | .snippet .. => (Snippet.read j).isOk
  | .license .. => (ExtractedLicensingInfo.read j).isOk
  | .document _ | .relationship _ => false

def withField : Loc → String → Loc
  | .document _, k => .document k
  | .package id _, k => .package id k
  | .file id _, k => .file id k
  | .snippet id _, k => .snippet id k
  | .license id _, k => .license id k
  | l, _ => l

def restoreRelationship (env : Spdx2Env) (e : LossFile.Entry) (original : JV) (p : Parts) :
    Except String Parts := do
  let rels := match (fields p.document).get? "relationships" with | some (.arr xs) => xs | _ => []
  if rels.any (Spdx3To2.Roundtrip.jvText · == Spdx3To2.Roundtrip.jvText original) then return p
  if e.convertedJson.isNone then
    unless env.outputMatches || env.elements.contains e.elementId do throw "The output does not hold the element."
    let isGone (k : String) := match (fields original).get? k with
      | some (.str s) => "SPDXRef-".isPrefixOf s && s != "SPDXRef-DOCUMENT" && !env.ids.contains s
      | _ => false
    if !env.outputMatches && (isGone "spdxElementId" || isGone "relatedSpdxElement") then
      throw "The output does not hold an end of the relationship."
    return p.modify (.document "relationships") (setField "relationships" (some (.arr (rels ++ [original]))))
  let isNode (x : JV) := env.nodeOfRelationshipText.get? (Spdx3To2.Roundtrip.jvText x) == some e.elementId
  unless rels.any isNode do throw "The conversion to SPDX 2.3 does not write the relationship."
  return p.modify (.document "relationships")
    (setField "relationships" (some (.arr (rels.filter (!isNode ·) ++ [original]))))

def restoreUnreadOfRelationship (env : Spdx2Env) (e : LossFile.Entry) (path : List String) (original : JV)
    (p : Parts) : Except String Parts := do
  let rels := match (fields p.document).get? "relationships" with | some (.arr xs) => xs | _ => []
  let isNode (x : JV) := env.nodeOfRelationshipText.get? (Spdx3To2.Roundtrip.jvText x) == some e.elementId
  unless rels.countP isNode == 1 do throw "The conversion to SPDX 2.3 does not write the element."
  return p.modify (.document "relationships") (setField "relationships" (some (.arr (rels.map fun x =>
    if isNode x then setAt path (some original) x else x))))

def pointerPath (pointer : String) : List String :=
  ((pointer.splitOn "/").drop 1).map fun k => (k.replace "~1" "/").replace "~0" "~"

def restoreField (env : Spdx2Env) (p : Parts) (e : LossFile.Entry) : Except String Parts := do
  unless e.restorable do throw "The loss list file says that the value cannot be put back."
  let some text := e.originalJson | throw "The entry has no original value."
  let original ← Json.parse text >>= ofLean
  unless holdsConverted env.outputMatches env.output e do
    throw "The output does not hold the converted value, so it was changed after the conversion."
  if e.field == "relationships" then return ← restoreRelationship env e original p
  let unread := e.field.startsWith "/"
  let path := if unread then pointerPath e.field else e.field.splitOn "/"
  let loc ← if unread && env.inputNamespace == some e.elementId then pure (Loc.document "")
    else match env.elements.get? e.elementId with
      | some l => pure l
      | none =>
        if unread then return ← restoreUnreadOfRelationship env e path original p
        throw "The conversion to SPDX 2.3 does not write the element."
  unless ((p.holder loc).bind (getAt path.dropLast)).any fun | .obj _ => true | _ => false do
    throw "The location is in a list, and the loss list file does not say in which element of the output."
  let held := !env.placeholders.contains (e.elementId, e.field) && ((p.holder loc).bind (getAt path)).isSome &&
    !env.synthesized.contains (locText (withField loc e.field))
  if !env.outputMatches && e.convertedJson.isNone && held then
    throw "The output holds another value at the location, so it was changed after the conversion."
  return p.modify loc (setAt path (if original matches .null && !unread then none else some original))

def Spdx2Env.locations (env : Spdx2Env) (es : List LossFile.Entry) : Std.HashSet String :=
  Std.HashSet.ofList (es.filterMap fun e =>
    (env.elements.get? e.elementId).map fun l => locText (withField l e.field))

def identifierFields : List String := ["SPDXID", "licenseId"]

def eraseSynthesized (env : Spdx2Env) (es : List LossFile.Entry) (r : Spdx3To2.Result) (p : Parts) : Parts × List Loc :=
  let named := env.locations es
  let candidates := if !env.outputMatches then [] else r.synthesized.filter fun s =>
    (arrayOf s.loc).isSome && !named.contains (locText s.loc) &&
    ((p.holder s.loc).bind (getAt [(locParts s.loc).2.2])).any (Spdx3To2.Roundtrip.namesValue s.value)
  let isIdentifier (s : Spdx3To2.Synthesized) := identifierFields.contains (locParts s.loc).2.2
  let wholes := (candidates.filter isIdentifier).map (·.loc)
  let ofWhole (l : Loc) := wholes.any fun w => arrayOf w == arrayOf l && (locParts w).2.1 == (locParts l).2.1
  let start := (wholes.foldl Parts.erase p, (r.synthesized.map (·.loc)).filter ofWhole)
  (candidates.map (·.loc)).foldl (init := start) fun (p, gone) l =>
    match p.holder l with
    | some j =>
      let without := setField (locParts l).2.2 none j
      if hasRequiredFields l without then (p.modify l fun _ => without, l :: gone) else (p, gone)
    | none => (p, gone)

structure Restored2 where
  value : JV
  outcomes : List Outcome
  synthesized : List Spdx3To2.Synthesized

def toSpdx2 (env : Spdx2Env) (r : Spdx3To2.Result) (es : List LossFile.Entry) : Restored2 :=
  let (start, gone) := eraseSynthesized env es r (Parts.of r.doc.write)
  let goneTexts := Std.HashSet.ofList (gone.map locText)
  let (value, outcomes) := applyAll (restoreField env) start es
  let restored := env.locations ((outcomes.filter (·.reasonNotApplied.isNone)).map (·.entry))
  { value := value.join, outcomes, synthesized := r.synthesized.filter fun s =>
      !goneTexts.contains (locText s.loc) && !restored.contains (locText s.loc) }

end Bomsmith.Restore
