import Bomsmith.LossFile
import Bomsmith.Spdx3To2.Report
import Bomsmith.Spdx3To2.Roundtrip

/-!
The restore mode (`docs/conversion-rules.md` section 8, "The restore mode"): the output of a
conversion and its loss list file give back a part of the input.
-/

namespace Bomsmith.Restore

open Lean (Json)
open Bomsmith.Json Bomsmith.Stage1 Bomsmith.Spdx2.Json

structure Outcome where
  entry : LossFile.Entry
  /-- `none` for an entry that is applied. -/
  reason : Option String

/-- Every entry has an outcome, and an entry that is not applied leaves the value as it is. -/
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

/-- The output still holds a converted value: each node of it is part of the node of the output
with the same identifier. `element` lists every element of the document, so it can hold more. -/
def stillHolds (output : Std.HashMap String Json) (converted : Json) : Bool :=
  let members (j : Json) : List Json := match j with | .arr xs => xs.toList | x => [x]
  (members converted).all fun n =>
    match LossFile.nodeId n, n.getObj? with
    | some id, .ok kvs => (output.get? id.compress).any fun w =>
      kvs.toList.all fun (k, v) => match (w.getObjVal? k).toOption with
        | some x => x == v || (k == "element" && (members v).all (members x).contains)
        | none => false
    | _, _ => true

def holdsConverted (output : Std.HashMap String Json) (e : LossFile.Entry) : Bool :=
  e.convertedJson.all fun c => (Json.parse c).toOption.any (stillHolds output)

def nodesById (graph : Array Json) : Std.HashMap String Json :=
  graph.foldl (init := {}) fun m n => match LossFile.nodeId n with
    | some id => m.insert id.compress n
    | none => m

def locText (l : Loc) : String := (Spdx2To3.locToJson l).compress

/-- What the restore of an SPDX 2.3 document knows about the SPDX 3 document. -/
structure Env2 where
  /-- The bytes of the SPDX 3 document are the bytes that the loss list file names. -/
  intact : Bool
  output : Std.HashMap String Json
  namespaceIri : String
  elements : Std.HashMap String Loc
  synthesized : Std.HashSet String
  /-- The IRI of the node of each relationship of the conversion back, by the text of the relationship. -/
  relationshipIris : Std.HashMap String String

def Env2.of (intact : Bool) (graph : Array Json) (r : Spdx3To2.Result) : Env2 :=
  let c := Spdx2To3.Ctx.ofDoc r.doc
  { intact, output := nodesById graph, namespaceIri := r.doc.documentNamespace,
    elements := Std.HashMap.ofList (Spdx3To2.Roundtrip.elementIris r.doc),
    synthesized := Std.HashSet.ofList (r.synthesized.map (locText ·.loc)),
    relationshipIris := Std.HashMap.ofList (r.doc.relationships.filterMap fun x =>
      (c.relNode? x).map fun n => (Spdx3To2.Roundtrip.jvText x.write, n.iri)) }

open Spdx2To3 Spdx2To3.Terms in
/-- The conversion back writes no file without a checksum and no snippet without a range. For an
element whose lost field is in the loss list, a value stands in for that field until
`restoreField` puts the original in its place. -/
def standIns (output : Std.HashMap String Json) (graph : List Rdf.Triple) (es : List LossFile.Entry) :
    List Rdf.Triple :=
  let typed (cls : String) : Std.HashSet String := Std.HashSet.ofList (graph.filterMap fun t =>
    if t.predicate == Rdf.rdfType && t.object == .iri cls then some t.subject.key else none)
  let files := typed C.file
  let snippets := typed C.snippet
  (es.filter fun e => e.restorable && e.originalJson.isSome && holdsConverted output e).flatMap fun e =>
    let part : Rdf.Term := .bnode ("stand-in " ++ e.elementId)
    if e.field == "checksums" && files.contains e.elementId then
      [linkN (.iri e.elementId) P.verifiedUsing part, isA part C.hash,
       link part P.algorithm Mapping.Hash2.SHA1.toSpdx3.iri, lit part P.hashValue ("".pushn '0' 40)]
    else if e.field == "ranges" && snippets.contains e.elementId then
      [linkN (.iri e.elementId) P.byteRange part, isA part C.positiveIntegerRange,
       lit part P.beginIntegerRange "1" Xsd.positiveInteger, lit part P.endIntegerRange "1" Xsd.positiveInteger]
    else []

def arrayOf : Loc → Option String
  | .package .. => some "packages"
  | .file .. => some "files"
  | .snippet .. => some "snippets"
  | .license .. => some "hasExtractedLicensingInfos"
  | .document _ | .relationship _ => none

/-- Change the object that holds the fields of the element at a location. -/
def onElement (l : Loc) (f : JV → JV) (j : JV) : JV :=
  match arrayOf l, (fields j).get? ((arrayOf l).getD "") with
  | some k, some (.arr xs) =>
    setField k (some (.arr (xs.map fun x => if Spdx3To2.names (locParts l).2.1 x then f x else x))) j
  | some _, _ => j
  | none, _ => f j

def fieldAt (l : Loc) (path : List String) (j : JV) : Option JV :=
  let holder := match arrayOf l, (fields j).get? ((arrayOf l).getD "") with
    | some _, some (.arr xs) => xs.find? (Spdx3To2.names (locParts l).2.1)
    | some _, _ => none
    | none, _ => some j
  holder.bind (getAt path)

def withField : Loc → String → Loc
  | .document _, k => .document k
  | .package id _, k => .package id k
  | .file id _, k => .file id k
  | .snippet id _, k => .snippet id k
  | .license id _, k => .license id k
  | l, _ => l

def restoreRelationship (env : Env2) (e : LossFile.Entry) (original : JV) (j : JV) : Except String JV := do
  let rels := match (fields j).get? "relationships" with | some (.arr xs) => xs | _ => []
  if rels.any (Spdx3To2.Roundtrip.jvText · == Spdx3To2.Roundtrip.jvText original) then return j
  if e.convertedJson.isNone then
    unless env.intact || env.elements.contains e.elementId do throw "The output does not hold the element."
    return setField "relationships" (some (.arr (rels ++ [original]))) j
  let isNode (x : JV) := env.relationshipIris.get? (Spdx3To2.Roundtrip.jvText x) == some e.elementId
  unless rels.any isNode do throw "The conversion back does not write the relationship."
  return setField "relationships" (some (.arr (rels.filter (!isNode ·) ++ [original]))) j

def pointerPath (pointer : String) : List String :=
  ((pointer.splitOn "/").drop 1).map fun k => (k.replace "~1" "/").replace "~0" "~"

def restoreField (env : Env2) (j : JV) (e : LossFile.Entry) : Except String JV := do
  unless e.restorable do throw "The loss list file says that the value cannot be put back."
  let some text := e.originalJson | throw "The entry has no original value."
  let original ← Json.parse text >>= ofLean
  unless holdsConverted env.output e do
    throw "The output does not hold the converted value, so it was changed after the conversion."
  if e.field == "relationships" then return ← restoreRelationship env e original j
  let (loc, path) ← if e.field.startsWith "/" then do
      unless e.elementId == env.namespaceIri do throw "The output is another document."
      pure (Loc.document "", pointerPath e.field)
    else match env.elements.get? e.elementId with
      | some l => pure (l, e.field.splitOn "/")
      | none => throw "The conversion back does not write the element."
  unless (fieldAt loc path.dropLast j).any fun | .obj _ => true | _ => false do
    throw "The location is in a list, and the loss list file does not say in which element of the output."
  let held := (fieldAt loc path j).isSome && !env.synthesized.contains (locText (withField loc e.field))
  if !env.intact && e.convertedJson.isNone && held then
    throw "The output holds another value at the location, so it was changed after the conversion."
  return onElement loc (setAt path (if original matches .null then none else some original)) j

def Env2.locations (env : Env2) (es : List LossFile.Entry) : Std.HashSet String :=
  Std.HashSet.ofList (es.filterMap fun e =>
    (env.elements.get? e.elementId).map fun l => locText (withField l e.field))

/-- The fields of elements that the conversion back made up, that no entry names. The input of an
output that nobody changed did not have them. -/
def madeUp (env : Env2) (es : List LossFile.Entry) (r : Spdx3To2.Result) : List Loc :=
  let named := env.locations es
  if !env.intact then [] else
  (r.synthesized.filter fun s =>
    (arrayOf s.loc).isSome && !named.contains (locText s.loc) &&
    (fieldAt s.loc [(locParts s.loc).2.2] r.doc.write).any (Spdx3To2.Roundtrip.namesValue s.value)).map (·.loc)

structure Restored2 where
  value : JV
  outcomes : List Outcome
  synthesized : List Spdx3To2.Synthesized

def toSpdx2 (env : Env2) (r : Spdx3To2.Result) (es : List LossFile.Entry) : Restored2 :=
  let gone := madeUp env es r
  let start := gone.foldl (fun j l => onElement l (setField (locParts l).2.2 none) j) r.doc.write
  let (value, outcomes) := applyAll (restoreField env) start es
  let restored := env.locations ((outcomes.filter (·.reason.isNone)).map (·.entry))
  { value, outcomes, synthesized := r.synthesized.filter fun s =>
      !gone.contains s.loc && !restored.contains (locText s.loc) }

end Bomsmith.Restore
