import Bomsmith.Restore
import Bomsmith.Spdx3.JsonLd

namespace Bomsmith.Restore

open Lean (Json)
open Bomsmith.Json Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Rdf
open Spdx2To3 (Ctx link creationInfoNode shortTerm)
open Spdx2To3.Terms
open Spdx3To2 (isBNode)

abbrev NodeProperty := String × String

structure Change where
  absentField : Option Loc := none
  lostNode : Option String := none
  replaced : List NodeProperty := []
  added : List Triple := []
  unplaced : List Term := []

def bySubject (graph : List Triple) : Std.HashMap Term (List Triple) :=
  graph.foldl (init := {}) fun m t => m.alter t.subject fun o => some (t :: o.getD [])

def contentText (hashes : Std.HashMap Term UInt64) (t : Term) : String :=
  match hashes.get? t with
  | some h => toString h
  | none => if isBNode t then "" else t.key

def contentHashes (nodes : Std.HashMap Term (List Triple)) : Std.HashMap Term UInt64 :=
  let blanks := nodes.toList.filter (isBNode ·.1)
  let rec go : Nat → Std.HashMap Term UInt64 → Std.HashMap Term UInt64
    | 0, hashes => hashes
    | n + 1, hashes =>
      let next := blanks.map fun (t, ts) =>
        (t, hash ((ts.map fun x => hash (x.predicate, contentText hashes x.object)).mergeSort))
      if next.all fun (t, h) => hashes.get? t == some h then hashes else go n (Std.HashMap.ofList next)
  go (blanks.length + 1) (Std.HashMap.ofList (blanks.map fun (t, _) => (t, hash t.key)))

def numberEqual (named : List (Term × String)) : List (Term × String) :=
  (named.foldl (init := (([] : List (Term × String)), (∅ : Std.HashMap String Nat))) fun (acc, counts) (t, label) =>
    let k := counts.getD label 0
    ((t, s!"{label}-{k}") :: acc, counts.insert label (k + 1))).1

def withLabelsSharedByEntries (graph : List Triple) : List Triple :=
  let nodes := bySubject graph
  let text := contentText (contentHashes nodes)
  let rec go : Nat → List (Term × String) → Std.HashMap Term String → Std.HashMap Term String
    | 0, _, labels | _, [], labels => labels
    | n + 1, (t, path) :: rest, labels =>
      let found := numberEqual (((nodes.getD t []).filter fun x => isBNode x.object && !labels.contains x.object).map
        fun x => (x.object, s!"r{hash (path, x.predicate, text x.object)}"))
      go n (found ++ rest) (labels.insertMany found)
  let named := ((graph.map (·.subject)).filter (!isBNode ·)).eraseDups
  let labels := go (graph.length + 1) (named.map fun t => (t, t.key)) {}
  let f (t : Term) := if isBNode t then .bnode (labels.getD t s!"r{hash (text t)}") else t
  graph.map fun t => { t with subject := f t.subject, object := f t.object }

structure Original where
  triples : List Triple
  subjects : List Term

def readNodes (context : Spdx3.JsonLd.Context) (text : String) : Except String Original := do
  let nodes ← Json.parse text
  let triples := withLabelsSharedByEntries (← Spdx3.JsonLd.read context (Json.mkObj [("@graph", nodes)])).toList
  return { triples, subjects := (Std.HashSet.ofList (triples.map (·.subject))).toList }

structure Spdx3Env where
  originalsByText : Std.HashMap String (Except String Original)
  outputMatches : Bool
  document : Doc
  names : Ctx
  written : Parts
  documentIri : String
  locations : Std.HashMap String Loc
  iris : Std.HashMap String String
  nodes : Std.HashSet String
  converted : Std.HashSet NodeProperty

def originalIris (outputMatches : Bool) (inputId : String) (d : Doc) (es : List LossFile.Entry) :
    Std.HashMap String String :=
  let c := Ctx.ofDoc d
  let ids : Std.HashSet String := Std.HashSet.ofList ((Spdx3To2.Roundtrip.elementIris d).filterMap (Spdx3To2.Roundtrip.elementId? ·.2))
  let document := if outputMatches && inputId != "" then [(c.docIri, inputId)] else []
  let taken : Std.HashSet String := Std.HashSet.ofList ((toSpdx3 d).graph.map (·.subject.key))
  let step (acc : Std.HashSet String × Std.HashMap String String) (e : LossFile.Entry) :=
    match e.kind == Spdx3To2.LossKind.generatedIdentifier.name, ids.contains e.elementId, e.originalJson.map Json.parse with
    | true, true, some (.ok (.str iri)) =>
      if iri.isEmpty || acc.1.contains iri then acc else (acc.1.insert iri, acc.2.insert (c.iri e.elementId) iri)
    | _, _, _ => acc
  (es.foldl step (taken, Std.HashMap.ofList document)).2

def withIris (iris : Std.HashMap String String) (t : Triple) : Triple :=
  let f : Term → Term
    | .iri s => .iri (iris.getD s s)
    | x => x
  { t with subject := f t.subject, object := f t.object }

def Spdx3Env.of (context : Spdx3.JsonLd.Context) (outputMatches : Bool) (inputId : String) (d : Doc)
    (es : List LossFile.Entry) : Spdx3Env :=
  let c := Ctx.ofDoc d
  let iris := originalIris outputMatches inputId d es
  let elements := (Spdx3To2.Roundtrip.elementIris d).filterMap fun (_, l) =>
    (Spdx3To2.Roundtrip.elementId? l).map (·, l)
  let whole := es.filterMap fun e =>
    if e.restorable && e.field.isEmpty &&
      ![Spdx3To2.LossKind.generatedIdentifier, .nodeIri].any (·.name == e.kind) then some e.elementId else none
  let graph := (toSpdx3 d).graph.map (withIris iris)
  let texts := Std.HashSet.ofList ((es.filter fun e => e.restorable &&
    ![Spdx3To2.LossKind.generatedIdentifier.name, Spdx3To2.LossKind.nodeIri.name, Spdx3To2.synthesizedKind].contains e.kind).filterMap (·.originalJson))
  { originalsByText := Std.HashMap.ofList (texts.toList.map fun t => (t, readNodes context t)), outputMatches, document := d, names := c, written := Parts.of d.write, iris,
    documentIri := iris.getD c.docIri c.docIri,
    locations := Std.HashMap.ofList ((d.spdxId, .document "") :: elements),
    nodes := Std.HashSet.ofList (whole ++ graph.map (·.subject.key)),
    converted := Std.HashSet.ofList (graph.map fun t => (t.subject.key, t.predicate)) }

def Spdx3Env.iriOf (env : Spdx3Env) (id : String) : String :=
  match env.locations.get? id with
  | some (.document _) => env.documentIri
  | some _ => let i := env.names.iri id; env.iris.getD i i
  | none => id

def whyNotRestorable (e : LossFile.Entry) : String :=
  if e.kind == Spdx3To2.synthesizedKind then
    if e.field == "documentNamespace" then "The loss list file does not hold the namespace of the input."
    else "The field can hold values of the input too, and the entry does not say which value the conversion synthesized."
  else if e.originalJson.isNone then "The entry has no original value."
  else if e.kind == Spdx3To2.LossKind.unreadInput.name then "The entry is about a part of the file that the reader does not read."
  else if e.kind == Spdx3To2.LossKind.loneSurrogate.name then "The original text is not Unicode text, and the entry shows its escapes as text."
  else if e.kind == Spdx3To2.LossKind.nodeIri.name then "SPDX 2.3 keeps no identifier for the node."
  else if e.kind == Spdx3To2.LossKind.generatedIdentifier.name then "The entry is about an end of a relationship."
  else if e.field == shortTerm P.element then
    "The list names elements of the input, and SPDX 2.3 does not keep the identifier of each."
  else if e.field.isEmpty then "The entry of another blank node holds this one."
  else "SPDX 2.3 keeps no identifier for the node, so the restored document does not hold it."

def plan (env : Spdx3Env) (changes : List Change) (e : LossFile.Entry) : Except String (List Change) := do
  unless e.restorable do throw (whyNotRestorable e)
  let some text := e.originalJson | throw "The entry has no original value."
  if e.kind == Spdx3To2.LossKind.generatedIdentifier.name then
    unless env.locations.contains e.elementId do throw "The output does not hold the element."
    let .str iri ← Json.parse text | throw "The entry has no original value."
    unless env.iris.get? (env.names.iri e.elementId) == some iri do
      throw "The original identifier is empty, or another element has it."
    return changes
  if e.kind == Spdx3To2.LossKind.nodeIri.name then
    unless (← Json.parse text) == .str env.documentIri do throw "The output is another document."
    return changes
  if e.kind == Spdx3To2.synthesizedKind then
    let some l := env.locations.get? e.elementId | throw "The output does not hold the element."
    let now := ((env.written.holder l).bind (getAt (e.field.splitOn "/"))).map (toLean · |>.compress)
    unless now == e.convertedJson do
      throw "The output does not hold the converted value, so it was changed after the conversion."
    return { absentField := some (withField l e.field) } :: changes
  let node := env.iriOf e.elementId
  let known := env.locations.contains e.elementId
  unless env.outputMatches || known do
    throw "The output was changed, and it does not name the node of the entry."
  let some original := env.originalsByText.get? text | throw "The entry has no original value."
  let { triples := added, subjects } ← original
  unless e.field.isEmpty || env.nodes.contains node do
    throw "SPDX 2.3 keeps no identifier for the node, so the restored document does not hold it."
  if e.field.isEmpty && subjects.all isBNode then
    let own : Term → Term
      | .bnode label => .bnode s!"{label}-{changes.length}"
      | t => t
    return { added := added.map fun t => { t with subject := own t.subject, object := own t.object },
             unplaced := subjects.map own } :: changes
  let ownValues := added.filter fun t => t.subject == .iri node && t.predicate != P.element
  if ownValues.isEmpty then
    throw "The entry names the node by an identifier that the output does not give it."
  let listed := if e.field.isEmpty && added.any fun t => t.subject == .iri node && t.predicate == P.creationInfo
    then [link (.iri env.documentIri) P.element node] else []
  let replaced := (ownValues.map fun t => (node, t.predicate)).eraseDups
  if !env.outputMatches && replaced.any env.converted.contains then
    throw "The output was changed, and it holds a value for the property."
  if !env.outputMatches && (ownValues.length != 1 || ownValues.any (isBNode ·.object)) then
    throw "The output was changed, and the entry does not say which part of the value was lost."
  return { lostNode := if e.field.isEmpty && !known then some node else none,
           replaced, added := listed ++ added } :: changes

def reachable (unplaced : List Term) (graph : List Triple) : List Triple :=
  let nodes := bySubject graph
  let visit : List Term × Std.HashSet Term → Term → List Term × Std.HashSet Term
    | (waiting, seen), t => if isBNode t && !seen.contains t then (t :: waiting, seen.insert t) else (waiting, seen)
  let rec go : Nat → List Term × Std.HashSet Term → Std.HashSet Term
    | 0, (_, seen) | _, ([], seen) => seen
    | n + 1, (t :: waiting, seen) => go n ((nodes.getD t []).foldl (fun state x => visit state x.object) (waiting, seen))
  let roots := unplaced ++ (graph.filter (!isBNode ·.subject)).map (·.object)
  let kept := go (graph.length + unplaced.length + 1) (roots.foldl visit ([], ∅))
  graph.filter fun t => !isBNode t.subject || kept.contains t.subject

def documentCreationInfo (documentIri : String) (graph : List Triple) : List Triple :=
  match graph.find? fun t => t.subject == .iri documentIri && t.predicate == P.creationInfo with
  | some { object := .bnode label, .. } =>
    if .bnode label == creationInfoNode then graph else
    let f (t : Term) := if t == .bnode label then creationInfoNode else t
    (graph.filter (·.subject != creationInfoNode)).map fun t => { t with subject := f t.subject, object := f t.object }
  | _ => graph

def shareCreationInfo (graph : List Triple) : List Triple :=
  let infos : Std.HashSet Term := Std.HashSet.ofList (graph.filterMap fun t =>
    if t.predicate == rdfType && t.object == .iri C.creationInfo then some t.subject else none)
  let texts := graph.foldl (init := (∅ : Std.HashMap Term (List String))) fun m t =>
    if infos.contains t.subject then m.insert t.subject (s!"{t.predicate} {t.object.key}" :: m.getD t.subject []) else m
  let content (t : Term) := (texts.getD t []).mergeSort
  let shared := content creationInfoNode
  let isCopy (t : Term) := t != creationInfoNode && content t == shared
  let copies : Std.HashSet Term := Std.HashSet.ofList (infos.toList.filter isCopy)
  graph.filterMap fun t =>
    if isBNode t.subject && copies.contains t.subject then none
    else some (if isBNode t.object && copies.contains t.object then { t with object := creationInfoNode } else t)

def freshIri (used : Std.HashSet String) (iri : String) : String :=
  let candidates := (List.range (used.size + 1)).map fun k => s!"{iri}-{k + 2}"
  (candidates.find? (!used.contains ·)).getD iri

def irisApartFrom (lostNodes : Std.HashSet String) (added base : List Triple) : Std.HashMap String String :=
  let sameInBoth : Std.HashSet Triple := Std.HashSet.ofList added
  let used : Std.HashSet String := Std.HashSet.ofList ((base ++ added).map (·.subject.key))
  Std.HashMap.ofList ((base.filter fun t => lostNodes.contains t.subject.key && t.predicate != P.creationInfo &&
    !sameInBoth.contains t).map fun t => (t.subject.key, freshIri used t.subject.key))

def distinctTriples (ts : List Triple) : List Triple :=
  (ts.foldl (init := ((#[] : Array Triple), (∅ : Std.HashSet Triple))) fun acc t =>
    if acc.2.contains t then acc else (acc.1.push t, acc.2.insert t)).1.toList

def assemble (env : Spdx3Env) (changes : List Change) : List Triple :=
  let absent : Std.HashSet String := Std.HashSet.ofList (changes.filterMap (·.absentField.map locText))
  let base := structural env.document ++ (items env.document).flatMap fun i =>
    let ts := (ruleWith env.names i).triples
    if absent.contains (locText i.loc) then ts.filter (·.predicate == P.rootElement) else ts
  let replaced : Std.HashSet NodeProperty := Std.HashSet.ofList (changes.flatMap (·.replaced))
  let added := distinctTriples (changes.reverse.flatMap (·.added))
  let lostNodes : Std.HashSet String := Std.HashSet.ofList (changes.filterMap (·.lostNode))
  let base := base.map (withIris env.iris)
  let newIris := irisApartFrom lostNodes added base
  let kept := (base.filter fun t => !replaced.contains (t.subject.key, t.predicate) || lostNodes.contains t.subject.key).map
    (withIris newIris)
  let graph := kept.filter (fun t => !lostNodes.contains t.subject.key) ++ added
  let typed : Std.HashSet Term := Std.HashSet.ofList ((graph.filter (·.predicate == rdfType)).map (·.subject))
  reachable (changes.flatMap (·.unplaced)) (shareCreationInfo (documentCreationInfo env.documentIri (graph.filter fun t =>
    isBNode t.subject || typed.contains t.subject)))

def toSpdx3Document (env : Spdx3Env) (es : List LossFile.Entry) : List Triple × List Outcome :=
  let (changes, outcomes) := applyAll (plan env) [] es
  (assemble env changes, outcomes)

end Bomsmith.Restore
