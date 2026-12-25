import Lean.Data.Json
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Spdx3To2.Convert
import Bomsmith.LossFile

/-!
The report of the conversion to SPDX 2.3. A loss is located in the input, at a
node. A synthesized value is located in the output, at a field. Both lists are
sorted by their text and hold no entry twice, so the bytes do not depend on the
order of the triples.
-/

namespace Bomsmith.Spdx3To2

open Lean (Json)
open Bomsmith.Rdf

def nodeJson (t : Term) : Json := Json.mkObj [("kind", "node"), ("id", t.key)]

def lossJson (l : Spdx2.Loss) : Json :=
  Json.mkObj [("pattern", l.pattern), ("location", nodeJson l.subject), ("detail", l.detail)]

def synthesizedJson (s : Synthesized) : Json :=
  Json.mkObj [("location", Spdx2To3.locToJson s.loc), ("value", s.value), ("reason", s.reason)]

def dedupSorted : List (String × Json) → List Json
  | [] => []
  | [x] => [x.2]
  | x :: y :: rest => if x.1 == y.1 then dedupSorted (y :: rest) else x.2 :: dedupSorted (y :: rest)

def sortedUnique (js : List Json) : List Json :=
  dedupSorted ((js.map fun j => (j.compress, j)).mergeSort fun a b => a.1 ≤ b.1)

def Result.reportLosses (r : Result) : List Json := sortedUnique (r.losses.map lossJson)

def Result.reportSynthesized (r : Result) : List Json :=
  sortedUnique (r.synthesized.map synthesizedJson)

def Result.reportJson (r : Result) : Json :=
  Json.mkObj [("losses", Json.arr r.reportLosses.toArray),
    ("synthesized", Json.arr r.reportSynthesized.toArray)]

def reportKeyOrder : List String :=
  ["losses", "synthesized", "pattern", "location", "detail", "value", "reason", "kind", "id", "field"]

def Result.reportText (r : Result) : String :=
  Spdx3.JsonLd.render reportKeyOrder r.reportJson ++ "\n"

/-- A value that is a part of its owner and not an element: a blank node, or a node with an IRI
and no `creationInfo`, which every element has. -/
def isPart (byKey : Std.HashMap Term Node) : Term → Bool
  | .bnode _ => true
  | t => (byKey.get? t).any fun n => (n.first? Spdx2To3.Terms.P.creationInfo).isNone

def reach (byKey : Std.HashMap Term Node) : Nat → List Term → Std.HashSet Term → List Triple
  | 0, _, _ | _, [], _ => []
  | n + 1, t :: rest, seen =>
    if seen.contains t then reach byKey n rest seen
    else
      let ts := ((byKey.get? t).map fun nd => nd.props.map fun (p, o) => Triple.mk t p o).getD []
      ts ++ reach byKey n (rest ++ (ts.map (·.object)).filter (isPart byKey)) (seen.insert t)

def member? (v : Bomsmith.Json.JV) (k : String) : Option Bomsmith.Json.JV :=
  match v with
  | .obj kvs => kvs.lookup k
  | _ => none

def names (element : Bomsmith.Json.JV) : Option String :=
  match member? element "SPDXID" <|> member? element "licenseId" with
  | some (.str id) => some id
  | _ => none

/-- The written elements by their identifiers. The first one keeps an identifier that two have. -/
def writtenElements (j : Bomsmith.Json.JV) : Std.HashMap String Bomsmith.Json.JV :=
  ["packages", "files", "snippets", "hasExtractedLicensingInfos"].foldl (init := ∅) fun m arr =>
    match member? j arr with
    | some (.arr xs) => xs.foldl (init := m) fun m x =>
      match names x with
      | some id => m.insertIfNew id x
      | none => m
    | _ => m

def writtenField (elements : Std.HashMap String Bomsmith.Json.JV) (id key : String) : Option Bomsmith.Json.JV :=
  (elements.get? id).bind fun o => (key.splitOn "/").foldlM member? o

def synthesizedKind : String := "synthesized"
def synthesizedMeaning : String :=
  "SPDX 2.3 requires a field that the input does not give, so the conversion writes a value."

/-- The first two can hold values of the input too, and the file does not hold the namespace of the input. -/
def synthesizedFieldsThatStay : List String := ["checksums", "externalDocumentRefs", "documentNamespace"]

def Result.lossEntries (r : Result) (inputTriples : List Triple)
    (renderOriginal : List Triple → String) : List LossFile.Entry :=
  let c := r.ctx
  let fuel := inputTriples.length + 1
  let ownTriples (t : Term) (only : Option String) : List Triple :=
    let ts := ((c.byKey.get? t).map fun nd =>
      (nd.props.filter fun (p, _) => only.all (· == p)).map fun (p, o) => Triple.mk t p o).getD []
    ts ++ reach c.byKey fuel ((ts.map (·.object)).filter (isPart c.byKey)) {t}
  let outId (t : Term) : Option String := if t == c.docLocation then some r.doc.spdxId else c.ids.get? t
  let first : Std.HashMap Term Nat := inputTriples.zipIdx.foldl (init := {}) fun m (t, i) =>
    if m.contains t.subject then m else m.insert t.subject i
  let pos (l : Spdx2.Loss) := first.getD l.subject inputTriples.length
  let unplacedParts : List (Term × Std.HashSet Term) := (r.losses.filterMap fun l =>
    if l.property.isNone then l.unplaced else none).eraseDups.map fun t =>
      (t, Std.HashSet.ofList ((ownTriples t none).map (·.object)))
  -- A blank node that another one holds comes back with its holder. A ring has one holder.
  let (unheld, held) := unplacedParts.partition fun (t, _) => !unplacedParts.any fun (u, parts) => u != t && parts.contains t
  let holders := (unheld ++ held).foldl (init := []) fun (hs : List (Term × Std.HashSet Term)) (t, parts) =>
    if hs.any (·.2.contains t) then hs else (t, parts) :: hs
  let lostWhole : Std.HashSet Term := Std.HashSet.ofList
    ((r.losses.filter (isAboutSubject [.unsupportedElement, .relationshipType])).map (·.subject))
  let comesBack (l : Spdx2.Loss) (k : Option LossKind) : Bool := match k, l.unplaced, l.property with
    | some .nodeIri, _, _ => l.subject == c.docLocation &&
        (c.byKey.get? l.subject).any (isA · [Spdx2To3.Terms.C.spdxDocument])
    | some .generatedIdentifier, _, _ => (outId l.subject).isSome
    | _, some t, none => holders.any (·.1 == t)
    | _, some _, some _ => false
    | _, none, some p => p != Spdx2To3.Terms.P.element &&
        (r.returned.contains l.subject || (outId l.subject).isSome || lostWhole.contains l.subject)
    | _, none, none => true
  let converted := r.losses.filter fun l => l.pattern != LossKind.unreadInput.pattern && l.pattern != LossKind.loneSurrogate.pattern
  let hasOriginalNodes (l : Spdx2.Loss) : Bool :=
    l.pattern == LossKind.unsupportedElement.pattern || l.pattern == LossKind.relationshipType.pattern ||
      (l.pattern == LossKind.unsupportedProperty.pattern && l.property.isSome)
  let nodeOf (l : Spdx2.Loss) : Term := l.unplaced.getD l.subject
  let originals : Std.HashMap (Term × Option String) String := (converted.filter hasOriginalNodes).foldl (init := ∅) fun m l =>
    let key := (nodeOf l, l.property)
    if m.contains key then m else
      let ts := ownTriples key.1 key.2
      if ts.isEmpty then m else m.insert key (renderOriginal ts)
  let losses := (converted.mergeSort fun a b => pos a ≤ pos b).map fun l =>
    let k := LossKind.all.find? (·.pattern == l.pattern)
    let original : Option String := match k with
      | some .unsupportedElement | some .relationshipType | some .unsupportedProperty => originals.get? (nodeOf l, l.property)
      | some .generatedIdentifier | some .nodeIri => some (Json.str l.subject.key).compress
      | _ => none
    ({ kind := (k.map (·.name)).getD l.pattern,
       action := if k == some .generatedIdentifier then .rewritten else .dropped,
       elementId := (outId l.subject).getD l.subject.key,
       field := (l.property.map Spdx2To3.shortTerm).getD "",
       originalJson := original,
       convertedJson := if k == some .generatedIdentifier then (outId l.subject).map (Json.str · |>.compress) else none,
       restorable := original.isSome && comesBack l k,
       detail := (k.map (·.meaning)).getD "" ++
         (if l.detail.isEmpty then "" else " Detail: " ++ l.detail ++ ".") } : LossFile.Entry)
  let doc := r.doc.write
  let elements := (writtenElements doc).insert r.doc.spdxId doc
  let field (s : Synthesized) : String × String :=
    let (_, id, key) := Stage1.locParts s.loc
    (if id.isEmpty then r.doc.spdxId else id, key)
  let writtenTexts : Std.HashMap (String × String) (Option String) := r.synthesized.foldl (init := ∅) fun m s =>
    let (id, key) := field s
    if m.contains (id, key) then m
    else m.insert (id, key) ((writtenField elements id key).map (Bomsmith.Json.toLean · |>.compress))
  let synthesized := r.synthesized.map fun s =>
    let (id, key) := field s
    let written := writtenTexts.getD (id, key) none
    ({ kind := synthesizedKind, action := .synthesized, elementId := id,
       field := key, originalJson := some "null", convertedJson := written <|> some (Json.str s.value).compress,
       restorable := !synthesizedFieldsThatStay.contains key, detail := synthesizedMeaning ++ " " ++ s.reason } : LossFile.Entry)
  let fromReader := r.readerLosses.map fun (kind, pointer, v) =>
    ({ kind := kind.name, action := .dropped, elementId := (outId r.docSubject).getD r.docSubject.key,
       field := pointer, originalJson := some v.compress, restorable := false,
       detail := kind.meaning } : LossFile.Entry)
  -- Two blank nodes with one content give the same entry, for example a hash that two maps hold.
  LossFile.distinct losses ++ fromReader ++ synthesized

end Bomsmith.Spdx3To2
