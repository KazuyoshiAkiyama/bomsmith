import Bomsmith.LossList.Directions
import Bomsmith.Convert.Sha256
import Bomsmith.Json.Limits

/-! `docs/loss-list.md`, "The file". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Rdf

def formatVersion : Nat := 4
def toolVersion : String := "0.0.1"

inductive Direction where
  | spdx2ToSpdx3 | spdx3ToSpdx2 | cdxToSpdx3 | spdx3ToCdx
  deriving DecidableEq

inductive Sbom where
  | spdx2 | spdx3 | cdx
  deriving DecidableEq

def Sbom.format : Sbom → Format
  | .spdx2 => spdx2Format
  | .spdx3 => spdx3Format
  | .cdx => cdxFormat

def Sbom.name : Sbom → String × String
  | .spdx2 => ("SPDX", "2.3")
  | .spdx3 => ("SPDX", "3.0.1")
  | .cdx => ("CycloneDX", "1.6")

def Direction.all : List Direction := [.spdx2ToSpdx3, .spdx3ToSpdx2, .cdxToSpdx3, .spdx3ToCdx]

def Direction.name : Direction → String
  | .spdx2ToSpdx3 => "spdx2-to-spdx3"
  | .spdx3ToSpdx2 => "spdx3-to-spdx2"
  | .cdxToSpdx3 => "cyclonedx-to-spdx3"
  | .spdx3ToCdx => "spdx3-to-cyclonedx"

def Direction.source : Direction → Sbom
  | .spdx2ToSpdx3 => .spdx2
  | .cdxToSpdx3 => .cdx
  | .spdx3ToSpdx2 | .spdx3ToCdx => .spdx3

def Direction.target : Direction → Sbom
  | .spdx2ToSpdx3 | .cdxToSpdx3 => .spdx3
  | .spdx3ToSpdx2 => .spdx2
  | .spdx3ToCdx => .cdx

inductive Back where
  | json (j : Json)
  | graph (g : Graph)

def Direction.back (d : Direction) (ctx : Spdx3.JsonLd.Context) (text : String) : Except String Back := do
  let j ← Json.parse text
  let convertedBack (b : Option Json) : Except String Back :=
    match b with
    | some j => .ok (.json j)
    | none => throw "a subject is a literal"
  match d with
  | .spdx2ToSpdx3 => convertedBack (backToSpdx2 (← Spdx3.JsonLd.read ctx j).toList)
  | .cdxToSpdx3 => convertedBack (backToCdx (← Spdx3.JsonLd.read ctx j).toList)
  | .spdx3ToSpdx2 => return .graph (backFromSpdx2 (← Spdx2.Json.Doc.read (← Json.ofLean j)))
  | .spdx3ToCdx => match ← Cdx.Json.ofJson j with
    | .obj fields => return .graph (backFromCdx fields)
    | _ => throw "not an object"

structure Renamed where
  original : String
  converted : String

def termOf (key : String) : Term :=
  if "_:".isPrefixOf key then .bnode (key.drop 2).toString else .iri key

def Back.document (ctx : Spdx3.JsonLd.Context) (renamed : List Renamed) : Back → Json
  | .json j => j
  | .graph g => graphJson ctx (.ofList (renamed.map fun r => (termOf r.converted, termOf r.original))) g

structure Unread where
  kind : String
  location : String
  original : Json
  detail : String

structure File where
  direction : Direction
  sourceSerialization : String
  inputId : String
  inputSha256 : String
  contentSha256 : Option String
  outputId : String
  outputSha256 : String
  givesInputBack : Bool
  renamed : List Renamed
  losses : Losses
  unread : List Unread

def File.restore (f : File) (ctx : Spdx3.JsonLd.Context) (outputMatches : Bool) (b : Back) : Except String Restored :=
  LossList.restore f.direction.source.format f.losses outputMatches (b.document ctx f.renamed)

structure Kind where
  name : String
  meaning : String

def otherForm : Kind :=
  { name := "other-form", meaning := "The reverse conversion writes this value in another place or in another form." }

def otherValue : Kind :=
  { name := "other-value", meaning := "The output does not hold this value, and the reverse conversion writes another one." }

def notReturned : Kind :=
  { name := "not-returned", meaning := "The reverse conversion writes no text of this value." }

def heldByOutput : List Place := [⟨root, ["dataLicense"], false⟩, ⟨root, ["specVersion"], false⟩]

def contentDigest (j : Json) : String := Convert.Sha256.digest (contentText j).toUTF8

def File.isInput (f : File) (document : Json) : Bool := f.contentSha256 == some (contentDigest document)

def File.lossCounts (f : File) : List (String × Nat) :=
  let kinds := (f.losses.entries.filter (·.original.isSome)).map (·.kind) ++ f.unread.map (·.kind)
  let counts : Std.HashMap String Nat := kinds.foldl (init := ∅) fun m k => m.insert k (m.getD k 0 + 1)
  counts.toList.mergeSort fun a b => a.1 ≤ b.1

def File.lossCountsWithoutOtherForm (f : File) : List (String × Nat) := f.lossCounts.filter (·.1 != otherForm.name)

def File.total (f : File) : Nat := (f.lossCountsWithoutOtherForm.map (·.2)).sum

def keyOrder : List String :=
  ["version", "tool", "toolVersion", "from", "to", "input", "output", "givesInputBack", "summary", "renamed",
   "convertedOnly", "losses", "unread", "format", "serialization", "documentId", "sha256", "contentSha256", "total", "byKind", "kind",
   "action", "location", "element", "field", "original", "originalElement", "converted", "convertedElement", "detail"]

def File.toJson (f : File) : Json :=
  let format (s : Sbom) (serialization : String) : Json :=
    .mkObj [("format", .str s.name.1), ("version", .str s.name.2), ("serialization", .str serialization)]
  let document (id sha : String) : Json := .mkObj [("documentId", .str id), ("sha256", .str sha)]
  let written := if f.direction.target == .spdx3 then "JSON-LD" else "JSON"
  .mkObj [("version", (formatVersion : Nat)), ("tool", "bomsmith"), ("toolVersion", .str toolVersion),
    ("from", format f.direction.source f.sourceSerialization), ("to", format f.direction.target written),
    ("input", .mkObj ([("documentId", .str f.inputId), ("sha256", .str f.inputSha256)] ++
      (f.contentSha256.map fun d => ("contentSha256", Json.str d)).toList)), ("output", document f.outputId f.outputSha256),
    ("givesInputBack", .bool f.givesInputBack),
    ("summary", .mkObj [("total", (f.total : Nat)), ("byKind", .mkObj (f.lossCounts.map fun (k, n) => (k, (n : Nat))))]),
    ("renamed", .arr (f.renamed.map fun r => .mkObj [("original", .str r.original), ("converted", .str r.converted)]).toArray),
    ("convertedOnly", .arr (f.losses.convertedOnly.map Json.str).toArray),
    ("losses", .arr (f.losses.entries.map (·.toJson)).toArray),
    ("unread", .arr (f.unread.map fun u => .mkObj [("kind", .str u.kind), ("location", .str u.location),
      ("original", u.original), ("detail", .str u.detail)]).toArray)]

def File.text (f : File) : String := Spdx3.JsonLd.render keyOrder f.toJson ++ "\n"

def fileLimits : Json.Limits :=
  let input : Json.Limits := {}
  { input with depth := 3 * input.depth, stringBytes := 2 * input.stringBytes, names := 2 * input.names }

def File.ofText (text : String) : Except String File := do
  fileLimits.checkText text
  let j ← Json.parse text
  let version ← j.getObjValAs? Nat "version"
  unless version == formatVersion do throw s!"the version {version} of the loss list is not known"
  let list {α : Type} (key : String) (read : Json → Except String α) : Except String (List α) := do
    (← (← j.getObjVal? key).getArr?).toList.mapM read
  let formatOf (key : String) : Except String (String × String) := do
    let f ← j.getObjVal? key
    return (← f.getObjValAs? String "format", ← f.getObjValAs? String "version")
  let (source, target) := (← formatOf "from", ← formatOf "to")
  let some direction := Direction.all.find? fun d => d.source.name == source && d.target.name == target
    | throw s!"no conversion from {source.1} {source.2} to {target.1} {target.2}"
  let (input, output) := (← j.getObjVal? "input", ← j.getObjVal? "output")
  return {
    direction, sourceSerialization := ← (← j.getObjVal? "from").getObjValAs? String "serialization"
    inputId := ← input.getObjValAs? String "documentId", inputSha256 := ← input.getObjValAs? String "sha256"
    contentSha256 := (input.getObjValAs? String "contentSha256").toOption
    outputId := ← output.getObjValAs? String "documentId", outputSha256 := ← output.getObjValAs? String "sha256"
    givesInputBack := ← j.getObjValAs? Bool "givesInputBack"
    renamed := ← list "renamed" fun r => return ⟨← r.getObjValAs? String "original", ← r.getObjValAs? String "converted"⟩
    losses := { convertedOnly := ← list "convertedOnly" (·.getStr?), entries := ← list "losses" Entry.ofJson }
    unread := ← list "unread" fun u => return { kind := ← u.getObjValAs? String "kind", location := ← u.getObjValAs? String "location",
                                                original := ← u.getObjVal? "original", detail := ← u.getObjValAs? String "detail" } }

structure Reason where
  element : String
  field : String
  kind : String
  detail : String
  namedStrings : List String := []

def synthesized : Kind :=
  { name := "synthesized", meaning := "The input does not have this value. The conversion or the reverse conversion adds it." }

structure ReasonKey where
  element : Option String
  field : Option String
  namedString : Option String := none
  deriving BEq, Hashable

structure Reasons where
  byPlace : Std.HashMap ReasonKey (String × String)

def Reasons.of (reasons : List Reason) : Reasons where
  byPlace := reasons.foldl (init := ∅) fun m r =>
    let keys := (r.namedStrings.map fun (s : String) => ReasonKey.mk r.element r.field s) ++
      [⟨r.element, r.field, none⟩, ⟨r.element, none, none⟩, ⟨none, r.field, none⟩]
    keys.foldl (init := m) fun m k => m.insertIfNew k (r.kind, r.detail)

partial def strings : Json → List String
  | .str s => [s]
  | .arr xs => xs.toList.flatMap strings
  | .obj kvs => kvs.toList.flatMap fun (_, v) => strings v
  | _ => []

def Reasons.explain (reasons : Reasons) (format : Format) (returned : Std.HashSet String) (place : Place) (original converted : Option Json) : String × String :=
  match original with
  | none => (synthesized.name, synthesized.meaning)
  | some json =>
    let ofElement (id : String) := [ReasonKey.mk id "" none, ⟨id, none, none⟩]
    let fields := place.path.map fun k => (place.element, k)
    let named := match json with
      | .str s => if s.isEmpty then [] else ofElement s
      | _ => []
    let candidates := (format.identifier? json).toList.flatMap ofElement ++
      (fields.flatMap fun (e, k) => (strings json).map fun (s : String) => ReasonKey.mk e k s) ++ (fields.map fun (e, k) => ReasonKey.mk e k none) ++ named ++
      [⟨place.element, "", none⟩] ++ place.path.reverse.map fun (k : String) => ReasonKey.mk none k none
    let texts := strings json
    let unexplained :=
      if heldByOutput.contains place then otherForm
      else if converted.isSome then otherValue
      else if !texts.isEmpty && texts.all (fun s => s.isEmpty || !returned.contains s) then notReturned
      else otherForm
    (candidates.findSome? reasons.byPlace.get?).getD (unexplained.name, unexplained.meaning)

structure Conversion where
  direction : Direction
  sourceSerialization : String
  inputText : String
  inputId : String
  outputText : String
  outputId : String
  input : Back
  knownNames : Thunk Names := .mk fun _ => ∅
  declaresLoss : Bool := false
  reasons : Thunk (List Reason) := .mk fun _ => []
  unread : List Unread

def Conversion.file (c : Conversion) (ctx : Spdx3.JsonLd.Context) : Except String File := do
  let back ← c.direction.back ctx c.outputText
  let renamed : List Renamed := match c.input, back with
    | .graph g, .graph b =>
      let iris : List (Term × Term) := (matchNodes c.knownNames.get g b).toList.map fun (original, converted) => (converted, original)
      let creation := (matchCreationInfos (withContentLabels g) (withContentLabels (rename (.ofList iris) b))).toList
      ((iris ++ creation).map fun (converted, original) => ⟨original.key, converted.key⟩).mergeSort fun a b => a.original ≤ b.original
    | _, _ => []
  let input := c.input.document ctx []
  let format := c.direction.source.format
  let backDocument := back.document ctx renamed
  let returned := Std.HashSet.ofList (strings backDocument)
  let losses := LossList.losses format input backDocument ((Reasons.of c.reasons.get).explain format returned)
  let exact := c.unread.isEmpty && match c.input with
    | .graph g => labelsAreExact g
    | .json _ => true
  let file : File :=
    { direction := c.direction, sourceSerialization := c.sourceSerialization, renamed, losses, unread := c.unread
      inputId := c.inputId, inputSha256 := Convert.Sha256.digest c.inputText.toUTF8
      contentSha256 := if exact then some (contentDigest (format.normal input)) else none
      outputId := c.outputId, outputSha256 := Convert.Sha256.digest c.outputText.toUTF8, givesInputBack := false }
  let givesInputBack := match File.ofText file.text >>= (·.restore ctx true back) with
    | .ok restored => file.isInput restored.document
    | .error _ => false
  return { file with givesInputBack }

end Bomsmith.LossList
