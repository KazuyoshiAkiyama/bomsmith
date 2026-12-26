import Bomsmith.LossList.Explain

/-! `docs/loss-list.md`, "The file". -/

namespace Bomsmith.LossList.Schema

open Lean (Json)

def strs (l : List String) : Json := .arr (l.map Json.str).toArray
def text : Json := .mkObj [("type", "string")]
def array (items : Json) : Json := .mkObj [("type", "array"), ("items", items)]

def object (properties : List (String × Json)) (optional : List String := []) (more : List (String × Json) := []) : Json :=
  .mkObj ([("type", .str "object"), ("additionalProperties", .bool false),
    ("required", strs ((properties.map (·.1)).filter (!optional.contains ·))), ("properties", .mkObj properties)] ++ more)

def has (keys : List String) : Json := .mkObj [("required", strs keys)]
def hasOne (key : String) : Json := .mkObj [("oneOf", .arr #[has [key], has [key ++ "Element"]])]
def hasNone (key : String) : Json :=
  .mkObj [("not", .mkObj [("anyOf", .arr #[has [key], has [key ++ "Element"]])])]

def kinds : List Kind :=
  let all := Direction.all.flatMap (·.kinds)
  (all.map (·.name)).eraseDups.map fun n =>
    ⟨n, " ".intercalate ((all.filter (·.name == n)).map (·.meaning)).eraseDups⟩

def actionRule (action : String) (original converted : Json) : Json :=
  .mkObj [("if", .mkObj [("properties", .mkObj [("action", .mkObj [("const", .str action)])])]),
    ("then", .mkObj [("allOf", .arr #[original, converted])])]

def kindRule (k : Kind) : Json :=
  .mkObj [("if", .mkObj [("properties", .mkObj [("kind", .mkObj [("const", .str k.name)])])]),
    ("then", .mkObj [("description", .str k.meaning)])]

def kind : Json := .mkObj [("enum", strs (kinds.map (·.name)))]

def any (description : String) : Json := .mkObj [("description", .str description)]
def described (j : Json) (description : String) : Json := j.mergeObj (any description)

def entry : Json :=
  object [("kind", kind), ("action", .mkObj [("enum", strs ["dropped", "rewritten", "synthesized"])]),
    ("location", object [("element", described text "The identifier of the element, or an empty string for the document."),
      ("field", described text "A JSON Pointer from the element. It ends with /- for one member of an array.")]),
    ("original", any "The value of the input."),
    ("originalElement", described text "The identifier of the element that the input has here."),
    ("converted", any "The value of the reconverted document."),
    ("convertedElement", described text "The identifier of the element that the reconverted document has here."),
    ("detail", text)]
    ["original", "originalElement", "converted", "convertedElement"]
    [("allOf", .arr ([actionRule "dropped" (hasOne "original") (hasNone "converted"),
        actionRule "rewritten" (hasOne "original") (hasOne "converted"),
        actionRule "synthesized" (hasNone "original") (hasOne "converted")] ++ kinds.map kindRule).toArray)]

def format : Json :=
  let sboms := (Direction.all.flatMap fun d => [d.source.name, d.target.name]).eraseDups
  object [("format", .mkObj [("enum", strs (sboms.map (·.1)).eraseDups)]),
    ("version", .mkObj [("enum", strs (sboms.map (·.2)))]),
    ("serialization", .mkObj [("enum", strs ["JSON", "JSON-LD", "tag-value"])])]

def digest : Json := .mkObj [("type", "string"), ("pattern", "^[0-9a-f]{64}$")]
def document : Json := object [("documentId", text), ("sha256", digest)]
def input : Json :=
  object [("documentId", text), ("sha256", digest),
    ("contentSha256", described digest "The SHA-256 of the content of the input. It is absent when the restored document can differ from the input.")]
    (optional := ["contentSha256"])

def count (least : Nat) : Json := .mkObj [("type", "integer"), ("minimum", (least : Nat))]

def schema : Json :=
  object [("version", .mkObj [("const", (formatVersion : Nat))]), ("tool", .mkObj [("const", "bomsmith")]), ("toolVersion", text),
    ("from", format), ("to", format), ("input", input), ("output", document),
    ("givesInputBack", described (.mkObj [("type", "boolean")])
      "Whether the output and this file give the input back, but for the order and the repetition of values."),
    ("summary", object [("total", count 0),
      ("byKind", .mkObj [("type", "object"), ("additionalProperties", count 1)])]),
    ("renamed", described (array (object [("original", text), ("converted", text)]))
      "The elements that have another identifier in the reconverted document."),
    ("convertedOnly", described (array text)
      "The identifiers that the reconverted document has and the input does not have exactly once."),
    ("losses", array entry),
    ("unread", described (array (object [("kind", kind), ("location", text), ("original", any "The value of the input."), ("detail", text)]))
      "The parts of the input that the conversion does not read and the restoration does not give back.")]
    [] [("$schema", "https://json-schema.org/draft/2020-12/schema"),
      ("title", .str s!"bomsmith loss list, version {formatVersion}"),
      ("description", "A new kind is a compatible change. A change of the meaning of a kind or of a member raises version.")]

def schemaText : String :=
  Spdx3.JsonLd.render ["$schema", "title", "description", "type", "additionalProperties",
    "required", "properties", "allOf", "if", "then"] schema ++ "\n"

end Bomsmith.LossList.Schema
