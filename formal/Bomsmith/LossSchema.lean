import Bomsmith.LossFile
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Report

/-!
The JSON Schema (draft 2020-12, https://json-schema.org/draft/2020-12/schema) of the loss
list file, which `oracle loss-list-schema` prints and `schema/loss-list.schema.json` holds.
-/

namespace Bomsmith.LossSchema

open Lean (Json)
open Bomsmith.LossFile

def str (s : String) : Json := Json.str s
def strs (l : List String) : Json := Json.arr (l.map Json.str).toArray
def obj (kvs : List (String × Json)) : Json := Json.mkObj kvs

structure KindRow where
  name : String
  actions : List Action
  meaning : String

def toSpdx3Rows : List KindRow :=
  Spdx2To3.LossKind.all.map fun k =>
    { name := k.name, meaning := k.meaning,
      actions := if Spdx2To3.mergedKinds.contains k then [.merged] else [.dropped, .rewritten] }

def toSpdx2Rows : List KindRow :=
  Spdx3To2.LossKind.all.map fun k =>
    { name := k.name, meaning := k.meaning,
      actions := if k == .generatedIdentifier then [.rewritten] else [.dropped] }

def mergeByName (all : List KindRow) : List KindRow :=
  (all.map (·.name)).eraseDups.map fun n =>
    let rs := all.filter (·.name == n)
    { name := n, actions := (rs.flatMap (·.actions)).eraseDups,
      meaning := " ".intercalate (rs.map (·.meaning)).eraseDups }

def rows : List KindRow :=
  mergeByName (toSpdx3Rows ++ toSpdx2Rows ++
    [{ name := Spdx3To2.synthesizedKind, actions := [.synthesized], meaning := Spdx3To2.synthesizedMeaning }])

def kindRule (r : KindRow) : Json :=
  obj [("if", obj [("properties", obj [("kind", obj [("const", str r.name)])])]),
       ("then", obj [("description", str r.meaning),
         ("properties", obj [("action", obj [("enum", strs (r.actions.map (·.name)))])])])]

def actionRule (a : Action) (converted : Option Bool) : Json :=
  let then_ := match converted with
    | some true => obj [("required", strs ["converted"])]
    | some false => obj [("not", obj [("required", strs ["converted"])])]
    | none => obj []
  obj [("if", obj [("properties", obj [("action", obj [("const", str a.name)])])]), ("then", then_)]

def format : Json :=
  obj [("type", str "object"), ("additionalProperties", false),
       ("required", strs ["format", "version", "serialization"]),
       ("properties", obj [("format", obj [("const", str "SPDX")]),
         ("version", obj [("enum", strs ["2.3", "3.0.1"])]),
         ("serialization", obj [("enum", strs ["JSON", "JSON-LD", "tag-value"])])])]

def document : Json :=
  obj [("type", str "object"), ("additionalProperties", false),
       ("required", strs ["documentId", "sha256"]),
       ("properties", obj [("documentId", obj [("type", str "string")]),
         ("sha256", obj [("type", str "string"), ("pattern", str "^[0-9a-f]{64}$")])])]

def entry : Json :=
  obj [("type", str "object"), ("additionalProperties", false),
       ("required", strs ["kind", "action", "count", "location", "restorable", "detail"]),
       ("properties", obj [
         ("kind", obj [("enum", strs (rows.map (·.name)))]),
         ("action", obj [("enum", strs (([.dropped, .rewritten, .merged, .synthesized] : List Action).map (·.name)))]),
         ("count", obj [("type", str "integer"), ("minimum", (1 : Nat)),
           ("description", str "How many losses the entry stands for. They are equal in every other member.")]),
         ("location", obj [("type", str "object"), ("additionalProperties", false),
           ("required", strs ["elementId", "field"]),
           ("properties", obj [("elementId", obj [("type", str "string")]),
             ("field", obj [("type", str "string")])])]),
         ("original", obj [("description", str "The value of the field in the input, as JSON; null when the input has no such field.")]),
         ("converted", obj [("description", str "What the output holds at the location, in the form of the output.")]),
         ("restorable", obj [("type", str "boolean")]),
         ("detail", obj [("type", str "string")])]),
       ("allOf", Json.arr ((rows.map kindRule ++
         [actionRule .dropped (some false), actionRule .rewritten (some true),
          actionRule .synthesized (some true), actionRule .merged none]).toArray))]

def schema : Json :=
  obj [("$schema", str "https://json-schema.org/draft/2020-12/schema"),
       ("title", str s!"bomsmith loss list file, version {formatVersion}"),
       ("description", str "A new kind is a compatible change. A change of the meaning of a kind or of a member raises version."),
       ("type", str "object"), ("additionalProperties", false),
       ("required", strs ["version", "tool", "toolVersion", "from", "to", "input", "output", "summary", "losses"]),
       ("properties", obj [
         ("version", obj [("const", (formatVersion : Nat))]),
         ("tool", obj [("const", str "bomsmith")]),
         ("toolVersion", obj [("type", str "string")]),
         ("from", format), ("to", format), ("input", document), ("output", document),
         ("summary", obj [("type", str "object"), ("additionalProperties", false),
           ("required", strs ["total", "byKind"]),
           ("properties", obj [("total", obj [("type", str "integer"), ("minimum", (0 : Nat))]),
             ("byKind", obj [("type", str "object"),
               ("additionalProperties", obj [("type", str "integer"), ("minimum", (1 : Nat))])])])]),
         ("losses", obj [("type", str "array"), ("items", entry)])])]

def text : String :=
  Spdx3.JsonLd.render ["$schema", "title", "description", "type", "additionalProperties",
    "required", "properties", "allOf", "if", "then"] schema ++ "\n"

end Bomsmith.LossSchema
