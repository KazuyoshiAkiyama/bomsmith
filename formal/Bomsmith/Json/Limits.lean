import Lean.Data.Json
import Std.Data.HashSet

namespace Bomsmith.Json

open Lean (Json)

structure Limits where
  depth : Nat := 64
  stringBytes : Nat := 4 * 1024 * 1024
  idBytes : Nat := 32768
  nameBytes : Nat := 1024
  numberChars : Nat := 64
  properties : Nat := 256
  types : Nat := 100
  names : Nat := 4096
  elements : Nat := 8 * 1024 * 1024

private def exceeds {α : Type} (what : String) (limit : Nat) (place : String) : Except String α :=
  .error s!"{place}: more than {limit} {what}"

/-- The limits that a check must hold before the parser runs: the parser takes time that grows with
the square of the digits, and its stack grows with the depth. -/
def Limits.checkText (l : Limits) (text : String) : Except String Unit := do
  let bytes := text.toUTF8
  let mut depth := 0
  let mut number := 0
  let mut inString := false
  let mut escaped := false
  for h : i in [0:bytes.size] do
    let c := Char.ofNat (bytes[i]'(Membership.get_elem_helper h rfl)).toNat
    if inString then
      if escaped then escaped := false
      else if c == '\\' then escaped := true
      else if c == '"' then inString := false
    else if c.isDigit || c == '-' || (number > 0 && (c == '+' || c == '.' || c == 'e' || c == 'E')) then
      number := number + 1
      if number > l.numberChars then exceeds "characters in a number" l.numberChars s!"offset {i}"
    else
      number := 0
      if c == '"' then inString := true
      else if c == '{' || c == '[' then
        depth := depth + 1
        if depth > l.depth then exceeds "levels" l.depth s!"offset {i}"
      else if c == '}' || c == ']' then depth := depth - 1

def idNames : List String := ["spdxId", "@id", "SPDXID", "documentNamespace", "bom-ref", "serialNumber"]

def typeNames : List String := ["type", "@type"]

def elementLists : List String := ["@graph", "packages", "files", "snippets", "components", "services", "vulnerabilities"]

private def pointer (path : List String) : String :=
  if path.isEmpty then "the document" else
  String.join (path.reverse.map fun k => "/" ++ (k.replace "~" "~0").replace "/" "~1")

def Limits.checkString (l : Limits) (place s : String) : Except String Unit :=
  if s.utf8ByteSize > l.stringBytes then exceeds "bytes in a string" l.stringBytes place else .ok ()

/-- For text that `String.toNat?` reads, which takes time that grows with the square of the digits. -/
def Limits.checkDigits (l : Limits) (place s : String) : Except String Unit :=
  if (s.split fun c => !(c.isDigit || c == '_')).any (·.utf8ByteSize > l.numberChars) then
    exceeds "characters in a number" l.numberChars place
  else .ok ()

private partial def checkValue (l : Limits) (path : List String) (seen : Std.HashSet String) :
    Json → Except String (Std.HashSet String)
  | .str s => do
    l.checkString (pointer path) s
    if s.utf8ByteSize > l.idBytes && path.head?.any idNames.contains then
      exceeds "bytes in an identifier" l.idBytes (pointer path)
    return seen
  | .arr xs => do
    if xs.size > l.types && path.head?.any typeNames.contains then
      exceeds "items in a list of types" l.types (pointer path)
    let mut seen := seen
    for x in xs, i in [0:xs.size] do seen ← checkValue l (toString i :: path) seen x
    return seen
  | .obj kvs => do
    if kvs.size > l.properties then exceeds "properties in an object" l.properties (pointer path)
    let mut seen := seen
    for (k, v) in kvs do
      if k.utf8ByteSize > l.nameBytes then exceeds "bytes in a property name" l.nameBytes (pointer path)
      seen := seen.insert k
      if seen.size > l.names then exceeds "different property names" l.names (pointer path)
      seen ← checkValue l (k :: path) seen v
    return seen
  | _ => return seen

def Limits.checkJson (l : Limits) (j : Json) : Except String Unit := do
  let elements := (elementLists.map fun k => ((j.getObjValD k).getArr?.toOption.getD #[]).size).sum
  if elements > l.elements then exceeds "elements" l.elements "the document"
  discard (checkValue l [] ∅ j)

/-- Reads the JSON text of an SBOM (B39 of `docs/open-questions.md`). -/
def parseSbom (text : String) (l : Limits := {}) : Except String Json := do
  l.checkText text
  let j ← Json.parse text
  l.checkJson j
  return j

end Bomsmith.Json
