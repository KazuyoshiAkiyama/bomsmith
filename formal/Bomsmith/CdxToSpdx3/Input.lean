import Bomsmith.Cdx.Json
import Bomsmith.Json.Limits
import Bomsmith.Convert.Hash
import Bomsmith.CdxToSpdx3.Time
import Bomsmith.Spdx2To3.Build
import Bomsmith.Spdx3To2.MakeValid

/-!
The input of the conversion from CycloneDX to SPDX 3: the JSON objects that become elements, each with
its IRI. The rules read the JSON value and not `Cdx.Json.Doc`, because a key that the model does not
hold must reach the output too.
-/

namespace Bomsmith.CdxToSpdx3

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Convert

/-- `hash16` joins its parts with a character that a JSON string can hold. The lengths keep two lists apart. -/
def digest (parts : List String) : String := hash16 (parts.map fun s => s!"{s.utf8ByteSize}:{s}")

structure RawComponent where
  pointer : String
  fields : O
  children : List String
  underMetadata : Bool

mutual
def flatten (pointer : String) (underMetadata : Bool) : Tree O → List RawComponent
  | .node o cs =>
    { pointer, fields := o, underMetadata,
      children := (List.range (cs.getD []).length).map fun i => s!"{pointer}/components/{i}" } ::
      flattenChildren pointer underMetadata cs
def flattenChildren (pointer : String) (underMetadata : Bool) : Option (List (Tree O)) → List RawComponent
  | none => []
  | some ts => flattenList (pointer ++ "/components/") underMetadata 0 ts
def flattenList (path : String) (underMetadata : Bool) (i : Nat) : List (Tree O) → List RawComponent
  | [] => []
  | t :: ts => flatten (path ++ toString i) underMetadata t ++ flattenList path underMetadata (i + 1) ts
end

def readTree : V → R (Tree O) := Tree.read "components" .ok

def objOf (v : Option V) : O :=
  match v with
  | some (.obj o) => o
  | _ => []

def strOf (o : O) (key : String) : Option String :=
  match o.get? key with
  | some (.str s) => some s
  | _ => none

def listOf (v : Option V) : List V :=
  match v with
  | some (.arr xs) => xs
  | _ => []

def topComponents (o : O) : List (Tree O) :=
  (listOf (o.get? "components")).filterMap fun v => (readTree v).toOption

def rawComponents (o : O) : List RawComponent :=
  (match (objOf (o.get? "metadata")).get? "component" with
   | some v => ((readTree v).toOption.map (flatten "/metadata/component" true)).getD []
   | none => []) ++
  flattenList "/components/" false 0 (topComponents o)

def hexDigit (n : Nat) : Char := "0123456789ABCDEF".toList.getD n '0'

/-- RFC 3986 §2.1. Only an unreserved character stays, so two names give two texts. -/
def percentEncode (s : String) : String :=
  String.ofList <| s.toUTF8.toList.flatMap fun b =>
    let c := Char.ofNat b.toNat
    if b < 128 && (c.isAlphanum || c == '-' || c == '.' || c == '_' || c == '~') then [c]
    else ['%', hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)]

def reservedPrefixes : List String := ["bomsmith-", "SPDXRef-", "LicenseRef-"]

structure Component where
  iri : String
  fields : O
  isFile : Bool
  children : List String
  underMetadata : Bool
  namedByRef : Bool

structure Ctx where
  fields : O
  nsBase : String
  components : List Component
  iriOfPointer : Std.HashMap String String

def Ctx.metadata (c : Ctx) : O := objOf (c.fields.get? "metadata")
def Ctx.local (c : Ctx) (name : String) : String := c.nsBase ++ name
def Ctx.docIri (c : Ctx) : String := c.local "SPDXRef-DOCUMENT"
def Ctx.sbomIri (c : Ctx) : String := c.local "SPDXRef-Sbom"
def Ctx.generated (c : Ctx) (parts : List String) : String := c.local ("bomsmith-" ++ digest parts)

def isHex (s : String) : Bool := s.all fun ch => ch.isDigit || ('a' ≤ ch && ch ≤ 'f') || ('A' ≤ ch && ch ≤ 'F')

def isUuidUrn (s : String) : Bool :=
  "urn:uuid:".isPrefixOf s &&
    let groups := ((s.drop 9).toString).splitOn "-"
    groups.map (·.length) == [8, 4, 4, 4, 12] && groups.all isHex

def namespaceOf (fields : O) (inputName : String) : String :=
  match strOf fields "serialNumber" with
  | some s => if isUuidUrn s then s ++ "#" else s!"urn:bomsmith:cdx:{digest [inputName]}#"
  | none => s!"urn:bomsmith:cdx:{digest [inputName]}#"

abbrev Named := List (RawComponent × String × Bool) × Std.HashSet String

def nameStep (nsBase : String) (acc : Named) (r : RawComponent) : Named :=
  let byPosition := (r, "bomsmith-" ++ digest [r.pointer], false)
  match strOf r.fields "bom-ref" with
  | some ref =>
    let name := percentEncode ref
    if reservedPrefixes.any (·.isPrefixOf ref) || acc.2.contains ref ||
        (nsBase ++ name).utf8ByteSize > ({} : Limits).idBytes then
      (byPosition :: acc.1, acc.2)
    else ((r, name, true) :: acc.1, acc.2.insert ref)
  | none => (byPosition :: acc.1, acc.2)

def nameComponents (nsBase : String) (raw : List RawComponent) : List (RawComponent × String × Bool) :=
  (raw.foldl (nameStep nsBase) ([], ∅)).1.reverse

def Ctx.of (fields : O) (inputName : String) : Ctx :=
  let nsBase := namespaceOf fields inputName
  let named := nameComponents nsBase (rawComponents fields)
  let iriOfPointer : Std.HashMap String String :=
    named.foldl (init := ∅) fun m (r, name, _) => m.insert r.pointer (nsBase ++ name)
  { fields, nsBase, iriOfPointer,
    components := named.map fun (r, name, namedByRef) =>
      { iri := nsBase ++ name, fields := r.fields, isFile := strOf r.fields "type" == some "file",
        children := r.children.filterMap iriOfPointer.get?, underMetadata := r.underMetadata, namedByRef } }

inductive Owner where
  | document
  | metadata
  | component (c : Component)

structure Item where
  owner : Owner
  key : String
  value : V

def itemsOf (owner : Owner) (fields : O) : List Item := fields.map fun (k, v) => ⟨owner, k, v⟩

def items (c : Ctx) : List Item :=
  itemsOf .document c.fields ++ itemsOf .metadata c.metadata ++
  c.components.flatMap fun x => itemsOf (.component x) x.fields

end Bomsmith.CdxToSpdx3
