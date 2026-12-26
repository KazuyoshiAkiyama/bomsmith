import Bomsmith.Cdx.Json
import Bomsmith.Json.Limits
import Bomsmith.Convert.Hash
import Bomsmith.CdxToSpdx3.Time
import Bomsmith.Spdx2To3.Build
import Bomsmith.Spdx3To2.MakeValid

/-!
The input of the conversion from CycloneDX to SPDX 3: the components, the services, and the
vulnerabilities, each with its IRI. The rules read the JSON value and not `Cdx.Json.Doc`, because a key that the model does not
hold must reach the output too.
-/

namespace Bomsmith.CdxToSpdx3

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Convert

def digest (parts : List String) : String := hash16 (parts.map fun s => s!"{s.utf8ByteSize}:{s}")

structure RawComponent where
  pointer : String
  hashedInName : String := pointer
  fields : O
  children : List String
  underMetadata : Bool

mutual
def flatten (key pointer : String) (underMetadata : Bool) : Tree O → List RawComponent
  | .node o cs =>
    { pointer, fields := o, underMetadata,
      children := (List.range (cs.getD []).length).map fun i => s!"{pointer}/{key}/{i}" } ::
      flattenChildren key pointer underMetadata cs
def flattenChildren (key pointer : String) (underMetadata : Bool) : Option (List (Tree O)) → List RawComponent
  | none => []
  | some ts => flattenList key s!"{pointer}/{key}/" underMetadata 0 ts
def flattenList (key path : String) (underMetadata : Bool) (i : Nat) : List (Tree O) → List RawComponent
  | [] => []
  | t :: ts => flatten key (path ++ toString i) underMetadata t ++ flattenList key path underMetadata (i + 1) ts
end

def readTreeOf (key : String) : V → R (Tree O) := Tree.read key .ok

def readTree : V → R (Tree O) := readTreeOf "components"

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

def topTrees (key : String) (o : O) : List (Tree O) :=
  (listOf (o.get? key)).filterMap fun v => (readTreeOf key v).toOption

def topComponents : O → List (Tree O) := topTrees "components"

def rawComponents (o : O) : List RawComponent :=
  (match (objOf (o.get? "metadata")).get? "component" with
   | some v => ((readTree v).toOption.map (flatten "components" "/metadata/component" true)).getD []
   | none => []) ++
  flattenList "components" "/components/" false 0 (topComponents o)

def orderFreeNamesOfTopServices (o : O) : Std.HashMap String String :=
  .ofList ((listOf (o.get? "services")).zipIdx.map fun (v, i) => (toString i, (toJson v).compress))

def withOrderFreeName (names : Std.HashMap String String) (r : RawComponent) : RawComponent :=
  match r.pointer.splitOn "/" with
  | "" :: "services" :: i :: rest@(_ :: _) => { r with hashedInName := digest ((names.getD i "") :: rest) }
  | _ => r

def rawServices (o : O) : List RawComponent :=
  (flattenList "services" "/services/" false 0 (topTrees "services" o)).map (withOrderFreeName (orderFreeNamesOfTopServices o))

def rawVulnerability (v : V) (i : Nat) : RawComponent :=
  { pointer := s!"/vulnerabilities/{i}", hashedInName := (toJson v).compress, fields := objOf (some v),
    children := [], underMetadata := false }

def rawVulnerabilities (o : O) : List RawComponent :=
  (listOf (o.get? "vulnerabilities")).zipIdx.map fun (v, i) => rawVulnerability v i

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
  isTopLevel : Bool
  namedByRef : Bool

structure Service where
  iri : String
  fields : O
  isNested : Bool

structure VulnerabilityElement where
  iri : String
  fields : O

structure ElementRef where
  iri : String
  holdsRef : Bool

structure Ctx where
  fields : O
  nsBase : String
  components : List Component
  services : List Service
  vulnerabilities : List VulnerabilityElement
  elementOfRef : Std.HashMap String ElementRef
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
  let unnamed := (r, "bomsmith-" ++ digest [r.hashedInName], false)
  match strOf r.fields "bom-ref" with
  | some ref =>
    let name := percentEncode ref
    if reservedPrefixes.any (·.isPrefixOf ref) || acc.2.contains ref ||
        (nsBase ++ name).utf8ByteSize > ({} : Limits).idBytes then
      (unnamed :: acc.1, acc.2)
    else ((r, name, true) :: acc.1, acc.2.insert ref)
  | none => (unnamed :: acc.1, acc.2)

def nameAll (nsBase : String) (seen : Std.HashSet String) (raw : List RawComponent) : Named :=
  raw.foldl (nameStep nsBase) ([], seen)

def Ctx.within (nsBase : String) (fields : O) : Ctx :=
  let named := nameAll nsBase ∅ (rawComponents fields)
  let services := nameAll nsBase named.2 (rawServices fields)
  let vulnerabilities := (nameAll nsBase services.2 (rawVulnerabilities fields)).1.reverse
  let components := named.1.reverse
  let iriOfPointer : Std.HashMap String String :=
    components.foldl (init := ∅) fun m (r, name, _) => m.insert r.pointer (nsBase ++ name)
  { fields, nsBase, iriOfPointer,
    components := components.map fun (r, name, namedByRef) =>
      { iri := nsBase ++ name, fields := r.fields, isFile := strOf r.fields "type" == some "file",
        children := r.children.filterMap iriOfPointer.get?, underMetadata := r.underMetadata,
        isTopLevel := !r.underMetadata && (r.pointer.splitOn "/").length == 3, namedByRef },
    services := services.1.reverse.map fun (r, name, _) =>
      { iri := nsBase ++ name, fields := r.fields, isNested := (r.pointer.splitOn "/").length > 3 },
    vulnerabilities := vulnerabilities.map fun (r, name, _) => { iri := nsBase ++ name, fields := r.fields },
    elementOfRef := (components ++ services.1.reverse ++ vulnerabilities).foldl (init := ∅) fun m (r, name, namedByRef) =>
      match strOf r.fields "bom-ref" with
      | some ref => m.insertIfNew ref { iri := nsBase ++ name, holdsRef := namedByRef }
      | none => m }

def Ctx.of (fields : O) (inputName : String) : Ctx := .within (namespaceOf fields inputName) fields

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
