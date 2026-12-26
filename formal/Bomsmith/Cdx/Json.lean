import Bomsmith.Json.Tree

/-!
The CycloneDX 1.6 document as its JSON serialization holds it (JSON schema,
https://github.com/CycloneDX/specification tag `1.6`, `schema/bom-1.6.schema.json`).
-/

namespace Bomsmith.Cdx.Json

open Bomsmith.Json

abbrev V := JV Lean.JsonNumber

abbrev O := Obj Lean.JsonNumber

def dropTrailingZeros (mantissa : Int) : Nat → Lean.JsonNumber
  | 0 => ⟨mantissa, 0⟩
  | places + 1 =>
    if mantissa == 0 then ⟨0, 0⟩
    else if mantissa % 10 == 0 then dropTrailingZeros (mantissa / 10) places else ⟨mantissa, places + 1⟩

def ofJson : Lean.Json → R V := ofLeanWith fun n => .ok (dropTrailingZeros n.mantissa n.exponent)

def toJson : V → Lean.Json := toLeanWith id

def str (s : String) : V := .str s

structure Hash where
  alg : String
  content : String
  deriving BEq, Repr, Inhabited

def Hash.fields (h : Hash) : O :=
  Obj.cat
  [wReq "alg" (str h.alg),
   wReq "content" (str h.content)]

def Hash.write (h : Hash) : V := .obj h.fields

def Hash.readObj (o : O) : R Hash := do
  return { alg := ← rReq o "alg" asStr, content := ← rReq o "content" asStr }

def Hash.read (v : V) : R Hash := asObj v >>= Hash.readObj

structure Property where
  name : String
  value : Option String := none
  deriving BEq, Repr, Inhabited

def Property.fields (p : Property) : O :=
  Obj.cat
  [wReq "name" (str p.name),
   wOpt "value" str p.value]

def Property.write (p : Property) : V := .obj p.fields

def Property.readObj (o : O) : R Property := do
  return { name := ← rReq o "name" asStr, value := ← rOpt o "value" asStr }

def Property.read (v : V) : R Property := asObj v >>= Property.readObj

structure ExternalReference where
  url : String
  «type» : String
  comment : Option String := none
  hashes : Option (List Hash) := none
  deriving BEq, Repr, Inhabited

def ExternalReference.fields (e : ExternalReference) : O :=
  Obj.cat
  [wReq "url" (str e.url),
   wReq "type" (str e.type),
   wOpt "comment" str e.comment,
   wOpt "hashes" (arrOf Hash.write) e.hashes]

def ExternalReference.write (e : ExternalReference) : V := .obj e.fields

def ExternalReference.readObj (o : O) : R ExternalReference := do
  return { url := ← rReq o "url" asStr, type := ← rReq o "type" asStr,
           comment := ← rOpt o "comment" asStr, hashes := ← rOpt o "hashes" (asList Hash.read) }

def ExternalReference.read (v : V) : R ExternalReference := asObj v >>= ExternalReference.readObj

structure Contact where
  bomRef : Option String := none
  name : Option String := none
  email : Option String := none
  phone : Option String := none
  deriving BEq, Repr, Inhabited

def Contact.fields (c : Contact) : O :=
  Obj.cat
  [wOpt "bom-ref" str c.bomRef,
   wOpt "name" str c.name,
   wOpt "email" str c.email,
   wOpt "phone" str c.phone]

def Contact.write (c : Contact) : V := .obj c.fields

def Contact.readObj (o : O) : R Contact := do
  return { bomRef := ← rOpt o "bom-ref" asStr, name := ← rOpt o "name" asStr,
           email := ← rOpt o "email" asStr, phone := ← rOpt o "phone" asStr }

def Contact.read (v : V) : R Contact := asObj v >>= Contact.readObj

structure Organization where
  bomRef : Option String := none
  name : Option String := none
  address : Option V := none
  url : Option (List String) := none
  contact : Option (List Contact) := none
  deriving BEq, Repr, Inhabited

def Organization.fields (o : Organization) : O :=
  Obj.cat
  [wOpt "bom-ref" str o.bomRef,
   wOpt "name" str o.name,
   wOpt "address" ofAny o.address,
   wOpt "url" (arrOf str) o.url,
   wOpt "contact" (arrOf Contact.write) o.contact]

def Organization.write (o : Organization) : V := .obj o.fields

def Organization.readObj (o : O) : R Organization := do
  return { bomRef := ← rOpt o "bom-ref" asStr, name := ← rOpt o "name" asStr,
           address := ← rOpt o "address" asAny, url := ← rOpt o "url" (asList asStr),
           contact := ← rOpt o "contact" (asList Contact.read) }

def Organization.read (v : V) : R Organization := asObj v >>= Organization.readObj

structure License where
  bomRef : Option String := none
  id : Option String := none
  name : Option String := none
  acknowledgement : Option String := none
  text : Option V := none
  url : Option String := none
  licensing : Option V := none
  properties : Option (List Property) := none
  deriving BEq, Repr, Inhabited

def License.fields (l : License) : O :=
  Obj.cat
  [wOpt "bom-ref" str l.bomRef,
   wOpt "id" str l.id,
   wOpt "name" str l.name,
   wOpt "acknowledgement" str l.acknowledgement,
   wOpt "text" ofAny l.text,
   wOpt "url" str l.url,
   wOpt "licensing" ofAny l.licensing,
   wOpt "properties" (arrOf Property.write) l.properties]

def License.write (l : License) : V := .obj l.fields

def License.readObj (o : O) : R License := do
  return { bomRef := ← rOpt o "bom-ref" asStr, id := ← rOpt o "id" asStr,
           name := ← rOpt o "name" asStr, acknowledgement := ← rOpt o "acknowledgement" asStr,
           text := ← rOpt o "text" asAny, url := ← rOpt o "url" asStr,
           licensing := ← rOpt o "licensing" asAny,
           properties := ← rOpt o "properties" (asList Property.read) }

def License.read (v : V) : R License := asObj v >>= License.readObj

structure LicenseChoice where
  license : Option License := none
  expression : Option String := none
  acknowledgement : Option String := none
  bomRef : Option String := none
  deriving BEq, Repr, Inhabited

def LicenseChoice.fields (l : LicenseChoice) : O :=
  Obj.cat
  [wOpt "license" License.write l.license,
   wOpt "expression" str l.expression,
   wOpt "acknowledgement" str l.acknowledgement,
   wOpt "bom-ref" str l.bomRef]

def LicenseChoice.write (l : LicenseChoice) : V := .obj l.fields

def LicenseChoice.readObj (o : O) : R LicenseChoice := do
  return { license := ← rOpt o "license" License.read, expression := ← rOpt o "expression" asStr,
           acknowledgement := ← rOpt o "acknowledgement" asStr, bomRef := ← rOpt o "bom-ref" asStr }

def LicenseChoice.read (v : V) : R LicenseChoice := asObj v >>= LicenseChoice.readObj

structure ComponentData where
  «type» : String
  name : String
  bomRef : Option String := none
  mimeType : Option String := none
  supplier : Option Organization := none
  manufacturer : Option Organization := none
  authors : Option (List Contact) := none
  author : Option String := none
  publisher : Option String := none
  group : Option String := none
  version : Option String := none
  description : Option String := none
  scope : Option String := none
  hashes : Option (List Hash) := none
  licenses : Option (List LicenseChoice) := none
  copyright : Option String := none
  cpe : Option String := none
  purl : Option String := none
  omniborId : Option (List String) := none
  swhid : Option (List String) := none
  swid : Option V := none
  modified : Option Bool := none
  pedigree : Option V := none
  externalReferences : Option (List ExternalReference) := none
  evidence : Option V := none
  releaseNotes : Option V := none
  modelCard : Option V := none
  data : Option V := none
  cryptoProperties : Option V := none
  properties : Option (List Property) := none
  tags : Option (List String) := none
  signature : Option V := none
  deriving BEq, Repr, Inhabited

def ComponentData.fields (c : ComponentData) (children : Option V) : O :=
  Obj.cat
  [wReq "type" (str c.type),
   wReq "name" (str c.name),
   wOpt "bom-ref" str c.bomRef,
   wOpt "mime-type" str c.mimeType,
   wOpt "supplier" Organization.write c.supplier,
   wOpt "manufacturer" Organization.write c.manufacturer,
   wOpt "authors" (arrOf Contact.write) c.authors,
   wOpt "author" str c.author,
   wOpt "publisher" str c.publisher,
   wOpt "group" str c.group,
   wOpt "version" str c.version,
   wOpt "description" str c.description,
   wOpt "scope" str c.scope,
   wOpt "hashes" (arrOf Hash.write) c.hashes,
   wOpt "licenses" (arrOf LicenseChoice.write) c.licenses,
   wOpt "copyright" str c.copyright,
   wOpt "cpe" str c.cpe,
   wOpt "purl" str c.purl,
   wOpt "omniborId" (arrOf str) c.omniborId,
   wOpt "swhid" (arrOf str) c.swhid,
   wOpt "swid" ofAny c.swid,
   wOpt "modified" JV.bool c.modified,
   wOpt "pedigree" ofAny c.pedigree,
   wOpt "externalReferences" (arrOf ExternalReference.write) c.externalReferences,
   wOpt "evidence" ofAny c.evidence,
   wOpt "releaseNotes" ofAny c.releaseNotes,
   wOpt "modelCard" ofAny c.modelCard,
   wOpt "data" ofAny c.data,
   wOpt "cryptoProperties" ofAny c.cryptoProperties,
   wOpt "properties" (arrOf Property.write) c.properties,
   wOpt "tags" (arrOf str) c.tags,
   wOpt "signature" ofAny c.signature,
   wOpt "components" ofAny children]

def ComponentData.readObj (o : O) : R ComponentData := do
  return { type := ← rReq o "type" asStr, name := ← rReq o "name" asStr,
           bomRef := ← rOpt o "bom-ref" asStr, mimeType := ← rOpt o "mime-type" asStr,
           supplier := ← rOpt o "supplier" Organization.read,
           manufacturer := ← rOpt o "manufacturer" Organization.read,
           authors := ← rOpt o "authors" (asList Contact.read), author := ← rOpt o "author" asStr,
           publisher := ← rOpt o "publisher" asStr, group := ← rOpt o "group" asStr,
           version := ← rOpt o "version" asStr, description := ← rOpt o "description" asStr,
           scope := ← rOpt o "scope" asStr, hashes := ← rOpt o "hashes" (asList Hash.read),
           licenses := ← rOpt o "licenses" (asList LicenseChoice.read),
           copyright := ← rOpt o "copyright" asStr, cpe := ← rOpt o "cpe" asStr,
           purl := ← rOpt o "purl" asStr, omniborId := ← rOpt o "omniborId" (asList asStr),
           swhid := ← rOpt o "swhid" (asList asStr), swid := ← rOpt o "swid" asAny,
           modified := ← rOpt o "modified" asBool, pedigree := ← rOpt o "pedigree" asAny,
           externalReferences := ← rOpt o "externalReferences" (asList ExternalReference.read),
           evidence := ← rOpt o "evidence" asAny, releaseNotes := ← rOpt o "releaseNotes" asAny,
           modelCard := ← rOpt o "modelCard" asAny, data := ← rOpt o "data" asAny,
           cryptoProperties := ← rOpt o "cryptoProperties" asAny,
           properties := ← rOpt o "properties" (asList Property.read),
           tags := ← rOpt o "tags" (asList asStr), signature := ← rOpt o "signature" asAny }

abbrev Component := Tree ComponentData

def Component.write : Component → V := Tree.write ComponentData.fields

def Component.read : V → R Component := Tree.read "components" ComponentData.readObj

structure ServiceData where
  name : String
  bomRef : Option String := none
  provider : Option Organization := none
  group : Option String := none
  version : Option String := none
  description : Option String := none
  endpoints : Option (List String) := none
  authenticated : Option Bool := none
  xTrustBoundary : Option Bool := none
  trustZone : Option String := none
  data : Option V := none
  licenses : Option (List LicenseChoice) := none
  externalReferences : Option (List ExternalReference) := none
  releaseNotes : Option V := none
  properties : Option (List Property) := none
  tags : Option (List String) := none
  signature : Option V := none
  deriving BEq, Repr, Inhabited

def ServiceData.fields (s : ServiceData) (children : Option V) : O :=
  Obj.cat
  [wReq "name" (str s.name),
   wOpt "bom-ref" str s.bomRef,
   wOpt "provider" Organization.write s.provider,
   wOpt "group" str s.group,
   wOpt "version" str s.version,
   wOpt "description" str s.description,
   wOpt "endpoints" (arrOf str) s.endpoints,
   wOpt "authenticated" JV.bool s.authenticated,
   wOpt "x-trust-boundary" JV.bool s.xTrustBoundary,
   wOpt "trustZone" str s.trustZone,
   wOpt "data" ofAny s.data,
   wOpt "licenses" (arrOf LicenseChoice.write) s.licenses,
   wOpt "externalReferences" (arrOf ExternalReference.write) s.externalReferences,
   wOpt "releaseNotes" ofAny s.releaseNotes,
   wOpt "properties" (arrOf Property.write) s.properties,
   wOpt "tags" (arrOf str) s.tags,
   wOpt "signature" ofAny s.signature,
   wOpt "services" ofAny children]

def ServiceData.readObj (o : O) : R ServiceData := do
  return { name := ← rReq o "name" asStr, bomRef := ← rOpt o "bom-ref" asStr,
           provider := ← rOpt o "provider" Organization.read, group := ← rOpt o "group" asStr,
           version := ← rOpt o "version" asStr, description := ← rOpt o "description" asStr,
           endpoints := ← rOpt o "endpoints" (asList asStr),
           authenticated := ← rOpt o "authenticated" asBool,
           xTrustBoundary := ← rOpt o "x-trust-boundary" asBool,
           trustZone := ← rOpt o "trustZone" asStr, data := ← rOpt o "data" asAny,
           licenses := ← rOpt o "licenses" (asList LicenseChoice.read),
           externalReferences := ← rOpt o "externalReferences" (asList ExternalReference.read),
           releaseNotes := ← rOpt o "releaseNotes" asAny,
           properties := ← rOpt o "properties" (asList Property.read),
           tags := ← rOpt o "tags" (asList asStr), signature := ← rOpt o "signature" asAny }

abbrev Service := Tree ServiceData

def Service.write : Service → V := Tree.write ServiceData.fields

def Service.read : V → R Service := Tree.read "services" ServiceData.readObj

structure Tool where
  vendor : Option String := none
  name : Option String := none
  version : Option String := none
  hashes : Option (List Hash) := none
  externalReferences : Option (List ExternalReference) := none
  deriving BEq, Repr, Inhabited

def Tool.fields (t : Tool) : O :=
  Obj.cat
  [wOpt "vendor" str t.vendor,
   wOpt "name" str t.name,
   wOpt "version" str t.version,
   wOpt "hashes" (arrOf Hash.write) t.hashes,
   wOpt "externalReferences" (arrOf ExternalReference.write) t.externalReferences]

def Tool.write (t : Tool) : V := .obj t.fields

def Tool.readObj (o : O) : R Tool := do
  return { vendor := ← rOpt o "vendor" asStr, name := ← rOpt o "name" asStr,
           version := ← rOpt o "version" asStr, hashes := ← rOpt o "hashes" (asList Hash.read),
           externalReferences := ← rOpt o "externalReferences" (asList ExternalReference.read) }

def Tool.read (v : V) : R Tool := asObj v >>= Tool.readObj

structure ToolSet where
  components : Option (List Component) := none
  services : Option (List Service) := none
  deriving BEq, Repr, Inhabited

def ToolSet.fields (t : ToolSet) : O :=
  Obj.cat
  [wOpt "components" (arrOf Component.write) t.components,
   wOpt "services" (arrOf Service.write) t.services]

def ToolSet.write (t : ToolSet) : V := .obj t.fields

def ToolSet.readObj (o : O) : R ToolSet := do
  return { components := ← rOpt o "components" (asList Component.read),
           services := ← rOpt o "services" (asList Service.read) }

def ToolSet.read (v : V) : R ToolSet := asObj v >>= ToolSet.readObj

/-- `metadata.tools`: the array of CycloneDX 1.4, or the object of 1.5 and later. -/
inductive Tools where
  | array (tools : List Tool)
  | object (tools : ToolSet)
  deriving BEq, Repr, Inhabited

def Tools.write : Tools → V
  | .array ts => arrOf Tool.write ts
  | .object t => t.write

def Tools.read : V → R Tools
  | .arr xs => .array <$> xs.mapM Tool.read
  | v => .object <$> ToolSet.read v

structure Lifecycle where
  phase : Option String := none
  name : Option String := none
  description : Option String := none
  deriving BEq, Repr, Inhabited

def Lifecycle.fields (l : Lifecycle) : O :=
  Obj.cat
  [wOpt "phase" str l.phase,
   wOpt "name" str l.name,
   wOpt "description" str l.description]

def Lifecycle.write (l : Lifecycle) : V := .obj l.fields

def Lifecycle.readObj (o : O) : R Lifecycle := do
  return { phase := ← rOpt o "phase" asStr, name := ← rOpt o "name" asStr,
           description := ← rOpt o "description" asStr }

def Lifecycle.read (v : V) : R Lifecycle := asObj v >>= Lifecycle.readObj

structure Metadata where
  timestamp : Option String := none
  lifecycles : Option (List Lifecycle) := none
  tools : Option Tools := none
  manufacturer : Option Organization := none
  authors : Option (List Contact) := none
  component : Option Component := none
  manufacture : Option Organization := none
  supplier : Option Organization := none
  licenses : Option (List LicenseChoice) := none
  properties : Option (List Property) := none
  deriving BEq, Repr, Inhabited

def Metadata.fields (m : Metadata) : O :=
  Obj.cat
  [wOpt "timestamp" str m.timestamp,
   wOpt "lifecycles" (arrOf Lifecycle.write) m.lifecycles,
   wOpt "tools" Tools.write m.tools,
   wOpt "manufacturer" Organization.write m.manufacturer,
   wOpt "authors" (arrOf Contact.write) m.authors,
   wOpt "component" Component.write m.component,
   wOpt "manufacture" Organization.write m.manufacture,
   wOpt "supplier" Organization.write m.supplier,
   wOpt "licenses" (arrOf LicenseChoice.write) m.licenses,
   wOpt "properties" (arrOf Property.write) m.properties]

def Metadata.write (m : Metadata) : V := .obj m.fields

def Metadata.readObj (o : O) : R Metadata := do
  return { timestamp := ← rOpt o "timestamp" asStr,
           lifecycles := ← rOpt o "lifecycles" (asList Lifecycle.read),
           tools := ← rOpt o "tools" Tools.read,
           manufacturer := ← rOpt o "manufacturer" Organization.read,
           authors := ← rOpt o "authors" (asList Contact.read),
           component := ← rOpt o "component" Component.read,
           manufacture := ← rOpt o "manufacture" Organization.read,
           supplier := ← rOpt o "supplier" Organization.read,
           licenses := ← rOpt o "licenses" (asList LicenseChoice.read),
           properties := ← rOpt o "properties" (asList Property.read) }

def Metadata.read (v : V) : R Metadata := asObj v >>= Metadata.readObj

structure Dependency where
  ref : String
  dependsOn : Option (List String) := none
  provides : Option (List String) := none
  deriving BEq, Repr, Inhabited

def Dependency.fields (d : Dependency) : O :=
  Obj.cat
  [wReq "ref" (str d.ref),
   wOpt "dependsOn" (arrOf str) d.dependsOn,
   wOpt "provides" (arrOf str) d.provides]

def Dependency.write (d : Dependency) : V := .obj d.fields

def Dependency.readObj (o : O) : R Dependency := do
  return { ref := ← rReq o "ref" asStr, dependsOn := ← rOpt o "dependsOn" (asList asStr),
           provides := ← rOpt o "provides" (asList asStr) }

def Dependency.read (v : V) : R Dependency := asObj v >>= Dependency.readObj

structure Composition where
  aggregate : String
  bomRef : Option String := none
  assemblies : Option (List String) := none
  dependencies : Option (List String) := none
  vulnerabilities : Option (List String) := none
  signature : Option V := none
  deriving BEq, Repr, Inhabited

def Composition.fields (c : Composition) : O :=
  Obj.cat
  [wReq "aggregate" (str c.aggregate),
   wOpt "bom-ref" str c.bomRef,
   wOpt "assemblies" (arrOf str) c.assemblies,
   wOpt "dependencies" (arrOf str) c.dependencies,
   wOpt "vulnerabilities" (arrOf str) c.vulnerabilities,
   wOpt "signature" ofAny c.signature]

def Composition.write (c : Composition) : V := .obj c.fields

def Composition.readObj (o : O) : R Composition := do
  return { aggregate := ← rReq o "aggregate" asStr, bomRef := ← rOpt o "bom-ref" asStr,
           assemblies := ← rOpt o "assemblies" (asList asStr),
           dependencies := ← rOpt o "dependencies" (asList asStr),
           vulnerabilities := ← rOpt o "vulnerabilities" (asList asStr),
           signature := ← rOpt o "signature" asAny }

def Composition.read (v : V) : R Composition := asObj v >>= Composition.readObj

structure Source where
  url : Option String := none
  name : Option String := none
  deriving BEq, Repr, Inhabited

def Source.fields (s : Source) : O :=
  Obj.cat
  [wOpt "url" str s.url,
   wOpt "name" str s.name]

def Source.write (s : Source) : V := .obj s.fields

def Source.readObj (o : O) : R Source := do
  return { url := ← rOpt o "url" asStr, name := ← rOpt o "name" asStr }

def Source.read (v : V) : R Source := asObj v >>= Source.readObj

structure Analysis where
  state : Option String := none
  justification : Option String := none
  response : Option (List String) := none
  detail : Option String := none
  firstIssued : Option String := none
  lastUpdated : Option String := none
  deriving BEq, Repr, Inhabited

def Analysis.fields (a : Analysis) : O :=
  Obj.cat
  [wOpt "state" str a.state,
   wOpt "justification" str a.justification,
   wOpt "response" (arrOf str) a.response,
   wOpt "detail" str a.detail,
   wOpt "firstIssued" str a.firstIssued,
   wOpt "lastUpdated" str a.lastUpdated]

def Analysis.write (a : Analysis) : V := .obj a.fields

def Analysis.readObj (o : O) : R Analysis := do
  return { state := ← rOpt o "state" asStr, justification := ← rOpt o "justification" asStr,
           response := ← rOpt o "response" (asList asStr), detail := ← rOpt o "detail" asStr,
           firstIssued := ← rOpt o "firstIssued" asStr,
           lastUpdated := ← rOpt o "lastUpdated" asStr }

def Analysis.read (v : V) : R Analysis := asObj v >>= Analysis.readObj

structure Affected where
  ref : String
  versions : Option V := none
  deriving BEq, Repr, Inhabited

def Affected.fields (a : Affected) : O :=
  Obj.cat
  [wReq "ref" (str a.ref),
   wOpt "versions" ofAny a.versions]

def Affected.write (a : Affected) : V := .obj a.fields

def Affected.readObj (o : O) : R Affected := do
  return { ref := ← rReq o "ref" asStr, versions := ← rOpt o "versions" asAny }

def Affected.read (v : V) : R Affected := asObj v >>= Affected.readObj

structure Vulnerability where
  bomRef : Option String := none
  id : Option String := none
  source : Option Source := none
  references : Option V := none
  ratings : Option V := none
  cwes : Option V := none
  description : Option String := none
  detail : Option String := none
  recommendation : Option String := none
  workaround : Option String := none
  proofOfConcept : Option V := none
  advisories : Option V := none
  created : Option String := none
  published : Option String := none
  updated : Option String := none
  rejected : Option String := none
  credits : Option V := none
  tools : Option V := none
  analysis : Option Analysis := none
  affects : Option (List Affected) := none
  properties : Option (List Property) := none
  deriving BEq, Repr, Inhabited

def Vulnerability.fields (v : Vulnerability) : O :=
  Obj.cat
  [wOpt "bom-ref" str v.bomRef,
   wOpt "id" str v.id,
   wOpt "source" Source.write v.source,
   wOpt "references" ofAny v.references,
   wOpt "ratings" ofAny v.ratings,
   wOpt "cwes" ofAny v.cwes,
   wOpt "description" str v.description,
   wOpt "detail" str v.detail,
   wOpt "recommendation" str v.recommendation,
   wOpt "workaround" str v.workaround,
   wOpt "proofOfConcept" ofAny v.proofOfConcept,
   wOpt "advisories" ofAny v.advisories,
   wOpt "created" str v.created,
   wOpt "published" str v.published,
   wOpt "updated" str v.updated,
   wOpt "rejected" str v.rejected,
   wOpt "credits" ofAny v.credits,
   wOpt "tools" ofAny v.tools,
   wOpt "analysis" Analysis.write v.analysis,
   wOpt "affects" (arrOf Affected.write) v.affects,
   wOpt "properties" (arrOf Property.write) v.properties]

def Vulnerability.write (v : Vulnerability) : V := .obj v.fields

def Vulnerability.readObj (o : O) : R Vulnerability := do
  return { bomRef := ← rOpt o "bom-ref" asStr, id := ← rOpt o "id" asStr,
           source := ← rOpt o "source" Source.read, references := ← rOpt o "references" asAny,
           ratings := ← rOpt o "ratings" asAny, cwes := ← rOpt o "cwes" asAny,
           description := ← rOpt o "description" asStr, detail := ← rOpt o "detail" asStr,
           recommendation := ← rOpt o "recommendation" asStr,
           workaround := ← rOpt o "workaround" asStr,
           proofOfConcept := ← rOpt o "proofOfConcept" asAny,
           advisories := ← rOpt o "advisories" asAny, created := ← rOpt o "created" asStr,
           published := ← rOpt o "published" asStr, updated := ← rOpt o "updated" asStr,
           rejected := ← rOpt o "rejected" asStr, credits := ← rOpt o "credits" asAny,
           tools := ← rOpt o "tools" asAny, analysis := ← rOpt o "analysis" Analysis.read,
           affects := ← rOpt o "affects" (asList Affected.read),
           properties := ← rOpt o "properties" (asList Property.read) }

def Vulnerability.read (v : V) : R Vulnerability := asObj v >>= Vulnerability.readObj

structure Annotator where
  organization : Option Organization := none
  individual : Option Contact := none
  component : Option Component := none
  service : Option Service := none
  deriving BEq, Repr, Inhabited

def Annotator.fields (a : Annotator) : O :=
  Obj.cat
  [wOpt "organization" Organization.write a.organization,
   wOpt "individual" Contact.write a.individual,
   wOpt "component" Component.write a.component,
   wOpt "service" Service.write a.service]

def Annotator.write (a : Annotator) : V := .obj a.fields

def Annotator.readObj (o : O) : R Annotator := do
  return { organization := ← rOpt o "organization" Organization.read,
           individual := ← rOpt o "individual" Contact.read,
           component := ← rOpt o "component" Component.read,
           service := ← rOpt o "service" Service.read }

def Annotator.read (v : V) : R Annotator := asObj v >>= Annotator.readObj

structure Annotation where
  subjects : List String
  annotator : Annotator
  timestamp : String
  text : String
  bomRef : Option String := none
  signature : Option V := none
  deriving BEq, Repr, Inhabited

def Annotation.fields (a : Annotation) : O :=
  Obj.cat
  [wReq "subjects" (arrOf str a.subjects),
   wReq "annotator" (Annotator.write a.annotator),
   wReq "timestamp" (str a.timestamp),
   wReq "text" (str a.text),
   wOpt "bom-ref" str a.bomRef,
   wOpt "signature" ofAny a.signature]

def Annotation.write (a : Annotation) : V := .obj a.fields

def Annotation.readObj (o : O) : R Annotation := do
  return { subjects := ← rReq o "subjects" (asList asStr),
           annotator := ← rReq o "annotator" Annotator.read,
           timestamp := ← rReq o "timestamp" asStr, text := ← rReq o "text" asStr,
           bomRef := ← rOpt o "bom-ref" asStr, signature := ← rOpt o "signature" asAny }

def Annotation.read (v : V) : R Annotation := asObj v >>= Annotation.readObj

structure Doc where
  bomFormat : String
  specVersion : String
  schema : Option String := none
  serialNumber : Option String := none
  version : Option V := none
  metadata : Option Metadata := none
  components : Option (List Component) := none
  services : Option (List Service) := none
  externalReferences : Option (List ExternalReference) := none
  dependencies : Option (List Dependency) := none
  compositions : Option (List Composition) := none
  vulnerabilities : Option (List Vulnerability) := none
  annotations : Option (List Annotation) := none
  formulation : Option V := none
  declarations : Option V := none
  definitions : Option V := none
  properties : Option (List Property) := none
  signature : Option V := none
  deriving BEq, Repr, Inhabited

def Doc.fields (d : Doc) : O :=
  Obj.cat
  [wReq "bomFormat" (str d.bomFormat),
   wReq "specVersion" (str d.specVersion),
   wOpt "$schema" str d.schema,
   wOpt "serialNumber" str d.serialNumber,
   wOpt "version" ofAny d.version,
   wOpt "metadata" Metadata.write d.metadata,
   wOpt "components" (arrOf Component.write) d.components,
   wOpt "services" (arrOf Service.write) d.services,
   wOpt "externalReferences" (arrOf ExternalReference.write) d.externalReferences,
   wOpt "dependencies" (arrOf Dependency.write) d.dependencies,
   wOpt "compositions" (arrOf Composition.write) d.compositions,
   wOpt "vulnerabilities" (arrOf Vulnerability.write) d.vulnerabilities,
   wOpt "annotations" (arrOf Annotation.write) d.annotations,
   wOpt "formulation" ofAny d.formulation,
   wOpt "declarations" ofAny d.declarations,
   wOpt "definitions" ofAny d.definitions,
   wOpt "properties" (arrOf Property.write) d.properties,
   wOpt "signature" ofAny d.signature]

def Doc.write (d : Doc) : V := .obj d.fields

def Doc.readObj (o : O) : R Doc := do
  return { bomFormat := ← rReq o "bomFormat" asStr, specVersion := ← rReq o "specVersion" asStr,
           schema := ← rOpt o "$schema" asStr, serialNumber := ← rOpt o "serialNumber" asStr,
           version := ← rOpt o "version" asAny, metadata := ← rOpt o "metadata" Metadata.read,
           components := ← rOpt o "components" (asList Component.read),
           services := ← rOpt o "services" (asList Service.read),
           externalReferences := ← rOpt o "externalReferences" (asList ExternalReference.read),
           dependencies := ← rOpt o "dependencies" (asList Dependency.read),
           compositions := ← rOpt o "compositions" (asList Composition.read),
           vulnerabilities := ← rOpt o "vulnerabilities" (asList Vulnerability.read),
           annotations := ← rOpt o "annotations" (asList Annotation.read),
           formulation := ← rOpt o "formulation" asAny,
           declarations := ← rOpt o "declarations" asAny,
           definitions := ← rOpt o "definitions" asAny,
           properties := ← rOpt o "properties" (asList Property.read),
           signature := ← rOpt o "signature" asAny }

def Doc.read (v : V) : R Doc := asObj v >>= Doc.readObj

end Bomsmith.Cdx.Json
