import Bomsmith.CdxToSpdx3.Input
import Bomsmith.Mapping.Cdx

/-!
The rules of `docs/mapping/spdx3-cdx16.md` sections 1 to 4. A key of the
document, of `metadata`, or of a component with no rule is kept as JSON,
unless `heldElsewhere` says that the output holds it.
-/

namespace Bomsmith.CdxToSpdx3

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Convert Bomsmith.Rdf Bomsmith.Model
open Bomsmith.Spdx2To3 (isA lit link linkN optLit licenseJoin ctorName)
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Mapping.Cdx

structure Written where
  triples : List Triple
  holdsValue : Bool := true

def notMapped : Written := { triples := [], holdsValue := false }

def keptPrefix : String := "bomsmith:cdx:"

def entry (iri name : String) (value : Option String) : List Triple :=
  let x : Term := .bnode ("extension-" ++ digest [iri])
  let e : Term := .bnode ("extprop-" ++ digest (iri :: name :: value.toList))
  [linkN (.iri iri) P.extension x, isA x C.cdxPropertiesExtension, linkN x P.cdxProperty e,
   isA e C.cdxPropertyEntry, lit e P.cdxPropName name] ++ optLit e P.cdxPropValue value

def keep (iri name : String) (v : V) : List Triple :=
  entry iri (keptPrefix ++ name) (some (toJson v).compress)

def creationInfo : Term := .bnode "creationinfo"

def element (c : Ctx) (iri cls : String) (info : Term := creationInfo) : List Triple :=
  [isA (.iri iri) cls, linkN (.iri iri) P.creationInfo info, link (.iri c.docIri) P.element iri]

def readAs {α : Type} (read : V → R α) (v : V) : Option α := (read v).toOption

def onlyKeys (keys : List String) : V → Bool
  | .obj o => o.all fun (k, _) => keys.contains k
  | .arr xs => xs.all fun x => match x with
    | .obj o => o.all fun (k, _) => keys.contains k
    | _ => true
  | _ => true

section Agents

def agent (c : Ctx) (cls name : String) (email : Option String := none) : String × List Triple :=
  let iri := c.generated ("agent" :: cls :: name :: email.toList)
  let ofEmail : List Triple := match email with
    | some m =>
      let x : Term := .bnode ("extid-" ++ digest [iri, m])
      [linkN (.iri iri) P.externalIdentifier x, isA x C.externalIdentifier,
       link x P.externalIdentifierType V.ExternalIdentifierType.email.iri, lit x P.identifier m]
    | none => []
  (iri, element c iri cls ++ [lit (.iri iri) P.name name] ++ ofEmail)

def linkAgent (subject : Term) (predicate : String) (a : String × List Triple) : List Triple :=
  a.2 ++ [link subject predicate a.1]

def persons (c : Ctx) (v : V) : List (String × List Triple) :=
  ((readAs (asList Contact.read) v).getD []).filterMap fun p =>
    p.name.map fun n => agent c C.person n p.email

def organization? (c : Ctx) (v : V) : Option (String × List Triple) :=
  (readAs Organization.read v).bind fun o => o.name.map (agent c C.organization ·)

def allNamed (v : V) : Bool :=
  ((readAs (asList Contact.read) v).getD []).all (·.name.isSome)

def toolNames (v : V) : List String :=
  let text (name version : Option String) : Option String :=
    name.map fun n => match version with
      | some x => n ++ "-" ++ x
      | none => n
  match readAs Tools.read v with
  | some (.array ts) => ts.filterMap fun t => text t.name t.version
  | some (.object ts) => (ts.components.getD []).filterMap fun t => text (some t.data.name) t.data.version
  | none => []

def creators (c : Ctx) : List (String × List Triple) :=
  ((c.metadata.get? "authors").toList.flatMap (persons c)) ++
  ((c.metadata.get? "manufacturer").toList.filterMap (organization? c))

end Agents

section Licenses

def hashedLicense : String := "bomsmith-"

def licenseRef (name : String) (text : Option String) : String :=
  let plain := !name.isEmpty && name.toList.all fun ch => ch.isAlphanum || ch == '-' || ch == '.'
  if plain && text.isNone && !hashedLicense.isPrefixOf name then "LicenseRef-" ++ name
  else "LicenseRef-" ++ hashedLicense ++ digest (name :: text.toList)

structure CustomLicense where
  id : String
  name : String
  text : String

structure LicenseText where
  expression : String
  custom : Option CustomLicense := none
  holdsValue : Bool

def isOneId (s : String) : Bool :=
  !s.isEmpty && s.toList.all fun ch => ch.isAlphanum || ch == '-' || ch == '.' || ch == '+'

def licenseText (l : LicenseChoice) : Option LicenseText :=
  match l.expression, l.license with
  | some e, none => some { expression := e, holdsValue := !e.isEmpty && !isOneId e && l.bomRef.isNone }
  | none, some { bomRef := none, id := some i, name := none, text := none, url := none, licensing := none,
                 properties := none, .. } => some { expression := i, holdsValue := isOneId i }
  | none, some { id := some i, .. } => some { expression := i, holdsValue := false }
  | none, some { name := some n, text, bomRef, url, licensing, properties, .. } =>
    let content := strOf (objOf text) "content"
    let id := licenseRef n content
    some { expression := id, custom := some { id, name := n, text := content.getD "" },
           holdsValue := text.isNone && bomRef.isNone && url.isNone && licensing.isNone && properties.isNone }
  | _, _ => none

def acknowledgement (l : LicenseChoice) : Option String :=
  l.acknowledgement <|> l.license.bind (·.acknowledgement)

def licenseTarget (c : Ctx) (ts : List LicenseText) : String × List Triple :=
  let expression := licenseJoin (ts.map (·.expression))
  if expression == "NOASSERTION" then (I.noAssertionLicense, [])
  else if expression == "NONE" then (I.noneLicense, [])
  else
    let customs := ts.filterMap (·.custom)
    let iri := c.generated ("license" :: expression :: customs.map (·.id))
    let node : Term := .iri iri
    (iri, element c iri C.licenseExpression ++ [lit node P.licenseExpression expression] ++
      customs.flatMap fun ⟨id, name, text⟩ =>
        let target := c.local id
        let b : Term := .bnode ("dict-" ++ digest [iri, id])
        element c target C.customLicense ++
        [lit (.iri target) P.name name, lit (.iri target) P.licenseText text,
         linkN node P.customIdToUri b, isA b C.dictionaryEntry, lit b P.key id, lit b P.value target])

end Licenses

def relationshipIri (c : Ctx) (frm : String) (type : V.RelationshipType) (to : List String) : String :=
  c.generated ("relationship" :: frm :: type.iri :: to)

def relationship (c : Ctx) (frm : String) (type : V.RelationshipType) (to : List String)
    (completeness : Option V.RelationshipCompleteness := none) (cls : String := C.relationship) : List Triple :=
  let r := relationshipIri c frm type to
  element c r cls ++ [link (.iri r) P.«from» frm, link (.iri r) P.relationshipType type.iri] ++
  to.map (link (.iri r) P.to) ++ completeness.toList.map (link (.iri r) P.completeness ·.iri)

def licenseObjects (v : V) : V := .arr ((listOf (some v)).filterMap fun x => (objOf (some x)).get? "license")

/-- `acknowledgement` has one place for a license and one for an expression, and SPDX 3 does not hold which one
the input used. -/
def isPlainLicense (l : LicenseChoice) (v : V) : Bool :=
  (licenseText l).any (·.holdsValue) &&
  match l.license with
  | some _ => onlyKeys ["license"] v && onlyKeys ["id", "name", "acknowledgement"] (licenseObjects v)
  | none => onlyKeys ["expression", "acknowledgement"] v

def licensesRule (c : Ctx) (iri : String) (v : V) : Written :=
  match readAs (asList LicenseChoice.read) v with
  | none => notMapped
  | some ls =>
    let (concluded, declared) := ls.partition fun l => acknowledgement l == some "concluded"
    let rel (type : V.RelationshipType) (group : List LicenseChoice) : List Triple :=
      match group.filterMap licenseText with
      | [] => []
      | ts => let (target, triples) := licenseTarget c ts
              triples ++ relationship c iri type [target]
    { triples := rel V.RelationshipType.hasConcludedLicense concluded ++
        rel V.RelationshipType.hasDeclaredLicense declared,
      holdsValue := match ls with
        | [l] => isPlainLicense l v && [some "declared", some "concluded"].contains (acknowledgement l)
        | _ => false }

def dataLicenseRule (c : Ctx) (v : V) : Written :=
  match (readAs (asList LicenseChoice.read) v).getD [] with
  | [] => notMapped
  | ls =>
    match ls.filterMap licenseText with
    | [] => notMapped
    | ts =>
      let (target, triples) := licenseTarget c ts
      { triples := triples ++ [link (.iri c.docIri) P.dataLicense target],
        holdsValue := match ls with
          | [l] => isPlainLicense l v && (acknowledgement l).isNone && ((licenseText l).any (·.custom.isNone))
          | _ => false }

def keptTypePrefix : String := "cdx:"

def isSecurityTxt (url : String) : Bool := ((url.splitOn "?").headD "" |>.splitOn "#").headD "" |>.endsWith "/security.txt"

def refTypeTable : List (String × RefType) := RefType.all.map fun a => (ctorName a, a)

def externalReferencesRule (iri : String) (isPackage : Bool) (v : V) : Written :=
  match readAs (asList ExternalReference.read) v with
  | none => notMapped
  | some rs =>
    let typed := rs.map fun r => (r, refTypeTable.lookup r.type)
    let first (t : RefType) (p : String) : List Triple :=
      if !isPackage then []
      else ((typed.find? (·.2 == some t)).map fun (r, _) => lit (.iri iri) p r.url Xsd.anyURI).toList
    { triples := typed.flatMap (fun (r, t?) =>
        let target := (t?.map (·.toSpdx3)).getD .other
        let comment : Option String :=
          if target == .other && r.type != "other" then
            some (keptTypePrefix ++ r.type ++ (r.comment.map (" " ++ ·)).getD "")
          else r.comment
        let x : Term := .bnode ("extref-" ++ digest (iri :: r.type :: r.url :: r.comment.toList))
        [linkN (.iri iri) P.externalRef x, isA x C.externalRef, link x P.externalRefType target.iri,
         lit x P.locator r.url] ++ optLit x P.comment comment) ++
        first .website P.homePage ++ first .distribution P.downloadLocation,
      holdsValue := onlyKeys ["url", "type", "comment"] v && !rs.isEmpty &&
        typed.all fun (r, t?) => t?.any fun t =>
          RefType.sources t.toSpdx3 == [t] && (t != .«rfc-9116» || isSecurityTxt r.url) }

def cpeType? (s : String) : Option V.ExternalIdentifierType :=
  if "cpe:2.3:".isPrefixOf s then some .cpe23
  else if "cpe:/".isPrefixOf s then some .cpe22
  else none

def identifier (iri : String) (type : V.ExternalIdentifierType) (value : String)
    (locator : Option String := none) : List Triple :=
  let x : Term := .bnode ("extid-" ++ digest [iri, type.iri, value])
  [linkN (.iri iri) P.externalIdentifier x, isA x C.externalIdentifier,
   link x P.externalIdentifierType type.iri, lit x P.identifier value] ++
  locator.toList.map fun u => lit x (core "identifierLocator") u Xsd.anyURI

def syftCpe : String := "syft:cpe23"

def syftCpes (fields : O) : List String :=
  (((fields.get? "properties").bind (readAs (asList Property.read))).getD []).filterMap fun p =>
    if p.name == syftCpe then p.value else none

def containedBy : String := "bomsmith:cdx-contained-by"

/-- The IRI of the component that the mark names. -/
def Ctx.container? (c : Ctx) (x : Component) (p : Cdx.Json.Property) : Option String := do
  guard (x.isTopLevel && p.name == containedBy && p.value.isSome &&
    p.value == strOf (objOf (c.metadata.get? "component")) "bom-ref")
  c.iriOfPointer.get? "/metadata/component"

def propertyTriples (c : Ctx) (iri : String) (container? : Option String) (p : Cdx.Json.Property) : List Triple :=
  match container? with
  | some root => relationship c root V.RelationshipType.contains [iri]
  | none =>
    entry iri p.name p.value ++
    match p.name == syftCpe, p.value.bind fun s => (cpeType? s).map (s, ·) with
    | true, some (s, t) => identifier iri t s
    | _, _ => []

def propertiesRule (c : Ctx) (iri : String) (v : V)
    (container? : Cdx.Json.Property → Option String := fun _ => none) : Written :=
  match readAs (asList Property.read) v with
  | none => notMapped
  | some ps =>
    if ps.isEmpty || !onlyKeys ["name", "value"] v ||
        ps.any (fun p => "bomsmith:".isPrefixOf p.name && (container? p).isNone) then notMapped
    else { triples := ps.flatMap fun p => propertyTriples c iri (container? p) p }

def strRule (v : V) (f : String → Written) : Written :=
  match v with
  | .str s => f s
  | _ => notMapped

def purlUsesGroup (purl : String) : Bool :=
  "pkg:npm/".isPrefixOf purl || "pkg:composer/".isPrefixOf purl

def componentName (x : Component) (name : String) : String :=
  match strOf x.fields "purl", strOf x.fields "group" with
  | some p, some g => if purlUsesGroup p && !g.isEmpty then g ++ "/" ++ name else name
  | _, _ => name

def typeTable : List (String × ComponentType) := ComponentType.all.map fun a => (ctorName a, a)

def typeRule (iri : String) (s : String) : Written :=
  match typeTable.lookup s with
  | none => notMapped
  | some t =>
    match t.toSpdx3 with
    | .file => { triples := [link (.iri iri) P.fileKind V.software_FileKindType.file.iri] }
    | .package p => { triples := [link (.iri iri) P.primaryPurpose p.iri], holdsValue := t != .«cryptographic-asset» }

def hashTable : List (String × HashAlg) := HashAlg.all.map fun a => (ctorName a, a)

def hashesRule (iri : String) (v : V) : Written :=
  match readAs (asList Hash.read) v with
  | none | some [] => notMapped
  | some hs =>
    { triples := hs.flatMap fun h =>
        let h3 := ((hashTable.lookup h.alg).map (·.toSpdx3)).getD .other
        let x : Term := .bnode ("hash-" ++ digest [iri, h.alg, h.content])
        [linkN (.iri iri) P.verifiedUsing x, isA x C.hash, link x P.algorithm h3.iri, lit x P.hashValue h.content],
      holdsValue := onlyKeys ["alg", "content"] v && hs.all fun h => (hashTable.lookup h.alg).isSome }

def contentIdentifiersRule (iri : String) (type : V.software_ContentIdentifierType) (v : V) : Written :=
  match readAs (asList asStr) v with
  | none | some [] => notMapped
  | some ids =>
    { triples := ids.flatMap fun s =>
        let x : Term := .bnode ("contentid-" ++ digest [iri, type.iri, s])
        [linkN (.iri iri) P.contentIdentifier x, isA x C.contentIdentifier,
         link x P.contentIdentifierType type.iri, lit x P.contentIdentifierValue s Xsd.anyURI] }

def isMediaType (s : String) : Bool :=
  match s.splitOn "/" with
  | [a, b] => !a.isEmpty && !b.isEmpty
  | _ => false

def componentRule (c : Ctx) (x : Component) (key : String) (v : V) : Written :=
  let node : Term := .iri x.iri
  let onPackage (w : Written) : Written := if x.isFile then notMapped else w
  match key with
  | "type" => strRule v (typeRule x.iri)
  | "name" => strRule v fun s => { triples := [lit node P.name (componentName x s)] }
  | "version" => onPackage (strRule v fun s => { triples := [lit node P.packageVersion s] })
  | "description" => strRule v fun s => { triples := [lit node P.description s] }
  | "copyright" => strRule v fun s => { triples := [lit node P.copyrightText s] }
  | "purl" => onPackage (strRule v fun s => { triples := [lit node P.packageUrl s Xsd.anyURI] })
  | "mime-type" => strRule v fun s =>
    if x.isFile && isMediaType s then { triples := [lit node P.contentType s] } else notMapped
  | "cpe" => strRule v fun s =>
    match cpeType? s with
    | some t => { triples := identifier x.iri t s, holdsValue := !(syftCpes x.fields).contains s }
    | none => notMapped
  | "supplier" =>
    match organization? c v with
    | some o => { triples := linkAgent node P.suppliedBy o, holdsValue := onlyKeys ["name"] v }
    | none => notMapped
  | "manufacturer" =>
    match organization? c v with
    | some o => { triples := linkAgent node P.originatedBy o, holdsValue := onlyKeys ["name"] v }
    | none => notMapped
  | "authors" =>
    { triples := (persons c v).flatMap (linkAgent node P.originatedBy),
      holdsValue := onlyKeys ["name", "email"] v && allNamed v && !(persons c v).isEmpty }
  | "hashes" => hashesRule x.iri v
  | "licenses" => licensesRule c x.iri v
  | "omniborId" => contentIdentifiersRule x.iri .gitoid v
  | "swhid" => contentIdentifiersRule x.iri .swhid v
  | "externalReferences" => externalReferencesRule x.iri (!x.isFile) v
  | "properties" => propertiesRule c x.iri v (c.container? x)
  | "components" =>
    if x.children.isEmpty then notMapped
    else { triples := relationship c x.iri V.RelationshipType.contains x.children ++
             (if x.underMetadata then entry x.iri "bomsmith:cdx-nested-in-metadata" (some "true") else []) }
  | _ => notMapped

def phaseTable : List (String × Phase) := Phase.all.map fun a => (ctorName a, a)

def lifecycleType (l : Lifecycle) : Option V.software_SbomType :=
  match l.phase, l.name with
  | some p, _ => (phaseTable.lookup p).bind (·.toSpdx3)
  | none, some n => if n == "runtime" then some .runtime else none
  | none, none => none

def metadataRule (c : Ctx) (key : String) (v : V) : Written :=
  match key with
  | "timestamp" => strRule v fun s =>
    match toUtc s with
    | some t => { triples := [lit creationInfo P.created t Xsd.dateTimeStamp], holdsValue := t == s }
    | none => { triples := [lit creationInfo P.created Spdx3To2.epoch Xsd.dateTimeStamp], holdsValue := false }
  | "authors" =>
    { triples := (persons c v).flatMap (linkAgent creationInfo P.createdBy),
      holdsValue := onlyKeys ["name", "email"] v && allNamed v && !(persons c v).isEmpty }
  | "manufacturer" =>
    { triples := (organization? c v).toList.flatMap (linkAgent creationInfo P.createdBy), holdsValue := false }
  | "tools" =>
    let nobody := (creators c).isEmpty
    { triples := (toolNames v).flatMap fun n =>
        linkAgent creationInfo P.createdUsing (agent c C.tool n) ++
        (if nobody then linkAgent creationInfo P.createdBy (agent c C.softwareAgent n) else []),
      holdsValue := false }
  | "lifecycles" =>
    match readAs (asList Lifecycle.read) v with
    | none | some [] => notMapped
    | some ls =>
      { triples := (ls.filterMap lifecycleType).map fun t => link (.iri c.sbomIri) (software "sbomType") t.iri,
        holdsValue := ls.all (fun l => (lifecycleType l).isSome) && (onlyKeys ["phase"] v || onlyKeys ["name"] v) }
  | "component" =>
    match c.iriOfPointer.get? "/metadata/component" with
    | some i => { triples := [link (.iri c.sbomIri) P.rootElement i] }
    | none => notMapped
  | "licenses" => dataLicenseRule c v
  | _ => notMapped

def aggregateTable : List (String × Aggregate) := Aggregate.all.map fun a => (ctorName a, a)

def firstCompleteness (c : Ctx) : Std.HashMap String V.RelationshipCompleteness :=
  (((c.fields.get? "compositions").bind (readAs (asList Composition.read))).getD []).foldl (init := ∅) fun m x =>
    match aggregateTable.lookup x.aggregate with
    | some a => (x.dependencies.getD []).foldl (init := m) fun m ref => m.insertIfNew ref a.toSpdx3
    | none => m

section References

def iriText : List Char → List Char
  | '%' :: a :: b :: cs =>
    if isHex (String.ofList [a, b]) then '%' :: a :: b :: iriText cs else "%25".toList ++ iriText (a :: b :: cs)
  | ch :: cs =>
    (if ch.isAlphanum || "-._~!$&'()*+,;=:@/?".toList.contains ch then [ch]
     else (percentEncode ch.toString).toList) ++ iriText cs
  | [] => []

def bomLink? (s : String) : Option String :=
  match s.splitOn "#" with
  | bom :: ref :: rest =>
    match bom.splitOn "/" with
    | [serial, version] =>
      let name := "#".intercalate (ref :: rest)
      let iri := bom ++ "#" ++ String.ofList (iriText name.toList)
      if !s.contains '\n' && "urn:cdx:".isPrefixOf serial && isUuidUrn ("urn:uuid:" ++ (serial.drop 8).toString) &&
          !serial.any Char.isUpper && !version.isEmpty && version.all Char.isDigit && !"0".isPrefixOf version &&
          !name.isEmpty && iri.utf8ByteSize ≤ ({} : Limits).idBytes then some iri
      else none
    | _ => none
  | _ => none

structure Target where
  iri : String
  isElement : Bool
  holdsRef : Bool
  triples : List Triple := []

def externalMap (c : Ctx) (iri : String) : List Triple :=
  let m : Term := .bnode ("extmap-" ++ digest [iri])
  [linkN (.iri c.docIri) P.«import» m, isA m C.externalMap, lit m P.externalSpdxId iri Xsd.anyURI]

/-- A reference to anything else has no element in the output, and SPDX 3 allows no relationship to it. -/
def Ctx.target? (c : Ctx) (ref : String) : Option Target :=
  match c.elementOfRef.get? ref with
  | some e => some { iri := e.iri, isElement := true, holdsRef := e.holdsRef }
  | none => (bomLink? ref).map fun iri => { iri, isElement := false, holdsRef := iri == ref, triples := externalMap c iri }

def Ctx.holdsRef (c : Ctx) (ref : String) : Bool := (c.target? ref).any (·.holdsRef)

end References

def repeated (xs : List String) : Std.HashSet String :=
  (xs.foldl (init := ((∅, ∅) : Std.HashSet String × Std.HashSet String)) fun (seen, twice) x =>
    if seen.contains x then (seen, twice.insert x) else (seen.insert x, twice)).2

def dependsOnTriples (c : Ctx) (frm : String) (refs : List String) (isOnlyEntry : Bool)
    (stated : Option V.RelationshipCompleteness) : List Triple :=
  let targets := refs.filterMap c.target?
  let rel (to : List String) (completeness : Option V.RelationshipCompleteness) : List Triple :=
    relationship c frm V.RelationshipType.dependsOn to completeness
  targets.flatMap (·.triples) ++
  if refs.isEmpty then (if isOnlyEntry then rel [I.noneElement] (stated <|> some .complete) else [])
  else if targets.isEmpty then []
  else rel (targets.map (·.iri)) (if isOnlyEntry && targets.length == refs.length then stated else none)

def dependencyTriples (c : Ctx) (completeness : Std.HashMap String V.RelationshipCompleteness)
    (twice : Std.HashSet String) (d : Dependency) : List Triple :=
  match c.target? d.ref with
  | none => []
  | some r =>
    r.triples ++ dependsOnTriples c r.iri (d.dependsOn.getD []) (!twice.contains r.iri) (completeness.get? d.ref) ++
    if r.isElement then
      (if d.dependsOn.isNone then keep r.iri "dependency.dependsOn" .null else []) ++
      (d.provides.toList.flatMap fun refs => keep r.iri "dependency.provides" (.arr (refs.map .str)))
    else []

def dependencyIsHeld (c : Ctx) (d : Dependency) : Bool :=
  (c.target? d.ref).any (fun r => r.holdsRef && (r.isElement || (d.dependsOn.isSome && d.provides.isNone))) &&
  (d.dependsOn.getD []).all c.holdsRef

def dependenciesRule (c : Ctx) (v : V) : Written :=
  match readAs (asList Dependency.read) v with
  | none => notMapped
  | some ds =>
    let completeness := firstCompleteness c
    let twice := repeated (ds.filterMap fun d => (c.target? d.ref).map (·.iri))
    { triples := ds.flatMap (dependencyTriples c completeness twice),
      holdsValue := onlyKeys ["ref", "dependsOn", "provides"] v && twice.isEmpty &&
        ds.all (dependencyIsHeld c) }

def serviceTriples (c : Ctx) (x : Service) : List Triple :=
  let node : Term := .iri x.iri
  element c x.iri C.package ++
  [link (.iri c.sbomIri) P.element x.iri, lit node P.comment "This package is a CycloneDX service."] ++
  optLit node P.name (strOf x.fields "name") ++ optLit node P.packageVersion (strOf x.fields "version") ++
  optLit node P.description (strOf x.fields "description") ++
  ((x.fields.get? "provider").bind (organization? c)).toList.flatMap (linkAgent node P.suppliedBy) ++
  if x.isNested then entry x.iri "bomsmith:cdx:nestedService" (some "true") else keep x.iri "service" (.obj x.fields)

def rootsWithoutComponent (c : Ctx) (iris : List String) : List Triple :=
  if (c.metadata.get? "component").isSome then []
  else iris.map (link (.iri c.sbomIri) P.rootElement) ++ entry c.docIri "bomsmith:cdx-roots" (some "true")

def servicesRule (c : Ctx) : Written :=
  match c.services with
  | [] => notMapped
  | xs => { triples := xs.flatMap (serviceTriples c) ++
              rootsWithoutComponent c ((xs.filter (!·.isNested)).map (·.iri)) }

section Vulnerabilities

def security (name : String) : String := terms ++ "Security/" ++ name

def isCve (id : String) : Bool :=
  match id.splitOn "-" with
  | ["CVE", year, n] => year.length == 4 && n.length ≥ 4 && year.all Char.isDigit && n.all Char.isDigit
  | _ => false

def nonEmpty (s : Option String) : Option String := s.filter (!·.isEmpty)

def stateTable : List (String × AnalysisState) := AnalysisState.all.map fun a => (ctorName a, a)
def justificationTable : List (String × Justification) := Justification.all.map fun a => (ctorName a, a)

def vexStatus? (v : Vulnerability) : Option VexStatus :=
  ((v.analysis.bind (·.state)).bind fun s => stateTable.lookup s).map (·.toSpdx3)

def vexStatement (r : Term) (status : VexStatus) (a : Analysis) : List Triple :=
  let state := "CycloneDX analysis state: " ++ a.state.getD ""
  match status with
  | .affected =>
    let response := match a.response.getD [] with
      | [] => none
      | xs => some ("CycloneDX response: " ++ ", ".intercalate xs)
    [lit r (security "actionStatement") ((nonEmpty a.detail <|> response).getD state)]
  | .notAffected =>
    let mapped := (a.justification.bind fun j => justificationTable.lookup j).bind (·.toSpdx3)
    let unmapped := if mapped.isSome then none else a.justification.map ("CycloneDX justification: " ++ ·)
    let texts := (nonEmpty a.detail).toList ++ unmapped.toList
    (mapped.toList.map (link r (security "justificationType") ·.iri)) ++
    match texts with
    | [] => if mapped.isSome then [] else [lit r (security "impactStatement") state]
    | _ => [lit r (security "impactStatement") ("\n".intercalate texts)]
  | .fixed | .underInvestigation => []

/-- CycloneDX 1.6 gives `affected` to a version with no `status`. -/
def noVersionIsAffected (a : Affected) : Bool :=
  let versions := listOf a.versions
  !versions.isEmpty && versions.all fun x => (strOf (objOf (some x)) "status").any ["unaffected", "unknown"].contains

def statesRelationship (v : Vulnerability) (a : Affected) : Bool :=
  match vexStatus? v with
  | none | some .affected => !noVersionIsAffected a
  | _ => true

def affectsTriples (c : Ctx) (iri : String) (v : Vulnerability) : List Triple :=
  let targets := ((v.affects.getD []).filter (statesRelationship v)).filterMap (c.target? ·.ref)
  targets.flatMap (·.triples) ++
  match vexStatus? v with
  | none => targets.flatMap fun t => relationship c t.iri V.RelationshipType.hasAssociatedVulnerability [iri]
  | some status =>
    if targets.isEmpty then []
    else
      let to := targets.map (·.iri)
      relationship c iri status.toRelationshipType to (cls := status.toClass.iri) ++
      vexStatement (.iri (relationshipIri c iri status.toRelationshipType to)) status (v.analysis.getD {})

def vulnerabilityTriples (c : Ctx) (x : VulnerabilityElement) : List Triple :=
  let node : Term := .iri x.iri
  element c x.iri Class.security_Vulnerability.iri ++ [link (.iri c.sbomIri) P.element x.iri] ++
  keep x.iri "vulnerability" (.obj x.fields) ++
  match (Vulnerability.readObj x.fields).toOption with
  | none => []
  | some v =>
    let time (p : String) (t : Option String) : List Triple :=
      ((t.bind toUtc).map fun s => lit node (security p) s Xsd.dateTimeStamp).toList
    let identifiers := match nonEmpty v.id with
      | none => []
      | some id =>
        let type : V.ExternalIdentifierType := if isCve id then .cve else .securityOther
        identifier x.iri type id (nonEmpty (v.source.bind (·.url)))
    optLit node P.name v.id ++ optLit node P.description v.description ++ identifiers ++
    time "publishedTime" v.published ++ time "modifiedTime" v.updated ++ affectsTriples c x.iri v

def vulnerabilitiesRule (c : Ctx) : Written :=
  let isRoot := c.components.isEmpty && c.services.isEmpty
  { triples := c.vulnerabilities.flatMap (vulnerabilityTriples c) ++
      if isRoot then c.vulnerabilities.map fun x => link (.iri c.sbomIri) P.rootElement x.iri else [] }

end Vulnerabilities

structure AnnotationParts where
  agent : String × List Triple
  keptAnnotator : Option V
  created : Option String
  subjects : List String
  text : String

def annotatorAgent (c : Ctx) (a : Annotator) (v : V) : Option (String × List Triple) × Bool :=
  let fields := objOf (some v)
  match a.organization, a.individual, a.component, a.service with
  | some o, none, none, none =>
    (o.name.map (agent c C.organization ·), (fields.get? "organization").any (onlyKeys ["name"]))
  | none, some p, none, none =>
    (p.name.map (agent c C.person · p.email), (fields.get? "individual").any (onlyKeys ["name", "email"]))
  | none, none, some x, none => (some (agent c C.softwareAgent x.data.name), false)
  | none, none, none, some x => (some (agent c C.softwareAgent x.data.name), false)
  | _, _, _, _ => (none, false)

def annotationParts (c : Ctx) (a : Annotation) (v : V) : AnnotationParts :=
  let annotator := ((objOf (some v)).get? "annotator").getD .null
  let (named, holdsAnnotator) := annotatorAgent c a.annotator annotator
  { agent := named.getD (agent c C.softwareAgent "bomsmith-0.0.1"),
    keptAnnotator := if named.isSome && holdsAnnotator && onlyKeys ["organization", "individual"] annotator then none
                     else some annotator,
    created := toUtc a.timestamp, subjects := a.subjects, text := a.text }

def AnnotationParts.key (p : AnnotationParts) : List String :=
  [p.agent.1, p.created.getD "", p.text] ++ (p.keptAnnotator.map fun v => (toJson v).compress).toList

def annotationTriples (c : Ctx) (p : AnnotationParts) : List Triple :=
  let created := p.created.getD Spdx3To2.epoch
  let info : Term := .bnode ("creationinfo-" ++ digest [created, p.agent.1])
  (p.subjects.filterMap c.target?).flatMap fun s =>
    let iri := c.generated ("annotation" :: s.iri :: p.key)
    s.triples ++ element c iri C.annotation info ++
    [isA info C.creationInfo, lit info P.specVersion "3.0.1", lit info P.created created Xsd.dateTimeStamp] ++
    linkAgent info P.createdBy p.agent ++
    [link (.iri iri) P.subject s.iri, lit (.iri iri) P.statement p.text,
     link (.iri iri) P.annotationType V.AnnotationType.other.iri] ++
    p.keptAnnotator.toList.flatMap (keep iri "annotator")

def annotationsRule (c : Ctx) (v : V) : Written :=
  match readAs (asList Annotation.read) v with
  | none => notMapped
  | some xs =>
    let ps := (xs.zip (listOf (some v))).map fun (a, raw) => annotationParts c a raw
    { triples := ps.flatMap (annotationTriples c),
      holdsValue := onlyKeys ["subjects", "annotator", "timestamp", "text"] v &&
        (repeated (ps.map fun p => digest p.key)).isEmpty &&
        (xs.zip ps).all fun (a, p) =>
          p.created == some a.timestamp && !a.subjects.isEmpty && a.subjects.all c.holdsRef }

def topLevelIris (c : Ctx) : List String :=
  (List.range (topComponents c.fields).length).filterMap fun i => c.iriOfPointer.get? s!"/components/{i}"

def documentRule (c : Ctx) (key : String) (v : V) : Written :=
  match key with
  | "components" =>
    match topLevelIris c with
    | [] => notMapped
    | iris => { triples := iris.map (link (.iri c.sbomIri) P.element) ++ rootsWithoutComponent c iris }
  | "dependencies" => dependenciesRule c v
  | "services" => servicesRule c
  | "vulnerabilities" => vulnerabilitiesRule c
  | "annotations" => annotationsRule c v
  | "externalReferences" => externalReferencesRule c.docIri false v
  | "properties" => propertiesRule c c.docIri v
  | _ => notMapped

def Item.iri (c : Ctx) (i : Item) : String :=
  match i.owner with
  | .document | .metadata => c.docIri
  | .component x => x.iri

def Item.keptName (i : Item) : String :=
  match i.owner with
  | .metadata => "metadata." ++ i.key
  | _ => i.key

def heldElsewhere (c : Ctx) (i : Item) : Bool :=
  match i.owner, i.key, i.value with
  | .document, "bomFormat", .str s => s == "CycloneDX"
  | .document, "serialNumber", .str s => isUuidUrn s && c.nsBase == s ++ "#"
  | .document, "metadata", .obj o => !o.isEmpty
  | .component x, "bom-ref", .str s => x.namedByRef && x.iri == c.nsBase ++ percentEncode s
  | _, _, _ => false

def written (c : Ctx) (i : Item) : Written :=
  match i.owner with
  | .document => documentRule c i.key i.value
  | .metadata => metadataRule c i.key i.value
  | .component x => componentRule c x i.key i.value

def rule (c : Ctx) (i : Item) : List Triple :=
  if heldElsewhere c i then []
  else
    let w := written c i
    if w.holdsValue && !w.triples.isEmpty then w.triples
    else w.triples ++ keep (i.iri c) i.keptName i.value

def missing (c : Ctx) (key keptName : String) (fields : O) : List Triple :=
  if (fields.get? key).isSome then [] else keep c.docIri keptName .null

def structural (c : Ctx) : List Triple :=
  let doc : Term := .iri c.docIri
  let tools := (c.metadata.get? "tools").toList.flatMap toolNames
  [isA doc C.spdxDocument, linkN doc P.creationInfo creationInfo, link doc P.rootElement c.sbomIri] ++
  element c c.sbomIri C.sbom ++
  [isA creationInfo C.creationInfo, lit creationInfo P.specVersion "3.0.1"] ++
  (c.components.flatMap fun x => element c x.iri (if x.isFile then C.file else C.package)) ++
  missing c "serialNumber" "serialNumber" c.fields ++
  missing c "timestamp" "metadata.timestamp" c.metadata ++
  (if (c.metadata.get? "timestamp").isSome then []
   else [lit creationInfo P.created Spdx3To2.epoch Xsd.dateTimeStamp]) ++
  (if (creators c).isEmpty && tools.isEmpty then
     linkAgent creationInfo P.createdBy (agent c C.softwareAgent "bomsmith-0.0.1") ++
     missing c "authors" "metadata.authors" c.metadata
   else [])

def toSpdx3 (c : Ctx) : Graph := structural c ++ (items c).flatMap (rule c)

end Bomsmith.CdxToSpdx3
