import Bomsmith.Spdx3ToCdx.Read

/-! The rules of `docs/mapping/spdx3-cdx16.md` section 5. -/

namespace Bomsmith.Spdx3ToCdx

open Bomsmith.Json Bomsmith.Cdx.Json Bomsmith.Rdf Bomsmith.Model Bomsmith.Mapping.Cdx
open Bomsmith.Spdx2To3 (ctorName)
open Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx3To2 (isA sortOn)
open Bomsmith.CdxToSpdx3 (isSecurityTxt syftCpe cpeType? isMediaType purlUsesGroup isUuidUrn strOf)

def strField (key : String) (v : Option String) : O := (v.map (key, .str ·)).toList

def arrField (key : String) (xs : List V) : O := if xs.isEmpty then [] else [(key, .arr xs)]

def setField (fields : O) (key : String) (v : V) : O :=
  if fields.any (·.1 == key) then fields.map fun (k, w) => (k, if k == key then v else w)
  else fields ++ [(key, v)]

def withKept (reads : O → Bool) (fields kept : O) : O :=
  kept.foldl (init := fields) fun acc (k, v) =>
    match v with
    | .null => let next := acc.filter (·.1 != k)
               if reads next then next else acc
    | .arr [] => if (acc.get? k).isSome then acc else acc ++ [(k, v)]
    | _ => let next := setField acc k v
           if reads next then next else acc

def isWrittenEmail (s : String) : Bool :=
  match s.splitOn "@" with
  | [a, b] => !a.isEmpty && !b.isEmpty && !s.any fun c => c.isWhitespace || "<>,".toList.contains c
  | _ => false

def emails (i : Input) (n : Node) : List String :=
  (i.nodesAt n P.externalIdentifier).filterMap fun x =>
    if x.values P.externalIdentifierType == [.iri V.ExternalIdentifierType.email.iri]
    then x.lit? P.identifier else none

structure Agent where
  name : String
  email : Option String

def agentOf (i : Input) (n : Node) : Option Agent :=
  (n.lit? P.name).map fun name =>
    match (emails i n).head? with
    | some m => if isWrittenEmail m then { name, email := some m } else { name := s!"{name} ({m})", email := none }
    | none => { name, email := none }

def agents (i : Input) (n : Node) (p cls : String) : List Agent :=
  ((i.nodesAt n p).filter (isA · [cls])).filterMap (agentOf i)

def contact (a : Agent) : V := .obj (("name", .str a.name) :: strField "email" a.email)

def organization (a : Agent) : V := .obj [("name", .str a.name)]

def organizationField (key : String) (xs : List Agent) : O := xs.head?.toList.map fun a => (key, organization a)

/-- SPDX 2.3 clause 6.8 writes a tool as `name-version`. -/
def toolParts (s : String) : String × Option String :=
  let parts := s.splitOn "-"
  let version := parts.getLastD ""
  let digits := if "v".isPrefixOf version then (version.drop 1).toString else version
  let name := "-".intercalate parts.dropLast
  if !name.isEmpty && (digits.toList.head?.any Char.isDigit) then (name, some version) else (s, none)

def tool (a : Agent) : V :=
  let (name, version) := toolParts a.name
  .obj (("type", .str "application") :: ("name", .str name) :: strField "version" version)

def lifecycle (t : V.software_SbomType) : V :=
  match Phase.ofSpdx3 t with
  | some p => .obj [("phase", .str (ctorName p))]
  | none => .obj [("name", .str "runtime")]

def hashOf (n : Node) : Option V := do
  let alg ← V.HashAlgorithm.all.find? fun a => n.values P.algorithm == [.iri a.iri]
  return .obj [("alg", .str (ctorName (← HashAlg.ofSpdx3 alg))), ("content", .str (← n.lit? P.hashValue))]

def escapeUrl (s : String) : String :=
  String.join (s.toList.map fun c =>
    if c.isWhitespace || c.toNat < 32 || c.toNat == 127 then CdxToSpdx3.percentEncode c.toString else c.toString)

def refTypeOf (t : V.ExternalRefType) (url : String) : String :=
  if t == .other || (t == .securityPolicy && !isSecurityTxt url) then "other"
  else ((RefType.sources t).head?.map ctorName).getD "other"

def reference (type url : String) (comment : Option String) : V :=
  .obj (("url", .str (escapeUrl url)) :: ("type", .str type) :: strField "comment" comment)

def typeInComment (type : String) (comment : Option String) : String × Option String :=
  match type, comment with
  | "other", some s =>
    match s.splitOn " " with
    | first :: rest =>
      let name := (first.drop CdxToSpdx3.keptTypePrefix.length).toString
      if CdxToSpdx3.keptTypePrefix.isPrefixOf first && (CdxToSpdx3.refTypeTable.lookup name).isSome then
        (name, if rest.isEmpty then none else some (" ".intercalate rest))
      else (type, comment)
    | [] => (type, comment)
  | _, _ => (type, comment)

def externalReferences (i : Input) (n : Node) : List V :=
  let listed := (i.nodesAt n P.externalRef).flatMap fun x =>
    let t := (V.ExternalRefType.all.find? fun a => x.values P.externalRefType == [.iri a.iri]).getD .other
    (x.lits P.locator).map fun url =>
      let (type, comment) := typeInComment (refTypeOf t url) (x.lit? P.comment)
      (type, url, comment)
  let front (type p : String) : List (String × String × Option String) :=
    (n.lit? p).toList.map fun url => ((listed.find? fun r => r.1 == type && r.2.1 == url).getD (type, url, none))
  let first := front "website" P.homePage ++ front "distribution" P.downloadLocation
  (first ++ listed.filter (!first.contains ·)).map fun (type, url, comment) => reference type url comment

def property (name : String) (value : Option String) : V := .obj (("name", .str name) :: strField "value" value)

def ownProperties (i : Input) (n : Node) : List (String × Option String) :=
  (entries i n).filter fun (k, _) => !"bomsmith:".isPrefixOf k

/-- In the order of the input, because a scanner reads the first one only. -/
def cpes (i : Input) (n : Node) : List String :=
  ((n.values P.externalIdentifier).filterMap i.node?).filterMap fun x => do
    let s ← x.lit? P.identifier
    let t ← cpeType? s
    guard (x.values P.externalIdentifierType == [.iri t.iri])
    return s

def cpeFields (i : Input) (n : Node) : Option String × List (String × Option String) :=
  let own := ownProperties i n
  let unmarked := (cpes i n).filter fun s => !own.contains (syftCpe, some s)
  (unmarked.head?, own ++ (unmarked.drop 1).filterMap fun s =>
    if cpeType? s == some .cpe23 then some (syftCpe, some s) else none)

def contentIdentifiers (i : Input) (n : Node) (t : V.software_ContentIdentifierType) : List V :=
  (i.nodesAt n P.contentIdentifier).filterMap fun x =>
    if x.values P.contentIdentifierType == [.iri t.iri] then (x.lit? P.contentIdentifierValue).map .str else none

def componentType (n : Node) : ComponentType :=
  if isA n [C.file] then .file
  else ((ComponentType.all.find? fun t => match t.toSpdx3 with
    | .package p => t != .«cryptographic-asset» && n.values P.primaryPurpose == [.iri p.iri]
    | .file => false)).getD .application

def nameWithoutGroup (n : Node) (kept : O) (name : String) : String :=
  match strOf kept "group", strOf kept "purl" <|> n.lit? P.packageUrl with
  | some g, some purl =>
    if purlUsesGroup purl && !g.isEmpty && (g ++ "/").isPrefixOf name then (name.drop (g.length + 1)).toString else name
  | _, _ => name

def customLicenses (i : Input) (n : Node) : List Node :=
  (i.nodesAt n P.customIdToUri).filterMap fun e =>
    (e.lit? P.value).bind fun iri => (i.node? (.iri iri)).filter (isA · [C.customLicense])

structure WrittenLicense where
  expression : String
  custom? : Option Node := none

def Ctx.licenseOf? (c : Ctx) (t : Term) : Option WrittenLicense := do
  let n ← c.input.node? t
  if isA n [C.customLicense] then return { expression := customId n, custom? := some n }
  let (expression, _) ← Spdx3To2.licenseExpressionOf c.licenseEnv 64 [] true t
  match customLicenses c.input n with
  | [x] => if CdxToSpdx3.isOneId expression then return { expression := customId x, custom? := some x } else return { expression }
  | _ => return { expression }

def WrittenLicense.isListEntry (l : WrittenLicense) : Bool :=
  l.custom?.isSome || (CdxToSpdx3.isOneId l.expression && !"LicenseRef-".isPrefixOf l.expression)

def WrittenLicense.toCdx (l : WrittenLicense) (acknowledgement : Option String) : V :=
  let ack := strField "acknowledgement" acknowledgement
  match l.custom? with
  | some n =>
    let text := (n.lit? P.licenseText).filter (!·.isEmpty)
    .obj [("license", .obj (("name", .str ((n.lit? P.name).getD l.expression)) ::
      text.toList.map (fun s => ("text", .obj [("content", .str s)])) ++ ack))]
  | none =>
    if l.isListEntry then .obj [("license", .obj (("id", .str l.expression) :: ack))]
    else .obj (("expression", .str l.expression) :: ack)

def Ctx.licenses (c : Ctx) (n : Node) : List V :=
  let of (type : V.RelationshipType) (acknowledgement : String) : List (WrittenLicense × String) :=
    ((c.relsFrom.getD n.subject []).filter (·.is type)).flatMap fun r =>
      (r.to.filterMap (c.licenseOf?)).map (·, acknowledgement)
  let all := of .hasDeclaredLicense "declared" ++ of .hasConcludedLicense "concluded"
  let written := match all with
    | [] => []
    | first :: _ =>
      if c.specVersion == "1.7" then all
      else if first.1.isListEntry then all.filter (·.1.isListEntry) else [first]
  (written.map fun (l, a) => l.toCdx (some a)).eraseDups

def readsAsComponent (fields : O) : Bool := (Component.read (.obj fields)).toOption.isSome

def isDependencyMark (key : String) : Bool := "dependency.".isPrefixOf key

def componentFields (c : Ctx) (p : Placed) (children : List V) : O :=
  let i := c.input
  let n := p.node
  let kept := (keptValues i n).filter fun (k, _) => !isDependencyMark k
  let (cpe, properties) := cpeFields i n
  let isFile := isA n [C.file]
  let mime := if isFile then (n.lit? P.contentType).map fun s => (s.splitOn ";").headD "" |>.trimAscii |>.toString else none
  withKept readsAsComponent (kept := kept) <|
    [("type", .str (ctorName (componentType n)))] ++ strField "bom-ref" p.bomRef ++
    [("name", .str (((n.lit? P.name).map (nameWithoutGroup n kept)).getD p.iri))] ++
    strField "mime-type" (mime.filter isMediaType) ++
    organizationField "supplier" (agents i n P.suppliedBy C.organization) ++
    organizationField "manufacturer" (agents i n P.originatedBy C.organization) ++
    arrField "authors" ((agents i n P.originatedBy C.person).map contact) ++
    strField "version" (n.lit? P.packageVersion) ++ strField "description" (n.lit? P.description) ++
    arrField "hashes" ((i.nodesAt n P.verifiedUsing).filterMap hashOf) ++
    arrField "licenses" (c.licenses n) ++ strField "copyright" (n.lit? P.copyrightText) ++ strField "cpe" cpe ++
    strField "purl" (n.lit? P.packageUrl) ++
    arrField "omniborId" (contentIdentifiers i n .gitoid) ++ arrField "swhid" (contentIdentifiers i n .swhid) ++
    arrField "externalReferences" (externalReferences i n) ++
    arrField "components" children ++
    arrField "properties" ((properties ++ (if c.topLevelInRoot.contains n.subject then
      (c.root?.bind (·.bomRef)).toList.map fun r => (CdxToSpdx3.containedBy, some r) else [])).map fun (k, v) => property k v)

def componentTree (c : Ctx) : Nat → Placed → O
  | 0, p => componentFields c p []
  | n + 1, p => componentFields c p ((c.children.getD p.node.subject []).map fun q => .obj (componentTree c n q))

def Ctx.tree (c : Ctx) (p : Placed) : V := .obj (componentTree c nestedLevels p)

structure DependencyGroup where
  ref : String
  dependsOn : List String
  sharedCompleteness? : Option V.RelationshipCompleteness

def dependencyGroup? (c : Ctx) (frm : Term) (rels : List Rel) : Option DependencyGroup := do
  let ref ← c.ref? frm
  let ends := (rels.flatMap (·.to)).filter (· != .iri I.noneElement)
  let written := ends.filterMap c.ref?
  guard (!written.isEmpty || ends.isEmpty)
  let stated := (rels.map fun r => r.node.values P.completeness).eraseDups
  let sharedCompleteness? := match stated with
    | [[t]] => if written.length == ends.length && !ends.isEmpty then
        V.RelationshipCompleteness.all.find? fun a => t == .iri a.iri else none
    | _ => none
  return { ref, dependsOn := (Spdx3To2.sortedStrings written).eraseDups, sharedCompleteness? }

def dependencyGroups (c : Ctx) : List (Term × DependencyGroup) :=
  sortOn (·.2.ref) <| c.relsFrom.toList.filterMap fun (t, rels) =>
    match rels.filter (·.is .dependsOn) with
    | [] => none
    | rels => (dependencyGroup? c t rels).map (t, ·)

def dependency (c : Ctx) (t : Term) (g : DependencyGroup) : V :=
  let kept := ((c.input.node? t).map (keptValues c.input)).getD []
  let provides := (kept.get? "dependency.provides").toList.map ("provides", ·)
  let dependsOn := if g.dependsOn.isEmpty && (kept.get? "dependency.dependsOn").isSome then []
    else [("dependsOn", .arr (g.dependsOn.map .str))]
  .obj (("ref", .str g.ref) :: dependsOn ++ provides)

def generalAggregate : V.RelationshipCompleteness → Aggregate
  | .complete => .complete
  | .incomplete => .incomplete
  | .noAssertion => .unknown

def compositions (groups : List DependencyGroup) : List V :=
  V.RelationshipCompleteness.all.filterMap fun a =>
    match groups.filter (·.sharedCompleteness? == some a) with
    | [] => none
    | gs => some (.obj [("aggregate", .str (ctorName (generalAggregate a))),
        ("dependencies", .arr (gs.map fun g => .str g.ref))])

def Ctx.dataLicenses (c : Ctx) : List V :=
  (((c.input.doc?.map (·.sorted P.dataLicense)).getD []).filterMap c.licenseOf?).take 1 |>.map (·.toCdx none)

def Ctx.creation? (c : Ctx) : Option Node :=
  (c.input.doc? <|> c.input.sbom?).bind fun d => (c.input.nodesAt d P.creationInfo).head?

def hashedUuid (text : String) : String :=
  let h := Convert.Sha256.digest text.toUTF8
  let part (a n : Nat) : String := ((h.drop a).take n).toString
  s!"urn:uuid:{part 0 8}-{part 8 4}-8{part 13 3}-8{part 17 3}-{part 20 12}"

def serialNumber (c : Ctx) : String :=
  let uuid := (c.input.nsBase.dropEnd 1).toString
  if isUuidUrn uuid && c.input.nsBase.endsWith "#" then uuid
  else hashedUuid (((c.input.doc? <|> c.input.sbom?).map (·.subject.key)).getD c.input.nsBase)

def metadataPrefix : String := "metadata."

def metadataFields (c : Ctx) (kept : O) : O :=
  let i := c.input
  let from? (f : Node → O) : O := (c.creation?.map f).getD []
  let sbomTypes := V.software_SbomType.all.filter fun t =>
    i.sbom?.any (·.values (software "sbomType") |>.contains (.iri t.iri))
  withKept (fun o => (Metadata.read (.obj o)).toOption.isSome)
    (kept := kept.filterMap fun (k, v) =>
      if metadataPrefix.isPrefixOf k then some ((k.drop metadataPrefix.length).toString, v) else none) <|
    from? (fun n => strField "timestamp" (n.lit? P.created)) ++
    arrField "lifecycles" (sbomTypes.map lifecycle) ++
    from? (fun n =>
      let tools := agents i n P.createdUsing C.tool
      if tools.isEmpty then [] else [("tools", .obj [("components", .arr (tools.map tool))])]) ++
    from? (fun n => arrField "authors" ((agents i n P.createdBy C.person).map contact)) ++
    c.root?.toList.map (fun p => ("component", c.tree p)) ++
    from? (fun n => organizationField "manufacturer" (agents i n P.createdBy C.organization)) ++
    arrField "licenses" c.dataLicenses

def readsAsDocument (fields : O) : Bool := (Doc.read (.obj fields)).toOption.isSome

def documentFields (c : Ctx) : O :=
  let i := c.input
  let doc := i.doc?.getD { subject := .iri "", props := [] }
  let kept := keptValues i doc
  let metadata := metadataFields c kept
  let groups := dependencyGroups c
  withKept readsAsDocument (kept := kept.filter fun (k, _) => !(metadataPrefix.isPrefixOf k) && k != "specVersion") <|
    [("bomFormat", .str "CycloneDX"), ("specVersion", .str c.specVersion),
     ("serialNumber", .str (serialNumber c)), ("version", .num 1)] ++
    (if metadata.isEmpty then [] else [("metadata", .obj metadata)]) ++
    arrField "components" (c.components.map c.tree) ++
    arrField "dependencies" (groups.map fun (t, g) => dependency c t g) ++
    arrField "compositions" (compositions (groups.map (·.2))) ++
    arrField "externalReferences" (externalReferences i doc) ++
    arrField "properties" ((ownProperties i doc).map fun (k, v) => property k v)

end Bomsmith.Spdx3ToCdx
