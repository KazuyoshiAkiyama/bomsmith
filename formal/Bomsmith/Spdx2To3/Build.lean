import Std.Data.HashSet
import Bomsmith.RefNames
import Bomsmith.Spdx2.Project
import Bomsmith.Spdx2To3.Types
import Bomsmith.Spdx2To3.Losses
import Bomsmith.Spdx2To3.Terms
import Bomsmith.Convert.Hash
import Bomsmith.Mapping.Relationship
import Bomsmith.Mapping.Enums

namespace Bomsmith.Stage1.Emit

def cat (es : List Emit) : Emit :=
  { triples := es.flatMap (·.triples), losses := es.flatMap (·.losses) }

instance : Append Emit := ⟨fun a b => { triples := a.triples ++ b.triples, losses := a.losses ++ b.losses }⟩

end Bomsmith.Stage1.Emit

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Mapping Bomsmith.Convert
open Bomsmith.Model Bomsmith.Rdf Terms

def ctorName {α : Type} [Repr α] (a : α) : String :=
  (((reprStr a).splitOn ".").getLastD "").replace "«" "" |>.replace "»" ""

def localName (iri : String) : String := ((iri.splitOn "/").getLastD "")

def lookupCI {α : Type} (table : List (String × α)) (name : String) : Option α :=
  (table.find? fun (n, _) => n.toLower == name.toLower).map (·.2)

def rel2Table : List (String × Rel2) := Rel2.all.map fun a => (ctorName a, a)
def hash2Table : List (String × Hash2) := Hash2.all.map fun a => (ctorName a, a)
def purpose2Table : List (String × Purpose2) := Purpose2.all.map fun a => (ctorName a, a)
def fileType2Table : List (String × FileType2) := FileType2.all.map fun a => (ctorName a, a)

/-- Upper case, with `_` read as `-` (SPDX 2.3 clauses 7.21 and 7.24 write both). -/
def normEnum (s : String) : String := s.toUpper.map fun c => if c == '_' then '-' else c

structure ActorTables where
  /-- The distinct (name, email) of each kind and hash. -/
  rivals : Std.HashMap (String × String) (List (String × String))
  taken : Std.HashSet String
  takenList : List String

structure ExternalDocuments where
  entries : Std.HashMap String ExternalDocumentRef
  sharedNamespaces : Std.HashSet String
  namesThatComeBack : Std.HashMap String String
  names : RefNames

structure Ctx where
  doc : Doc
  nsBase : String
  docIri : String
  sbomIri : String
  externalDocuments : Thunk ExternalDocuments
  retreatedNodes : Thunk (Std.HashSet String)
  actorTables : Thunk ActorTables
  describedByEntries : Thunk (Std.HashSet String)
  describedByMembers : Thunk (Std.HashSet String)

def base (ns : String) : String := if ns.endsWith "#" || ns.endsWith "/" then ns else ns ++ "#"

def ExternalDocuments.of (nsBase : String) (refs : List ExternalDocumentRef) : ExternalDocuments :=
  let (_, shared) := (nsBase :: refs.map (base ·.spdxDocument)).foldl
    (init := ((∅ : Std.HashSet String), (∅ : Std.HashSet String))) fun (seen, shared) b =>
      if seen.contains b then (seen, shared.insert b) else (seen.insert b, shared)
  let (named, unnamed) := refs.partition fun e => Spdx2.trimEnd e.spdxDocument (· == '#') != ""
  let unnamed : Std.HashSet String := .ofList (unnamed.map (·.externalDocumentId))
  { entries := refs.foldl (init := ∅) fun m e => m.insertIfNew e.externalDocumentId e,
    sharedNamespaces := shared,
    namesThatComeBack := named.foldl (init := ∅) fun m e =>
      m.alter (Spdx2.trimEnd e.spdxDocument (· == '#')) fun
        | some n => some (if e.externalDocumentId < n then e.externalDocumentId else n)
        | none => some e.externalDocumentId,
    names := .of ((named.map (·.externalDocumentId)).filter (!unnamed.contains ·)) }

def Ctx.iri (c : Ctx) (id : String) : String := c.nsBase ++ id

def creationInfoNode : Term := .bnode "creationinfo"

structure Site where
  loc : Loc
  iri : String

def Site.id (s : Site) : String := (locParts s.loc).2.1

def Ctx.package? (c : Ctx) (id : String) : Option Package := c.doc.packages.find? (·.spdxId == id)

def Ctx.snippet? (c : Ctx) (id : String) : Option Snippet := c.doc.snippets.find? (·.spdxId == id)

def isA (s : Term) (cls : String) : Triple := ⟨s, Rdf.rdfType, .iri cls⟩
def lit (s : Term) (p : String) (v : String) (dt : String := Xsd.string) : Triple :=
  ⟨s, p, .literal v dt none⟩
def link (s : Term) (p : String) (o : String) : Triple := ⟨s, p, .iri o⟩
def linkN (s : Term) (p : String) (o : Term) : Triple := ⟨s, p, o⟩

def element (c : Ctx) (e : String) (cls : String) : List Triple :=
  [isA (.iri e) cls, linkN (.iri e) P.creationInfo creationInfoNode, link (.iri c.docIri) P.element e]

def optLit (s : Term) (p : String) (v : Option String) : List Triple :=
  v.toList.map (lit s p ·)

def LossKind.emit (k : LossKind) (loc : Loc) (detail : String := "") : Emit :=
  { losses := [k.at loc detail] }

inductive Ref where
  | here (iri : String)
  | external (iri : String) (entry : ExternalDocumentRef)
  | unresolved

def splitColon (s : String) : Option (String × String) :=
  match s.toList.span (· != ':') with
  | (a, _ :: b) => some (String.ofList a, String.ofList b)
  | _ => none

def Ctx.resolve (c : Ctx) (r : String) : Ref :=
  if r == "NONE" then .here I.noneElement
  else if r == "NOASSERTION" then .here I.noAssertionElement
  else if "DocumentRef-".isPrefixOf r then
    match splitColon r with
    | some (id, rest) =>
      match c.externalDocuments.get.entries.get? id with
      | some e => .external (base e.spdxDocument ++ rest) e
      | none => .unresolved
    | none => .here (c.iri r)
  else .here (c.iri r)

def Ctx.sharesNamespace (c : Ctx) (r : Ref) : Bool :=
  let named (b : String) : Bool := c.externalDocuments.get.sharedNamespaces.contains b
  match r with
  | .here _ => named c.nsBase
  | .external _ e => named (base e.spdxDocument)
  | .unresolved => false

def Ctx.ownElement? (c : Ctx) (r : String) : Option String :=
  match c.resolve r, splitColon r with
  | .external _ e, some (_, localPart) =>
    if base e.spdxDocument == c.nsBase && c.actorTables.get.taken.contains localPart then some localPart else none
  | _, _ => none

def retreatedRelationship : String := "bomsmith:spdx2:relationship"
def retreatedReview : String := "bomsmith:spdx2:reviewed"
def retreatedAnnotation : String := "bomsmith:spdx2:annotation"

def retreatedText (original : JV) : String := (toLean original).compress

def retreat (elementIri name : String) (original : JV) : List Triple :=
  let value := retreatedText original
  let x : Term := .bnode ("extension-" ++ hash16 [elementIri])
  let entry : Term := .bnode ("extprop-" ++ hash16 [elementIri, name, value])
  [linkN (.iri elementIri) P.extension x, isA x C.cdxPropertiesExtension, linkN x P.cdxProperty entry,
   isA entry C.cdxPropertyEntry, lit entry P.cdxPropName name, lit entry P.cdxPropValue value]

def spelling (loc : Loc) (written original : String) : Emit :=
  if written == original then {} else LossKind.spelling.emit loc original

def hashOn (loc : Loc) (owner : Term) (cs : Checksum) : Emit :=
  let known := (lookupCI hash2Table cs.algorithm).map (·.toSpdx3)
  let h : Term := .bnode ("hash-" ++ hash16 [owner.key, cs.algorithm, cs.checksumValue])
  { triples := [linkN owner P.verifiedUsing h, isA h C.hash,
                link h P.algorithm (known.getD .other).iri, lit h P.hashValue cs.checksumValue],
    losses := if known.isNone then [LossKind.unknownValue.at loc cs.algorithm] else [] } ++
  (if known.isSome then
    (if hash2Table.any (·.1 == cs.algorithm) then {} else LossKind.spelling.emit loc cs.algorithm) ++
    spelling loc cs.checksumValue.toLower cs.checksumValue
  else {})

def externalMap (loc : Loc) (c : Ctx) (elementIri : String) (e : ExternalDocumentRef) : Emit :=
  let m : Term := .bnode ("extmap-" ++ hash16 [elementIri])
  { triples := [linkN (.iri c.docIri) P.«import» m, isA m C.externalMap,
                lit m P.externalSpdxId elementIri Xsd.anyURI,
                lit m P.locationHint e.spdxDocument Xsd.anyURI] } ++
  (match e.checksum with
   | some cs => { hashOn loc m cs with losses := [] }
   | none => {})

def withRef (loc : Loc) (c : Ctx) (r : String) (k : String → Emit) : Emit :=
  match c.resolve r with
  | .here i => k i
  | .external i e => externalMap loc c i e ++ k i
  | .unresolved => LossKind.unresolvedReference.emit loc r

inductive ActorKind where
  | person | organization | tool
  deriving DecidableEq

structure Actor where
  kind : ActorKind
  name : String
  email : Option String
  deriving DecidableEq

def dropPrefix? (p s : String) : Option String :=
  if p.isPrefixOf s then some (String.ofList (s.toList.drop p.length)) else none

def dropLastSpace (s : String) : String :=
  match s.toList.reverse with
  | ' ' :: r => String.ofList r.reverse
  | _ => s

def isEmail (s : List Char) : Bool :=
  s.contains '@' && !(s.any fun c => c == ' ' || c == '\t' || c == '<' || c == '>' || c == ',' || c == '(' || c == ')')

def splitEmail (rest : String) : String × Option String :=
  match rest.toList.reverse with
  | ')' :: r =>
    let inner := r.takeWhile (· != '(')
    let before := r.dropWhile (· != '(')
    match before with
    | '(' :: b =>
      let text := String.ofList inner.reverse
      let name := dropLastSpace (String.ofList b.reverse)
      if inner.isEmpty then (name, none)
      else if isEmail inner then (name, some text)
      else (rest, none)
    | _ => (rest, none)
  | _ => (rest, none)

def parseActor (s : String) : Option Actor :=
  match dropPrefix? "Person: " s, dropPrefix? "Organization: " s, dropPrefix? "Tool: " s with
  | some r, _, _ => let (n, e) := splitEmail r; some ⟨.person, n, e⟩
  | _, some r, _ => let (n, e) := splitEmail r; some ⟨.organization, n, e⟩
  | _, _, some r => some ⟨.tool, r, none⟩
  | _, _, _ => none

def Actor.text (a : Actor) : String :=
  match a.kind with
  | .tool => "Tool: " ++ a.name
  | k =>
    (if k == .person then "Person: " else "Organization: ") ++ a.name ++
      match a.email with
      | some e => " (" ++ e ++ ")"
      | none => if splitEmail a.name == (a.name, none) then "" else " ()"

/-- A `fileContributors` string for a name and an email. SPDX 2.3 gives the field no form. -/
def contributorText (name : String) (email : Option String) : String :=
  name ++ (email.map fun e => " (" ++ e ++ ")").getD ""

def splitContributor (s : String) : String × Option String :=
  let (name, email) := splitEmail s
  if email.isSome && !name.isEmpty && contributorText name email == s then (name, email) else (s, none)

def actorSpelling (loc : Loc) (s : String) : Emit :=
  match parseActor s with
  | some a => spelling loc a.text s
  | none => {}

/-- The actors that `creators`, `actorRule`, and `fileContributors` write
for `d`, as (kind, name, email). -/
def actorKeys (d : Doc) : List (String × String × String) :=
  let key (a : Actor) : String × String × String := match a.kind with
    | .person => ("Person", a.name, a.email.getD "")
    | .organization => ("Organization", a.name, a.email.getD "")
    | .tool => ("Tool", a.name, "")
  let ofCreators (list : List String) : List (String × String × String) :=
    let parsed := list.filterMap parseActor
    let hasAgent := parsed.any (·.kind != .tool)
    parsed.flatMap fun a =>
      key a :: if a.kind == .tool && !hasAgent then [("SoftwareAgent", a.name, "")] else []
  let annotations := d.annotations ++ d.packages.flatMap (·.annotations) ++
    d.files.flatMap (·.annotations) ++ d.snippets.flatMap (·.annotations)
  ofCreators d.creationInfo.creators ++
  (annotations.map (·.annotator) ++ d.revieweds.filterMap (·.reviewer)).flatMap (ofCreators [·]) ++
  ((d.packages.flatMap fun p => p.supplier.toList ++ p.originator.toList).filterMap parseActor
    |>.filter (·.kind != .tool) |>.map key) ++
  d.files.flatMap fun f => f.fileContributors.map fun s =>
    let (name, email) := splitContributor s; ("Person", name, email.getD "")

/-- The identifiers of the input that the conversion makes IRIs of. -/
def inputIds (d : Doc) : List String :=
  d.spdxId :: d.documentDescribes ++ d.packages.flatMap (fun p => p.spdxId :: p.hasFiles) ++
  d.files.map (·.spdxId) ++ d.snippets.flatMap (fun s => [s.spdxId, s.snippetFromFile]) ++
  d.relationships.flatMap fun r => [r.spdxElementId, r.relatedSpdxElement]

def actorBase (kind name email : String) : String :=
  "SPDXRef-Actor-" ++ kind ++ "-" ++ hash8 [name, email]

def actorDigits (d : Doc) : List (String × String × String × String) :=
  (actorKeys d).map fun (k, n, e) => (k, hash8 [n, e], n, e)

def collidingIn (actors : List (String × String × String × String)) (kind name email : String) :
    List (String × String) :=
  let digits := hash8 [name, email]
  ((name, email) :: actors.filterMap fun (k, h, n, e) =>
    if k == kind && h == digits then some (n, e) else none).eraseDups

def collidingActors (d : Doc) : (kind name email : String) → List (String × String) :=
  collidingIn (actorDigits d)

def actorOrder (a b : String × String) : Bool := decide (a.1 < b.1 ∨ (a.1 = b.1 ∧ a.2 ≤ b.2))

def suffixed (base : String) (n : Nat) (taken : List String) : List String :=
  ((List.range n).map fun j => base ++ "-" ++ toString (j + 1)).filter (!taken.contains ·)

def actorIdIn (actors : List (String × String × String × String)) (taken : List String)
    (kind name email : String) : String :=
  let base := actorBase kind name email
  let rivals := collidingIn actors kind name email
  if rivals.length == 1 && !taken.contains base then base
  else
    (suffixed base (rivals.length + taken.length) taken).getD
      ((rivals.mergeSort actorOrder).idxOf (name, email)) base

/-- G2: `SPDXRef-Actor-<kind>-<8 hex>`. When another actor of the kind has
the same digits, or an identifier of the input is that name, the actors of
the name take `-1`, `-2`, … in the order of (name, email), and skip each
identifier of the input. -/
def actorId (d : Doc) (kind name email : String) : String :=
  actorIdIn (actorDigits d) (inputIds d) kind name email

def ActorTables.of (actors : List (String × String × String × String)) (taken : List String) : ActorTables :=
  { rivals := actors.foldr (init := ∅) fun (k, h, a) m =>
      let l := m.getD (k, h) []
      if l.contains a then m else m.insert (k, h) (a :: l)
    taken := .ofList taken
    takenList := taken }

/-- Equal to `actorIdIn` (`actorTables_id`). Only an actor that needs a suffix searches the identifiers. -/
def ActorTables.id (t : ActorTables) (kind name email : String) : String :=
  let base := actorBase kind name email
  let l := t.rivals.getD (kind, hash8 [name, email]) []
  let rivals := if l.contains (name, email) then l else (name, email) :: l
  if rivals.length == 1 && !t.taken.contains base then base
  else
    (suffixed base (rivals.length + t.takenList.length) t.takenList).getD
      ((rivals.mergeSort actorOrder).idxOf (name, email)) base

def actor (c : Ctx) (kind : String) (cls : String) (name : String) (email : Option String) :
    String × List Triple :=
  let a := c.iri (c.actorTables.get.id kind name (email.getD ""))
  let s : Term := .iri a
  let ext : List Triple := match email with
    | some m =>
      let x : Term := .bnode ("extid-" ++ hash16 [a, "email", m])
      [linkN s P.externalIdentifier x, isA x C.externalIdentifier,
       link x P.externalIdentifierType V.ExternalIdentifierType.email.iri, lit x P.identifier m]
    | none => []
  (a, element c a cls ++ [lit s P.name name] ++ ext)

def Actor.element (c : Ctx) (a : Actor) : String × List Triple :=
  match a.kind with
  | .person => actor c "Person" C.person a.name a.email
  | .organization => actor c "Organization" C.organization a.name a.email
  | .tool => actor c "Tool" C.tool a.name none

def creators (c : Ctx) (loc : Loc) (info : Term) (list : List String) : Emit :=
  let parsed := list.map fun s => (s, parseActor s)
  let hasAgent := parsed.any fun (_, a) => match a with
    | some ⟨.tool, _, _⟩ => false
    | some _ => true
    | none => false
  Emit.cat <| parsed.map fun (s, a?) =>
    match a? with
    | none => LossKind.actor.emit loc s
    | some a =>
      let (iri, ts) := a.element c
      match a.kind with
      | .tool =>
        let (sa, sts) := actor c "SoftwareAgent" C.softwareAgent a.name none
        { triples := ts ++ [link info P.createdUsing iri] ++
            (if hasAgent then [] else sts ++ [link info P.createdBy sa]) }
      | _ => { triples := ts ++ [link info P.createdBy iri] }

def toSemVer (v : String) : String :=
  if (v.toList.filter (· == '.')).length == 1 then v ++ ".0" else v

def fromSemVer (v : String) : String :=
  match v.splitOn "." with
  | [a, b, "0"] => a ++ "." ++ b
  | _ => v

def licenseTarget (c : Ctx) (s : String) : String × List Triple :=
  if s == "NOASSERTION" then (I.noAssertionLicense, [])
  else if s == "NONE" then (I.noneLicense, [])
  else
    let e := c.iri ("SPDXRef-LicenseExpression-" ++ hash16 [s])
    let node : Term := .iri e
    let version := optLit node P.licenseListVersion (c.doc.creationInfo.licenseListVersion.map toSemVer)
    let custom := (operands s).eraseDups.flatMap fun o =>
      let target? : Option String :=
        if "LicenseRef-".isPrefixOf o then some (c.iri o)
        else if "DocumentRef-".isPrefixOf o then
          match c.resolve o with
          | .external i _ => some i
          | _ => none
        else none
      match target? with
      | some t =>
        let b : Term := .bnode ("dict-" ++ hash16 [e, o])
        [linkN node P.customIdToUri b, isA b C.dictionaryEntry, lit b P.key o, lit b P.value t]
      | none => []
    (e, element c e C.licenseExpression ++ [lit node P.licenseExpression s] ++ version ++ custom)

def relationshipIri (c : Ctx) (frm : String) (type : V.RelationshipType)
    (scope : Option V.LifecycleScopeType) (to : String) : String :=
  c.iri ("SPDXRef-Relationship-" ++
    hash16 [frm, localName type.iri, (scope.map (localName ·.iri)).getD "", to])

def Ref.iri? : Ref → Option String
  | .here i => some i
  | .external i _ => some i
  | .unresolved => none

structure RelNode where
  row : Bomsmith.Mapping.Rel2
  a : Ref
  b : Ref
  frm : String
  to : String
  iri : String

def RelNode.of? (c : Ctx) (row : Bomsmith.Mapping.Rel2) (a b : Ref) : Option RelNode := do
  let rule := row.toSpdx3
  let (x, y) := (← a.iri?, ← b.iri?)
  let (frm, to) := if rule.swap then (y, x) else (x, y)
  return { row, a, b, frm, to, iri := relationshipIri c frm rule.type rule.scope to }

def RelNode.rule (n : RelNode) : Bomsmith.Mapping.RelRule := n.row.toSpdx3

def Ctx.relNode? (c : Ctx) (r : Relationship) : Option RelNode := do
  let (_, t) ← rel2Table.find? (·.1 == r.relationshipType)
  RelNode.of? c t (c.resolve r.spdxElementId) (c.resolve r.relatedSpdxElement)

def Ctx.describesFromDocument (c : Ctx) (n : RelNode) : Bool :=
  n.rule.type == V.RelationshipType.describes && n.frm == c.docIri && n.to != c.docIri

def Ctx.findDescribedByEntries (c : Ctx) : Std.HashSet String :=
  Std.HashSet.ofList (((c.doc.relationships.filterMap c.relNode?).filter c.describesFromDocument).map (·.to))

def Ctx.describesByEntry (c : Ctx) (to : String) : Bool := c.describedByEntries.get.contains to

def Ctx.findDescribedByMembers (c : Ctx) : Std.HashSet String :=
  Std.HashSet.ofList (c.doc.documentDescribes.filterMap fun m => (c.resolve m).iri?)

def Ctx.describesByMember (c : Ctx) (to : String) : Bool := c.describedByMembers.get.contains to

def relationship (c : Ctx) (frm : String) (type : V.RelationshipType)
    (scope : Option V.LifecycleScopeType) (to : String)
    (completeness : Option V.RelationshipCompleteness := none) (comment : Option String := none) :
    List Triple :=
  let r := relationshipIri c frm type scope to
  let node : Term := .iri r
  element c r (if scope.isSome then C.lifecycleScopedRelationship else C.relationship) ++
  [link node P.«from» frm, link node P.to to, link node P.relationshipType type.iri] ++
  (scope.toList.map (link node P.scope ·.iri)) ++
  (completeness.toList.map (link node P.completeness ·.iri)) ++
  optLit node P.comment comment

def licenseRel (c : Ctx) (owner : String) (type : V.RelationshipType) (s : String) : List Triple :=
  let (target, ts) := licenseTarget c s
  ts ++ relationship c owner type none target

def licenseJoin (list : List String) : String :=
  let (removed, rest) := list.partition keyword
  let wrap (m : String) := if m.contains ' ' && rest.length > 1 then "(" ++ m ++ ")" else m
  if rest.isEmpty then (if removed.contains "NOASSERTION" then "NOASSERTION" else "NONE")
  else " AND ".intercalate (rest.map wrap)

def licenseList (c : Ctx) (loc : Loc) (owner : String) (list : List String) : Emit :=
  let (removed, rest) := list.partition keyword
  { triples := licenseRel c owner V.RelationshipType.hasDeclaredLicense (licenseJoin list) } ++
  (if !removed.isEmpty && (!rest.isEmpty || removed.eraseDups.length ≥ 2)
   then LossKind.noAssertion.emit loc (", ".intercalate removed) else {}) ++
  (if rest.length ≥ 2 then LossKind.licenseInfoJoined.emit loc (", ".intercalate rest) else {})

def annotationIri (c : Ctx) (key : List String) : String := c.iri ("SPDXRef-Annotation-" ++ hash16 key)

def annotationKey (subject : String) (a : Annotation) : List String :=
  [subject, a.annotationDate, a.annotationType, a.annotator, a.comment]

def reviewKey (c : Ctx) (rv : Review) : List String :=
  [c.docIri, rv.reviewDate, "REVIEW", rv.reviewer.getD "", rv.comment.getD ""]

def annotate (c : Ctx) (loc : Loc) (subject : String) (date : String) (annotator : Option String)
    (type : V.AnnotationType) (statement : Option String) (key : List String) : Emit :=
  let a := annotationIri c key
  let node : Term := .iri a
  let info : Term := .bnode ("creationinfo-" ++ hash16 [date, annotator.getD ""])
  { triples := [isA info Terms.C.creationInfo, lit info P.specVersion "3.0.1",
                lit info P.created date Xsd.dateTimeStamp,
                isA node C.annotation, linkN node P.creationInfo info,
                link (.iri c.docIri) P.element a, link node P.subject subject,
                link node P.annotationType type.iri] ++ optLit node P.statement statement } ++
  (match annotator with
   | some s => creators c loc info [s]
   | none => {})

def annotation (c : Ctx) (loc : Loc) (subject : String) (a : Annotation) : Emit :=
  let (type, unknown) := match a.annotationType with
    | "REVIEW" => (V.AnnotationType.review, false)
    | "OTHER" => (V.AnnotationType.other, false)
    | _ => (V.AnnotationType.other, true)
  let key := annotationKey subject a
  annotate c loc subject a.annotationDate (some a.annotator) type (some a.comment) key ++
  (if unknown then LossKind.unknownValue.emit loc a.annotationType else {}) ++
  if c.doc.revieweds.any (reviewKey c · == key)
  then { triples := retreat (annotationIri c key) retreatedAnnotation a.write }
  else actorSpelling loc a.annotator

def review (c : Ctx) (loc : Loc) (rv : Review) : Emit :=
  annotate c loc c.docIri rv.reviewDate rv.reviewer V.AnnotationType.review rv.comment (reviewKey c rv) ++
  { triples := retreat (annotationIri c (reviewKey c rv)) retreatedReview rv.write }

def licenseInfoPrefix : String := "SPDX 2.X LicenseInfoInFiles: "

/-- The text that the SPDX guide from 2.3 to 3.0 recommends for `licenseInfoFromFiles`
(B35 of `docs/open-questions.md`). -/
def licenseInfoStatement (members : List String) : String := licenseInfoPrefix ++ ", ".intercalate members

/-- The members that a statement lists, when SPDX 2.3 can hold them: none is empty, and each
`DocumentRef-` name is one of `docRefs`. `Spdx3To2.makeValid` drops a package with any other name. -/
def readLicenseInfo (docRefs : RefNames) (statement : String) : Option (List String) :=
  ((statement.dropPrefix? licenseInfoPrefix).map (·.toString.splitOn ", ")).filter fun members =>
    !members.contains "" && members.all fun e => (operands e).all fun o =>
      !"DocumentRef-".isPrefixOf o || docRefs.hold o

/-- The names that the conversion to SPDX 2.3 can give a namespace. -/
def Ctx.docRefNames (c : Ctx) : RefNames := c.externalDocuments.get.names

/-- The annotation has the creation information of the document, which an annotation of the
input never has, so the conversion to SPDX 2.3 tells the two apart. -/
def licenseInfo (c : Ctx) (loc : Loc) (package : String) (members : List String) : Emit :=
  let statement := licenseInfoStatement members
  if readLicenseInfo c.docRefNames statement == some members then
    let a := annotationIri c [package, statement]
    let node : Term := .iri a
    { triples := element c a C.annotation ++
        [link node P.subject package, link node P.annotationType V.AnnotationType.other.iri,
         lit node P.statement statement] }
  else LossKind.licenseInfoFromFiles.emit loc (", ".intercalate members)

theorem licenseInfo_exact {c : Ctx} {loc : Loc} {package : String} {members : List String}
    (h : (licenseInfo c loc package members).losses = []) :
    readLicenseInfo c.docRefNames (licenseInfoStatement members) = some members := by
  simp only [licenseInfo] at h
  split at h <;> simp_all [LossKind.emit]

def externalRefs (loc : Loc) (p : String) (refs : List ExternalRef) : Emit :=
  let owner : Term := .iri p
  let purls := refs.filter (·.referenceType == "purl")
  let solo (x : ExternalRef) := purls.length == 1 && x.referenceType == "purl" && x.comment.isNone
  Emit.cat <| refs.map fun x =>
    let detail := x.referenceCategory ++ " " ++ x.referenceType
    let kindOf (iri : String) := localName iri
    let node (tag : String) (k : String) : Term :=
      .bnode (tag ++ "-" ++ hash16 [p, kindOf k, x.referenceLocator] ++
        (x.comment.map fun c => "-" ++ hash16 [c]).getD "")
    let comment (n : Term) := optLit n P.comment x.comment
    let reference (k : V.ExternalRefType) : List Triple :=
      let n := node "extref" k.iri
      [linkN owner P.externalRef n, isA n C.externalRef, link n P.externalRefType k.iri,
       lit n P.locator x.referenceLocator] ++ comment n
    let body : Emit := match RefTarget.ofType2 x.referenceType with
      | .identifier .packageUrl =>
        if solo x then { triples := [lit owner P.packageUrl x.referenceLocator Xsd.anyURI] }
        else
          let n := node "extid" V.ExternalIdentifierType.packageUrl.iri
          { triples := [linkN owner P.externalIdentifier n, isA n C.externalIdentifier,
                        link n P.externalIdentifierType V.ExternalIdentifierType.packageUrl.iri,
                        lit n P.identifier x.referenceLocator] ++ comment n }
      | .identifier k =>
        let n := node "extid" k.iri
        { triples := [linkN owner P.externalIdentifier n, isA n C.externalIdentifier,
                      link n P.externalIdentifierType k.iri, lit n P.identifier x.referenceLocator] ++ comment n }
      | .content k =>
        let n := node "cid" k.iri
        { triples := [linkN owner P.contentIdentifier n, isA n C.contentIdentifier,
                      link n P.contentIdentifierType k.iri,
                      lit n P.contentIdentifierValue x.referenceLocator Xsd.anyURI] ++ comment n }
      | .reference k => { triples := reference k }
      | .other => { triples := reference .other } ++ LossKind.externalRefType.emit loc detail
    let categoryDiffers := match RefTarget.known.find? (·.1 == x.referenceType) with
      | some (_, cat, _) => normEnum x.referenceCategory != normEnum (ctorName cat)
      | none => false
    let categorySpelled := match RefTarget.known.find? (·.1 == x.referenceType) with
      | some (_, cat, _) => !categoryDiffers && x.referenceCategory != ctorName cat
      | none => false
    body ++ (if categoryDiffers then LossKind.externalRefType.emit loc detail else {}) ++
      (if categorySpelled then LossKind.spelling.emit loc x.referenceCategory else {})

def fileTypes (loc : Loc) (owner : String) (types : List String) : Emit :=
  let s : Term := .iri owner
  let targets := types.map fun t => (t, (lookupCI fileType2Table t).map (·.toSpdx3))
  let purposes := targets.filterMap fun (_, t) => match t with
    | some (.purpose p) => some p
    | _ => none
  let contents := targets.filterMap fun (n, t) => match t with
    | some (.contentType m) => some (n, m)
    | _ => none
  let written := (targets.filterMap fun (n, t) => match t with
    | some (.purpose _) => some n
    | _ => none) ++ (contents.take 1).map (·.1)
  { triples := (purposes.zipIdx.map fun (p, i) =>
        link s (if i == 0 then P.primaryPurpose else P.additionalPurpose) p.iri) ++
      (contents.take 1).map (lit s P.contentType ·.2),
    losses := (targets.filterMap fun (t, r) =>
        if r.isNone then some (LossKind.unknownValue.at loc t) else none) ++
      (written.filter fun t => !fileType2Table.any (·.1 == t)).map (LossKind.spelling.at loc ·) ++
      (contents.drop 1).map (LossKind.fileContentType.at loc ·.1) }

def primaryPurpose (loc : Loc) (owner : String) (v : String) : Emit :=
  match lookupCI purpose2Table (normEnum v) with
  | some p => { triples := [link (.iri owner) P.primaryPurpose p.toSpdx3.iri] } ++
    spelling loc (ctorName p) v
  | none => LossKind.unknownValue.emit loc v

def snippetRanges (c : Ctx) (loc : Loc) (owner : String) (ranges : List Range) : Emit :=
  let s : Term := .iri owner
  let file := (c.snippet? (match loc with | .snippet id _ => id | _ => "")).map (·.snippetFromFile)
  let range (kind : String) (prop : String) (b e : Nat) : List Triple :=
    let n : Term := .bnode ("range-" ++ hash16 [owner, kind, toString b, toString e])
    [linkN s prop n, isA n C.positiveIntegerRange,
     lit n P.beginIntegerRange (toString b) Xsd.positiveInteger,
     lit n P.endIntegerRange (toString e) Xsd.positiveInteger]
  let foreignReference (r : Range) : Option String :=
    [r.startPointer, r.endPointer].findSome? fun p => match p.reference, file with
      | some f, some g => if f != "" && (f != g || (c.ownElement? f).isSome) then some f else none
      | _, _ => none
  let part (kind : String) (prop : String) (pair : Option (Nat × Nat)) (seen : Option (Nat × Nat)) :
      Option (Nat × Nat) × Bool × Emit :=
    match pair with
    | none => (seen, false, {})
    | some (b, e) =>
      if seen == some (b, e) then (seen, true, {})
      else if b == 0 || e == 0 || seen.isSome then (seen, false, LossKind.snippetRange.emit loc s!"{kind} {b}-{e}")
      else (some (b, e), true, { triples := range kind prop b e })
  let step (st : Option (Nat × Nat) × Option (Nat × Nat) × Emit) (r : Range) :
      Option (Nat × Nat) × Option (Nat × Nat) × Emit :=
    let (seenByte, seenLine, acc) := st
    let bytes := match r.startPointer.offset, r.endPointer.offset with
      | some b, some e => some (b, e)
      | _, _ => none
    let lines := match r.startPointer.lineNumber, r.endPointer.lineNumber with
      | some b, some e => some (b, e)
      | _, _ => none
    let (seenByte', wroteByte, byteEmit) := part "byte" P.byteRange bytes seenByte
    let (seenLine', wroteLine, lineEmit) := part "line" P.lineRange lines seenLine
    let note := match foreignReference r with
      | some f => if wroteByte || wroteLine then LossKind.snippetRange.emit loc f else {}
      | none => {}
    let missing := if bytes.isNone && lines.isNone
      then LossKind.snippetRange.emit loc "no offset or line number" else {}
    let backForm (pair : Option (Nat × Nat)) (pointer : Nat → Pointer) : List Range :=
      (pair.map fun (b, e) => { startPointer := pointer b, endPointer := pointer e }).toList
    let back := (if wroteByte then backForm bytes fun n => { reference := file, offset := some n } else []) ++
      (if wroteLine then backForm lines fun n => { reference := file, lineNumber := some n } else [])
    let declared := note.losses ++ byteEmit.losses ++ lineEmit.losses ++ missing.losses
    let reshaped := if declared.isEmpty && back != [r]
      then LossKind.snippetRange.emit loc "the conversion to SPDX 2.3 writes the range in another form" else {}
    (seenByte', seenLine', acc ++ note ++ byteEmit ++ lineEmit ++ missing ++ reshaped)
  (ranges.foldl step (none, none, {})).2.2

end Bomsmith.Spdx2To3
