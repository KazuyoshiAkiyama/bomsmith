import Bomsmith.Spdx2To3.Types
import Bomsmith.Spdx2To3.Losses
import Bomsmith.Spdx2To3.Terms
import Bomsmith.Convert.Hash
import Bomsmith.Mapping.Relationship
import Bomsmith.Mapping.Enums

/-!
The builders of the SPDX 2.3 to SPDX 3.0.1 conversion: identifiers (§1 of
`docs/mapping/spdx2-spdx3.md`), actors (§2), license targets (§3, §7),
relationships (§6), annotations (§7), external references (§4), file types
(§5) and snippet ranges (§5). Each returns an `Emit`, so a builder that cannot
write something says so with a loss.
-/

namespace Bomsmith.Stage1.Emit

def cat (es : List Emit) : Emit :=
  { triples := es.flatMap (·.triples), losses := es.flatMap (·.losses) }

instance : Append Emit := ⟨fun a b => { triples := a.triples ++ b.triples, losses := a.losses ++ b.losses }⟩

def ofTriples (ts : List Rdf.Triple) : Emit := { triples := ts }

end Bomsmith.Stage1.Emit

namespace Bomsmith.Spdx2To3

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Mapping Bomsmith.Convert
open Bomsmith.Model Bomsmith.Rdf Terms

/-! ## Names -/

/-- The constructor name of an enumeration member, as the SPDX 2.3 JSON spells it. -/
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

/-! ## Context -/

structure Ctx where
  doc : Doc
  nsBase : String
  docIri : String
  sbomIri : String

/-- A namespace as the prefix of an IRI: it ends in `#` or `/`. -/
def base (ns : String) : String := if ns.endsWith "#" || ns.endsWith "/" then ns else ns ++ "#"

def Ctx.ofDoc (d : Doc) : Ctx :=
  let nsBase := base d.documentNamespace
  { doc := d, nsBase, docIri := nsBase ++ d.spdxId, sbomIri := nsBase ++ "sbom" }

def Ctx.iri (c : Ctx) (id : String) : String := c.nsBase ++ id

/-- The one `CreationInfo` of the output. -/
def creationInfoNode : Term := .bnode "creationinfo"

/-- Where a field rule applies: the location, the identifier of the element
(`""` for the document) and its IRI. -/
structure Site where
  loc : Loc
  id : String
  iri : String

/-- The first package of the document with this identifier: a later one is
converted from its own fields, but the document has one element of that IRI. -/
def Ctx.package? (c : Ctx) (id : String) : Option Package := c.doc.packages.find? (·.spdxId == id)

def Ctx.snippet? (c : Ctx) (id : String) : Option Snippet := c.doc.snippets.find? (·.spdxId == id)

/-! ## Triples -/

def isA (s : Term) (cls : String) : Triple := ⟨s, Rdf.rdfType, .iri cls⟩
def lit (s : Term) (p : String) (v : String) (dt : String := Xsd.string) : Triple :=
  ⟨s, p, .literal v dt none⟩
def link (s : Term) (p : String) (o : String) : Triple := ⟨s, p, .iri o⟩
def linkN (s : Term) (p : String) (o : Term) : Triple := ⟨s, p, o⟩

/-- `e` is an element of the document: its type, its `CreationInfo`, and the document's `element`. -/
def element (c : Ctx) (e : String) (cls : String) : List Triple :=
  [isA (.iri e) cls, linkN (.iri e) P.creationInfo creationInfoNode, link (.iri c.docIri) P.element e]

def optLit (s : Term) (p : String) (v : Option String) : List Triple :=
  v.toList.map (lit s p ·)

def LossKind.emit (k : LossKind) (loc : Loc) (detail : String := "") : Emit :=
  { losses := [k.at loc detail] }

/-! ## References -/

inductive Ref where
  | here (iri : String)
  | external (iri : String) (entry : ExternalDocumentRef)
  | unresolved

/-- The part before the first `:` and the rest. -/
def splitColon (s : String) : Option (String × String) :=
  match s.toList.span (· != ':') with
  | (a, _ :: b) => some (String.ofList a, String.ofList b)
  | _ => none

/-- §1: `NONE`, `NOASSERTION`, `DocumentRef-x:rest`, or an identifier of the document. -/
def Ctx.resolve (c : Ctx) (r : String) : Ref :=
  if r == "NONE" then .here I.noneElement
  else if r == "NOASSERTION" then .here I.noAssertionElement
  else if "DocumentRef-".isPrefixOf r then
    match splitColon r with
    | some (id, rest) =>
      match c.doc.externalDocumentRefs.find? (·.externalDocumentId == id) with
      | some e => .external (base e.spdxDocument ++ rest) e
      | none => .unresolved
    | none => .here (c.iri r)
  else .here (c.iri r)

/-! ## Hashes and external maps -/

/-- §5: a checksum of `owner`. An algorithm outside the table is `other`. -/
def hashOn (loc : Loc) (owner : Term) (cs : Checksum) : Emit :=
  let known := (lookupCI hash2Table cs.algorithm).map (·.toSpdx3)
  let h : Term := .bnode ("hash-" ++ hash16 [owner.key, cs.algorithm, cs.checksumValue])
  { triples := [linkN owner P.verifiedUsing h, isA h C.hash,
                link h P.algorithm (known.getD .other).iri, lit h P.hashValue cs.checksumValue],
    losses := if known.isNone then [LossKind.unknownValue.at loc cs.algorithm] else [] }

/-- §1: the `ExternalMap` of an element of another document, found through `e`. -/
def externalMap (loc : Loc) (c : Ctx) (elementIri : String) (e : ExternalDocumentRef) : Emit :=
  let m : Term := .bnode ("extmap-" ++ hash16 [elementIri])
  { triples := [linkN (.iri c.docIri) P.«import» m, isA m C.externalMap,
                lit m P.externalSpdxId elementIri Xsd.anyURI,
                lit m P.locationHint e.spdxDocument Xsd.anyURI] } ++
  (match e.checksum with
   | some cs => { hashOn loc m cs with losses := [] }
   | none => {})

/-- What an end of a relationship, or any other reference, becomes: the
`ExternalMap` when it is external, the loss when it names nothing. -/
def withRef (loc : Loc) (c : Ctx) (r : String) (k : String → Emit) : Emit :=
  match c.resolve r with
  | .here i => k i
  | .external i e => externalMap loc c i e ++ k i
  | .unresolved => LossKind.unresolvedReference.emit loc r

/-! ## Actors (§2) -/

inductive ActorKind where
  | person | organization | tool
  deriving DecidableEq

structure Actor where
  kind : ActorKind
  name : String
  email : Option String

def dropPrefix? (p s : String) : Option String :=
  if p.isPrefixOf s then some (String.ofList (s.toList.drop p.length)) else none

def dropLastSpace (s : String) : String :=
  match s.toList.reverse with
  | ' ' :: r => String.ofList r.reverse
  | _ => s

/-- `name (email)`: the text inside the last parentheses is the email when it
holds an `@` and no space, tab, `<`, `>`, `,`, `(` or `)`; empty parentheses are dropped. -/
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
      else if inner.contains '@' && !(inner.any fun c => c == ' ' || c == '\t' || c == '<' || c == '>' || c == ',' || c == '(' || c == ')')
      then (name, some text)
      else (rest, none)
    | _ => (rest, none)
  | _ => (rest, none)

def parseActor (s : String) : Option Actor :=
  match dropPrefix? "Person: " s, dropPrefix? "Organization: " s, dropPrefix? "Tool: " s with
  | some r, _, _ => let (n, e) := splitEmail r; some ⟨.person, n, e⟩
  | _, some r, _ => let (n, e) := splitEmail r; some ⟨.organization, n, e⟩
  | _, _, some r => some ⟨.tool, r, none⟩
  | _, _, _ => none

/-- §2: the element of an actor, and the triples that write it. -/
def actor (c : Ctx) (kind : String) (cls : String) (name : String) (email : Option String) :
    String × List Triple :=
  let a := c.iri ("SPDXRef-Actor-" ++ kind ++ "-" ++ hash8 [name, email.getD ""])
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

/-- §2: the creators of a `CreationInfo` node. -/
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

/-! ## Licenses (§3, §7) -/

/-- `3.x` becomes `3.x.0`. -/
def patchVersion (v : String) : String :=
  if (v.toList.filter (· == '.')).length == 1 then v ++ ".0" else v

/-- The element a license string names, and the triples that write it. -/
def licenseTarget (c : Ctx) (s : String) : String × List Triple :=
  if s == "NOASSERTION" then (I.noAssertionLicense, [])
  else if s == "NONE" then (I.noneLicense, [])
  else
    let e := c.iri ("SPDXRef-LicenseExpression-" ++ hash16 [s])
    let node : Term := .iri e
    let version := optLit node P.licenseListVersion (c.doc.creationInfo.licenseListVersion.map patchVersion)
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

/-- §6: `from type to`, with an optional scope, completeness and comment. -/
def relationship (c : Ctx) (frm : String) (type : V.RelationshipType)
    (scope : Option V.LifecycleScopeType) (to : String)
    (completeness : Option V.RelationshipCompleteness := none) (comment : Option String := none) :
    List Triple :=
  let r := c.iri ("SPDXRef-Relationship-" ++
    hash16 [frm, localName type.iri, (scope.map (localName ·.iri)).getD "", to])
  let node : Term := .iri r
  element c r (if scope.isSome then C.lifecycleScopedRelationship else C.relationship) ++
  [link node P.«from» frm, link node P.to to, link node P.relationshipType type.iri] ++
  (scope.toList.map (link node P.scope ·.iri)) ++
  (completeness.toList.map (link node P.completeness ·.iri)) ++
  optLit node P.comment comment

/-- §3: the license of `owner` as a relationship to the license element. -/
def licenseRel (c : Ctx) (owner : String) (type : V.RelationshipType) (s : String) : List Triple :=
  let (target, ts) := licenseTarget c s
  ts ++ relationship c owner type none target

/-- §5: `licenseInfoInFiles` and `licenseInfoInSnippets`. -/
def licenseList (c : Ctx) (loc : Loc) (owner : String) (list : List String) : Emit :=
  let isKeyword (m : String) := m == "NONE" || m == "NOASSERTION"
  let removed := list.filter isKeyword
  let rest := list.filter (!isKeyword ·)
  let wrap (m : String) := if m.contains ' ' && rest.length > 1 then "(" ++ m ++ ")" else m
  let joined := " AND ".intercalate (rest.map wrap)
  let s := if rest.isEmpty then (if removed.contains "NOASSERTION" then "NOASSERTION" else "NONE") else joined
  { triples := licenseRel c owner V.RelationshipType.hasDeclaredLicense s } ++
  (if !removed.isEmpty && !rest.isEmpty then LossKind.noAssertion.emit loc (", ".intercalate removed) else {}) ++
  (if rest.length ≥ 2 then LossKind.licenseInfoJoined.emit loc (", ".intercalate rest) else {})

/-! ## Annotations (§7) -/

/-- An annotation of `subject`, with the creation information it makes. -/
def annotate (c : Ctx) (loc : Loc) (subject : String) (date : String) (annotator : Option String)
    (type : V.AnnotationType) (statement : Option String) (key : List String) : Emit :=
  let a := c.iri ("SPDXRef-Annotation-" ++ hash16 key)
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
  annotate c loc subject a.annotationDate (some a.annotator) type (some a.comment)
    [subject, a.annotationDate, a.annotationType, a.annotator, a.comment] ++
  (if unknown then LossKind.unknownValue.emit loc a.annotationType else {})

def review (c : Ctx) (loc : Loc) (rv : Review) : Emit :=
  annotate c loc c.docIri rv.reviewDate rv.reviewer V.AnnotationType.review rv.comment
    [c.docIri, rv.reviewDate, "REVIEW", rv.reviewer.getD "", rv.comment.getD ""]

/-! ## External references (§4) -/

/-- The external references of one package. -/
def externalRefs (loc : Loc) (p : String) (refs : List ExternalRef) : Emit :=
  let owner : Term := .iri p
  let purls := refs.filter (·.referenceType == "purl")
  let solo (x : ExternalRef) := purls.length == 1 && x.referenceType == "purl" && x.comment.isNone
  Emit.cat <| refs.map fun x =>
    let detail := x.referenceCategory ++ " " ++ x.referenceType
    let kindOf (iri : String) := localName iri
    let node (tag : String) (k : String) : Term := .bnode (tag ++ "-" ++ hash16 [p, kindOf k, x.referenceLocator])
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
    body ++ (if categoryDiffers then LossKind.externalRefType.emit loc detail else {})

/-! ## File types (§5) and purposes (§3) -/

def fileTypes (loc : Loc) (owner : String) (types : List String) : Emit :=
  let s : Term := .iri owner
  let targets := types.map fun t => (t, (lookupCI fileType2Table t).map (·.toSpdx3))
  let purposes := targets.filterMap fun (_, t) => match t with
    | some (.purpose p) => some p
    | _ => none
  let contents := targets.filterMap fun (_, t) => match t with
    | some (.contentType m) => some m
    | _ => none
  { triples := (purposes.zipIdx.map fun (p, i) =>
        link s (if i == 0 then P.primaryPurpose else P.additionalPurpose) p.iri) ++
      (contents.take 1).map (lit s P.contentType ·),
    losses := (targets.filterMap fun (t, r) =>
        if r.isNone then some (LossKind.unknownValue.at loc t) else none) ++
      (contents.drop 1).map (LossKind.fileContentType.at loc ·) }

/-- §3: `primaryPackagePurpose`. -/
def primaryPurpose (loc : Loc) (owner : String) (v : String) : Emit :=
  match lookupCI purpose2Table (normEnum v) with
  | some p => { triples := [link (.iri owner) P.primaryPurpose p.toSpdx3.iri] }
  | none => LossKind.unknownValue.emit loc v

/-! ## Snippet ranges (§5) -/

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
      | some f, some g => if f != g then some f else none
      | _, _ => none
  let step (st : Bool × Bool × Emit) (r : Range) : Bool × Bool × Emit :=
    let (seenByte, seenLine, acc) := st
    let note := match foreignReference r with
      | some f => LossKind.snippetRange.emit loc f
      | none => {}
    match r.startPointer.offset, r.endPointer.offset, r.startPointer.lineNumber, r.endPointer.lineNumber with
    | some b, some e, _, _ =>
      if b == 0 || e == 0 then (seenByte, seenLine, acc ++ note ++ LossKind.snippetRange.emit loc s!"byte {b}-{e}")
      else if seenByte then (seenByte, seenLine, acc ++ note ++ LossKind.snippetRange.emit loc s!"byte {b}-{e}")
      else (true, seenLine, acc ++ note ++ { triples := range "byte" P.byteRange b e })
    | _, _, some b, some e =>
      if b == 0 || e == 0 then (seenByte, seenLine, acc ++ note ++ LossKind.snippetRange.emit loc s!"line {b}-{e}")
      else if seenLine then (seenByte, seenLine, acc ++ note ++ LossKind.snippetRange.emit loc s!"line {b}-{e}")
      else (seenByte, true, acc ++ note ++ { triples := range "line" P.lineRange b e })
    | _, _, _, _ => (seenByte, seenLine, acc ++ note ++ LossKind.snippetRange.emit loc "no offset or line number")
  (ranges.foldl step (false, false, {})).2.2

end Bomsmith.Spdx2To3
