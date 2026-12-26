import Std.Data.HashMap
import Bomsmith.Spdx3To2.Convert

/-!
The comparison of a round trip: `docs/p1/e4-contract.md` section 4. A document
goes to SPDX 3 and back, and every difference between the input `d` and the
result `e` must be declared by the report `A` of the conversion to SPDX 3 or by the
report `B` of the conversion to SPDX 2.3. The comparison reads the reports and the two documents. It
does not run a conversion.
-/

namespace Bomsmith.Spdx3To2.Roundtrip

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

/-- `docs/p1/e4-contract.md` section 4. -/
inductive Mode where
  | strict
  | allowedLosses
  deriving DecidableEq, Repr

inductive Side where
  | inputOnly
  | resultOnly
  | lossToSpdx2
  deriving DecidableEq, Repr

def Side.name : Side → String
  | .inputOnly => "input-only"
  | .resultOnly => "result-only"
  | .lossToSpdx2 => "loss-to-spdx2"

inductive Place where
  | loc (l : Loc)
  | node (id : String)
  deriving DecidableEq, Repr

structure Undeclared where
  side : Side
  place : Place
  detail : String
  elementKind : String
  fieldOrLossPattern : String
  deriving DecidableEq, Repr

open Lean in
def Place.toJson : Place → Json
  | .loc l => Spdx2To3.locToJson l
  | .node id => Json.mkObj [("kind", "node"), ("id", id)]

open Lean in
def Undeclared.toJson (u : Undeclared) : Json :=
  Json.mkObj [("side", u.side.name), ("location", u.place.toJson), ("detail", u.detail)]

def Undeclared.render (u : Undeclared) : String :=
  s!"{u.side.name}\t{u.place.toJson.compress}\t{u.detail}"

def jvText (v : JV) : String := (toLean v).compress

def sortUniqOn {α : Type} (key : α → String) (l : List α) : List α :=
  let rec go : List α → List α
    | x :: y :: rest => if key x == key y then go (y :: rest) else x :: go (y :: rest)
    | l => l
  go (l.mergeSort fun a b => key a ≤ key b)

partial def canon : JV → JV
  | .arr xs => .arr (sortUniqOn jvText (xs.map canon))
  | .obj kvs =>
    .obj (sortUniqOn (fun (k, v) => k ++ "\u0000" ++ jvText v) (kvs.map fun (k, v) => (k, canon v)))
  | v => v

/-- "A `Person` or an `Organization` with or without a final empty `()` when the
text before it does not end in `)`." -/
def dropEmptyParens (s : String) : String :=
  let cs := s.toList.dropLast.dropLast
  let before := match cs.reverse with | ' ' :: r => r.reverse | _ => cs
  if (s.startsWith "Person:" || s.startsWith "Organization:") && s.endsWith "()" &&
      before.getLast? != some ')' then String.ofList before
  else s

def withSemVer (s : String) : String :=
  if (s.toList.filter (· == '.')).length == 1 then s ++ ".0" else s

def dropFinalHash (s : String) : String :=
  if s.endsWith "#" then String.ofList s.toList.dropLast else s

/-- "`primaryPackagePurpose` and `referenceCategory` with `_` or `-`", in either letter case. -/
def categorySpelling (s : String) : String := s.toUpper.map fun c => if c == '_' then '-' else c

/-- "A `checksumValue` in either letter case." -/
def normalChecksum (c : Checksum) : Checksum := { c with checksumValue := c.checksumValue.toLower }

def normalAnnotation (a : Annotation) : Annotation :=
  { a with annotator := dropEmptyParens a.annotator }

structure Rel where
  rel : Relationship
  origins : List Loc
  madeFromMembers : List (Loc × String) := []

def relEnds (r : Relationship) : String × String × String :=
  (r.spdxElementId, r.relatedSpdxElement, r.relationshipType)

def sameEnds (r s : Relationship) : Bool :=
  (r.spdxElementId == s.spdxElementId && r.relatedSpdxElement == s.relatedSpdxElement) ||
  (r.spdxElementId == s.relatedSpdxElement && r.relatedSpdxElement == s.spdxElementId)

/-- "A relationship of type `CONTAINED_BY`, `DEPENDENCY_OF`, `DESCRIBED_BY`,
`GENERATED_FROM`, or `PREREQUISITE_FOR` equals the relationship of type
`CONTAINS`, `DEPENDS_ON`, `DESCRIBES`, `GENERATES`, or `HAS_PREREQUISITE` with the two ends
swapped." -/
def inverseType : String → Option String
  | "CONTAINED_BY" => some "CONTAINS"
  | "DEPENDENCY_OF" => some "DEPENDS_ON"
  | "DESCRIBED_BY" => some "DESCRIBES"
  | "GENERATED_FROM" => some "GENERATES"
  | "PREREQUISITE_FOR" => some "HAS_PREREQUISITE"
  | _ => none

def Rel.exchange (x : Rel) : Rel :=
  match inverseType x.rel.relationshipType with
  | some t =>
    let r := x.rel
    { x with rel :=
      { r with spdxElementId := r.relatedSpdxElement, relatedSpdxElement := r.spdxElementId,
               relationshipType := t } }
  | none => x

/-- "A member `x` of `documentDescribes` equals the relationship from the document
to `x` of type `DESCRIBES`", and "a member `x` of the `hasFiles` of package `p`
equals the relationship from `p` to `x` of type `CONTAINS`". -/
def relSources (d : Doc) : List Rel :=
  d.relationships.map (fun r => { rel := r, origins := [.relationship r] }) ++
  d.documentDescribes.map (fun x =>
    { rel := { spdxElementId := d.spdxId, relatedSpdxElement := x, relationshipType := "DESCRIBES" },
      origins := [.document "documentDescribes"], madeFromMembers := [(.document "documentDescribes", x)] }) ++
  d.packages.flatMap fun p => p.hasFiles.map fun x =>
    { rel := { spdxElementId := p.spdxId, relatedSpdxElement := x, relationshipType := "CONTAINS" },
      origins := [.package p.spdxId "hasFiles"], madeFromMembers := [(.package p.spdxId "hasFiles", x)] }

/-- "A relationship of type `CONTAINS` with no comment, from the file that the
`snippetFromFile` of a snippet names to that snippet, equals no relationship." -/
def fromSnippetFile (d : Doc) (r : Relationship) : Bool :=
  r.relationshipType == "CONTAINS" && r.comment.isNone &&
  d.snippets.any fun s => s.snippetFromFile == r.spdxElementId && s.spdxId == r.relatedSpdxElement

/-- "A relationship with no comment equals no relationship when the document holds
a relationship with the same two ends, the same type, and a comment." "A rewrite
moves no declaration to another value." -/
def mergeRels (rs : List Rel) : List Rel :=
  let key (x : Rel) := relEnds x.rel
  let kept := rs.filter fun x => x.rel.comment.isSome || !rs.any fun y => y.rel.comment.isSome && key y == key x
  let merged := kept.map fun x =>
    let same := rs.filter (·.rel == x.rel)
    { x with origins := same.flatMap (·.origins), madeFromMembers := same.flatMap (·.madeFromMembers) }
  merged.foldl (fun acc x => if acc.any (·.rel == x.rel) then acc else acc ++ [x]) []

def normalRels (d : Doc) : List Rel :=
  mergeRels (((relSources d).map Rel.exchange).filter fun x => !fromSnippetFile d x.rel)

/-- "A range whose pointers hold both an `offset` and a `lineNumber` equals two
ranges, one with the offsets and one with the line numbers." -/
def splitRange (r : Range) : List Range :=
  let s := r.startPointer
  let e := r.endPointer
  if s.offset.isSome && s.lineNumber.isSome && e.offset.isSome && e.lineNumber.isSome then
    [{ startPointer := { s with lineNumber := none }, endPointer := { e with lineNumber := none } },
     { startPointer := { s with offset := none }, endPointer := { e with offset := none } }]
  else [r]

/-- "A range pointer with no `reference` equals the pointer whose `reference` is
the `snippetFromFile` of the snippet." -/
def withReference (file : String) (r : Range) : Range :=
  let fill (p : Pointer) : Pointer := { p with reference := some (p.reference.getD file) }
  { startPointer := fill r.startPointer, endPointer := fill r.endPointer }

/-- "An entry of `revieweds` equals an annotation of the document with the type
`REVIEW`, the reviewer as annotator, the review date as date, and the same
comment. The comparison keeps the annotations of type `REVIEW` apart from the
other annotations of the document". -/
def isReview (a : Annotation) : Bool := a.annotationType == "REVIEW"

def annotationReview (a : Annotation) : Review :=
  { reviewer := some a.annotator, reviewDate := a.annotationDate, comment := some a.comment }

def normalReview (r : Review) : Review :=
  { r with reviewer := r.reviewer.map dropEmptyParens }

def normalDoc (d : Doc) (rels : List Rel) : Doc :=
  { d with
    documentNamespace := dropFinalHash d.documentNamespace,
    externalDocumentRefs := d.externalDocumentRefs.map fun r =>
      { r with spdxDocument := dropFinalHash r.spdxDocument, checksum := r.checksum.map normalChecksum },
    creationInfo := { d.creationInfo with
      creators := d.creationInfo.creators.map dropEmptyParens,
      licenseListVersion := d.creationInfo.licenseListVersion.map withSemVer },
    documentDescribes := [],
    annotations := (d.annotations.filter (!isReview ·)).map normalAnnotation,
    revieweds := (d.revieweds ++ (d.annotations.filter isReview).map annotationReview).map normalReview,
    packages := d.packages.map fun p =>
      { p with
        supplier := p.supplier.map dropEmptyParens,
        originator := p.originator.map dropEmptyParens,
        primaryPackagePurpose := p.primaryPackagePurpose.map categorySpelling,
        checksums := p.checksums.map normalChecksum,
        externalRefs := p.externalRefs.map fun r =>
          { r with referenceCategory := categorySpelling r.referenceCategory },
        annotations := p.annotations.map normalAnnotation,
        hasFiles := [] },
    files := d.files.map fun f =>
      { f with fileTypes := f.fileTypes.map String.toUpper, checksums := f.checksums.map normalChecksum,
               annotations := f.annotations.map normalAnnotation },
    snippets := d.snippets.map fun s =>
      { s with ranges := (s.ranges.map (withReference s.snippetFromFile)).flatMap splitRange,
               annotations := s.annotations.map normalAnnotation },
    relationships := rels.map (·.rel) }

/-- Section 16: "A loss covers a member of the rewritten `revieweds` only at the field
that the member comes from: `revieweds` for an entry of `revieweds`, `annotations` for
an annotation of type `REVIEW`." Each member is keyed by its text in `fields`. -/
def reviewOrigins (d : Doc) : List (String × Loc) :=
  let text (r : Review) := jvText (canon (normalReview r).write)
  d.revieweds.map (fun r => (text r, .document "revieweds")) ++
  (d.annotations.filter isReview).map fun a => (text (annotationReview a), .document "annotations")

structure Field where
  loc : Loc
  value : JV
  origins : List Loc
  memberOrigins : List (String × Loc) := []
  madeFromMembers : List (Loc × String) := []

def fields (d : Doc) : List Field :=
  let rels := normalRels d
  (items (normalDoc d rels)).map fun i =>
    let rel : Option Rel := match i.loc with
      | .relationship r => rels.find? (·.rel == r)
      | _ => none
    { loc := i.loc, value := canon i.value,
      origins := match rel with
        | some x => x.origins
        | none => [i.loc],
      memberOrigins := if i.loc == .document "revieweds" then reviewOrigins d else [],
      madeFromMembers := (rel.map (·.madeFromMembers)).getD [] }

def Field.same (x y : Field) : Bool := x.loc == y.loc && jvBeq x.value y.value

def sameReportedLoc : Loc → Loc → Bool
  | .relationship r, .relationship s => relEnds r == relEnds s
  | a, b => a == b

def owner (l : Loc) : Loc := (elementOf l).getD (.document "")

def elementId? : Loc → Option String
  | .package id _ | .file id _ | .snippet id _ | .license id _ => some id
  | _ => none

def locKind : Loc → String
  | .document _ => "document"
  | .package .. => "package"
  | .file .. => "file"
  | .snippet .. => "snippet"
  | .license .. => "license"
  | .relationship _ => "relationship"

def locField : Loc → String
  | .document k | .package _ k | .file _ k | .snippet _ k | .license _ k => k
  | .relationship r => r.relationshipType

def elementIris (d : Doc) : List (String × Loc) :=
  let c := Spdx2To3.Ctx.ofDoc d
  [(c.docIri, .document ""), (c.sbomIri, .document "")] ++
  d.packages.map (fun p => (c.iri p.spdxId, .package p.spdxId "")) ++
  d.files.map (fun f => (c.iri f.spdxId, .file f.spdxId "")) ++
  d.snippets.map (fun s => (c.iri s.spdxId, .snippet s.spdxId "")) ++
  d.hasExtractedLicensingInfos.map (fun l => (c.iri l.licenseId, .license l.licenseId ""))

/-- Section 17: the rule for a loss of `B` at a relationship node "holds for a
relationship that stands for a member of `documentDescribes` or of `hasFiles` as it
holds for a written relationship". -/
def nodeOrigins (d : Doc) : Std.HashMap String (List Loc) :=
  let add (m : Std.HashMap String (List Loc)) (l : Loc) (ts : List Rdf.Triple) :=
    ts.foldl (fun m t => m.alter t.subject.key fun o => some (l :: o.getD [])) m
  let c := Spdx2To3.Ctx.ofDoc d
  let members := (relSources d).flatMap fun x => x.madeFromMembers.map fun (l, m) =>
    (Loc.relationship x.rel, (ruleWith c ⟨l, .arr [.str m]⟩).triples)
  members.foldl (fun m (l, ts) => add m l ts)
    ((items d).foldl (fun m i => add m i.loc (ruleWith c i).triples)
      (add {} (.document "") (structural d)))

def holdsAt (a : List Loss23) (l : Loc) : Bool := a.any (sameReportedLoc ·.loc l)

def holdsAtElement (a : List Loss23) (l : Loc) : Bool := a.any fun x => sameReportedLoc (owner x.loc) (owner l)

def holdsAtEnds (a : List Loss23) (r : Relationship) : Bool :=
  a.any fun x => match x.loc with
    | .relationship s => sameEnds r s
    | _ => false

def endIri (c : Spdx2To3.Ctx) (s : String) : Option String :=
  match c.resolve s with
  | .here i => some i
  | .external i _ => some i
  | .unresolved => none

/-- The R8 bullet of `docs/p1/e4-contract.md` section 4. -/
def nodeAllowed (d : Doc) (a : List Loss23) (unsupported : List String) (node : String) : Bool :=
  let c := Spdx2To3.Ctx.ofDoc d
  let unsupportedAt (id : String) := unsupported.contains (c.iri id)
  let fileUnsupported (id : String) :=
    d.snippets.any fun s => s.spdxId == id && (endIri c s.snippetFromFile).any unsupported.contains
  match (elementIris d).lookup node with
  | some l => holdsAtElement a l || (match l with | .snippet id _ => fileUnsupported id | _ => false)
  | none =>
    ((nodeOrigins d)[node]?).getD [] |>.any fun l => match l with
      | .relationship r =>
        holdsAtEnds a r ||
        [r.spdxElementId, r.relatedSpdxElement].any fun s => (endIri c s).any unsupported.contains
      | l => holdsAt a l || (elementId? l).any unsupportedAt

partial def stringsOf : JV → List String
  | .str s => [s]
  | .arr xs => xs.flatMap stringsOf
  | .obj kvs => kvs.flatMap (stringsOf ·.2)
  | _ => []

/-- The IRIs that the strings of a document name, also inside a license expression. -/
def namedIris (d : Doc) : Std.HashSet String :=
  let c := Spdx2To3.Ctx.ofDoc d
  .ofList <| (Stage1.items d).flatMap fun i => (stringsOf i.value).flatMap fun s =>
    (s.split fun ch => ch == ' ' || ch == '(' || ch == ')').toList.filterMap fun w => endIri c w.toString

/-- `docs/p1/e4-contract.md` section 21. -/
def externalIdAllowed (d : Doc) (unsupported : List String) (inResult : Std.HashSet String) (l : Spdx2.Loss) : Bool :=
  let c := Spdx2To3.Ctx.ofDoc d
  l.pattern == LossKind.unsupportedProperty.pattern && l.subject.key == c.docIri &&
  d.relationships.any fun r =>
    let ends := [r.spdxElementId, r.relatedSpdxElement].filterMap (endIri c)
    ends.any unsupported.contains &&
      ends.any fun i => l.detail == "import/externalSpdxId " ++ i && !inResult.contains i

def nodeKind (d : Doc) (node : String) : String :=
  match (elementIris d).lookup node with
  | some l => locKind l
  | none =>
    let tail := (node.splitOn "#").getLast!
    match [("SPDXRef-Relationship-", "relationship"), ("SPDXRef-Annotation-", "annotation"),
           ("SPDXRef-LicenseExpression-", "license-expression"), ("SPDXRef-Actor-", "actor"),
           ("SPDXRef-File-", "file-from-packageFileName")].find? (fun (p, _) => tail.startsWith p) with
    | some (_, k) => k
    | none => "node"

def namesValue (s : String) (v : JV) : Bool :=
  match v with
  | .str t => t == s
  | v => match Lean.Json.parse s >>= ofLean with
    | .ok w => jvText (canon w) == jvText v
    | .error _ => false

def isLeaf : JV → Bool
  | .arr _ | .obj _ => false
  | _ => true

/-- "A member that differs from one member of the field of `d` only in leaves
that are synthesized values." -/
partial def leavesSynthesized (synth : List String) (m n : JV) : Bool :=
  jvText m == jvText n ||
  match m, n with
  | .obj ms, .obj ns =>
    ns.all (fun (k, _) => (ms.lookup k).isSome) &&
    ms.all fun (k, x) => match ns.lookup k with
      | some y => leavesSynthesized synth x y
      | none => isLeaf x && synth.any (namesValue · x)
  | m, _ => isLeaf m && synth.any (namesValue · m)

/-- "A field of `e` differs from the field of `d` only in synthesized values when
its value is a synthesized value of its location, or when each part of it that
the field of `d` does not hold is one." -/
def onlySynthesized (synth : List String) (ev : JV) (dv : Option JV) : Bool :=
  synth.any (namesValue · ev) ||
  match ev, dv with
  | .arr ms, some (.arr ns) =>
    ms.all fun m => synth.any (namesValue · m) || ns.any (leavesSynthesized synth m)
  | .arr ms, none => ms.all fun m => synth.any (namesValue · m)
  | .obj _, some n => leavesSynthesized synth ev n
  | _, _ => false

/-- "In the case of a replaced value, each member of the field of `d` that `e`
does not hold must have such a member in `e`." -/
def replacedOnlySynthesized (synth : List String) (dv ev : JV) : Bool :=
  onlySynthesized synth ev (some dv) &&
  match dv, ev with
  | .arr ns, .arr ms => ns.all fun n => ms.any fun m => leavesSynthesized synth m n
  | _, _ => true

def compare (mode : Mode) (d e : Doc) (a : List Loss23) (b : Spdx3To2.Result) : List Undeclared :=
  let c := Spdx2To3.Ctx.ofDoc d
  /- "When `B` holds the loss `unsupported-element` at an element and `e` does not
  hold the element, the comparison leaves out the fields of that element, and the
  relationships and the members of `documentDescribes` and `hasFiles` that name it.
  This rule does not apply to the document, which is always written." `e` holds the
  element when it holds an element of the same kind and identifier. -/
  let unsupported := ((b.losses.filter (·.pattern == LossKind.unsupportedElement.pattern)).map
    (·.subject.key)).filter fun n => n != c.docIri && n != c.sbomIri
  let written := (elementIris e).map (·.2)
  let unwritten := unsupported.filter fun n => !((elementIris d).lookup n).any written.contains
  let unwrittenLocs := (elementIris d).filterMap fun (iri, l) => if unwritten.contains iri then some l else none
  let skipped := unwrittenLocs.filterMap elementId?
  /- Section 17: "A loss of `B` covers a relationship of the result only when it stands
  at an element that is an end of the relationship. A loss at a relationship node
  covers no other relationship." -/
  let endSkipped (s : String) := skipped.contains s ||
    match c.resolve s with
    | .external i _ => unwritten.contains i
    | _ => false
  let kept (x : Field) :=
    match x.loc with
    | .relationship r => !(endSkipped r.spdxElementId || endSkipped r.relatedSpdxElement)
    | l => !unwrittenLocs.contains (owner l)
  let fd := (fields d).filter kept
  let fe := (fields e).filter kept
  /- For the rewritten `revieweds`, section 17: "A loss of `A` covers a member that
  the result lacks only when it stands at the field from which the result lacks it.
  An entry of `revieweds` that the input holds once in `revieweds` and once as an
  equal annotation is counted twice." -/
  let inFirstReport (x : Field) (other : Option Field) :=
    match x.value, x.memberOrigins with
    | .arr ms, _ :: _ =>
      let held := match other.map (·.value) with
        | some (.arr ns) => ns.map jvText
        | _ => []
      ms.all fun m =>
        let places := x.memberOrigins.filter (·.1 == jvText m)
        held.contains (jvText m) || (!places.isEmpty && places.all (holdsAt a ·.2))
    /- Section 19: "A loss of `A` covers a relationship that the rewrite makes from
    several fields of the input only when `A` holds a loss at each of them." -/
    | _, _ => !x.origins.isEmpty && x.origins.all (holdsAt a)
  let synthAt (l : Loc) := (b.synthesized.filter (sameReportedLoc ·.loc l)).map (·.value)
  /- "A synthesized value of a location is the `value` of an entry of
  `synthesized` in `B` at that location." -/
  let synthesizedIn (x : Field) (other : Option Field) :=
    match x.loc with
    | .relationship _ => x.madeFromMembers.any fun (l, m) => (synthAt l).contains m
    | _ => onlySynthesized (synthAt x.loc) x.value (other.map (·.value))
  let elementNodes (l : Loc) := ((elementIris d).filter fun (_, k) => sameReportedLoc k (owner l)).map (·.1)
  /- "`B` holds a loss at the node of the element of the field, `e` holds a field
  at the location, and that field differs from the field of `d` only in
  synthesized values." -/
  let replacedInSecondReport (x : Field) :=
    (elementNodes x.loc).any (fun n => b.losses.any (·.subject.key == n)) &&
    (fe.find? (·.loc == x.loc)).any fun y => replacedOnlySynthesized (synthAt x.loc) x.value y.value
  /- Sections 15 and 16: "For a relationship of `d` that has no comment and no equal in
  `e`, it is enough that `e` holds a relationship with the same two ends, in the same
  order, the same type, and a comment, and that the comment is the comment of a
  relationship of `d` with the same two ends, in either order, at which `A` holds a
  loss." -/
  let commentOfReportedLoss (x : Field) :=
    match x.loc with
    | .relationship r =>
      r.comment.isNone &&
      fe.any fun y => match y.loc with
        | .relationship s =>
          relEnds s == relEnds r && s.comment.isSome &&
          d.relationships.any fun z => sameEnds z r && z.comment == s.comment && holdsAt a (.relationship z)
        | _ => false
    | _ => false
  /- Section 23: "For a relationship of `e` that has no comment and no equal in `d`, it is
  enough that `d` holds a member of `documentDescribes` or of `hasFiles`, that `A` holds the loss
  `spelling` of that member, and that the relationship is the only one of `e` that has the owner
  of the field at its first end, the type of the member, and the same element as the member at
  its second end." -/
  let namedElement (c : Spdx2To3.Ctx) (r : Relationship) : Option (String × String × String) :=
    (endIri c r.relatedSpdxElement).map (r.spdxElementId, r.relationshipType, ·)
  let respelled := a.filter (·.pattern == Spdx2To3.LossKind.spelling.pattern)
  let respelledMembers : Std.HashSet (String × String × String) :=
    if respelled.isEmpty then {} else
    .ofList <| (relSources d).filterMap fun m =>
      if m.madeFromMembers.any fun (l, x) => respelled.any fun loss => loss.detail == x && loss.loc == l
      then namedElement c m.rel else none
  let resultContext := Spdx2To3.Ctx.ofDoc e
  let resolvedEnds (r : Relationship) : Option (String × String × String) := do
    pure (← endIri resultContext r.spdxElementId, r.relationshipType,
      ← endIri resultContext r.relatedSpdxElement)
  let resultCounts : Std.HashMap (String × String × String) Nat :=
    if respelledMembers.isEmpty then {} else
    (fe.filterMap fun x => match x.loc with
      | .relationship r => resolvedEnds r
      | _ => none).foldl (fun m k => m.alter k fun n => some (n.getD 0 + 1)) {}
  let namesRespelledMember (r : Relationship) :=
    r.comment.isNone && (namedElement resultContext r).any respelledMembers.contains &&
      (resolvedEnds r).any (resultCounts[·]? == some 1)
  /- "Each field of `d` must have an equal field in `e`. Otherwise `A` must hold a
  loss at the location of the field, or the field must be in the list of fields
  that carry no information", "or `B` must declare that it replaced the value". The
  contract does not apply the list to `documentNamespace`. -/
  let inputOnly := fd.filter fun x =>
    !fe.any x.same && !inFirstReport x (fe.find? (·.loc == x.loc)) && !replacedInSecondReport x && !commentOfReportedLoss x &&
    (x.loc == .document "documentNamespace" || !Spdx2To3.noInformation ⟨x.loc, x.value⟩)
  /- "Each field of `e` must have an equal field in `d`. Otherwise `A` must hold a
  loss at the location of the field, or the field of `e` must differ from the
  field of `d` only in synthesized values." A changed relationship has no
  location in `d`: "for a relationship of `e` with no equal in `d`, `A` must hold a
  loss at a relationship of `d` with the same two ends, in either order." -/
  let resultOnly := fe.filter fun x =>
    !fd.any x.same && !inFirstReport x (fd.find? (·.loc == x.loc)) &&
    !synthesizedIn x (fd.find? (·.loc == x.loc)) &&
    !(match x.loc with
      | .relationship r => holdsAtEnds a r || namesRespelledMember r
      | _ => false)
  let inResult := namedIris e
  let lossesToSpdx2 := b.losses.filter fun l =>
    mode == .strict || !(nodeAllowed d a unsupported l.subject.key || externalIdAllowed d unsupported inResult l)
  let undeclared : List Undeclared :=
    inputOnly.map (fun x => Undeclared.mk .inputOnly (.loc x.loc) s!"not in the result: {jvText x.value}"
      (locKind x.loc) (locField x.loc)) ++
    resultOnly.map (fun x => Undeclared.mk .resultOnly (.loc x.loc) s!"not in the input: {jvText x.value}"
      (locKind x.loc) (locField x.loc)) ++
    lossesToSpdx2.map (fun l => Undeclared.mk .lossToSpdx2 (.node l.subject.key) (l.pattern ++ ": " ++ l.detail)
      (nodeKind d l.subject.key) l.pattern)
  undeclared.eraseDups

end Bomsmith.Spdx3To2.Roundtrip
