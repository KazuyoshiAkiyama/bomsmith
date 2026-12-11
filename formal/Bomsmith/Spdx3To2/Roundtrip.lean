import Std.Data.HashMap
import Bomsmith.Spdx3To2.Convert

/-!
The comparison of a round trip: `docs/p1/e4-contract.md` section 4. A document
goes to SPDX 3 and back, and every difference between the input `d` and the
result `e` must be declared by the report `A` of the way there or by the report
`B` of the way back. The comparison reads the reports and the two documents. It
does not run a conversion.
-/

namespace Bomsmith.Spdx3To2.Roundtrip

open Bomsmith.Stage1 Bomsmith.Json Bomsmith.Spdx2.Json

/-- R7 allows no loss of the way back. R8 allows one where `A` holds a loss. -/
inductive Mode where
  | r7
  | r8
  deriving DecidableEq, Repr

/-- The field is in the input only, or in the result only, or it is a loss of the
way back that the mode does not allow. -/
inductive Side where
  | inputOnly
  | resultOnly
  | backLoss
  deriving DecidableEq, Repr

def Side.name : Side → String
  | .inputOnly => "input-only"
  | .resultOnly => "result-only"
  | .backLoss => "back-loss"

/-- A field, or a node of the SPDX 3 graph (the place of a loss of the way back). -/
inductive Place where
  | loc (l : Loc)
  | node (id : String)
  deriving DecidableEq, Repr

/-- `element` is the kind of element the place belongs to. `what` is the field of
a difference of the documents, or the pattern of a loss of the way back. -/
structure Undeclared where
  side : Side
  place : Place
  detail : String
  element : String
  what : String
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

/-! ### The canonical form of a value

`Stage1.Equiv` ignores the order and the repetition of array members and the
order of object members. Two values are equal by it exactly when their
canonical forms are the same text. -/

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

/-! ### The spellings of one value (the eighth equivalence) -/

/-- "A `Person` or an `Organization` with or without a final empty `()` when the
text before it does not end in `)`." -/
def dropEmptyParens (s : String) : String :=
  let cs := s.toList.dropLast.dropLast
  let before := match cs.reverse with | ' ' :: r => r.reverse | _ => cs
  if (s.startsWith "Person:" || s.startsWith "Organization:") && s.endsWith "()" &&
      before.getLast? != some ')' then String.ofList before
  else s

def withPatchVersion (s : String) : String :=
  if (s.toList.filter (· == '.')).length == 1 then s ++ ".0" else s

def dropFinalHash (s : String) : String :=
  if s.endsWith "#" then String.ofList s.toList.dropLast else s

/-- "`primaryPackagePurpose` and `referenceCategory` with `_` or `-`", in either letter case. -/
def categorySpelling (s : String) : String := s.toUpper.map fun c => if c == '_' then '-' else c

/-- "A `checksumValue` in either letter case." -/
def spellChecksum (c : Checksum) : Checksum := { c with checksumValue := c.checksumValue.toLower }

def spellAnnotation (a : Annotation) : Annotation :=
  { a with annotator := dropEmptyParens a.annotator }

/-! ### The relationships of a document (equivalences 1, 2, 3, 5 and 7)

A relationship carries the locations of the fields it comes from, so that a loss
of `A` at a member of `documentDescribes` or `hasFiles`, or at the relationship
as the input wrote it, declares the normalized relationship. -/

structure Rel where
  rel : Relationship
  origins : List Loc
  /-- The member of `documentDescribes` or `hasFiles` the relationship stands for,
  with the location where a synthesized entry names it. -/
  members : List (Loc × String) := []

def relEnds (r : Relationship) : String × String × String :=
  (r.spdxElementId, r.relatedSpdxElement, r.relationshipType)

def sameEnds (r s : Relationship) : Bool :=
  (r.spdxElementId == s.spdxElementId && r.relatedSpdxElement == s.relatedSpdxElement) ||
  (r.spdxElementId == s.relatedSpdxElement && r.relatedSpdxElement == s.spdxElementId)

/-- "A relationship of type `CONTAINED_BY`, `DEPENDENCY_OF`, `DESCRIBED_BY`,
`GENERATED_FROM`, or `PREREQUISITE_FOR` equals the relationship of type
`CONTAINS`, `DEPENDS_ON`, `DESCRIBES`, `GENERATES`, or `HAS_PREREQUISITE` with the two ends
exchanged." -/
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
      origins := [.document "documentDescribes"], members := [(.document "documentDescribes", x)] }) ++
  d.packages.flatMap fun p => p.hasFiles.map fun x =>
    { rel := { spdxElementId := p.spdxId, relatedSpdxElement := x, relationshipType := "CONTAINS" },
      origins := [.package p.spdxId "hasFiles"], members := [(.package p.spdxId "hasFiles", x)] }

/-- "A relationship of type `CONTAINS` with no comment, from the file that the
`snippetFromFile` of a snippet names to that snippet, equals no relationship." -/
def fromSnippetFile (d : Doc) (r : Relationship) : Bool :=
  r.relationshipType == "CONTAINS" && r.comment.isNone &&
  d.snippets.any fun s => s.snippetFromFile == r.spdxElementId && s.spdxId == r.relatedSpdxElement

/-- "A relationship with no comment equals no relationship when the document holds
a relationship with the same two ends, the same type, and a comment." "A rewrite
moves no declaration to another value": the relationship that stays keeps only
the locations of the relationships equal to it, so a loss of `A` or a synthesized
entry at a member of `documentDescribes` declares no relationship with a comment. -/
def mergeRels (rs : List Rel) : List Rel :=
  let key (x : Rel) := relEnds x.rel
  let kept := rs.filter fun x => x.rel.comment.isSome || !rs.any fun y => y.rel.comment.isSome && key y == key x
  let merged := kept.map fun x =>
    let same := rs.filter (·.rel == x.rel)
    { x with origins := same.flatMap (·.origins), members := same.flatMap (·.members) }
  merged.foldl (fun acc x => if acc.any (·.rel == x.rel) then acc else acc ++ [x]) []

def normalRels (d : Doc) : List Rel :=
  mergeRels (((relSources d).map Rel.exchange).filter fun x => !fromSnippetFile d x.rel)

/-! ### The external references of a package (the ninth equivalence) -/

/-- "An external reference of a package with no comment equals no reference when the
package holds a reference with the same category, type, and locator, and a comment." -/
def mergeRefs (rs : List ExternalRef) : List ExternalRef :=
  rs.filter fun x => x.comment.isSome ||
    !rs.any fun y => y.comment.isSome && y.referenceCategory == x.referenceCategory &&
      y.referenceType == x.referenceType && y.referenceLocator == x.referenceLocator

/-! ### The ranges of a snippet (the sixth equivalence) -/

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

/-! ### The normal form of a document -/

/-- "An entry of `revieweds` equals an annotation of the document with the type
`REVIEW`, the reviewer as annotator, the review date as date, and the same
comment. The comparison keeps the annotations of type `REVIEW` apart from the
other annotations of the document": they are entries of `revieweds` in the normal
form. -/
def isReview (a : Annotation) : Bool := a.annotationType == "REVIEW"

def annotationReview (a : Annotation) : Review :=
  { reviewer := some a.annotator, reviewDate := a.annotationDate, comment := some a.comment }

def spellReview (r : Review) : Review :=
  { r with reviewer := r.reviewer.map dropEmptyParens }

def normalDoc (d : Doc) (rels : List Rel) : Doc :=
  { d with
    documentNamespace := dropFinalHash d.documentNamespace,
    externalDocumentRefs := d.externalDocumentRefs.map fun r =>
      { r with spdxDocument := dropFinalHash r.spdxDocument, checksum := r.checksum.map spellChecksum },
    creationInfo := { d.creationInfo with
      creators := d.creationInfo.creators.map dropEmptyParens,
      licenseListVersion := d.creationInfo.licenseListVersion.map withPatchVersion },
    documentDescribes := [],
    annotations := (d.annotations.filter (!isReview ·)).map spellAnnotation,
    revieweds := (d.revieweds ++ (d.annotations.filter isReview).map annotationReview).map spellReview,
    packages := d.packages.map fun p =>
      { p with
        supplier := p.supplier.map dropEmptyParens,
        originator := p.originator.map dropEmptyParens,
        primaryPackagePurpose := p.primaryPackagePurpose.map categorySpelling,
        checksums := p.checksums.map spellChecksum,
        externalRefs := mergeRefs (p.externalRefs.map fun r =>
          { r with referenceCategory := categorySpelling r.referenceCategory }),
        annotations := p.annotations.map spellAnnotation,
        hasFiles := [] },
    files := d.files.map fun f =>
      { f with fileTypes := f.fileTypes.map String.toUpper, checksums := f.checksums.map spellChecksum,
               annotations := f.annotations.map spellAnnotation },
    snippets := d.snippets.map fun s =>
      { s with ranges := (s.ranges.map (withReference s.snippetFromFile)).flatMap splitRange,
               annotations := s.annotations.map spellAnnotation },
    relationships := rels.map (·.rel) }

/-- A field of the normal form, with the locations of the input fields it comes
from, and the locations where `B` lists its synthesized values. `members` is
empty except for a relationship that stands for a member of `documentDescribes`
or `hasFiles`. -/
structure Field where
  loc : Loc
  value : JV
  origins : List Loc
  synthesizedAt : List Loc
  members : List (Loc × String) := []

def fields (d : Doc) : List Field :=
  let rels := normalRels d
  (items (normalDoc d rels)).map fun i =>
    let rel : Option Rel := match i.loc with
      | .relationship r => rels.find? (·.rel == r)
      | _ => none
    { loc := i.loc, value := canon i.value,
      origins := match i.loc, rel with
        | _, some x => x.origins
        | .document "revieweds", _ =>
          [i.loc] ++ (if d.annotations.any isReview then [.document "annotations"] else [])
        | l, _ => [l],
      /- The way back writes a review as an annotation of the document. -/
      synthesizedAt := match i.loc with
        | .document "revieweds" => [i.loc, .document "annotations"]
        | l => [l],
      members := (rel.map (·.members)).getD [] }

def Field.same (x y : Field) : Bool := x.loc == y.loc && jvBeq x.value y.value

/-- A report writes the location of a relationship by its ends and type, without
the comment, so two relationships that differ in the comment alone have one location there. -/
def locEq : Loc → Loc → Bool
  | .relationship r, .relationship s => relEnds r == relEnds s
  | a, b => a == b

/-! ### Where a loss sits -/

/-- The element a location belongs to, as the location of the element. -/
def owner : Loc → Loc
  | .document _ => .document ""
  | .package id _ => .package id ""
  | .file id _ => .file id ""
  | .snippet id _ => .snippet id ""
  | .license id _ => .license id ""
  | .relationship r => .relationship r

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

/-- The IRI of each element of `d`, built by the conversion to SPDX 3 from the
namespace and the `SPDXID` (`docs/conversion-rules.md` section 1). -/
def elementIris (d : Doc) : List (String × Loc) :=
  let c := Spdx2To3.Ctx.ofDoc d
  [(c.docIri, .document ""), (c.sbomIri, .document "")] ++
  d.packages.map (fun p => (c.iri p.spdxId, .package p.spdxId "")) ++
  d.files.map (fun f => (c.iri f.spdxId, .file f.spdxId "")) ++
  d.snippets.map (fun s => (c.iri s.spdxId, .snippet s.spdxId "")) ++
  d.hasExtractedLicensingInfos.map (fun l => (c.iri l.licenseId, .license l.licenseId ""))

/-- The fields of `d` whose rule writes a triple with the node as subject. The
nodes of the fixed structure belong to the document. -/
def nodeOrigins (d : Doc) : Std.HashMap String (List Loc) :=
  let add (m : Std.HashMap String (List Loc)) (l : Loc) (ts : List Rdf.Triple) :=
    ts.foldl (fun m t => m.alter t.subject.key fun o => some (l :: o.getD [])) m
  (items d).foldl (fun m i => add m i.loc (rule d i).triples)
    (add {} (.document "") (structural d))

def holdsAt (a : List Loss23) (l : Loc) : Bool := a.any (locEq ·.loc l)

def holdsAtElement (a : List Loss23) (l : Loc) : Bool := a.any fun x => locEq (owner x.loc) (owner l)

def holdsAtEnds (a : List Loss23) (r : Relationship) : Bool :=
  a.any fun x => match x.loc with
    | .relationship s => sameEnds r s
    | _ => false

def endIri (c : Spdx2To3.Ctx) (s : String) : Option String :=
  match c.resolve s with
  | .here i => some i
  | .external i _ => some i
  | .unresolved => none

/-- The node of the SPDX 3 graph is a loss of `B` that the contract allows in R8.
"`B` may hold a loss at the node of an element only when `A` holds a loss at that
element of `d`. `B` may hold a loss at a node that the conversion to SPDX 3 made
from a field of an element (a license relationship, a license expression, an
annotation, an agent) only when `A` holds a loss at that field", or when `B` holds
`unsupported-element` at that element, and at a snippet when `B` holds
`unsupported-element` at the file that the `snippetFromFile` of the snippet names.
A node that several fields made is allowed by a loss of `A` at any one of them. A
node of the fixed structure (`_:creationinfo`) is made from no field. -/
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

/-- The kind of a node of the SPDX 3 graph: the kind of the element of `d` it is, or
the kind of element that the conversion to SPDX 3 mints from its hash
(`docs/conversion-rules.md` section 1). -/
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

/-! ### Synthesized values -/

/-- The value of a synthesized entry names `v`: the text of a string, or the JSON
text of any other value (`Repair.filled` writes such a value as JSON). -/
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
that are synthesized values": `m` of `e` and `n` of `d`. A leaf of `n` that `m`
lacks is no synthesized value. -/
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
the field of `d` does not hold is one." `ev` is the value of the field of `e`,
`dv` the value of the field of `d` if `d` holds one. A value that is an object
is one member. -/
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

/-- "A member in `e` that holds every leaf of it with the same value": `m` of `e`
holds every leaf of `n` of `d`. -/
partial def holdsLeaves (m n : JV) : Bool :=
  jvText m == jvText n ||
  match m, n with
  | .obj ms, .obj ns => ns.all fun (k, y) => (ms.lookup k).any (holdsLeaves · y)
  | .arr ms, .arr ns => ns.all fun y => ms.any (holdsLeaves · y)
  | _, _ => false

/-- "A field of `e` keeps every part of the field of `d` when each member of the
field of `d` has a member in `e` that holds every leaf of it with the same
value." A value that is not an array is one member. -/
def keepsEveryPart (dv ev : JV) : Bool :=
  match dv, ev with
  | .arr ns, .arr ms => ns.all fun n => ms.any (holdsLeaves · n)
  | n, m => holdsLeaves m n

/-! ### The comparison -/

/-- `d` is the input, `e` the result, `a` the losses of the conversion to SPDX 3,
and `b` the result of the conversion back with its losses and its synthesized
locations. -/
def compare (mode : Mode) (d e : Doc) (a : List Loss23) (b : Spdx3To2.Result) : List Undeclared :=
  let c := Spdx2To3.Ctx.ofDoc d
  /- "When `B` holds the loss `unsupported-element` at an element, the comparison
  leaves out the fields of that element, and the relationships and the members of
  `documentDescribes` and `hasFiles` that name it. This rule does not apply to the
  document, which is always written." -/
  let unsupported := ((b.losses.filter (·.pattern == LossKind.unsupportedElement.pattern)).map
    (·.subject.key)).filter fun n => n != c.docIri && n != c.sbomIri
  let skipped := ((elementIris d).filterMap fun (iri, l) =>
    if unsupported.contains iri then elementId? l else none)
  let endSkipped (s : String) := skipped.contains s || (endIri c s).any unsupported.contains
  let kept (x : Field) :=
    match x.loc with
    | .relationship r => !(endSkipped r.spdxElementId || endSkipped r.relatedSpdxElement)
    | l => !((elementId? l).any skipped.contains)
  let fd := (fields d).filter kept
  let fe := (fields e).filter kept
  let synthAt (l : Loc) := (b.synthesized.filter (locEq ·.loc l)).map (·.value)
  let synthOf (x : Field) := x.synthesizedAt.flatMap synthAt
  /- "A synthesized value of a location is the `value` of an entry of
  `synthesized` in `B` at that location." A relationship that stands for a
  member of `documentDescribes` or `hasFiles` is synthesized when that member is. -/
  let synthesizedIn (x : Field) (other : Option Field) :=
    match x.loc with
    | .relationship _ => x.members.any fun (l, m) => (synthAt l).contains m
    | _ => onlySynthesized (synthOf x) x.value (other.map (·.value))
  let elementNodes (l : Loc) := ((elementIris d).filter fun (_, k) => locEq k (owner l)).map (·.1)
  /- "`B` holds a loss at the node of the element of the field, `e` holds a field
  at the location, and that field differs from the field of `d` only in
  synthesized values." The node of a document field is the document node. -/
  let replacedByB (x : Field) :=
    (elementNodes x.loc).any (fun n => b.losses.any (·.subject.key == n)) &&
    (fe.find? (·.loc == x.loc)).any fun y => replacedOnlySynthesized (synthOf x) x.value y.value
  /- "`e` must hold a field at the location that keeps every part of the field of
  `d` and differs from it only in synthesized values." -/
  let keptWithSynthesized (x : Field) :=
    (fe.find? (·.loc == x.loc)).any fun y =>
      keepsEveryPart x.value y.value && onlySynthesized (synthOf x) y.value (some x.value)
  /- "Each field of `d` must have an equal field in `e`. Otherwise `A` must hold a
  loss at the location of the field, or the field must be in the list of fields
  that carry no information", or `e` keeps it with synthesized values only, "or `B`
  must declare that it replaced the value." The contract does not apply the list
  to `documentNamespace`. -/
  let inputOnly := fd.filter fun x =>
    !fe.any x.same && !x.origins.any (holdsAt a) && !keptWithSynthesized x && !replacedByB x &&
    (x.loc == .document "documentNamespace" || !Spdx2To3.noInformation ⟨x.loc, x.value⟩)
  /- "Each field of `e` must have an equal field in `d`. Otherwise `A` must hold a
  loss at the location of the field, or the field of `e` must differ from the
  field of `d` only in synthesized values." A changed relationship has no
  location in `d`: "for a relationship of `e` with no equal in `d`, `A` must hold a
  loss at a relationship of `d` with the same two ends, in either order." -/
  let resultOnly := fe.filter fun x =>
    !fd.any x.same && !x.origins.any (holdsAt a) &&
    !synthesizedIn x (fd.find? (·.loc == x.loc)) &&
    !(match x.loc with
      | .relationship r => holdsAtEnds a r
      | _ => false)
  /- "In R7, `B` must hold no loss", and "in R8, `B` may hold a loss at a node only
  when `A` holds a loss at the element of `d` that the node is. `B` may hold a
  loss at a relationship node only when `A` holds a loss at a relationship of `d`
  with the same two ends, or when `B` holds the loss `unsupported-element` at one
  end. A loss of `B` may also follow from an element that `B` could not write: `B`
  may hold a loss at a node that the conversion to SPDX 3 made from a field of an
  element (a license relationship, a license expression, an annotation, an agent)
  when `B` holds `unsupported-element` at that element, and at a snippet when `B`
  holds `unsupported-element` at the file that the `snippetFromFile` of the snippet
  names." -/
  let backLosses := b.losses.filter fun l =>
    mode == .r7 || !nodeAllowed d a unsupported l.subject.key
  let undeclared : List Undeclared :=
    inputOnly.map (fun x => Undeclared.mk .inputOnly (.loc x.loc) s!"not in the result: {jvText x.value}"
      (locKind x.loc) (locField x.loc)) ++
    resultOnly.map (fun x => Undeclared.mk .resultOnly (.loc x.loc) s!"not in the input: {jvText x.value}"
      (locKind x.loc) (locField x.loc)) ++
    backLosses.map (fun l => Undeclared.mk .backLoss (.node l.subject.key) (l.pattern ++ ": " ++ l.detail)
      (nodeKind d l.subject.key) l.pattern)
  undeclared.eraseDups

end Bomsmith.Spdx3To2.Roundtrip
