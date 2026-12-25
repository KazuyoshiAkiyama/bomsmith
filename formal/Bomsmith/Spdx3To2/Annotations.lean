import Bomsmith.Spdx3To2.Creation
import Bomsmith.Spdx3To2.Retreat
import Bomsmith.Spdx2To3.Build

/-!
Annotations (`docs/conversion-rules.md` section 11, "Annotations"): an `Annotation` of the document, the root
Sbom, or an element written here is an entry of the `annotations` of that owner.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Json
open Bomsmith.Spdx2To3.Terms

structure AnnAcc where
  subject : Option Term := none
  type : Option String := none
  statement : Option String := none
  ci : Option CiAcc := none
  kept : List Retreated := []

def annotationTypeOf (v : Term) : Option String :=
  if v.text == V.AnnotationType.review.iri then some "REVIEW"
  else if v.text == V.AnnotationType.other.iri then some "OTHER"
  else none

def annRules : List (PropRule AnnAcc) :=
  [{ predicate := P.subject, target := "(the owner of the annotation)", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do return { a with subject := ← one c site P.subject vs } },
   { predicate := P.annotationType, target := "annotationType", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do
       match ← one c site P.annotationType vs with
       | some v =>
         let t := annotationTypeOf v
         if t.isNone then propLoss c site P.annotationType v
         return { a with type := t }
       | none => return a },
   textRule P.statement "comment" fun a v => { a with statement := some v },
   { predicate := P.creationInfo, target := "annotationDate, annotator", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do return { a with ci := some (← readCreation c site .annotation vs) } },
   { predicate := P.extension, target := "the entry as SPDX 2.3 had it", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do return { a with kept := a.kept ++ (← readRetreated c site vs) } }]

inductive KeptEntry where
  | review (r : Review)
  | annotation (a : Annotation)

def exactOriginal {α : Type} (read : JV → R α) (write : α → JV) (value : String) : Option α :=
  ((parseOriginal value >>= read).toOption).filter fun x => Spdx2To3.originalText (write x) == value

def KeptEntry.parse (x : Retreated) : Option KeptEntry :=
  if x.name == Spdx2To3.retreatedReview then (exactOriginal Review.read Review.write x.value).map .review
  else if x.name == Spdx2To3.retreatedAnnotation then
    (exactOriginal Annotation.read Annotation.write x.value).map .annotation
  else none

def sameActor (written : Option String) (ci : CiAcc) : Bool :=
  ci.unwritable.isEmpty &&
    (ci.creators.map (Spdx2To3.parseActor ·.string)).eraseDups == (written.bind Spdx2To3.parseActor).toList.map some

def KeptEntry.comment : KeptEntry → Option String
  | .review r => r.comment
  | .annotation a => some a.comment

def KeptEntry.agreesWith (c : Ctx) (acc : AnnAcc) (ci : CiAcc) (e : KeptEntry) : Bool :=
  let (date, type, who) := match e with
    | .review r => (r.reviewDate, "REVIEW", r.reviewer)
    | .annotation a => (a.annotationDate, a.annotationType, some a.annotator)
  acc.subject.any c.isDocument && acc.type == some type && ci.created == some date && sameActor who ci

structure AnnRead where
  owner : Option Term := none
  annotations : List Annotation := []
  licenseInfo : List String := []
  reviews : List Review := []

def Ctx.annotationOwner (c : Ctx) (t : Term) : Option Term :=
  if c.isDocument t then some c.docSubject else if c.written.contains t then some t else none

def Ctx.ownerLoc (c : Ctx) (owner : Term) (key : String) : Loc :=
  if owner == c.docSubject then .document key
  else
    let id := (c.ids.get? owner).getD ""
    match c.written.get? owner with
    | some .file => .file id key
    | some .snippet => .snippet id key
    | _ => .package id key

def licenseInfoRules : List (PropRule Unit) :=
  [consumed P.subject "(the package)", consumed P.annotationType "(none: other)",
   consumed P.statement "licenseInfoFromFiles", creationRule]

/-- The package and the members when the node is the annotation that `Spdx2To3.licenseInfo` writes.
`sealDoc` drops a package with a reference to an unknown document, so such a text stays an annotation. -/
def Ctx.licenseInfo? (c : Ctx) (n : Node) : Option (Term × List String) :=
  match n.sorted P.subject, n.sorted P.annotationType, n.sorted P.statement, n.sorted P.creationInfo with
  | [package], [type], [statement], [creation] => do
    guard (c.written.get? package == some .package && type.text == V.AnnotationType.other.iri &&
      some creation == c.creation?)
    let members ← statement.lit? >>= Spdx2To3.parseLicenseInfo
    guard (members.all fun e => (operands e).all fun o => !"DocumentRef-".isPrefixOf o ||
      c.exts.any fun x => x.base != "" && x.names.any fun name => (name ++ ":").isPrefixOf o)
    return (package, members)
  | _, _, _, _ => none

/-- The kept entries when the annotation still says what they say; otherwise the annotation and its owner
when SPDX 2.3 can hold it; otherwise the node is a loss. -/
def readAnnotation (c : Ctx) (n : Node) : M AnnRead := do
  if let some (package, members) := c.licenseInfo? n then
    readNode licenseInfoRules c (Site.of n) n ()
    return { owner := some package, licenseInfo := members }
  let st0 ← get
  let acc ← readNode annRules c (Site.of n) n {}
  let ci := acc.ci.getD {}
  let found := acc.kept.map fun x => (x, KeptEntry.parse x)
  let entries := found.filterMap (·.2)
  if !entries.isEmpty && entries.all (·.agreesWith c acc ci) &&
      (entries.filterMap (·.comment)).eraseDups == acc.statement.toList then
    for (x, e) in found do
      if e.isNone then propLoss c x.site P.cdxProperty x.node
    for creator in ci.creators do readAgent c creator.agent
    return { owner := some c.docSubject,
             annotations := entries.filterMap fun | .annotation a => some a | _ => none,
             reviews := entries.filterMap fun | .review r => some r | _ => none }
  let owner? := acc.subject.bind c.annotationOwner
  let missing : List String :=
    (match acc.subject, owner? with
     | none, _ => ["no subject"]
     | some s, none => ["subject " ++ c.unit s]
     | _, _ => []) ++
    (if ci.created.isNone then ["no created"] else []) ++
    (if !ci.creators.isEmpty then []
     else if ci.unwritable.isEmpty then ["no createdBy"]
     else sortedStrings ci.unwritable) ++
    (if acc.type.isNone then ["no annotationType"] else [])
  match owner?, ci.created, acc.type, sortOn (·.string) ci.creators with
  | some owner, some created, some type, first :: _ =>
    for creator in ci.creators do
      if creator.string == first.string then readAgent c creator.agent
      else lose .unsupportedProperty n.subject (c.detail creator.predicate creator.agent) (some P.creationInfo)
    if acc.statement.isNone then
      synthesize (c.ownerLoc owner "annotations") ""
        "SPDX 2.3 requires the comment of an annotation, and the annotation has no statement."
    for x in acc.kept do propLoss c x.site P.cdxProperty x.node
    return { owner := some owner,
             annotations := [{ annotationDate := created, annotationType := type, annotator := first.string,
                               comment := acc.statement.getD "" }] }
  | _, _, _, _ =>
    set st0
    visitWhole c n.subject
    for d in missing do loseNode n.subject d
    return {}

def annotationKey (a : Annotation) : String :=
  a.annotationDate ++ "\x1f" ++ a.annotationType ++ "\x1f" ++ a.annotator ++ "\x1f" ++ a.comment

def sortedAnnotations (l : List Annotation) : List Annotation := sortedOn annotationKey l

def reviewSortKey (r : Review) : String :=
  r.reviewDate ++ "\x1f" ++ r.reviewer.getD "" ++ "\x1f" ++ r.comment.getD ""

def sortedReviews (l : List Review) : List Review := sortedOn reviewSortKey l

end Bomsmith.Spdx3To2
