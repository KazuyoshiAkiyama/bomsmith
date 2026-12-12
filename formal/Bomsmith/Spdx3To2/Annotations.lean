import Bomsmith.Spdx3To2.Creation

/-!
Annotations (`docs/conversion-rules.md` section 11, "Annotations"): an `Annotation` of the document, the root
Sbom, or an element written here is an entry of the `annotations` of that owner.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3.Terms

structure AnnAcc where
  subject : Option Term := none
  type : Option String := none
  statement : Option String := none
  ci : Option CiAcc := none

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
     apply := fun c site _ vs a => do return { a with ci := some (← readCreation c site .annotation vs) } }]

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

/-- The annotation and its owner when SPDX 2.3 can hold it; otherwise the node is a loss. -/
def readAnnotation (c : Ctx) (n : Node) : M (Option (Term × Annotation)) := do
  let st0 ← get
  let acc ← readNode annRules c (Site.of n) n {}
  let ci := acc.ci.getD {}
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
      else lose .unsupportedProperty n.subject (c.detail creator.predicate creator.agent)
    if acc.statement.isNone then
      synthesize (c.ownerLoc owner "annotations") ""
        "SPDX 2.3 requires the comment of an annotation, and the annotation has no statement."
    return some (owner, { annotationDate := created, annotationType := type, annotator := first.string,
                          comment := acc.statement.getD "" })
  | _, _, _, _ =>
    set st0
    visitWhole c n.subject
    for d in missing do lose .unsupportedElement n.subject d
    return none

def annotationKey (a : Annotation) : String :=
  a.annotationDate ++ "\x1f" ++ a.annotationType ++ "\x1f" ++ a.annotator ++ "\x1f" ++ a.comment

def sortedAnnotations (l : List Annotation) : List Annotation := sortedOn annotationKey l

end Bomsmith.Spdx3To2
