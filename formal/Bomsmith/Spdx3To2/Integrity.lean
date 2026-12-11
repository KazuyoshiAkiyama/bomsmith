import Bomsmith.Spdx3To2.Creation
import Bomsmith.Spdx3To2.Hashes
import Bomsmith.Mapping.Enums

/-!
Hashes, verification codes, and external references of an element
(section 3 of the spec).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Mapping Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (ctorName localName shortTerm)
open Bomsmith.Spdx2To3.Terms

/-- The algorithm and the value of a `Hash` or a `PackageVerificationCode`. -/
abbrev HashAcc := Option String × Option String

def hashRules : List (PropRule HashAcc) :=
  [{ predicate := P.algorithm, target := "checksums/algorithm", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do
       return ((← one c site P.algorithm vs).map (·.text), a.2) },
   { predicate := P.hashValue, target := "checksums/checksumValue",
     apply := fun c site _ vs a => do
       return (a.1, (← one c site P.hashValue (← literals c site P.hashValue vs)).map (·.text)) }]

/-- A hash SPDX 2.3 can write, or the loss `unsupported-property`. The value is
written in lowercase; a value that changes is synthesized. -/
def hashRule {α : Type} (loc : α → String → Loc) (add : α → Checksum → α) (handlesCode : Bool) :
    PropRule α :=
  { predicate := P.verifiedUsing, target := "checksums", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        if c.hasType v [C.hash] then
          let (alg, value) ← readChild hashRules c site P.verifiedUsing v (none, none)
          match alg.bind Hash2.ofIri?, value with
          | some h, some x =>
            let sum : Checksum := { algorithm := ctorName h, checksumValue := x.toLower }
            if x != x.toLower then
              synthesize (loc a "checksums") sum.checksumValue "SPDX 2.3 writes the value of a checksum in lowercase."
            a := add a sum
          | _, _ => propLoss c site P.verifiedUsing v
        else if handlesCode && c.hasType v [C.packageVerificationCode] then pure ()
        else
          visit v
          propLoss c site P.verifiedUsing v
      return a }

/-- Children of a verification code: the excluded files go with the value. -/
def pvcChildRules : List (PropRule HashAcc) :=
  hashRules ++ [consumedLiterals P.packageVerificationCodeExcludedFile "packageVerificationCode/packageVerificationCodeExcludedFiles"]

/-- The verification code of a package (7.9): one value, with SHA1. -/
def pvcRule {α : Type} (set : α → PackageVerificationCode → α) : PropRule α :=
  { predicate := P.verifiedUsing, target := "packageVerificationCode",
    losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut found : List (Term × PackageVerificationCode) := []
      for v in vs do
        if c.hasType v [C.packageVerificationCode] then
          let (alg, value) ← readChild pvcChildRules c site P.verifiedUsing v (none, none)
          let excluded := ((c.node? v).map (·.lits P.packageVerificationCodeExcludedFile)).getD []
          match alg, value with
          | some a, some x =>
            if a == V.HashAlgorithm.sha1.iri then found := (v, { value := x, excludedFiles := excluded }) :: found
            else propLoss c site P.verifiedUsing v
          | _, _ => propLoss c site P.verifiedUsing v
      let key := fun (p : Term × PackageVerificationCode) => p.2.value ++ " " ++ " ".intercalate p.2.excludedFiles
      match sortOn key found with
      | [] => return a
      | (_, pvc) :: rest =>
        for (v, _) in rest do propLoss c site P.verifiedUsing v
        return set a pvc }

/-- A locator or an identifier that is empty or holds white space is not written. -/
def locatorOk (s : String) : Bool := !s.isEmpty && !hasSpace s

structure RefAcc where
  type : Option String := none
  values : List String := []
  comments : List String := []

/-- The type is a term of the vocabulary: an IRI. -/
def refTypeRule (p : String) : PropRule RefAcc :=
  { predicate := p, target := "externalRefs/referenceType",
    apply := fun c site _ vs a => do
      for v in vs do
        if v.iri?.isNone then propLoss c site p v
      return { a with type := (← one c site p (vs.filter (·.iri?.isSome))).map (·.text) } }

def refValuesRule (p : String) : PropRule RefAcc :=
  { predicate := p, target := "externalRefs/referenceLocator",
    apply := fun c site _ vs a => do
      return { a with values := sortedStrings ((← literals c site p vs).map (·.text)) } }

def refCommentRule : PropRule RefAcc :=
  textsRule P.comment "externalRefs/comment" fun a v => { a with comments := v }

def identifierRules : List (PropRule RefAcc) :=
  [refTypeRule P.externalIdentifierType, refValuesRule P.identifier, refCommentRule]

def referenceRules : List (PropRule RefAcc) :=
  [refTypeRule P.externalRefType, refValuesRule P.locator, refCommentRule]

def contentRules : List (PropRule RefAcc) :=
  [refTypeRule P.contentIdentifierType, refValuesRule P.contentIdentifierValue, refCommentRule]

/-- The category and the type of an entry, from the table of E3 read from right to left; any
other type is `OTHER` with the local name. -/
def refEntry (pick : RefTarget → Option String) (iri : String) : String × String :=
  match RefTarget.known.find? (fun (_, _, r) => pick r == some iri) with
  | some (t, c, _) => (ctorName c, t)
  | none => ("OTHER", localName iri)

def identifierIri : RefTarget → Option String
  | .identifier t => some t.iri
  | _ => none

def referenceIri : RefTarget → Option String
  | .reference t => some t.iri
  | _ => none

def contentIri : RefTarget → Option String
  | .content t => some t.iri
  | _ => none

/-- Each value and each comment of a blank node (identifier, locators, content value) is one
entry: E3 writes references that differ only in the comment as one blank node. `other` tells
whether a type outside the table is written as `OTHER`. -/
def refEntries {α : Type} (add : α → ExternalRef → α) (p : String) (rules : List (PropRule RefAcc))
    (pick : RefTarget → Option String) (other : Bool) : PropRule α :=
  { predicate := p, target := "externalRefs", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        let r ← readChild rules c site p v {}
        match r.type with
        | none => propLoss c site p v
        | some iri =>
          let (cat, ty) := refEntry pick iri
          if cat == "OTHER" && !other then propLoss c site p v
          else
            let comments : List (Option String) :=
              if r.comments.isEmpty then [none] else r.comments.map some
            for x in r.values do
              if locatorOk x then
                for comment in comments do
                  a := add a { referenceCategory := cat, referenceType := ty, referenceLocator := x,
                               comment }
              else
                lose .unsupportedProperty site.owner
                  (site.path ++ shortTerm p ++ " " ++ localName iri ++ " " ++ x)
            if r.values.isEmpty then propLoss c site p v
      return a }

def purlRule {α : Type} (add : α → ExternalRef → α) : PropRule α :=
  { predicate := P.packageUrl, target := "externalRefs (PACKAGE-MANAGER, purl)",
    losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        if v.lit?.any locatorOk then
          a := add a { referenceCategory := "PACKAGE-MANAGER", referenceType := "purl",
                       referenceLocator := v.text }
        else propLoss c site P.packageUrl v
      return a }

def externalRefRules {α : Type} (add : α → ExternalRef → α) : List (PropRule α) :=
  [purlRule add,
   refEntries add P.externalIdentifier identifierRules identifierIri true,
   refEntries add P.contentIdentifier contentRules contentIri false,
   refEntries add P.externalRef referenceRules referenceIri true]

def refKey (r : ExternalRef) : String :=
  r.referenceCategory ++ "\x1f" ++ r.referenceType ++ "\x1f" ++ r.referenceLocator ++ "\x1f" ++
    r.comment.getD ""

def sortedRefs (l : List ExternalRef) : List ExternalRef := sortedOn refKey l

end Bomsmith.Spdx3To2
