import Bomsmith.Spdx3To2.Read
import Bomsmith.Generated.Model

/-!
Creation information and actors (`docs/conversion-rules.md` section 11, "Actors"): the strings of
`creators`, `supplier`, `originator`, and `annotator`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Spdx2To3.Terms

def onlyValueRule (p target : String) (isSaid : Node → Term → Bool) : PropRule Unit :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      for v in vs do unless isSaid n v do propLoss c site p v
      return a }

/-- `address` is the address that the string of the actor holds. With `none`, `actorRules` declares the
whole identifier, which names its first values. -/
def actorIdentifierRules (address : Option String) : List (PropRule Unit) :=
  [onlyValueRule P.externalIdentifierType "(the type of the address)"
     fun n v => if address.isNone then n.first? P.externalIdentifierType == some v
        else v == .iri V.ExternalIdentifierType.email.iri,
   onlyValueRule P.identifier "(the address in the string)" fun n v =>
     if address.isNone then n.first? P.identifier == some v else some v.text == address]

/-- An actor that a written string holds is read: its name and address are in
the string. A `Tool` or a `SoftwareAgent` has no address in its string, unless the string is
that of a file contributor (`emailKept`). -/
def actorRules (emailKept : Bool) : List (PropRule Unit) :=
  [textRule P.name "(the name in the string)" fun a _ => a,
   { predicate := P.externalIdentifier, target := "(the address in the string)",
     losses := [.unsupportedProperty],
     apply := fun c site n vs a => do
       let address := if emailKept then (c.actors.get? n.subject).bind (·.email) else none
       for v in vs do
         let holds (a : String) : Bool := (c.node? v).any fun e =>
           (e.values P.externalIdentifierType).contains (.iri V.ExternalIdentifierType.email.iri) &&
             (e.values P.identifier).any (·.text == a)
         let said := address.filter holds
         let some _ ← readChild (actorIdentifierRules said) c site P.externalIdentifier C.externalIdentifier v ()
           | continue
         if said.isNone then propLoss c site P.externalIdentifier v
       return a },
   creationRule]

def readActor (c : Ctx) (t : Term) (contributor : Bool := false) : M Unit :=
  match c.node? t, c.actors.get? t with
  | some n, some a =>
    readOnce (actorRules (contributor || a.kind == .person || a.kind == .organization)) c n ()
  | _, _ => pure ()

structure Creator where
  string : String
  actor : Term
  predicate : String

structure CiAcc where
  created : Option String := none
  creators : List Creator := []
  unwritable : List String := []
  comment : Option String := none

def CiAcc.strings (a : CiAcc) : List String := sortedStrings (a.creators.map (·.string))

def creatorsRule (p target : String) : PropRule CiAcc :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        match (c.actors.get? v).bind (·.string?) with
        | some s => a := { a with creators := { string := s, actor := v, predicate := p } :: a.creators }
        | none =>
          addLoss .unsupportedProperty site.owner (c.detail p v) (site.top <|> some p)
          a := { a with unwritable := c.detail p v :: a.unwritable }
      return a }

def specVersionRule : PropRule CiAcc :=
  { predicate := P.specVersion, target := "(none: 3.0.1)", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do unless v.lit? == some "3.0.1" do propLoss c site P.specVersion v
      return a }

inductive CiOwner where
  | document
  | annotation
  deriving DecidableEq

def ciRules (owner : CiOwner) : List (PropRule CiAcc) :=
  let doc := owner == .document
  let creators := if doc then "creationInfo/creators" else "annotator"
  [textRule P.created (if doc then "creationInfo/created" else "annotationDate")
     fun a v => { a with created := some v },
   creatorsRule P.createdBy creators, creatorsRule P.createdUsing creators, specVersionRule] ++
  (if doc then
    [textRule P.comment "creationInfo/comment" fun a v => { a with comment := some v }]
  else [])

def readCreation (c : Ctx) (site : Site) (owner : CiOwner) (vs : List Term) : M CiAcc := do
  match ← one c site P.creationInfo (← children c site P.creationInfo C.creationInfo vs) with
  | some t => return (← readChild (ciRules owner) c site P.creationInfo C.creationInfo t {}).getD {}
  | none => pure {}

end Bomsmith.Spdx3To2
