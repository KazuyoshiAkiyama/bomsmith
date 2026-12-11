import Bomsmith.Spdx3To2.Read
import Bomsmith.Generated.Model

/-!
Creation information and agents (section 6 of the spec): the strings of
`creators`, `supplier`, `originator`, and `annotator`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Spdx2To3.Terms

def agentIdentifierRules : List (PropRule Unit) :=
  [consumed P.externalIdentifierType "(the type of the address)",
   consumed P.identifier "(the address in the string)"]

/-- An agent that a written string holds is read: its name and address are in
the string. -/
def agentRules : List (PropRule Unit) :=
  [consumed P.name "(the name in the string)",
   { predicate := P.externalIdentifier, target := "(the address in the string)",
     losses := [.unsupportedProperty],
     apply := fun c site n vs a => do
       let address := (c.agents.get? n.subject).bind (·.email)
       for v in vs do
         readChild agentIdentifierRules c site P.externalIdentifier v ()
         let ok : Bool := match c.node? v with
           | some e =>
             isA e [C.externalIdentifier] &&
               e.first? P.externalIdentifierType == some (.iri V.ExternalIdentifierType.email.iri) &&
               e.text? P.identifier == address && address.isSome
           | none => false
         unless ok do propLoss c site P.externalIdentifier v
       return a },
   creationRule]

def readAgent (c : Ctx) (t : Term) : M Unit :=
  match c.node? t with
  | some n => if c.agents.contains t then readOnce agentRules c n () else pure ()
  | none => pure ()

structure CiAcc where
  created : Option String := none
  /-- The string of each creator, the agent, and the property that names it. -/
  creators : List (String × Term × String) := []
  comment : Option String := none

def CiAcc.strings (a : CiAcc) : List String := sortedStrings (a.creators.map (·.1))

/-- A creator that cannot be written is a loss `<term> <IRI>` at the owner. -/
def creatorsRule (p target : String) : PropRule CiAcc :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        match (c.agents.get? v).bind (·.string?) with
        | some s => a := { a with creators := (s, v, p) :: a.creators }
        | none => lose .unsupportedProperty site.owner (c.detail p v)
      return a }

def specVersionRule : PropRule CiAcc :=
  { predicate := P.specVersion, target := "(none: 3.0.1)", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do unless v.text == "3.0.1" do propLoss c site P.specVersion v
      return a }

/-- The rules for the creation information of the document (`doc`), where SPDX 2.3 keeps the
fields, or of an annotation, where the one creator and the date are the annotator and the
annotation date. -/
def ciRules (doc : Bool) : List (PropRule CiAcc) :=
  let creators := if doc then "creationInfo/creators" else "annotator"
  [textRule P.created (if doc then "creationInfo/created" else "annotationDate")
     fun a v => { a with created := some v },
   creatorsRule P.createdBy creators, creatorsRule P.createdUsing creators, specVersionRule] ++
  (if doc then
    [textRule P.comment "creationInfo/comment" fun a v => { a with comment := some v }]
  else [])

/-- Read the creation information of a node (the document, or an annotation). -/
def readCreation (c : Ctx) (site : Site) (doc : Bool) (vs : List Term) : M CiAcc := do
  match ← one c site P.creationInfo vs with
  | some t => readChild (ciRules doc) c site P.creationInfo t {}
  | none => pure {}

end Bomsmith.Spdx3To2
