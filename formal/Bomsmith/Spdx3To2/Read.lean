import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Rdf.Nodes
import Bomsmith.Spdx2.Project
import Bomsmith.Spdx2To3.Fields
import Bomsmith.Spdx3To2.Losses
import Bomsmith.Spdx3To2.Seal

/-!
How the conversion to SPDX 2.3 reads a node: one rule for each property of a
node of one kind. A property that no rule reads is the loss
`unsupported-property`, and a node that nothing reads is a loss too
(`Build.lean`), so no value of the input is dropped without a declaration.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Stage1 Bomsmith.Spdx2.Json Bomsmith.Convert
open Bomsmith.Spdx2To3 (shortTerm localName)
open Bomsmith.Spdx2To3.Terms (core software simpleLicensing expandedLicensing terms)

structure St where
  losses : Array Spdx2.Loss := #[]
  synthesized : Array Synthesized := #[]
  visited : Std.HashSet Term := {}
  licenses : Std.HashMap Term (Option String) := {}

abbrev M := StateM St

def lose (k : LossKind) (subject : Term) (detail : String) : M Unit :=
  modify fun s => { s with losses := s.losses.push (k.at subject detail) }

def synthesize (loc : Loc) (value reason : String) : M Unit :=
  modify fun s => { s with synthesized := s.synthesized.push { loc, value, reason } }

def visit (t : Term) : M Unit := modify fun s => { s with visited := s.visited.insert t }

def sortOn {α : Type} (key : α → String) (l : List α) : List α :=
  l.mergeSort fun a b => key a ≤ key b

def sortedStrings (l : List String) : List String := (sortOn id l).eraseDups

def sortedTerms (l : List Term) : List Term := (sortOn Term.key l).eraseDups

/-- Another document (§10.1 D6). `names` are its `DocumentRef-` names, and the
first one is written in a reference. -/
structure ExtDoc where
  names : List String
  base : String
  ids : List String

/-- An agent as SPDX 2.3 writes it (§8). -/
structure Agent where
  actor : Option String
  name : Option String
  plainPerson : Bool

/-- What the conversion decides once for a graph. -/
structure Ctx where
  byKey : Std.HashMap Term Node := {}
  nodes : List Node := []
  incoming : Std.HashMap Term (List (Term × String)) := {}
  docSubject : Term
  doc? : Option Node := none
  ns : String
  creation? : Option Term := none
  exts : List ExtDoc := []
  agents : Std.HashMap Term Agent := {}
  kinds : Std.HashMap Term Spdx2.Kind := {}
  filePackages : Std.HashSet Term := {}
  absorbedFiles : Std.HashMap Term Term := {}
  ids : Std.HashMap Term String := {}
  licenseIds : Std.HashMap Term String := {}

def Ctx.node? (c : Ctx) (t : Term) : Option Node := c.byKey.get? t

def isA (n : Node) (classes : List String) : Bool := n.types.any classes.contains

def Ctx.isA (c : Ctx) (t : Term) (classes : List String) : Bool :=
  (c.node? t).any (Spdx3To2.isA · classes)

structure PropRule (α : Type) where
  predicate : String
  target : String
  losses : List LossKind := []
  apply : Ctx → Node → List Term → α → M α

def valueDetail (p : String) (o : Term) : String := shortTerm p ++ " " ++ o.text

/-- Apply every rule whose property the node has. Each value of a property with
no rule is `unsupported-property`. -/
def readNode {α : Type} (rules : List (PropRule α)) (c : Ctx) (n : Node) (init : α) : M α := do
  visit n.subject
  let mut a := init
  for r in rules do
    let vs := sortedTerms (n.values r.predicate)
    unless vs.isEmpty do a ← r.apply c n vs a
  for (p, o) in n.props do
    unless p == rdfType || rules.any (·.predicate == p) do
      lose .unsupportedProperty n.subject (valueDetail p o)
  return a

/-- The value of a field that holds one: the smallest. Each other value is a loss. -/
def one (n : Node) (p : String) (vs : List Term) : M (Option Term) :=
  match vs with
  | [] => pure none
  | v :: rest => do
    for r in rest do lose .unsupportedProperty n.subject (valueDetail p r)
    return some v

def consumed {α : Type} (p target : String) : PropRule α :=
  { predicate := p, target, apply := fun _ _ _ a => pure a }

def textRule {α : Type} (p target : String) (set : α → String → α) : PropRule α :=
  { predicate := p, target,
    apply := fun _ n vs a => do return ((← one n p vs).map fun v => set a v.text).getD a }

def textsRule {α : Type} (p target : String) (set : α → List String → α) : PropRule α :=
  { predicate := p, target, apply := fun _ _ vs a => pure (set a (sortedStrings (vs.map (·.text)))) }

namespace C3

def aiPackage : String := terms ++ "AI/AIPackage"
def datasetPackage : String := terms ++ "Dataset/DatasetPackage"
def agent : String := core "Agent"
def listedLicense : String := expandedLicensing "ListedLicense"
def listedLicenseException : String := expandedLicensing "ListedLicenseException"
def customLicenseAddition : String := expandedLicensing "CustomLicenseAddition"
def conjunctiveLicenseSet : String := expandedLicensing "ConjunctiveLicenseSet"
def disjunctiveLicenseSet : String := expandedLicensing "DisjunctiveLicenseSet"
def orLaterOperator : String := expandedLicensing "OrLaterOperator"
def withAdditionOperator : String := expandedLicensing "WithAdditionOperator"

end C3

namespace P3

def member : String := expandedLicensing "member"
def subjectLicense : String := expandedLicensing "subjectLicense"
def subjectAddition : String := expandedLicensing "subjectAddition"
def sbomType : String := software "sbomType"

end P3

open Bomsmith.Spdx2To3.Terms in
def packageClasses : List String := [C.package, C3.aiPackage, C3.datasetPackage]

open Bomsmith.Spdx2To3.Terms in
def agentClasses : List String := [C.person, C.organization, C.tool, C.softwareAgent, C3.agent]

open Bomsmith.Spdx2To3.Terms in
def relationshipClasses : List String := [C.relationship, C.lifecycleScopedRelationship]

open Bomsmith.Spdx2To3.Terms in
def collectionClasses : List String :=
  [C.sbom, core "Bom", core "Bundle", core "ElementCollection"]

open Bomsmith.Spdx2To3.Terms in
def licenseClasses : List String :=
  [C.licenseExpression, C.customLicense, C3.listedLicense, C3.listedLicenseException,
   C3.customLicenseAddition, C3.conjunctiveLicenseSet, C3.disjunctiveLicenseSet,
   C3.orLaterOperator, C3.withAdditionOperator]

/-- The element says who created it and when in the same words as the document. -/
def sameCreation (c : Ctx) (t : Term) : Bool :=
  some t == c.creation? ||
  match c.node? t, c.creation?.bind c.node? with
  | some a, some b =>
    let key (n : Node) := sortedStrings (n.props.map fun (p, o) => p ++ " " ++ o.key)
    key a == key b
  | _, _ => false

/-- SPDX 2.3 has one creation information, that of the document (clause 6). -/
def creationRule {α : Type} : PropRule α :=
  { predicate := Spdx2To3.Terms.P.creationInfo,
    target := "(none: the creation information of the document)",
    losses := [.unsupportedProperty],
    apply := fun c n vs a => do
      for v in vs do
        visit v
        unless sameCreation c v do
          lose .unsupportedProperty n.subject
            ("creationInfo " ++ " ".intercalate (sortedStrings
              (((c.node? v).map (·.props)).getD [] |>.filter (·.1 != rdfType) |>.map fun (p, o) =>
                valueDetail p o)))
      return a }

end Bomsmith.Spdx3To2
