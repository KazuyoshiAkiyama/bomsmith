import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Rdf.Nodes
import Bomsmith.Spdx2To3.Fields

/-!
The vocabulary of the conversion to SPDX 2.3 and the small functions on nodes
that every part of it uses. Classes and properties of the Core, Software and
SimpleLicensing profiles are in `Spdx2To3.Terms`; the others are named here
(SPDX 3.0.1 model, https://spdx.org/rdf/3.0.1/terms/).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf
open Bomsmith.Spdx2To3 (shortTerm localName)
open Bomsmith.Spdx2To3.Terms (core software simpleLicensing expandedLicensing terms)

def sortOn {α : Type} (key : α → String) (l : List α) : List α :=
  l.mergeSort fun a b => key a ≤ key b

def sortOnFast {α : Type} (key : α → String) (l : List α) : List α :=
  ((l.map fun a => (key a, a)).mergeSort fun a b => a.1 ≤ b.1).map (·.2)

@[csimp] theorem sortOn_eq_sortOnFast : @sortOn = @sortOnFast := by
  funext α key l
  rw [sortOnFast, sortOn, ← List.map_mergeSort (r := fun a b => key a ≤ key b) (by simp), List.map_map]
  simp [Function.comp_def]

def dedupAdjacent {α : Type} [BEq α] (l : List α) : List α :=
  let rec go : List α → List α → List α
    | acc, [] => acc.reverse
    | [], a :: rest => go [a] rest
    | b :: acc, a :: rest => if a == b then go (b :: acc) rest else go (a :: b :: acc) rest
  go [] l

/-- Sorted by `key`, with no repeated member. -/
def sortedOn {α : Type} [BEq α] (key : α → String) (l : List α) : List α :=
  dedupAdjacent (sortOn key l)

def sortedStrings (l : List String) : List String := sortedOn id l

def sortedTerms (l : List Term) : List Term := sortedOn Term.key l

namespace N

def aiPackage : String := terms ++ "AI/AIPackage"
def datasetPackage : String := terms ++ "Dataset/DatasetPackage"
def agent : String := core "Agent"
def bom : String := core "Bom"
def bundle : String := core "Bundle"
def elementCollection : String := core "ElementCollection"
def listedLicense : String := expandedLicensing "ListedLicense"
def listedLicenseException : String := expandedLicensing "ListedLicenseException"
def customLicenseAddition : String := expandedLicensing "CustomLicenseAddition"
def conjunctiveLicenseSet : String := expandedLicensing "ConjunctiveLicenseSet"
def disjunctiveLicenseSet : String := expandedLicensing "DisjunctiveLicenseSet"
def orLaterOperator : String := expandedLicensing "OrLaterOperator"
def withAdditionOperator : String := expandedLicensing "WithAdditionOperator"

def member : String := expandedLicensing "member"
def subjectLicense : String := expandedLicensing "subjectLicense"
def subjectExtendableLicense : String := expandedLicensing "subjectExtendableLicense"
def subjectAddition : String := expandedLicensing "subjectAddition"

open Bomsmith.Spdx2To3.Terms in
def packageClasses : List String := [C.package, aiPackage, datasetPackage]

open Bomsmith.Spdx2To3.Terms in
def relationshipClasses : List String := [C.relationship, C.lifecycleScopedRelationship]

open Bomsmith.Spdx2To3.Terms in
def collectionClasses : List String := [C.sbom, bom, bundle, elementCollection]

open Bomsmith.Spdx2To3.Terms in
def licenseClasses : List String :=
  [C.licenseExpression, C.customLicense, listedLicense, listedLicenseException,
   customLicenseAddition, conjunctiveLicenseSet, disjunctiveLicenseSet, orLaterOperator,
   withAdditionOperator]

open Bomsmith.Spdx2To3.Terms in
def writtenClasses : List String :=
  [C.person, C.organization, C.tool, C.softwareAgent, agent, C.creationInfo]

end N

def isA (n : Node) (classes : List String) : Bool := n.types.any classes.contains

def hasSpace (s : String) : Bool := s.any Char.isWhitespace

def documentRefPrefix : String := "DocumentRef-"

end Bomsmith.Spdx3To2

namespace Bomsmith.Rdf.Term

def lit? : Term → Option String
  | .literal l _ _ => some l
  | _ => none

end Bomsmith.Rdf.Term

namespace Bomsmith.Rdf.Node

open Bomsmith.Spdx3To2
open Bomsmith.Spdx2To3 (shortTerm)

/-- The values of one property, sorted and without repeats. -/
def sorted (n : Node) (p : String) : List Term := sortedTerms (n.values p)

/-- The smallest value of a property. -/
def first? (n : Node) (p : String) : Option Term := (n.sorted p).head?

def text? (n : Node) (p : String) : Option String := (n.first? p).map (·.text)

/-- The smallest literal value of a property. -/
def firstLit? (n : Node) (p : String) : Option Term := (n.sorted p).find? (·.lit?.isSome)

def lit? (n : Node) (p : String) : Option String := (n.firstLit? p).bind Term.lit?

def lits (n : Node) (p : String) : List String := sortedStrings ((n.values p).filterMap Term.lit?)

/-- The type terms of a node, sorted and joined by a comma (the detail of
`unsupported-element`). -/
def typeTerms (n : Node) : String := ",".intercalate (sortedStrings (n.types.map shortTerm))

end Bomsmith.Rdf.Node
