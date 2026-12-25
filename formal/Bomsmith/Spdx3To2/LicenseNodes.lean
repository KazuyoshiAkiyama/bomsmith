import Bomsmith.Spdx3To2.Creation
import Bomsmith.Spdx3To2.Licenses

/-!
Reading the license nodes (`docs/conversion-rules.md` section 11, "Licenses"): the node of an expression
that a written field uses, and the definitions of `CustomLicense` nodes.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Spdx2.Json Bomsmith.Spdx2To3.Terms

def dictionaryEntryRules : List (PropRule Unit) :=
  [readElsewhere P.key "(none: the definition of the license)",
   readElsewhere P.value "(none: the definition of the license)"]

/-- An entry that `LicenseRef-x` and `DocumentRef-d:LicenseRef-x` of the
expression get from the conversion to SPDX 3 is read; any other entry is a loss. -/
def customIdRule : PropRule Unit :=
  { predicate := P.customIdToUri, target := "(none: the definition of the license)",
    losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      let used := (n.lits P.licenseExpression).flatMap Bomsmith.Stage1.operands
      for v in vs do
        let some _ ← readChild dictionaryEntryRules c site P.customIdToUri C.dictionaryEntry v ()
          | continue
        let single (p : String) : Option String :=
          (c.node? v).bind fun e => if (e.values p).length == 1 then e.lit? p else none
        let ok : Bool := match single P.key, single P.value with
          | some k, some val => used.contains k &&
            if "LicenseRef-".isPrefixOf k then val == c.ns ++ k else
            match k.splitOn ":" with
              | [d, l] => "LicenseRef-".isPrefixOf l &&
                  c.exts.any fun e => e.names.contains d && val == e.base ++ l
              | _ => false
          | _, _ => false
        unless ok do propLoss c site P.customIdToUri v
      return a }

def expressionRules : List (PropRule Unit) :=
  [readElsewhere P.licenseExpression "the license expression",
   literalsReadElsewhere P.licenseListVersion "creationInfo/licenseListVersion",
   customIdRule, creationRule]

def setRules : List (PropRule Unit) := [readElsewhere N.member "the members of the expression", creationRule]

def orLaterRules : List (PropRule Unit) :=
  [readElsewhere N.subjectLicense "the license of the expression", creationRule]

def withAdditionRules : List (PropRule Unit) :=
  [readElsewhere N.subjectExtendableLicense "the license of the expression",
   readElsewhere N.subjectAddition "the exception of the expression", creationRule]

/-- A license expression of SPDX 2.3 names a license or an exception of the SPDX License List
by its identifier only, so every other property of the node is a loss. -/
def listedRules : List (PropRule Unit) := [creationRule]

/-- Read the nodes the string of a license is made of. A `CustomLicense` is read
with the definitions. -/
def readLicense (c : Ctx) (t : Term) : M Unit := do
  for r in (c.lic t).reached do
    if let some n := c.node? r then
      let kinds := [([C.licenseExpression], expressionRules),
        ([N.listedLicense, N.listedLicenseException], listedRules)] ++
        if isA n [C.customLicense] then [] else [
        ([N.conjunctiveLicenseSet, N.disjunctiveLicenseSet], setRules),
        ([N.orLaterOperator], orLaterRules), ([N.withAdditionOperator], withAdditionRules)]
      if let some (classes, rules) := kinds.find? (isA n ·.1) then
        readOnce rules c n () (says := classes.find? n.types.contains)

def customLicenseRules : List (PropRule ExtractedLicensingInfo) :=
  [textRule P.licenseText "extractedText" fun l v => { l with extractedText := some v },
   textRule P.name "name" fun l v => { l with name := some v },
   textRule P.comment "comment" fun l v => { l with comment := some v },
   textsRule P.seeAlso "seeAlsos" fun l v => { l with seeAlsos := v },
   creationRule]

/-- The definitions of the `CustomLicense` nodes, which SPDX 2.3 writes whether a field
uses them or not. -/
def readCustomLicenses (c : Ctx) : M (List ExtractedLicensingInfo) := do
  let mut out := []
  for n in c.nodes do
    if isA n [C.customLicense] then
      if let some id := c.licenseIds.get? n.subject then
        out := (← readNode customLicenseRules c (Site.of n) n { licenseId := id } (says := C.customLicense)) :: out
  return sortOn (·.licenseId) out

end Bomsmith.Spdx3To2
