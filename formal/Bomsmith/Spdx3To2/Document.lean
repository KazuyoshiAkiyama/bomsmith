import Bomsmith.Spdx3To2.LicenseNodes
import Bomsmith.Spdx3To2.Relationships
import Bomsmith.Spdx3To2.Annotations

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (ctorName localName shortTerm)
open Bomsmith.Mapping (keyword)
open Bomsmith.Spdx2To3.Terms

structure DocAcc where
  name : Option String := none
  comment : Option String := none
  ci : Option CiAcc := none
  dataLicenseOk : Bool := false

/-- D5: the data license is `CC0-1.0`; any other is a loss. -/
def dataLicenseRule : PropRule DocAcc :=
  { predicate := P.dataLicense, target := "dataLicense", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        if c.hasType v [C.licenseExpression] && (c.lic v).str == some "CC0-1.0" then
          readLicense c v
          a := { a with dataLicenseOk := true }
        else propLoss c site P.dataLicense v
      return a }

/-- A field that holds one literal: `Node.firstLit?` is read, and each other value is a loss
(`docs/p1/e4-contract.md` section 17). -/
def oneLiteral {α : Type} (p target : String) : PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      for v in ← literals c site p vs do
        unless some v == n.firstLit? p do propLoss c site p v
      return a }

def namespaceEntryRules : List (PropRule Unit) :=
  [oneLiteral P.prefix "externalDocumentRefs/externalDocumentId",
   oneLiteral P.namespace "externalDocumentRefs/spdxDocument"]

/-- A prefix of `namespaceMap` that starts with `DocumentRef-` names an external document. A prefix
that another namespace keeps (`extNames`) is a loss, with the prefix and the namespace as the
detail (`docs/p1/e4-contract.md` section 16). -/
def namespaceMapRule : PropRule DocAcc :=
  { predicate := P.namespaceMap, target := "externalDocumentRefs/externalDocumentId",
    losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        let some _ ← readChild namespaceEntryRules c site P.namespaceMap C.namespaceMap v () | continue
        if let some n := c.node? v then
          let ok := ((n.lit? P.prefix).any documentRefPrefix.isPrefixOf) &&
            (n.lit? P.namespace).any namedDocument
          if !ok then propLoss c site P.namespaceMap v
          else if let (some p, some ns) := (n.lit? P.prefix, n.lit? P.namespace) then
            unless c.exts.any fun e => withoutHash e.base == withoutHash ns && e.names.contains p do
              addLoss .unsupportedProperty site.owner (site.path ++ shortTerm P.namespaceMap ++ " " ++ p ++ " " ++ ns)
                (site.top <|> some P.namespaceMap)
      return a }

/-- The hash of an `ExternalMap` that is the checksum of its reference is read with the reference. Any
other is a loss, and so is a spelling that is not in lowercase. -/
def mapHashRule : PropRule Unit :=
  { predicate := P.verifiedUsing, target := "externalDocumentRefs/checksum",
    losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      let ext := c.exts.find? (·.maps.contains n.subject)
      for v in vs do
        let some read ← readChild hashRules c site P.verifiedUsing C.hash v ({} : HashAcc) | continue
        unless (checksumOf c.byKey v).isSome && (checksumOf c.byKey v) == ext.bind (·.checksum) &&
            read.value.all (fun x => x == x.toLower) do
          propLoss c site P.verifiedUsing v
      return a }

def mapRules : List (PropRule Unit) :=
  [oneLiteral P.externalSpdxId "externalDocumentRefs/spdxDocument",
   { predicate := P.locationHint, target := "externalDocumentRefs/spdxDocument",
     losses := [.unsupportedProperty],
     apply := fun c site n vs a => do
       for v in vs do
         unless (mapNamespace n).any fun ns => v.lit?.any (withoutHash ns == withoutHash ·) do
           propLoss c site P.locationHint v
       return a },
   mapHashRule]

/-- A map that names no document is one loss, whose detail names its first `externalSpdxId` in
code point order (`Ctx.unit`). Each other `externalSpdxId` is a loss at the place it has in a map that
names one (`docs/p1/e4-contract.md` section 19). -/
def importRule : PropRule DocAcc :=
  { predicate := P.import, target := "externalDocumentRefs", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        if let some n := (c.node? v).filter fun n =>
            isA n [C.externalMap] && !(mapNamespace n).any namedDocument then
          visit v
          propLoss c site P.import v
          for i in (n.sorted P.externalSpdxId).drop 1 do
            propLoss c (site.under P.import v) P.externalSpdxId i
        else
          discard <| readChild mapRules c site P.import C.externalMap v ()
      return a }

def Ctx.describable (c : Ctx) (r : Term) : Option String :=
  match (c.endOf r).text with
  | some s => if s == documentId || keyword s then none else some s
  | none => none

/-- `rootElement` is read by `rootLosses`, which needs the written relationships. -/
def rootRule {α : Type} : PropRule α :=
  { readElsewhere P.rootElement "documentDescribes" with losses := [.unsupportedProperty] }

/-- A member of `rootElement` of `n` that the output does not hold is a loss (contract section
16). The output holds the document, the root Sbom, each root that `documentDescribes` can name, and
each end of a written `describes` relationship of the document (`described`), such as `NONE`. A
node of `unwritten`, which has a loss that says that no part of it is written (`addNodeLoss`), such as
a snippet with no range or a blank node that no rule reads, gets no second loss, and a blank node
follows the same rule (`docs/p1/e4-contract.md` section 17). -/
def rootLosses (c : Ctx) (unwritten : Std.HashSet Term) (described : Std.HashSet String) (n : Node) :
    M Unit := do
  for v in n.sorted P.rootElement do
    let held := c.isDocument v || (c.describable v).isSome || (c.endOf v).text.any described.contains ||
      unwritten.contains v
    unless held do propLoss c (Site.of n) P.rootElement v

/-- A member of `element` that no node of the input holds is a loss, also when it is an element
of an external document (`docs/p1/e4-contract.md` sections 16 and 17). -/
def elementRule {α : Type} (target : String) : PropRule α :=
  { predicate := P.element, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        unless (c.node? v).isSome do propLoss c site P.element v
      return a }

def documentRules : List (PropRule DocAcc) :=
  [textRuleExcept P.name "name" ["", noAssertion] fun a v => { a with name := some v },
   textRule P.comment "comment" fun a v => { a with comment := some v },
   { predicate := P.creationInfo, target := "creationInfo", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do return { a with ci := some (← readCreation c site .document vs) } },
   dataLicenseRule,
   rootRule,
   elementRule "(none: the elements are written by their own rules)",
   namespaceMapRule, importRule]

/-- The Sbom that is a root of the document is the document (D11). The rules read the Sbom with
the name that the document is written with. -/
def sbomRules : List (PropRule String) :=
  [rootRule,
   elementRule "(none)",
   { predicate := P.name, target := "(none: the name of the document)", losses := [.unsupportedProperty],
     apply := fun c site _ vs name => do
       for v in vs do
         unless v.lit? == some name do propLoss c site P.name v
       return name },
   creationRule]

end Bomsmith.Spdx3To2
