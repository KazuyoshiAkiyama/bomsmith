import Bomsmith.Spdx3To2.LicenseNodes
import Bomsmith.Spdx3To2.Relationships
import Bomsmith.Spdx3To2.Annotations

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (ctorName localName shortTerm)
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

/-- A field that holds one literal: the first in text order is read, and each other value is a
loss (contract section 17). -/
def oneLiteral {α : Type} (p target : String) : PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let _ ← one c site p (← literals c site p vs)
      return a }

/-- `extDocs` reads an entry by its first prefix and its first namespace. -/
def namespaceEntryRules : List (PropRule Unit) :=
  [oneLiteral P.prefix "externalDocumentRefs/externalDocumentId",
   oneLiteral P.namespace "externalDocumentRefs/spdxDocument"]

/-- A prefix of `namespaceMap` that starts with `DocumentRef-` names another document. A prefix
that another namespace keeps (`extNames`) is a loss, with the prefix and the namespace as the
detail (contract section 16). -/
def namespaceMapRule : PropRule DocAcc :=
  { predicate := P.namespaceMap, target := "externalDocumentRefs/externalDocumentId",
    losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        match ← readChild namespaceEntryRules c site P.namespaceMap C.namespaceMap v (), c.node? v with
        | some _, some n =>
          let ok := ((n.lit? P.prefix).any documentRefPrefix.isPrefixOf) &&
            (n.lit? P.namespace).any namedDocument
          if !ok then propLoss c site P.namespaceMap v
          else if let (some p, some ns) := (n.lit? P.prefix, n.lit? P.namespace) then
            unless c.exts.any fun e => withoutHash e.base == withoutHash ns && e.names.contains p do
              lose .unsupportedProperty site.owner (site.path ++ shortTerm P.namespaceMap ++ " " ++ p ++ " " ++ ns)
        | _, _ => propLoss c site P.namespaceMap v
      return a }

/-- The hash of an `ExternalMap` that is the checksum of its reference is consumed; any other
is a loss. -/
def mapHashRule : PropRule Unit :=
  { predicate := P.verifiedUsing, target := "externalDocumentRefs/checksum",
    losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      let ext := c.exts.find? (·.maps.contains n.subject)
      for v in vs do
        discard <| readChild hashRules c site P.verifiedUsing C.hash v ({} : HashAcc)
        unless (checksumOf c.byKey v).isSome && (checksumOf c.byKey v) == ext.bind (·.checksum) do
          propLoss c site P.verifiedUsing v
      return a }

/-- `mapNamespace` reads a map by its first literal `externalSpdxId`. -/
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

def importRule : PropRule DocAcc :=
  { predicate := P.import, target := "externalDocumentRefs", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        match (c.node? v).filter (isA · [C.externalMap]) with
        | some n =>
          if (mapNamespace n).any namedDocument then
            discard <| readChild mapRules c site P.import C.externalMap v ()
          else
            visit v
            propLoss c site P.import v
        | none => propLoss c site P.import v
      return a }

def Ctx.describable (c : Ctx) (r : Term) : Option String :=
  match (c.endOf r).text with
  | some s => if s == documentId || keyword s then none else some s
  | none => none

/-- `rootElement` is read by `rootLosses`, which needs the written relationships. -/
def rootRule {α : Type} : PropRule α :=
  { consumed P.rootElement "documentDescribes" with losses := [.unsupportedProperty] }

/-- A member of `rootElement` of `n` that the output does not hold is a loss (contract section
16). The output holds the document, the root Sbom, each root that `documentDescribes` can name, and
each end of a written `describes` relationship of the document (`described`), such as `NONE`. A
node with a loss that says that no part of it is written (`loseNode`), such as a snippet with no
range or a blank node that no rule reads, gets no second loss, and a blank node follows the same
rule (contract section 17). It runs after the sweep. -/
def rootLosses (c : Ctx) (described : Std.HashSet String) (n : Node) : M Unit := do
  let unwritten := (← get).unwritten
  for v in n.sorted P.rootElement do
    let held := c.isDocument v || (c.describable v).isSome || (c.endOf v).text.any described.contains ||
      unwritten.contains v
    unless held do propLoss c (Site.of n) P.rootElement v

/-- A member of `element` that no node of the input holds is a loss, also when it is an element
of another document (contract sections 16 and 17). -/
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
