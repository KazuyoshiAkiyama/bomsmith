import Bomsmith.RefNames
import Bomsmith.Spdx2.Json
import Bomsmith.Spdx2To3.Convert
import Bomsmith.Spdx3To2.Names

/-!
What the conversion decides once for a graph (`docs/mapping/spdx2-spdx3.md`
§10.1 D1 to D9).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Spdx2.Json

/-- D7: how SPDX 2.3 writes an element. -/
inductive Written where
  | package
  | file
  | snippet
  deriving DecidableEq, Repr

/-- An external document (D6): its namespace, the `DocumentRef-` names it is written with,
the prefixes that `namespaceMap` gives it, and the checksum of its reference. -/
structure ExtDoc where
  base : String
  names : List String
  hashed : Bool
  prefixes : List String
  maps : List Term
  elementIds : List String
  checksum : Option Checksum := none

inductive ActorType where
  | person
  | organization
  | tool
  | softwareAgent
  | plain
  deriving DecidableEq, Repr

/-- An actor as the strings of SPDX 2.3 hold it (`docs/conversion-rules.md` section 11, "Actors"). -/
structure ActorInfo where
  kind : ActorType
  name : Option String
  email : Option String

/-- The string of a license node and the nodes that string is made of. -/
structure Lic where
  str : Option String
  reached : List Term

/-- The file that `hasDistributionArtifact` joins to a package, with the values that become fields of
the package (row G24 of `docs/ambiguities.md`). -/
structure DistributionFile where
  rel : Term
  file : Term
  name : String
  checksums : List Checksum

def Ctx.referenceDoc (ns : String) (exts : List ExtDoc) : Doc :=
  { spdxVersion := "", dataLicense := "", spdxId := "SPDXRef-DOCUMENT", name := "", creationInfo := {},
    documentNamespace := ns,
    externalDocumentRefs := exts.flatMap fun e => e.names.map fun name =>
      { externalDocumentId := name, spdxDocument := e.base } }

structure Ctx where
  nodes : List Node
  propertyCount : Nat
  byKey : Std.HashMap Term Node
  docNode? : Option Node
  docSubject : Term
  ns : String
  nsGiven : Bool
  rootSbom? : Option Term
  creation? : Option Term
  roots : List Term
  exts : List ExtDoc
  extByName : Std.HashMap String ExtDoc
  extByMap : Std.HashMap Term ExtDoc
  refNames : RefNames
  retreatContext : Spdx2To3.Ctx
  /-- The reference of each external element, and the identifier made for it. -/
  extEnds : Std.HashMap String (String × Option String)
  written : Std.HashMap Term Written
  ids : Std.HashMap Term String
  generatedIds : List (Term × String)
  licenseIds : Std.HashMap Term String
  generatedLicenseIds : List (Term × String)
  actors : Std.HashMap Term ActorInfo
  licenses : Std.HashMap Term Lic
  distributionFiles : Std.HashMap Term DistributionFile
  distributionRels : Std.HashSet Term

def Ctx.node? (c : Ctx) (t : Term) : Option Node := c.byKey.get? t

def Ctx.hasType (c : Ctx) (t : Term) (classes : List String) : Bool :=
  (c.node? t).any (Bomsmith.Spdx3To2.isA · classes)

def Ctx.isDocument (c : Ctx) (t : Term) : Bool := t == c.docSubject || some t == c.rootSbom?

end Bomsmith.Spdx3To2
