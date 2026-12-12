import Bomsmith.Spdx2.Json
import Bomsmith.Spdx3To2.Names

/-!
What the conversion decides once for a graph (`docs/mapping/spdx2-spdx3.md`
§10.1 D1 to D9). The fields are computed by `Ids.lean`, `Ext.lean`,
`Agents.lean`, `Licenses.lean`, and `Absorb.lean`, and joined in `Context.lean`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Spdx2.Json

/-- D7: how SPDX 2.3 writes an element. -/
inductive Written where
  | package
  | filePackage
  | file
  | snippet
  deriving DecidableEq, Repr

/-- Another document (D6): its namespace, the `DocumentRef-` names it is written with,
the prefixes that `namespaceMap` gives it, and the checksum of its reference. -/
structure ExtDoc where
  base : String
  names : List String
  hashed : Bool
  prefixes : List String
  maps : List Term
  elementIds : List String
  checksum : Option Checksum := none

inductive AgentKind where
  | person
  | organization
  | tool
  | softwareAgent
  | plain
  deriving DecidableEq, Repr

/-- An agent as the strings of SPDX 2.3 hold it (section 6 of the spec). -/
structure AgentInfo where
  kind : AgentKind
  name : Option String
  email : Option String

/-- The string of a license node and the nodes that string is made of. -/
structure Lic where
  str : Option String
  reached : List Term

/-- A package that takes back the file `hasDistributionArtifact` joins it to
(D7 and the rule of the distribution file in section 3 of the spec). -/
structure Absorbed where
  rel : Term
  file : Term
  name : String
  checksums : List Checksum

structure Ctx where
  nodes : List Node
  byKey : Std.HashMap Term Node
  docNode? : Option Node
  docSubject : Term
  ns : String
  nsGiven : Bool
  rootSbom? : Option Term
  creation? : Option Term
  roots : List Term
  exts : List ExtDoc
  /-- `exts` with the longest namespace first, for the longest prefix of an IRI. -/
  extsLongestFirst : List ExtDoc
  /-- The other document that an `externalSpdxId` of an `ExternalMap` belongs to. -/
  extByElement : Std.HashMap String ExtDoc
  written : Std.HashMap Term Written
  ids : Std.HashMap Term String
  idLosses : List (Term × String)
  licenseIds : Std.HashMap Term String
  licenseIdLosses : List (Term × String)
  agents : Std.HashMap Term AgentInfo
  licenses : Std.HashMap Term Lic
  absorbed : Std.HashMap Term Absorbed
  absorbedFiles : Std.HashSet Term
  absorbedRels : Std.HashSet Term

def Ctx.node? (c : Ctx) (t : Term) : Option Node := c.byKey.get? t

def Ctx.hasType (c : Ctx) (t : Term) (classes : List String) : Bool :=
  (c.node? t).any (Bomsmith.Spdx3To2.isA · classes)

/-- The document, or the Sbom that is its root. -/
def Ctx.isDocument (c : Ctx) (t : Term) : Bool := t == c.docSubject || some t == c.rootSbom?

end Bomsmith.Spdx3To2
