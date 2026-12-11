import Bomsmith.Mapping.Enums
import Bomsmith.Spdx3To2.Names

/-!
The hashes of SPDX 3.0.1 as SPDX 2.3 writes them (clause 7.10): the algorithm
table of `Mapping/Enums.lean` read from right to left, and the value in
lowercase.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Mapping Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (ctorName localName)
open Bomsmith.Spdx2To3.Terms

def Hash2.ofIri? (iri : String) : Option Hash2 := Hash2.all.find? (·.toSpdx3.iri == iri)

/-- The checksum a `Hash` node gives, when SPDX 2.3 can write it. -/
def checksumOf (byKey : Std.HashMap Term Node) (t : Term) : Option Checksum := do
  let n ← byKey.get? t
  guard (isA n [C.hash])
  let a ← (n.first? P.algorithm).bind Term.iri?
  let v ← n.text? P.hashValue
  let h ← Hash2.ofIri? a
  return { algorithm := ctorName h, checksumValue := v.toLower }

def checksumKey (c : Checksum) : String := c.algorithm ++ ":" ++ c.checksumValue

def sortedChecksums (l : List Checksum) : List Checksum :=
  (sortOn checksumKey l).eraseDups

/-- The checksums SPDX 2.3 can write among the `verifiedUsing` of a node. -/
def writableHashes (byKey : Std.HashMap Term Node) (n : Node) : List Checksum :=
  sortedChecksums ((n.sorted P.verifiedUsing).filterMap (checksumOf byKey))

end Bomsmith.Spdx3To2
