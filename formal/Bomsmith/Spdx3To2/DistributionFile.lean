import Bomsmith.Spdx3To2.Ids
import Bomsmith.Convert.Hash

/-!
The distribution file (row G24 of `docs/ambiguities.md`): the conversion to SPDX 3 writes `packageFileName` as a
file joined to the package by `hasDistributionArtifact`. The conversion takes
that file back into the package.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Convert Bomsmith.Spdx2.Json Bomsmith.Spdx2To3.Terms
open Bomsmith.Model

def incomingOf (nodes : List Node) : Std.HashMap Term (List (Term × String)) :=
  nodes.foldl (init := ∅) fun m n =>
    n.props.foldl (init := m) fun m (p, o) =>
      if p == rdfType then m else m.alter o fun l => some ((n.subject, p) :: l.getD [])

def onlyProps (n : Node) (allowed : List String) : Bool :=
  n.props.all fun (p, _) => p == rdfType || allowed.contains p

def hasDistribution : String := V.RelationshipType.hasDistributionArtifact.iri

/-- The IRI that the conversion to SPDX 3 generates for the file of a package. -/
def distributionIri (ns pkgId name : String) : String :=
  ns ++ "SPDXRef-File-" ++ hash16 [pkgId, name]

/-- A `Hash` with one algorithm and one value, and nothing else: one checksum of the package,
or one loss, declares all of it. -/
def plainHash (hn : Node) : Bool :=
  isA hn [C.hash] && onlyProps hn [P.algorithm, P.hashValue] &&
    (hn.values P.algorithm).length == 1 && (hn.values P.hashValue).length == 1

/-- A file with only a name and hashes. The conversion to SPDX 3 writes a checksum of an algorithm that SPDX 2.3
does not have as a hash of the algorithm `other`, so a hash need not be one SPDX 2.3 can
write. -/
def plainFile (byKey : Std.HashMap Term Node) (n : Node) (iri : String) : Option String := do
  guard (n.types == [C.file])
  guard (onlyProps n [P.creationInfo, P.name, P.fileKind, P.verifiedUsing])
  guard (n.sorted P.fileKind |>.all (· == .iri V.software_FileKindType.file.iri))
  guard ((n.sorted P.verifiedUsing).all fun h => (byKey.get? h).any plainHash)
  let name ← n.lit? P.name
  guard ((n.values P.name).length == 1)
  guard (n.subject == .iri iri)
  return name

def findDistributionFiles (byKey : Std.HashMap Term Node) (nodes : List Node) (ns : String)
    (kinds : Std.HashMap Term Written) (ids : Std.HashMap Term String) :
    Std.HashMap Term DistributionFile :=
  let incoming := incomingOf nodes
  let rels := nodes.filter fun n =>
    isA n N.relationshipClasses && n.values P.relationshipType == [.iri hasDistribution]
  let from? (r : Node) : Option Term := if (r.values P.from).length == 1 then r.first? P.from else none
  rels.foldl (init := ∅) fun m r =>
    match from? r with
    | none => m
    | some p =>
      match kinds.get? p, ids.get? p, byKey.get? p, r.sorted P.to with
      | some .package, some pid, some pn, [f] =>
        if onlyProps r [P.from, P.to, P.relationshipType, P.creationInfo]
           && (pn.sorted P.verifiedUsing).all (fun h => !(byKey.get? h).any (isA · [C.hash])) then
          match byKey.get? f with
          | some fn =>
            match f.iri? with
            | some iri =>
              match plainFile byKey fn iri with
              | some name =>
                let named := (incoming.getD f []).all fun (s, p') =>
                  (s == r.subject && p' == P.to) || p' == P.element
                if iri == distributionIri ns pid name && named then
                  m.insert p { rel := r.subject, file := f, name, checksums := writableHashes byKey fn }
                else m
              | none => m
            | none => m
          | none => m
        else m
      | _, _, _, _ => m

end Bomsmith.Spdx3To2
