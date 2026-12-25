import Bomsmith.Rdf.NTriplesWrite
import Bomsmith.Spdx2.Project
import Bomsmith.Spdx3To2.DistributionFile
import Bomsmith.Spdx3To2.Actors
import Bomsmith.Spdx3To2.Ext
import Bomsmith.Spdx3To2.Licenses

/-!
`Ctx.ofNodes`: everything the conversion decides once for a graph. D1 and D2
come from `Spdx2.context`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Spdx2To3.Terms

/-- D9: the roots of the document; a collection that is a root stands for its
own roots. -/
def rootsOf (byKey : Std.HashMap Term Node) (doc : Node) : List Term :=
  sortedTerms ((doc.values P.rootElement).flatMap fun r =>
    match byKey.get? r with
    | some n => if isA n N.collectionClasses then n.values P.rootElement else [r]
    | none => [r])

/-- D2: `Spdx2.context` generates the namespace when no subject IRI holds `#` or
`/SPDXRef-`. -/
def namespaceGenerated (m : Nodes) : Bool :=
  !m.nodes.any fun n => match n.subject with
    | .iri s => (s.splitOn "#").length ≥ 2 || (s.splitOn "/SPDXRef-").length ≥ 2
    | _ => false

/-- The sorted N-Triples lines of the graph, with every blank node written `_:b`. The
generated namespace is a hash over this text, so that it does not depend on blank node
labels (R14 of `docs/p1/e4-contract.md`), which the hash of `Spdx2.context` does. -/
def labelFreeText (m : Nodes) : String :=
  let blank : Term → Term
    | .bnode _ => .bnode "b"
    | t => t
  String.intercalate "\n" (sortOn id ((encode m).map fun t =>
    NTriples.renderTriple { t with subject := blank t.subject, object := blank t.object }))

/-- The IRIs that can name an external element: each subject and value of the graph,
and each `externalSpdxId` of a map, that no node with a class holds (D8). -/
def namedIris (byKey : Std.HashMap Term Node) (nodes : List Node) (exts : List ExtDoc) : List String :=
  let terms := nodes.flatMap fun n => n.subject :: (n.props.filter (·.1 != rdfType)).map (·.2)
  let iris := terms.filterMap fun t => match t with
    | .iri s => some s
    | _ => none
  (iris ++ exts.flatMap (·.elementIds)).filter fun s => !(byKey.get? (.iri s)).any (!·.types.isEmpty)

/-- The operands of the license expressions of the input. No made `LicenseRef-` identifier and
no made `DocumentRef-` name is one that they use, so that an expression does not name a license or
a document it does not name in the input (`docs/p1/e4-contract.md` section 17). -/
def expressionOperands (nodes : List Node) : List String :=
  nodes.flatMap fun n => (n.lits P.licenseExpression).flatMap Stage1.operands

def documentRefName? (operand : String) : Option String :=
  if documentRefPrefix.isPrefixOf operand then (operand.splitOn ":").head? else none

def Ctx.ofNodes (m : Nodes) : Ctx :=
  let nodes := sortOn (·.subject.key) m.nodes
  let byKey := nodes.foldl (init := (∅ : Std.HashMap Term Node)) fun b n => b.insert n.subject n
  let docNode? := Spdx2.documentNode? m
  let ns := if namespaceGenerated m
    then "https://spdx.org/spdxdocs/bomsmith-" ++ Spdx2.hashId (labelFreeText m) ++ "#"
    else Spdx2.namespaceOf m docNode?
  let docSubject := match docNode? with
    | some d => d.subject
    | none => .iri (ns ++ "SPDXRef-DOCUMENT")
  let rootSbom? := docNode?.bind fun d =>
    (d.sorted P.rootElement).find? fun t =>
      t != d.subject && (byKey.get? t).any (isA · [C.sbom])
  let operands := expressionOperands nodes
  let kinds := writtenKinds byKey nodes
  let (ids, generatedIds) := assignIds ns "SPDXRef"
    (nodes.filterMap fun n => (kinds.get? n.subject).map fun _ => (n.subject, n.subject.key))
  let (licenseIds, generatedLicenseIds) := assignIds ns "LicenseRef"
    (nodes.filterMap fun n =>
      match n.subject with
      | .iri i => if isA n [C.customLicense] then some (n.subject, i) else none
      | _ => none)
    (operands.filter ("LicenseRef-".isPrefixOf ·))
  let distributionFiles := findDistributionFiles byKey nodes ns kinds ids
  let distributionRels := distributionFiles.fold (init := (∅ : Std.HashSet Term)) fun s _ a => s.insert a.rel
  let exts := (docNode?.map (extDocs byKey (operands.filterMap documentRefName?))).getD []
  let refNames := RefNames.of (exts.flatMap (·.names))
  { nodes, propertyCount := nodes.foldl (fun k n => k + n.props.length) 0,
    byKey, docNode?, docSubject, ns,
    nsGiven := docNode?.any fun d =>
      d.subject.key.startsWith ns && (ns.endsWith "#" || (d.subject.key.drop ns.length).startsWith "SPDXRef-"),
    rootSbom?,
    creation? := docNode?.bind (·.first? P.creationInfo),
    roots := (docNode?.map (rootsOf byKey)).getD [],
    exts,
    extByName := exts.foldl (init := ∅) fun m e => e.names.foldl (·.insert · e) m,
    extByMap := exts.foldl (init := ∅) fun m e => e.maps.foldl (·.insert · e) m,
    refNames,
    retreatContext := Spdx2To3.Ctx.ofDoc (Ctx.referenceDoc ns exts),
    extEnds := extReferences exts (namedIris byKey nodes exts),
    written := distributionFiles.fold (init := kinds) fun k _ a => k.erase a.file,
    ids := distributionFiles.fold (init := ids) fun i _ a => i.erase a.file,
    generatedIds, licenseIds, generatedLicenseIds,
    actors := actorInfos byKey nodes,
    licenses := computeLicenses byKey licenseIds refNames nodes,
    distributionFiles, distributionRels }

end Bomsmith.Spdx3To2
