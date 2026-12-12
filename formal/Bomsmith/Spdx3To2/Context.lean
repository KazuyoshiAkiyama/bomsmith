import Bomsmith.Rdf.NTriplesWrite
import Bomsmith.Spdx2.Project
import Bomsmith.Spdx3To2.Absorb
import Bomsmith.Spdx3To2.Agents
import Bomsmith.Spdx3To2.Ext
import Bomsmith.Spdx3To2.Licenses

/-!
`Ctx.ofNodes`: everything the conversion decides once for a graph. D1 and D2
come from `Spdx2.context` (P0).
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

/-- D2: `Spdx2.context` makes up the namespace when no subject IRI holds `#` or
`/SPDXRef-`. -/
def namespaceMadeUp (m : Nodes) : Bool :=
  !m.nodes.any fun n => match n.subject with
    | .iri s => (s.splitOn "#").length ≥ 2 || (s.splitOn "/SPDXRef-").length ≥ 2
    | _ => false

/-- The sorted N-Triples lines of the graph, with every blank node written `_:b`. The
made-up namespace is a hash over this text, so that it does not depend on blank node
labels (contract R14), which the hash of `Spdx2.context` does. -/
def labelFreeText (m : Nodes) : String :=
  let blank : Term → Term
    | .bnode _ => .bnode "b"
    | t => t
  String.intercalate "\n" (sortOn id ((encode m).map fun t =>
    NTriples.renderTriple { t with subject := blank t.subject, object := blank t.object }))

/-- The IRIs that can name an element of another document: each subject and value of the graph,
and each `externalSpdxId` of a map, that no node with a class holds (D8). -/
def namedIris (byKey : Std.HashMap Term Node) (nodes : List Node) (exts : List ExtDoc) : List String :=
  let terms := nodes.flatMap fun n => n.subject :: (n.props.filter (·.1 != rdfType)).map (·.2)
  let iris := terms.filterMap fun t => match t with
    | .iri s => some s
    | _ => none
  (iris ++ exts.flatMap (·.elementIds)).filter fun s => !(byKey.get? (.iri s)).any (!·.types.isEmpty)

/-- The operands of the license expressions of the input. No made `LicenseRef-` identifier and
no made `DocumentRef-` name is one that they use, so that an expression does not name a license or
a document it does not name in the input (contract section 17). -/
def expressionOperands (nodes : List Node) : List String :=
  nodes.flatMap fun n => (n.lits P.licenseExpression).flatMap Stage1.operands

/-- The `DocumentRef-` name of an operand `DocumentRef-<name>:LicenseRef-<id>`. -/
def documentRefName? (operand : String) : Option String :=
  if documentRefPrefix.isPrefixOf operand then (operand.splitOn ":").head? else none

def Ctx.ofNodes (m : Nodes) : Ctx :=
  let nodes := sortOn (·.subject.key) m.nodes
  let byKey := nodes.foldl (init := (∅ : Std.HashMap Term Node)) fun b n => b.insert n.subject n
  let sc := Spdx2.context m
  let docNode? := sc.docNode?
  let ns := if namespaceMadeUp m
    then "https://spdx.org/spdxdocs/bomsmith-" ++ Spdx2.hashId (labelFreeText m) ++ "#"
    else sc.ns
  let docSubject := match docNode? with
    | some d => d.subject
    | none => .iri (ns ++ "SPDXRef-DOCUMENT")
  let rootSbom? := docNode?.bind fun d =>
    (d.sorted P.rootElement).find? fun t =>
      t != d.subject && (byKey.get? t).any (isA · [C.sbom])
  let operands := expressionOperands nodes
  let kinds := writtenKinds byKey nodes
  let (ids, idLosses) := assignIds ns "SPDXRef"
    (nodes.filterMap fun n => (kinds.get? n.subject).map fun _ => (n.subject, n.subject.key))
  let (licenseIds, licenseIdLosses) := assignIds ns "LicenseRef"
    (nodes.filterMap fun n =>
      match n.subject with
      | .iri i => if isA n [C.customLicense] then some (n.subject, i) else none
      | _ => none)
    (operands.filter ("LicenseRef-".isPrefixOf ·))
  let absorbed := absorbables byKey nodes ns kinds ids
  let absorbedFiles := absorbed.fold (init := (∅ : Std.HashSet Term)) fun s _ a => s.insert a.file
  let absorbedRels := absorbed.fold (init := (∅ : Std.HashSet Term)) fun s _ a => s.insert a.rel
  let exts := (docNode?.map (extDocs byKey (operands.filterMap documentRefName?))).getD []
  { nodes, byKey, docNode?, docSubject, ns,
    nsGiven := docNode?.any fun d =>
      d.subject.key.startsWith ns && (ns.endsWith "#" || (d.subject.key.drop ns.length).startsWith "SPDXRef-"),
    rootSbom?,
    creation? := docNode?.bind (·.first? P.creationInfo),
    roots := (docNode?.map (rootsOf byKey)).getD [],
    exts,
    extEnds := extReferences exts (namedIris byKey nodes exts),
    written := kinds.fold (init := kinds) fun k t _ => if absorbedFiles.contains t then k.erase t else k,
    ids := ids.fold (init := ids) fun i t _ => if absorbedFiles.contains t then i.erase t else i,
    idLosses, licenseIds, licenseIdLosses,
    agents := agentInfos byKey nodes,
    licenses := computeLicenses byKey licenseIds (exts.flatMap (·.names)) nodes,
    absorbed, absorbedFiles, absorbedRels }

end Bomsmith.Spdx3To2
