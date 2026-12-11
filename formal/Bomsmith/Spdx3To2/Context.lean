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

def Ctx.ofNodes (m : Nodes) : Ctx :=
  let nodes := sortOn (·.subject.key) m.nodes
  let byKey := nodes.foldl (init := (∅ : Std.HashMap Term Node)) fun b n => b.insert n.subject n
  let sc := Spdx2.context m
  let docNode? := sc.docNode?
  let ns := sc.ns
  let rootSbom? := docNode?.bind fun d =>
    (d.sorted P.rootElement).find? fun t =>
      t != d.subject && (byKey.get? t).any (isA · [C.sbom])
  let kinds := writtenKinds byKey nodes
  let (ids, idLosses) := assignIds ns "SPDXRef"
    (nodes.filterMap fun n => (kinds.get? n.subject).map fun _ => (n.subject, n.subject.key))
  let (licenseIds, licenseIdLosses) := assignIds ns "LicenseRef"
    (nodes.filterMap fun n =>
      match n.subject with
      | .iri i => if isA n [C.customLicense] then some (n.subject, i) else none
      | _ => none)
  let absorbed := absorbables byKey nodes ns kinds ids
  let absorbedFiles := absorbed.fold (init := (∅ : Std.HashSet Term)) fun s _ a => s.insert a.file
  let absorbedRels := absorbed.fold (init := (∅ : Std.HashSet Term)) fun s _ a => s.insert a.rel
  let exts := (docNode?.map (extDocs byKey)).getD []
  { nodes, byKey, docNode?, docSubject := sc.docSubject, ns,
    nsGiven := docNode?.any fun d =>
      d.subject.key.startsWith ns && (ns.endsWith "#" || (d.subject.key.drop ns.length).startsWith "SPDXRef-"),
    rootSbom?,
    creation? := docNode?.bind (·.first? P.creationInfo),
    roots := (docNode?.map (rootsOf byKey)).getD [],
    exts,
    extsLongestFirst := exts.mergeSort fun a b => a.base.length ≥ b.base.length,
    extByElement := exts.foldl (init := ∅) fun m e => e.elementIds.foldl (fun m i => m.insert i e) m,
    written := kinds.fold (init := kinds) fun k t _ => if absorbedFiles.contains t then k.erase t else k,
    ids := ids.fold (init := ids) fun i t _ => if absorbedFiles.contains t then i.erase t else i,
    idLosses, licenseIds, licenseIdLosses,
    agents := agentInfos byKey nodes,
    licenses := computeLicenses byKey licenseIds (exts.flatMap (·.names)) nodes,
    absorbed, absorbedFiles, absorbedRels }

end Bomsmith.Spdx3To2
