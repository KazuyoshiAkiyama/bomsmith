import Bomsmith.Rdf.Nodes
import Bomsmith.Spdx2.Json
import Bomsmith.Spdx3To2.Losses

/-!
What the rules make of the nodes of a graph, before the guard `sealDoc`.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf Bomsmith.Spdx2.Json

structure Built where
  doc : Doc
  losses : List Spdx2.Loss := []
  synthesized : List Synthesized := []
  /-- Where a loss of the guard is located. -/
  docSubject : Term

def emptyDoc : Doc :=
  { spdxVersion := "SPDX-2.3", dataLicense := "CC0-1.0", spdxId := "SPDXRef-DOCUMENT",
    name := "", documentNamespace := "", creationInfo := {} }

/-- No rule reads a node yet, so each node is `unsupported-element`. -/
def build (m : Nodes) : Built :=
  { doc := emptyDoc,
    losses := m.nodes.map fun n =>
      LossKind.unsupportedElement.at n.subject (", ".intercalate n.types),
    docSubject := (m.nodes.head?.map (·.subject)).getD (.iri "") }

end Bomsmith.Spdx3To2
