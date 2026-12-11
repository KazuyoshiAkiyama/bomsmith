import Bomsmith.Rdf.Canon
import Bomsmith.Spdx2To3.Report
import Bomsmith.Spdx3To2.Build
import Bomsmith.Spdx3To2.Repair
import Bomsmith.Spdx3To2.Seal

/-!
The conversion to SPDX 2.3: `build` reads the nodes, `sealDoc` makes the
document satisfy `Valid2`, and `repairs` turns each change of the guard into a
declared loss or a declared synthesized value.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf Bomsmith.Spdx2.Json

structure Result where
  doc : Doc
  losses : List Spdx2.Loss
  synthesized : List Synthesized

def Repair.loss (subject : Term) : Repair → Option Spdx2.Loss
  | .dropped loc detail =>
    some (LossKind.invalidOutput.at subject
      ((Spdx2To3.locToJson loc).compress ++ ": " ++ detail))
  | .filled .. => none

def Repair.synthesized : Repair → Option Synthesized
  | .filled loc value =>
    some { loc, value, reason := "SPDX 2.3 requires this field, and the node has no value for it." }
  | .dropped .. => none

def convert (m : Nodes) : Result :=
  let b := build m
  let doc := sealDoc b.doc
  let rs := repairs b.doc doc
  { doc,
    losses := b.losses ++ rs.filterMap (Repair.loss b.docSubject),
    synthesized := b.synthesized ++ rs.filterMap Repair.synthesized }

def convertGraph (g : Rdf.Graph) : Option Result :=
  (Rdf.decode (Rdf.canon g)).map convert

end Bomsmith.Spdx3To2

namespace Bomsmith.Stage1

/-- The element-level extension of `Spdx2.project` (P0),
written to the JSON model; `none` only when a subject is a literal. -/
def toSpdx2 (g : Rdf.Graph) : Option Out2 :=
  (Spdx3To2.convertGraph g).map fun r => { doc := r.doc, losses := r.losses }

end Bomsmith.Stage1
