import Bomsmith.LossList.Graph
import Bomsmith.Spdx3To2.Convert
import Bomsmith.Spdx3ToCdx.Convert

/-! `docs/loss-list.md`, "Directions". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Rdf

def backToSpdx2 (output : Graph) : Option Json :=
  (Spdx3To2.convertGraph output).map fun r => Json.toLean r.doc.write

def backToCdx (output : Graph) : Option Json :=
  (Rdf.decode output).map fun m => Cdx.Json.toJson (.obj (Spdx3ToCdx.documentFields (.of (.of m true))))

def backFromSpdx2 (output : Spdx2.Json.Doc) : Graph := (Stage1.toSpdx3 output).graph

def cdxCtx (output : Cdx.Json.O) : CdxToSpdx3.Ctx := .within (Spdx3ToCdx.writtenBase "" output) output

def backFromCdx (output : Cdx.Json.O) : Graph := CdxToSpdx3.toSpdx3 (cdxCtx output)

def irisAfterSpdx2 (r : Spdx3To2.Result) : Names :=
  let c := Spdx2To3.Ctx.ofDoc r.doc
  (r.ctx.ids.fold (init := (∅ : Names)) fun m t id => m.insert t (.iri (c.iri id))).insert r.ctx.docLocation (.iri c.docIri)

def irisAfterCdx (input : Graph) (output : Cdx.Json.O) : Names :=
  match Rdf.decode input with
  | none => ∅
  | some m =>
    let c := cdxCtx output
    Spdx3ToCdx.renamedIris (.of (.of m true)) c (CdxToSpdx3.toSpdx3 c)

end Bomsmith.LossList
