import Bomsmith.LossList.Conversions
import Bomsmith.Spdx3To2.Fuzz

/-! `docs/loss-list.md`, "The guarantee". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Stage1

def withIris (iris : Std.HashMap String String) (t : Rdf.Triple) : Rdf.Triple :=
  let f : Rdf.Term → Rdf.Term
    | .iri s => .iri (iris.getD s s)
    | x => x
  { t with subject := f t.subject, object := f t.object }

def changeGraph (g : Rdf.Graph) : IO Rdf.Graph := do
  let keep ← Spdx3To2.Fuzz.pick [100, 98, 90]
  let mut iris : Std.HashMap String String := {}
  let mut out := []
  for t in g do
    match t.subject, t.predicate == Rdf.rdfType with
    | .iri s, true =>
      if t.object == .iri Spdx2To3.Terms.C.package || t.object == .iri Spdx2To3.Terms.C.file then
        if ← Spdx3To2.Fuzz.chance 1 8 then iris := iris.insert s s!"urn:test:{iris.size}"
    | _, _ => pure ()
    let keptByTheConversion := match t.subject, t.object with
      | .iri s, .iri _ | .iri s, .literal .. => (s.splitOn "-Actor-").length > 1
      | _, _ => true
    if keptByTheConversion || t.predicate == Rdf.rdfType || t.predicate == Spdx2To3.Terms.P.rootElement || (← Spdx3To2.Fuzz.below 100) < keep then out := t :: out
  let extra ← if ← Spdx3To2.Fuzz.chance 1 2 then pure [] else
    let vulnerability := Rdf.Term.iri "https://example.org/other#v"
    pure (([⟨vulnerability, Rdf.rdfType, .iri "https://spdx.org/rdf/3.0.1/terms/Security/Vulnerability"⟩,
      ⟨vulnerability, Spdx2To3.Terms.P.creationInfo, Spdx2To3.creationInfoNode⟩,
      Spdx2To3.lit vulnerability Spdx2To3.Terms.P.name "CVE-1"] : List Rdf.Triple))
  return (out.reverse ++ extra).map (withIris iris)

def fuzz (ctxPath : String) (n seed : Nat) : IO UInt32 := do
  let ctx ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath) >>= Spdx3.JsonLd.loadContext)
  IO.setRandSeed seed
  let mut different := 0
  let mut losses := 0
  let mut conversions := 0
  for i in [0:n] do
    let d ← if ← Spdx3To2.Fuzz.chance 1 2 then Spdx3To2.Fuzz.genDoc i else Spdx3To2.Fuzz.invalidDoc i
    let graph := (toSpdx3 d).graph
    let changed ← changeGraph graph
    let some r := Spdx3To2.convertGraph changed | throw (IO.userError "a subject is a literal")
    let some o := Spdx3ToCdx.toCdx changed false | throw (IO.userError "a subject is a literal")
    let text (g : Rdf.Graph) := (Spdx3.JsonLd.write ctx g).compress
    let input := (Json.toLean d.write)
    for c in [conversionToSpdx3 d (Spdx2To3.Report.build d []) (some input) input.compress (text graph),
        conversionToSpdx2 changed r (text changed) (Json.toLean r.doc.write).compress,
        conversionToCdx changed o [] [] (text changed) (Cdx.Json.toJson (.obj o.fields)).compress] do
      let file ← IO.ofExcept (c.file ctx)
      conversions := conversions + 1
      losses := losses + file.total
      unless file.givesInputBack do
        different := different + 1
        if different ≤ 6 then IO.println s!"document {i}: {c.direction.name} does not give the input back"
  IO.println s!"conversions={conversions}\tlosses={losses}\tdifferences={different}"
  return if different == 0 && losses != 0 then 0 else 1

end Bomsmith.LossList
