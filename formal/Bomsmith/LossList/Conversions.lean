import Bomsmith.LossList.Explain

/-! `docs/loss-list.md`, "The file". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Rdf

def surrogateMeaning : String := Spdx3To2.LossKind.loneSurrogate.meaning

def documentIri (g : Graph) : String :=
  ((g.find? fun t => t.predicate == rdfType && t.object == .iri Spdx2To3.Terms.C.spdxDocument).map (·.subject.key)).getD ""

def conversionToSpdx3 (d : Spdx2.Json.Doc) (r : Spdx2To3.Report) (inputJson : Option Json) (inputText output : String) :
    Conversion :=
  let lines := (inputText.splitOn "\n").toArray
  let surrogate := Spdx2To3.LossKind.loneSurrogate
  let input := inputJson.getD (Json.toLean d.write)
  { direction := .spdx2ToSpdx3, inputText, outputText := output, inputId := d.documentNamespace
    sourceSerialization := if inputJson.isSome then "JSON" else "tag-value"
    outputId := (Spdx2To3.Ctx.ofDoc d).docIri
    input := .json input
    reasons := .mk fun _ => reasonsToSpdx3 input r
    declaresLoss := !r.losses.isEmpty
    unread := r.losses.filterMap fun l =>
      let kind := (Spdx2To3.LossKind.all.find? (·.pattern == l.pattern)).getD .unreadInput
      match l.loc with
      | .inputLine n => some ⟨kind.name, s!"line {n}", .str (Spdx2To3.valueText lines n), kind.meaning⟩
      | .inputPath p => if l.pattern == surrogate.pattern then
          some ⟨kind.name, p, (Json.parse l.detail).toOption.getD (.str l.detail), kind.meaning⟩ else none
      | .input => some ⟨kind.name, "", .str l.detail, kind.meaning⟩
      | _ => none }

def conversionToSpdx2 (input : Graph) (r : Spdx3To2.Result) (inputText output : String) : Conversion :=
  { direction := .spdx3ToSpdx2, sourceSerialization := "JSON-LD", inputText, outputText := output
    inputId := documentIri input, outputId := r.doc.documentNamespace
    input := .graph input, knownNames := .mk fun _ => irisAfterSpdx2 r
    reasons := .mk fun _ => reasonsToSpdx2 input r
    declaresLoss := !r.losses.isEmpty
    unread := r.readerLosses.map fun (kind, pointer, v) => ⟨kind.name, pointer, v, kind.meaning⟩ }

def surrogatesUnread (surrogates : List (String × Json)) : List Unread :=
  surrogates.map fun (pointer, v) => ⟨"lone-surrogate", pointer, v, surrogateMeaning⟩

def serialNumber (o : Cdx.Json.O) : String :=
  match Json.Obj.get? o "serialNumber" with
  | some (.str s) => s
  | _ => ""

def conversionFromCdx (fields : Cdx.Json.O) (inputJson : Json) (surrogates : List (String × Json))
    (graph : Graph) (inputText output : String) : Conversion :=
  { direction := .cdxToSpdx3, sourceSerialization := "JSON", inputText, outputText := output
    inputId := serialNumber fields, outputId := documentIri graph
    input := .json inputJson, unread := surrogatesUnread surrogates }

def conversionToCdx (input : Graph) (o : Spdx3ToCdx.Out) (unread surrogates : List (String × Json))
    (inputText output : String) : Conversion :=
  { direction := .spdx3ToCdx, sourceSerialization := "JSON-LD", inputText, outputText := output
    inputId := documentIri input, outputId := serialNumber o.fields
    input := .graph input, knownNames := .mk fun _ => irisAfterCdx input o.fields
    reasons := .mk fun _ => reasonsToCdx input o
    declaresLoss := !(o.losses.isEmpty && o.otherIris.isEmpty)
    unread := (unread.map fun (pointer, v) => ⟨"unread-input", pointer, v, "The conversion does not read this part of the input."⟩) ++
      surrogatesUnread surrogates }

end Bomsmith.LossList
