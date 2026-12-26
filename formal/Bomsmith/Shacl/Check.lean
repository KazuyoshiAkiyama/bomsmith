import Bomsmith.Shacl.Eval
import Bomsmith.Shacl.Host
import Bomsmith.Generated.ModelShapes
import Bomsmith.Generated.Packs

/-! The data graph and the final results: `docs/p1/shacl-contract.md`. -/

namespace Bomsmith.Shacl

open Bomsmith.Rdf Bomsmith.Sparql

def core (name : String) : String := "https://spdx.org/rdf/3.0.1/terms/Core/" ++ name

def relationEdges (ix : Index) : Graph :=
  ix.all.flatMap fun t =>
    if t.predicate = core "relationshipType" then
      match t.object with
      | .iri kind =>
        let edge := "urn:bomsmith:rel:" ++ (kind.splitOn "/RelationshipType/").getLastD kind
        (objects ix t.subject (core "from")).flatMap fun a =>
          (objects ix t.subject (core "to")).map fun b => ⟨a, edge, b⟩
      | _ => []
    else []

def individualTypes : Graph := Generated.individuals.map fun (i, t) => ⟨.iri i, rdfType, .iri t⟩

def world (document : Graph) (sets : List (String × List String)) : World :=
  { document
    data := document ++ relationEdges (index document) ++ individualTypes
    subClasses := Generated.superClasses
    env := Host.env sets }

/-- An upper bound for the number of triples that `relationEdges` makes. -/
def relationEdgeCount (ix : Index) : Nat :=
  ix.all.foldl (init := 0) fun n t =>
    if t.predicate = core "relationshipType" then
      n + (objects ix t.subject (core "from")).length * (objects ix t.subject (core "to")).length
    else n

/-- The IRIs that an `ExternalMap` declares and to which the document gives no type. -/
def externalMapIris (document : Graph) : Std.HashSet String :=
  let typed : Std.HashSet String := .ofList (document.filterMap fun t => if t.predicate = rdfType then t.subject.iri? else none)
  .ofList (document.filterMap fun t =>
    if t.predicate = core "externalSpdxId" ∧ !typed.contains t.object.text then some t.object.text else none)

def Result.isWaived (declared : Std.HashSet String) (r : Result) : Bool :=
  r.component == "class" && r.value.any fun v => v.iri?.any declared.contains

structure Pack where
  id : String
  rules : List Rule
  sets : List (String × List String) := []

def packs : List Pack := [
  { id := "spdx-3.0.1", rules := Generated.model },
  { id := "core", rules := Generated.core },
  { id := "ntia", rules := Generated.ntia },
  { id := "cisa", rules := Generated.cisa },
  { id := "cisa-vex", rules := Generated.cisaVex },
  { id := "bsi-tr-03183-2", rules := Generated.bsi, sets := Generated.sets }]

def Pack.check (p : Pack) (document : Graph) : List Result :=
  let known := externalMapIris document
  (report (world document p.sets) p.rules).filter (!·.isWaived known)

end Bomsmith.Shacl
