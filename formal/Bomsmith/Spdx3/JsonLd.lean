import Lean.Data.Json
import Std.Data.HashMap
import Bomsmith.Rdf.Graph

/-!
W9: a minimal reader of SPDX 3.0.1 JSON-LD into RDF triples, written to
measure how fast Lean code reads 100 MB-class inputs. It follows the SPDX
3.0.1 serialization (one `@graph`, the official context, `spdxId`/`@id` as
subjects, `type` as `rdf:type`), not the general JSON-LD 1.1 algorithms.
It is not verified and not yet complete: compact IRIs, `@language` and
nested contexts beyond the property-scoped `@vocab` are not handled.
-/

namespace Bomsmith.Spdx3.JsonLd

open Lean (Json)
open Bomsmith.Rdf

/-- How a context term maps a value. -/
inductive Coercion where
  /-- `"@type": "@vocab"` with an optional scoped `@vocab` base. -/
  | vocab (base : Option String)
  | id
  | datatype (iri : String)
  | none
  deriving Inhabited

structure TermDef where
  iri : String
  coercion : Coercion
  deriving Inhabited

abbrev Context := Std.HashMap String TermDef

def xsd (s : String) : String := "http://www.w3.org/2001/XMLSchema#" ++ s

/-- Read the official context (`spdx-context.jsonld`). -/
def loadContext (j : Json) : Except String Context := do
  let obj ← (j.getObjVal? "@context") >>= Json.getObj?
  let mut ctx : Context := {}
  for ⟨k, v⟩ in obj.toArray do
    match v with
    | .str s => ctx := ctx.insert k { iri := s, coercion := .none }
    | .obj _ =>
      let iri := (v.getObjValAs? String "@id").toOption.getD k
      let ty := (v.getObjValAs? String "@type").toOption
      let base := ((v.getObjVal? "@context").toOption.bind fun c =>
        (c.getObjValAs? String "@vocab").toOption)
      let coercion := match ty with
        | some "@vocab" => .vocab base
        | some "@id" => .id
        | some dt => .datatype dt
        | none => .none
      ctx := ctx.insert k { iri, coercion }
    | _ => pure ()
  return ctx

structure State where
  triples : Array Triple := #[]
  nextBlank : Nat := 0

abbrev M := StateT State (Except String)

def rdfType : String := "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"

def nodeRef (ctx : Context) (s : String) : Term :=
  if s.startsWith "_:" then .bnode (s.drop 2).toString
  else match ctx.get? s with
    | some d => .iri d.iri
    | none => .iri s

def emit (t : Triple) : M Unit := modify fun st => { st with triples := st.triples.push t }

def fresh : M Term := do
  let st ← get
  set { st with nextBlank := st.nextBlank + 1 }
  return .bnode s!"g{st.nextBlank}"

mutual
/-- The triples of one node object; its subject. -/
partial def node (ctx : Context) (o : Json) : M Term := do
  let subj ← match (o.getObjValAs? String "spdxId").toOption <|> (o.getObjValAs? String "@id").toOption with
    | some s => pure (nodeRef ctx s)
    | none => fresh
  let some fields := (o.getObj?).toOption | throw "node is not an object"
  for ⟨k, v⟩ in fields.toArray do
    if k == "spdxId" || k == "@id" then continue
    if k == "type" || k == "@type" then
      for t in (match v with | .arr a => a | x => #[x]) do
        if let .str s := t then emit ⟨subj, rdfType, nodeRef ctx s⟩
      continue
    let d := (ctx.get? k).getD { iri := k, coercion := .none }
    for x in (match v with | .arr a => a | x => #[x]) do
      let obj ← value ctx d x
      emit ⟨subj, d.iri, obj⟩
  return subj

partial def value (ctx : Context) (d : TermDef) (x : Json) : M Term := do
  match x, d.coercion with
  | .obj _, _ => node ctx x
  | .str s, .vocab base =>
    if let some t := ctx.get? s then return .iri t.iri
    match base with
    | some b => if s.contains ':' then return nodeRef ctx s else return .iri (b ++ s)
    | none => return nodeRef ctx s
  | .str s, .id => return nodeRef ctx s
  | .str s, .datatype dt => return .literal s dt none
  | .str s, .none => return .literal s (xsd "string") none
  | .num n, .datatype dt => return .literal n.toString dt none
  | .num n, _ => return .literal n.toString (if n.exponent == 0 then xsd "integer" else xsd "decimal") none
  | .bool b, .datatype dt => return .literal (toString b) dt none
  | .bool b, _ => return .literal (toString b) (xsd "boolean") none
  | _, _ => throw s!"unsupported value for {d.iri}"
end

/-- Read a whole SPDX 3.0.1 JSON-LD document into triples. -/
def read (ctx : Context) (doc : Json) : Except String (Array Triple) := do
  let graph ← (doc.getObjVal? "@graph") >>= Json.getArr?
  let ((), st) ← (graph.forM fun o => discard (node ctx o)).run {}
  return st.triples

end Bomsmith.Spdx3.JsonLd
