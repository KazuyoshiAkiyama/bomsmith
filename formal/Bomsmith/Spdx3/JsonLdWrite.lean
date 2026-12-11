import Lean.Data.Json
import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Rdf.Canonical
import Bomsmith.Spdx3.JsonLd
import Bomsmith.Generated.Model

/-!
A writer of RDF triples as SPDX 3.0.1 JSON-LD with the official context. It is
the inverse of the reader in `Bomsmith.Spdx3.JsonLd`. It is an unverified
boundary: `oracle jsonld-roundtrip` checks that the text it writes reads back
as the same triples up to blank node labels.
-/

namespace Bomsmith.Spdx3.JsonLd

open Lean (Json)
open Bomsmith.Rdf

private structure Env where
  ctx : Context
  names : Std.HashMap String String
  single : Std.HashMap String Bool
  bySubject : Std.HashMap Term (Array Triple)
  inline : Std.HashSet String

/-- The context term of each IRI (the least name when several share an IRI). -/
private def termNames (ctx : Context) : Std.HashMap String String :=
  ctx.fold (init := {}) fun m k d =>
    if d.iri.startsWith "@" then m
    else match m.get? d.iri with
      | some k' => if k < k' then m.insert d.iri k else m
      | none => m.insert d.iri k

/-- A property is single-valued when every shape that names its path has
`maxCount 1`. Paths outside the generated model are absent, except `seeAlso`:
the conversion writes it, and the model gives it no `maxCount`. -/
private def singleValued : Std.HashMap String Bool :=
  Model.Class.all.foldl
    (init := ({} : Std.HashMap String Bool).insert
      "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/seeAlso" false) fun m c =>
    c.shapes.foldl (init := m) fun m s =>
      m.insert s.path (s.maxCount? == some 1 && m.getD s.path true)

/-- A blank node is written inline when exactly one triple has it as object and
the chain of such parents ends at a node that is written in the graph. -/
private def rooted (indeg : Std.HashMap String Nat) (parent : Std.HashMap String Term) :
    Nat → String → Bool
  | 0, _ => false
  | n + 1, b =>
    match parent.get? b with
    | some (.bnode p) => if indeg.getD p 0 == 1 then rooted indeg parent n p else true
    | _ => true

private def mkEnv (ctx : Context) (ts : List Triple) : Env :=
  let indeg := ts.foldl (init := (∅ : Std.HashMap String Nat)) fun m t =>
    match t.object with
    | .bnode b => m.insert b (m.getD b 0 + 1)
    | _ => m
  let parent := ts.foldl (init := (∅ : Std.HashMap String Term)) fun m t =>
    match t.object with
    | .bnode b => m.insert b t.subject
    | _ => m
  let inline := indeg.fold (init := (∅ : Std.HashSet String)) fun s b n =>
    if n == 1 && rooted indeg parent (indeg.size + 1) b then s.insert b else s
  { ctx, names := termNames ctx, single := singleValued, inline,
    bySubject := ts.foldl (init := {}) fun m t => m.insert t.subject ((m.getD t.subject #[]).push t) }

private def isIntegerType (dt : String) : Bool :=
  dt == xsd "positiveInteger" || dt == xsd "nonNegativeInteger" || dt == xsd "integer"

private def isDatatypeTerm : Coercion → Bool
  | .datatype _ => true
  | _ => false

/-- A decimal is a JSON number only under a term that does not fix the
datatype, where the reader takes a number with a fraction as `xsd:decimal`. -/
private def literalJson (c : Coercion) (lexical datatype : String) : Json :=
  if isIntegerType datatype then
    match lexical.toInt? with
    | some n => if toString n == lexical then Json.num (.fromInt n) else Json.str lexical
    | none => Json.str lexical
  else if datatype == xsd "boolean" then
    if lexical == "true" then Json.bool true
    else if lexical == "false" then Json.bool false
    else Json.str lexical
  else if datatype == xsd "decimal" && !isDatatypeTerm c then
    match Json.parse lexical with
    | .ok (.num n) => if n.toString == lexical && n.exponent != 0 then Json.num n else Json.str lexical
    | _ => Json.str lexical
  else Json.str lexical

/-- The string the reader maps back to `iri` under the term's coercion. -/
private def iriString (e : Env) (d : TermDef) (iri : String) : String :=
  let viaName := (e.names.get? iri).getD iri
  match d.coercion with
  | .vocab (some base) =>
    if iri.startsWith base then
      let r := (iri.drop base.length).toString
      if r != "" && !r.contains ':' && (e.ctx.get? r).isNone then r else viaName
    else viaName
  | _ => viaName

private def refersByString : Coercion → Bool
  | .vocab _ | .id => true
  | _ => false

private def sortedValues (vals : List Json) : Array Json :=
  vals.toArray.qsort fun a b => a.compress < b.compress

private def groupByPredicate (ts : Array Triple) : List (String × List Term) :=
  ts.toList.foldr (init := []) fun t acc =>
    match acc with
    | (p, os) :: rest => if p == t.predicate then (p, t.object :: os) :: rest
                         else (t.predicate, [t.object]) :: acc
    | [] => [(t.predicate, [t.object])]

/-- The fields of a node object other than its identifier. -/
private def nodeFields (e : Env) : Nat → Term → List (String × Json)
  | 0, _ => []
  | fuel + 1, s =>
    let value (d : TermDef) (o : Term) : Json :=
      match o with
      | .literal l dt _ => literalJson d.coercion l dt
      | .iri i =>
        if refersByString d.coercion then Json.str (iriString e d i)
        else Json.mkObj [("spdxId", Json.str i)]
      | .bnode b =>
        if e.inline.contains b then Json.mkObj (nodeFields e fuel o)
        else if refersByString d.coercion then Json.str ("_:" ++ b)
        else Json.mkObj [("@id", Json.str ("_:" ++ b))]
    let pack (isList : Bool) (vals : List Json) : Json :=
      let vs := sortedValues vals
      if isList || vs.size ≥ 2 then Json.arr vs else vs[0]!
    (groupByPredicate (e.bySubject.getD s #[])).map fun (p, os) =>
      if p == rdfType then
        ("type", pack false (os.map fun o => match o with
          | .iri i => Json.str ((e.names.get? i).getD i)
          | o => Json.str o.key))
      else
        let name := (e.names.get? p).getD p
        let d := (e.ctx.get? name).getD { iri := p, coercion := .none }
        (name, pack (e.single.get? p == some false) (os.map (value d)))

/-- Write triples as an SPDX 3.0.1 JSON-LD document. A node object is written
for each IRI subject and each blank node that is not nested; the output does not
depend on the order of the triples. -/
def write (ctx : Context) (g : Graph) : Json :=
  let ts := (sortedUnique g).filter fun t => match t.subject with | .literal .. => false | _ => true
  let e := mkEnv ctx ts
  let fuel := e.inline.size + e.bySubject.size + 1
  let subjects := ts.foldl (init := (#[] : Array Term)) fun acc t =>
    if acc.back? == some t.subject then acc else acc.push t.subject
  let nodes := subjects.toList.filterMap fun s =>
    match s with
    | .iri i => some (Json.mkObj (("spdxId", Json.str i) :: nodeFields e fuel s))
    | .bnode b =>
      if e.inline.contains b then none
      else some (Json.mkObj (("@id", Json.str ("_:" ++ b)) :: nodeFields e fuel s))
    | .literal .. => none
  Json.mkObj [("@context", Json.str "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"),
              ("@graph", Json.arr nodes.toArray)]

/-- The keys that come first in a node object of a written document. -/
def keyOrder : List String := ["@context", "type", "spdxId", "@id"]

/-- JSON text with a fixed key order: the keys of `first` in that order, then
the other keys in alphabetical order. Two documents can then be compared line
by line. -/
partial def render (first : List String) (j : Json) (indent : String := "") : String :=
  let inner := indent ++ "  "
  let block (open_ close : String) (items : List String) : String :=
    if items.isEmpty then open_ ++ close
    else open_ ++ "\n" ++ ",\n".intercalate (items.map (inner ++ ·)) ++ "\n" ++ indent ++ close
  let rank (k : String) : Nat := first.idxOf k
  match j with
  | .arr xs => block "[" "]" (xs.toList.map (render first · inner))
  | .obj kvs =>
    let fields := kvs.toArray.qsort fun a b =>
      rank a.1 < rank b.1 || (rank a.1 == rank b.1 && a.1 < b.1)
    block "{" "}" (fields.toList.map fun (k, v) =>
      (Json.str k).compress ++ ": " ++ render first v inner)
  | scalar => scalar.compress

end Bomsmith.Spdx3.JsonLd
