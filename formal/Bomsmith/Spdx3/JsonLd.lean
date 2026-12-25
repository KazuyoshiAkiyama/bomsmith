import Lean.Data.Json
import Std.Data.HashMap
import Bomsmith.Rdf.Graph

/-!
A minimal reader of SPDX 3.0.1 JSON-LD into RDF triples. It follows the SPDX
3.0.1 serialization (one `@graph`, the official context, `spdxId`/`@id` as
subjects, `type` as `rdf:type`).
Not yet complete: compact IRIs, `@language` and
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
  /-- The blank node labels of the input (`inputLabels`), which `fresh` does not give. -/
  taken : Std.HashSet String := {}

abbrev M := StateT State (Except String)

def rdfType : String := "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"

def nodeRef (ctx : Context) (s : String) : Term :=
  if s.startsWith "_:" then .bnode (s.drop 2).toString
  else match ctx.get? s with
    | some d => .iri d.iri
    | none => .iri s

def emit (t : Triple) : M Unit := modify fun st => { st with triples := st.triples.push t }

/-- Each string of the input that starts with `_:`, without it. Any such string can be a blank
node label of the input. -/
partial def inputLabels (acc : Std.HashSet String) (j : Json) : Std.HashSet String :=
  let add (acc : Std.HashSet String) (s : String) :=
    if s.startsWith "_:" then acc.insert (s.drop 2).toString else acc
  match j with
  | .str s => add acc s
  | .arr a => a.foldl inputLabels acc
  | .obj _ =>
    match j.getObj? with
    | .ok fields => fields.toArray.foldl (fun acc ⟨k, v⟩ => inputLabels (add acc k) v) acc
    | .error _ => acc
  | _ => acc

/-- The first `k` from `k` on whose label `g<k>` is not in `taken`. Of `fuel` tries one is free
when `fuel` is more than the size of `taken`. -/
def freeLabel (taken : Std.HashSet String) : Nat → Nat → Nat
  | 0, k => k
  | fuel + 1, k => if taken.contains s!"g{k}" then freeLabel taken fuel (k + 1) else k

/-- A label for a node object with no `@id`: `g0`, `g1`, and so on, skipping each label of the
input, so that the reader never merges two nodes (`docs/p1/e4-contract.md` section 16). -/
def fresh : M Term := do
  let st ← get
  let k := freeLabel st.taken (st.taken.size + 1) st.nextBlank
  set { st with nextBlank := k + 1 }
  return .bnode s!"g{k}"

/-- `Lean.Json.parse` refuses a positive exponent above the same limit. -/
def maxDecimalPlaces : Nat := 100000

/-- The exact value in the lexical form of `xsd:decimal`, which has no exponent
(https://www.w3.org/TR/xmlschema11-2/ section 3.3.3.1). `Lean.JsonNumber.toString` writes an
exponent for a small number. -/
def decimalText (n : Lean.JsonNumber) : String :=
  let digits := Nat.toDigits 10 n.mantissa.natAbs
  let padded := List.replicate (n.exponent + 1 - digits.length) '0' ++ digits
  let whole := padded.take (padded.length - n.exponent)
  let fraction := ((padded.drop (padded.length - n.exponent)).reverse.dropWhile (· == '0')).reverse
  String.ofList ((if n.mantissa < 0 then ['-'] else []) ++ whole ++ (if fraction.isEmpty then [] else '.' :: fraction))

def numberText (n : Lean.JsonNumber) : M String :=
  if n.exponent > maxDecimalPlaces then throw s!"a number has more than {maxDecimalPlaces} decimal places"
  else return decimalText n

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
  | .num n, .datatype dt => return .literal (← numberText n) dt none
  | .num n, _ => return .literal (← numberText n) (if n.exponent == 0 then xsd "integer" else xsd "decimal") none
  | .bool b, .datatype dt => return .literal (toString b) dt none
  | .bool b, _ => return .literal (toString b) (xsd "boolean") none
  | _, _ => throw s!"unsupported value for {d.iri}"
end

/-- Read a whole SPDX 3.0.1 JSON-LD document into triples. -/
def read (ctx : Context) (doc : Json) : Except String (Array Triple) := do
  let graph ← (doc.getObjVal? "@graph") >>= Json.getArr?
  let ((), st) ← (graph.forM fun o => discard (node ctx o)).run { taken := inputLabels {} doc }
  return st.triples

def pointerEscape (k : String) : String := (k.replace "~" "~0").replace "/" "~1"

mutual
partial def unreadOfNode (known : String → Bool) (path : String) (isValue : Bool) (o : Json) : List (String × Json) :=
  match o.getObj? with
  | .error _ => []
  | .ok kvs =>
    let fields := kvs.toList.filter (·.2 != .arr #[])
    let ids := fields.filter fun (k, _) => k == "spdxId" || k == "@id"
    let readId := ids.find? (fun (k, v) => k == "spdxId" && v matches .str _) <|> ids.find? (·.2 matches .str _)
    let onlyNames := !isValue && fields.length == ids.length
    fields.flatMap fun (k, v) =>
      let here := path ++ "/" ++ pointerEscape k
      if k == "spdxId" || k == "@id" then
        if readId.all (·.2 != v) || (onlyNames && !v.getStr?.toOption.any known) then [(here, v)] else []
      else if k == "type" || k == "@type" then
        match v with
        | .str _ => []
        | .arr a => (a.toList.zipIdx.filter (!·.1 matches Json.str _)).map fun (x, i) => (s!"{here}/{i}", x)
        | x => [(here, x)]
      else unreadOfValue known here v

partial def unreadOfValue (known : String → Bool) (path : String) : Json → List (String × Json)
  | .arr xs => xs.toList.zipIdx.flatMap fun (x, i) => unreadOfNode known s!"{path}/{i}" true x
  | x => unreadOfNode known path true x
end

def contextUrl : String := "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

/-- `docs/conversion-rules.md` section 11, "Limits". -/
def unread (ctx : Context) (doc : Json) (triples : Array Triple) : List (String × Json) :=
  let terms : Std.HashSet Term := triples.foldl (init := {}) fun s t =>
    let s := s.insert t.subject
    if t.object matches .literal .. then s else s.insert t.object
  ((doc.getObj?.toOption.map (·.toList)).getD []).flatMap fun (k, v) =>
    if k == "@graph" then
      ((v.getArr?.toOption.getD #[]).toList.zipIdx).flatMap fun (n, i) => unreadOfNode (terms.contains <| nodeRef ctx ·) s!"/@graph/{i}" false n
    else if k == "@context" then
      match v with
      | .arr a => (a.toList.zipIdx.filter (·.1 != .str contextUrl)).map fun (x, i) => (s!"/@context/{i}", x)
      | x => if x == .str contextUrl then [] else [("/@context", x)]
    else if v == .arr #[] then []
    else [("/" ++ pointerEscape k, v)]

end Bomsmith.Spdx3.JsonLd
