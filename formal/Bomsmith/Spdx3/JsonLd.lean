import Lean.Data.Json
import Std.Data.HashMap
import Bomsmith.Json.Value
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

abbrev Value := Bomsmith.Json.JV Lean.JsonNumber

structure State where
  triples : Array Triple := #[]
  nextBlank : Nat := 0

def rdfType : String := "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"

def nodeRef (ctx : Context) (s : String) : Term :=
  if s.startsWith "_:" then .bnode (s.drop 2).toString
  else match ctx.get? s with
    | some d => .iri d.iri
    | none => .iri s

mutual
/-- Each string of the input. Any one that starts with `_:` can be a blank node label. -/
def strings : Value → List String
  | .str s => [s]
  | .arr xs => stringsOfItems xs
  | .obj kvs => stringsOfFields kvs
  | _ => []

def stringsOfItems : List Value → List String
  | [] => []
  | x :: xs => strings x ++ stringsOfItems xs

def stringsOfFields : List (String × Value) → List String
  | [] => []
  | (k, v) :: kvs => k :: (strings v ++ stringsOfFields kvs)
end

def inputLabels (doc : Value) : Std.HashSet String :=
  .ofList ((strings doc).filterMap fun s => if s.startsWith "_:" then some (s.drop 2).toString else none)

/-- The first `k` from `k` on whose label `g<k>` is not in `taken`. Of `fuel` tries one is free
when `fuel` is more than the size of `taken`. -/
def freeLabel (taken : Std.HashSet String) : Nat → Nat → Nat
  | 0, k => k
  | fuel + 1, k => if taken.contains s!"g{k}" then freeLabel taken fuel (k + 1) else k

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

def idOf (kvs : List (String × Value)) : Option String :=
  let text (k : String) : Option String := kvs.findSome? fun
    | (k', .str s) => if k' = k then some s else none
    | _ => none
  text "spdxId" <|> text "@id"

def members : Value → List Value
  | .arr xs => xs
  | x => [x]

def typeTriples (ctx : Context) (subject : Term) (v : Value) : List Triple :=
  (members v).filterMap fun
    | .str s => some ⟨subject, rdfType, nodeRef ctx s⟩
    | _ => none

def isId (k : String) : Bool := k == "spdxId" || k == "@id"
def isType (k : String) : Bool := k == "type" || k == "@type"

def termOf (ctx : Context) (k : String) : TermDef := (ctx.get? k).getD { iri := k, coercion := .none }

/-- The term of a value that is not a node object. -/
def scalar (ctx : Context) : Coercion → Value → Option Term
  | .vocab base, .str s =>
    match ctx.get? s, base with
    | some t, _ => some (.iri t.iri)
    | none, some b => some (if s.contains ':' then nodeRef ctx s else .iri (b ++ s))
    | none, none => some (nodeRef ctx s)
  | .id, .str s => some (nodeRef ctx s)
  | .datatype dt, .str s => some (.literal s dt none)
  | .none, .str s => some (.literal s (xsd "string") none)
  | .datatype dt, .num n => some (.literal (decimalText n) dt none)
  | _, .num n => some (.literal (decimalText n) (if n.exponent == 0 then xsd "integer" else xsd "decimal") none)
  | .datatype dt, .bool b => some (.literal (toString b) dt none)
  | _, .bool b => some (.literal (toString b) (xsd "boolean") none)
  | _, _ => none

def State.add (st : State) (ts : List Triple) : State := { st with triples := st.triples.appendList ts }

section Read

variable (ctx : Context) (taken : Std.HashSet String)

/-- A node object with no `@id` gets `g0`, `g1`, and so on, without the labels of the input, so
that the reader never merges two nodes (`docs/p1/e4-contract.md` section 16). -/
def subject (kvs : List (String × Value)) (st : State) : Term × State :=
  match idOf kvs with
  | some s => (nodeRef ctx s, st)
  | none =>
    let k := freeLabel taken (taken.size + 1) st.nextBlank
    (.bnode s!"g{k}", { st with nextBlank := k + 1 })

mutual
def readNode (kvs : List (String × Value)) (st : State) : Except String (Term × State) :=
  let (s, st) := subject ctx taken kvs st
  readFields s kvs st >>= fun st => .ok (s, st)
termination_by (sizeOf kvs, 1)

def readFields (s : Term) : List (String × Value) → State → Except String State
  | [], st => .ok st
  | (k, v) :: kvs, st =>
    (if isId k then .ok st
      else if isType k then .ok (st.add (typeTriples ctx s v))
      else match v with
        | .arr xs => readItems s (termOf ctx k) xs st
        | x => readItem s (termOf ctx k) x st) >>= readFields s kvs
termination_by kvs => (sizeOf kvs, 0)

def readItems (s : Term) (d : TermDef) : List Value → State → Except String State
  | [], st => .ok st
  | x :: xs, st => readItem s d x st >>= readItems s d xs
termination_by xs => (sizeOf xs, 0)

def readItem (s : Term) (d : TermDef) (x : Value) (st : State) : Except String State :=
  (match x with
    | .obj kvs => readNode kvs st
    | x => match scalar ctx d.coercion x with
      | some o => .ok (o, st)
      | none => .error s!"unsupported value for {d.iri}") >>= fun (o, st) =>
  .ok (st.add [⟨s, d.iri, o⟩])
termination_by (sizeOf x, 2)
end

def readGraph : List Value → State → Except String State
  | [], st => .ok st
  | .obj kvs :: xs, st => readNode ctx taken kvs st >>= fun (_, st) => readGraph xs st
  | _ :: _, _ => .error "node is not an object"

end Read

def readValue (ctx : Context) (doc : Value) : Except String (Array Triple) :=
  match doc with
  | .obj kvs =>
    match kvs.lookup "@graph" with
    | some (.arr nodes) => (readGraph ctx (inputLabels doc) nodes {}).map (·.triples)
    | some _ => .error "`@graph` is not an array"
    | none => .error "the document has no `@graph`"
  | _ => .error "the document is not an object"

/-- Read a whole SPDX 3.0.1 JSON-LD document into triples. -/
def read (ctx : Context) (doc : Json) : Except String (Array Triple) :=
  Bomsmith.Json.ofLeanWith .ok doc >>= readValue ctx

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
