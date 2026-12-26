import Bomsmith.LossList.Entry
import Bomsmith.LossList.Text
import Bomsmith.Spdx3.JsonLdWrite
import Bomsmith.Spdx2To3.Terms
import Bomsmith.Json.Limits
import Bomsmith.Spdx3ToCdx.Convert

/-! `docs/loss-list.md`, "SPDX 3 documents". -/

namespace Bomsmith.LossList

open Lean (Json)
open Bomsmith.Rdf
open Bomsmith.Spdx3ToCdx (distinctTriples)
open Bomsmith.Spdx2To3.Terms

abbrev Names := Std.HashMap Term Term

def rename (names : Names) (g : Graph) : Graph :=
  g.map fun t => { t with subject := names.getD t.subject t.subject, object := names.getD t.object t.object }

abbrev Properties := Std.HashMap Term (List (String × Term))

def propertiesOf (g : Graph) : Properties :=
  g.foldl (init := ∅) fun m t => m.insert t.subject ((t.predicate, t.object) :: m.getD t.subject [])

def isBlank : Term → Bool
  | .bnode _ => true
  | _ => false

def labelFrom (names : Names) (properties : List (String × Term)) : Term :=
  .bnode ("b" ++ ((canonicalDigest (.arr (properties.map fun (p, o) => .mkObj (("property", .str p) :: match names.getD o o with
    | .iri s => [("iri", .str s)]
    | .bnode b => [("label", .str b)]
    | .literal s d lang => [("text", .str s), ("datatype", .str d)] ++ (lang.map fun l => ("language", Json.str l)).toList)).toArray)).take 32).toString)

def contentLabels (props : Properties) : Names :=
  let described := props.toList.filter (isBlank ·.1)
  let undescribed := props.toList.flatMap fun (_, ps) => ps.filterMap fun (_, o) => if isBlank o && !props.contains o then some (o, []) else none
  let blanks := described ++ undescribed
  let (inner, leaves) := blanks.partition fun (_, ps) => ps.any (isBlank ·.2)
  let start : Names := leaves.foldl (init := .ofList (inner.map fun (t, _) => (t, .bnode "b"))) fun m (t, ps) => m.insert t (labelFrom ∅ ps)
  let rec go : Nat → Names → Names
    | 0, names => names
    | n + 1, names =>
      let next := inner.map fun (t, ps) => (t, labelFrom names ps)
      if next.all fun (t, label) => names.get? t == some label then names else go n (next.foldl (fun m (t, label) => m.insert t label) names)
  go (({} : Json.Limits).depth + 1) start

def withContentLabels (g : Graph) : Graph := distinctTriples (rename (contentLabels (propertiesOf g)) g)

def identifyingProperties : List String :=
  [rdfType, P.name, P.from, P.relationshipType, P.to, P.subject, P.statement, P.licenseExpression]

def matchNodes (known : Names) (input back : Graph) : Names :=
  let (input, back) := (distinctTriples input, distinctTriples back)
  let named (g : Graph) : List Term := ((propertiesOf g).toList.map (·.1)).filter (!isBlank ·)
  let inBack : Std.HashSet Term := .ofList (named back)
  let order (ts : List Term) : List Term := ((ts.map fun t => (t.key, t)).mergeSort fun a b => a.1 ≤ b.1).map (·.2)
  let start : Names := (named input).foldl (init := ∅) fun m t => match known.get? t with
    | some b => if inBack.contains b then m.insert t b else m
    | none => if inBack.contains t then m.insert t t else m
  let blankOf (g : Graph) := rename (contentLabels (propertiesOf g)) g
  let backProps : Thunk Properties := .mk fun _ => propertiesOf (blankOf back)
  let (inputNodes, backNodes) := (named input, named back)
  let step (names : Names) (only : Option (List String)) : Names :=
    if names.size == inputNodes.length || names.size == backNodes.length then names else
    let props := propertiesOf (blankOf (rename names input))
    let taken : Std.HashSet Term := .ofList (names.toList.map (·.2))
    let key (ps : List (String × Term)) : List String :=
      ((ps.filter fun (p, _) => only.all (·.contains p)).map fun (p, o) => s!"{p}\x1f{o.key}").mergeSort
    let free := order (backNodes.filter (!taken.contains ·))
    let byKey : Std.HashMap (List String) (List Term) := free.reverse.foldl (init := ∅) fun m t =>
      let k := key (backProps.get.getD t [])
      m.insert k (t :: m.getD k [])
    let open_ := order (inputNodes.filter (!names.contains ·))
    (open_.foldl (init := (names, byKey)) fun (names, byKey) t =>
      let k := key (props.getD t [])
      match byKey.get? k with
      | some (b :: rest) => (names.insert t b, byKey.insert k rest)
      | _ => (names, byKey)).1
  let all := [none, none, some identifyingProperties, none, some identifyingProperties, some identifyingProperties]
  let known := all.foldl step start
  known.filter (· != ·)

def spdx3Format : Format := { identifierKeys := ["spdxId", "@id"], emptyIsAbsent := true }
def spdx2Format : Format := { identifierKeys := ["SPDXID", "licenseId"], emptyIsAbsent := true }
def cdxFormat : Format := { identifierKeys := ["bom-ref"], emptyIsAbsent := false }

def maxCopiedNodes : Nat := 16

def copyCost (ps : List (String × Term)) : Nat :=
  1 + (ps.map fun (_, o) => match o with
    | .literal s _ _ | .iri s => s.utf8ByteSize
    | .bnode _ => 0).sum / 1024

def labelsAreExact (g : Graph) : Bool :=
  let blanks := (propertiesOf g).toList.filter (isBlank ·.1)
  let open_ : Std.HashSet Term := .ofList (blanks.map (·.1))
  let rec go : Nat → List (Term × List (String × Term)) → Std.HashSet Term → Bool
    | 0, rest, _ => rest.isEmpty
    | n + 1, rest, open_ =>
      let (waiting, done) := rest.partition fun (_, ps) => ps.any fun (_, o) => open_.contains o
      waiting.isEmpty || (!done.isEmpty && go n waiting (done.foldl (fun s (t, _) => s.erase t) open_))
  go ({} : Json.Limits).depth blanks open_

def copiedSizes (props : Properties) : Std.HashMap Term Nat :=
  let types : Std.HashSet Term := .ofList (props.toList.flatMap fun (_, ps) => ps.filterMap fun (p, o) => if p == rdfType then some o else none)
  let nodes := props.toList.filter fun (t, ps) =>
    isBlank t && !types.contains t && !ps.contains (rdfType, .iri Spdx2To3.Terms.C.creationInfo)
  let names : Std.HashSet Term := .ofList (nodes.map (·.1))
  let rec go : Nat → List (Term × List (String × Term)) → Std.HashMap Term Nat → Std.HashMap Term Nat
    | 0, _, sizes => sizes
    | n + 1, open_, sizes =>
      let sized : List (Term × List (String × Term) × Option Nat) := open_.map fun (t, ps) =>
        let parts : List Term := ps.filterMap fun (_, o) => if names.contains o then some o else none
        (t, ps, parts.foldl (init := some (copyCost ps)) fun (sum? : Option Nat) part => return (← sum?) + (← sizes.get? part))
      let sizes' := sized.foldl (init := sizes) fun m (t, _, size?) => match size? with
        | some size => if size ≤ maxCopiedNodes then m.insert t size else m
        | none => m
      if sizes'.size == sizes.size then sizes
      else go n ((sized.filter fun (_, _, size?) => size?.isNone).map fun (t, ps, _) => (t, ps)) sizes'
  go maxCopiedNodes nodes ∅

def withCopies (g : Graph) : Graph :=
  let props := propertiesOf g
  let sizes := copiedSizes props
  let held : Std.HashSet Term := .ofList (g.map (·.object))
  let rec place (fuel : Nat) (label : String) (s : Term) (p : String) (o : Term) : Graph :=
    match fuel with
    | 0 => []
    | fuel + 1 =>
      if sizes.contains o then
        ⟨s, p, .bnode label⟩ :: (props.getD o []).zipIdx.flatMap fun ((p, o), i) => place fuel s!"{label}.{i}" (.bnode label) p o
      else [⟨s, p, o⟩]
  g.zipIdx.flatMap fun (t, i) =>
    if sizes.contains t.subject && held.contains t.subject then []
    else place (maxCopiedNodes + 1) s!"c{i}" t.subject t.predicate t.object

def matchCreationInfos (input back : Graph) : Names :=
  let infos (g : Graph) := g.filter fun t => t.predicate == Spdx2To3.Terms.P.creationInfo && isBlank t.object
  let ofInput : Std.HashMap Term Term := .ofList ((infos input).map fun t => (t.subject, t.object))
  let (inInput, inBack) := (Std.HashSet.ofList ((infos input).map (·.object)), Std.HashSet.ofList ((infos back).map (·.object)))
  let pairs := ((infos back).filter (!inInput.contains ·.object)).filterMap fun t => ((ofInput.get? t.subject).filter (!inBack.contains ·)).map (t.object, ·)
  let counts : Std.HashMap (Term × Term) Nat := pairs.foldl (init := ∅) fun m p => m.insert p (m.getD p 0 + 1)
  let mostFrequent := (counts.toList.map fun ((b, i), n) => (n, s!"{b.key} {i.key}", b, i)).mergeSort fun x y =>
    x.1 > y.1 || (x.1 == y.1 && x.2.1 ≤ y.2.1)
  let (names, _) := (mostFrequent.map (·.2.2)).foldl (init := ((∅ : Names), (∅ : Std.HashSet Term))) fun (names, taken) (b, i) =>
    if names.contains b || taken.contains i then (names, taken) else (names.insert b i, taken.insert i)
  names

def graphJson (ctx : Spdx3.JsonLd.Context) (names : Names) (g : Graph) : Json :=
  Spdx3.JsonLd.write ctx (withCopies (distinctTriples (rename names (withContentLabels (rename names g)))))

end Bomsmith.LossList
