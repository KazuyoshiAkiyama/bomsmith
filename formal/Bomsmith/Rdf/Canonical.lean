import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Rdf.Graph
import Bomsmith.Convert.Hash

namespace Bomsmith.Rdf

/-- `Array.qsort` takes quadratic time here, because a graph repeats the triples of a shared node. -/
def sortedUnique (g : Graph) : List Triple :=
  let sorted := g.mergeSort (fun a b => (compare a b).isLE)
  (sorted.foldl (init := (#[] : Array Triple)) fun acc t =>
    if acc.back? == some t then acc else acc.push t).toList

private def encode (label : String → String) : Term → String
  | .iri s => "I" ++ s
  | .bnode b => "B" ++ label b
  | .literal l d none => "L" ++ l ++ "\x1f" ++ d
  | .literal l d (some lang) => "T" ++ l ++ "\x1f" ++ d ++ "\x1f" ++ lang

private def contentLabel (out : Std.HashMap String (List (String × Term))) :
    Nat → String → String
  | 0, b => b
  | fuel + 1, b =>
    let pairs := (out.getD b []).map fun (p, o) => p ++ "\x1e" ++ encode (contentLabel out fuel) o
    Convert.hash16 ["\x1f".intercalate (pairs.toArray.qsort (· < ·)).toList]

def mergedByContent (graph : Graph) : List Triple :=
  let g := sortedUnique graph
  let out := g.foldl (init := (∅ : Std.HashMap String (List (String × Term)))) fun m t =>
    match t.subject with
    | .bnode b => m.insert b ((t.predicate, t.object) :: m.getD b [])
    | _ => m
  let blanks := g.foldl (init := (∅ : Std.HashSet String)) fun s t =>
    let s := match t.subject with | .bnode b => s.insert b | _ => s
    match t.object with | .bnode b => s.insert b | _ => s
  let rename : Term → Term
    | .bnode b => .bnode (contentLabel out blanks.size b)
    | t => t
  sortedUnique (g.map fun t => { t with subject := rename t.subject, object := rename t.object })

end Bomsmith.Rdf
