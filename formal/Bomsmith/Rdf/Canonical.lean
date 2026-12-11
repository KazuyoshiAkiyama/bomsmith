import Std.Data.HashMap
import Std.Data.HashSet
import Bomsmith.Rdf.Graph

/-!
A canonical form of a graph for comparing two graphs that differ only in blank
node labels. Each blank node is renamed to a hash of its content; the triples
are then sorted and made unique. Two blank nodes with the same content get one
label, so the form identifies them. It is a comparison aid, not a graph
isomorphism test.
-/

namespace Bomsmith.Rdf

/-- FNV-1a, 64 bit, over the UTF-8 bytes (draft-eastlake-fnv). -/
private def fnv1a64 (s : String) : UInt64 :=
  s.toUTF8.foldl (fun h b => (h ^^^ b.toUInt64) * 1099511628211) 14695981039346656037

private def hex16 (n : UInt64) : String :=
  let ds := Nat.toDigits 16 n.toNat
  String.ofList (List.replicate (16 - ds.length) '0' ++ ds)

/-- The triples sorted, without repetition. -/
def sortedUnique (g : Graph) : List Triple :=
  let sorted := g.toArray.qsort (fun a b => compare a b == .lt)
  (sorted.foldl (init := (#[] : Array Triple)) fun acc t =>
    if acc.back? == some t then acc else acc.push t).toList

private def encode (label : String → String) : Term → String
  | .iri s => "I" ++ s
  | .bnode b => "B" ++ label b
  | .literal l d none => "L" ++ l ++ "\x1f" ++ d
  | .literal l d (some lang) => "T" ++ l ++ "\x1f" ++ d ++ "\x1f" ++ lang

/-- The label of a blank node: the hash of its sorted (predicate, object)
pairs, where a blank node object contributes its own label. The recursion is
bounded by `fuel`; at zero the original label stands in. -/
private def contentLabel (out : Std.HashMap String (List (String × Term))) :
    Nat → String → String
  | 0, b => b
  | fuel + 1, b =>
    let pairs := (out.getD b []).map fun (p, o) => p ++ "\x1e" ++ encode (contentLabel out fuel) o
    hex16 (fnv1a64 ("\x1f".intercalate (pairs.toArray.qsort (· < ·)).toList))

/-- Rename every blank node by its content, then sort and remove duplicates. -/
def canonical (g : Graph) : List Triple :=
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
