import Std.Data.HashMap.Lemmas
import Std.Data.HashSet.Lemmas
import Bomsmith.Rdf.Graph
import Bomsmith.Model.Facts

/-!
The node view of a graph: one node per subject with its
predicate–object pairs. `decode` is partial (a triple whose subject is a
literal has no node); `encode` is total.
-/

namespace Bomsmith.Rdf

open Bomsmith.Model

def rdfType : String := "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"

/-- A subject and everything said about it. -/
structure Node where
  subject : Term
  props : List (String × Term)
  deriving Repr, Inhabited

namespace Node

/-- The values of one predicate. -/
def values (n : Node) (p : String) : List Term :=
  n.props.filterMap fun (q, o) => if q = p then some o else none

def types (n : Node) : List String := (n.values rdfType).filterMap Term.iri?

/-- The first type that is a class of the model, if any. -/
def cls? (n : Node) : Option Class := n.types.findSome? Class.ofIri?

def triples (n : Node) : Graph := n.props.map fun (p, o) => ⟨n.subject, p, o⟩

end Node

/-- A graph as nodes. -/
structure Nodes where
  nodes : List Node
  deriving Repr, Inhabited

/-- The subjects of a graph, each once. -/
def subjects (g : Graph) : List Term := (g.map (·.subject)).eraseDups

/-- The node of one subject. -/
def nodeOf (g : Graph) (s : Term) : Node :=
  { subject := s, props := (g.filter (fun t => t.subject = s)).map fun t => (t.predicate, t.object) }

/-- Group a graph by subject. `none` when a subject is a literal. -/
def decode (g : Graph) : Option Nodes :=
  if g.all (fun t => t.subject.IsSubject) then
    some { nodes := (subjects g).map (nodeOf g) }
  else none

def eraseDupsFast (seen : Std.HashSet Term) : List Term → List Term
  | [] => []
  | a :: l => if seen.contains a then eraseDupsFast seen l else a :: eraseDupsFast (seen.insert a) l

theorem eraseDupsFast_eq : ∀ (l : List Term) (seen : Std.HashSet Term),
    eraseDupsFast seen l = (l.filter fun a => !seen.contains a).eraseDups
  | [], _ => rfl
  | a :: l, seen => by
    unfold eraseDupsFast
    split
    · rename_i h; rw [eraseDupsFast_eq l, List.filter_cons_of_neg (by simp [h])]
    · rename_i h
      rw [eraseDupsFast_eq l, List.filter_cons_of_pos (by simp [h]), List.eraseDups_cons,
        List.filter_filter]
      congr 2
      refine List.filter_congr fun x _ => ?_
      rw [Std.HashSet.contains_insert, Bool.not_or, BEq.comm (a := a)]

def propsBySubject (g : Graph) : Std.HashMap Term (List (String × Term)) :=
  g.foldr (init := ∅) fun t m => m.insert t.subject ((t.predicate, t.object) :: m.getD t.subject [])

theorem propsBySubject_getD (g : Graph) (s : Term) : (propsBySubject g).getD s [] =
    (g.filter fun t => t.subject = s).map fun t => (t.predicate, t.object) := by
  induction g with
  | nil => simp [propsBySubject]
  | cons t g ih =>
    simp only [propsBySubject, List.foldr_cons] at ih ⊢
    rw [Std.HashMap.getD_insert]
    by_cases h : t.subject = s
    · subst h; simp [ih]
    · simp [h, ih]

def decodeFast (g : Graph) : Option Nodes :=
  if g.all (fun t => t.subject.IsSubject) then
    let props := propsBySubject g
    some { nodes := (eraseDupsFast ∅ (g.map (·.subject))).map fun s =>
      { subject := s, props := props.getD s [] } }
  else none

/-- The compiled code runs `decodeFast`, because `nodeOf` reads the whole graph for each subject. -/
@[csimp] theorem decode_eq_decodeFast : @decode = @decodeFast := by
  funext g
  have all (l : List Term) : l.filter (fun a => !(∅ : Std.HashSet Term).contains a) = l := by simp
  simp only [decode, decodeFast, subjects, eraseDupsFast_eq, propsBySubject_getD, all]
  rfl

/-- The triples of the nodes. -/
def encode (m : Nodes) : Graph := m.nodes.flatMap Node.triples

/-- Find the node of a subject. -/
def Nodes.find? (m : Nodes) (s : Term) : Option Node := m.nodes.find? (·.subject = s)

end Bomsmith.Rdf
