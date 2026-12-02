import Bomsmith.Rdf.Graph
import Bomsmith.Model.Facts

/-!
The node view of a graph (task W3): one node per subject with its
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

/-- The triples of the nodes. -/
def encode (m : Nodes) : Graph := m.nodes.flatMap Node.triples

/-- Find the node of a subject. -/
def Nodes.find? (m : Nodes) (s : Term) : Option Node := m.nodes.find? (·.subject = s)

end Bomsmith.Rdf
