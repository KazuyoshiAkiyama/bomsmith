import Bomsmith.Spdx3To2.Ctx
import Bomsmith.Spdx3To2.Hashes
import Bomsmith.Generated.Model

/-!
Agents as the strings of SPDX 2.3 (`creators`, `supplier`, `originator`,
`annotator`, `fileContributors`), section 6 of the spec.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx2To3 (splitEmail isEmail)

def agentKind? (n : Node) : Option AgentKind :=
  if isA n [C.person] then some .person
  else if isA n [C.organization] then some .organization
  else if isA n [C.tool] then some .tool
  else if isA n [C.softwareAgent] then some .softwareAgent
  else if isA n [N.agent] then some .plain
  else none

def validEmail (s : String) : Bool := isEmail s.toList

/-- The smallest valid address among the `externalIdentifier` of type `email`. -/
def emailOf (byKey : Std.HashMap Term Node) (n : Node) : Option String :=
  let ids := (n.sorted P.externalIdentifier).filterMap fun t => do
    let e ← byKey.get? t
    guard ((e.first? P.externalIdentifierType) == some (.iri V.ExternalIdentifierType.email.iri))
    e.text? P.identifier
  (sortedStrings (ids.filter validEmail)).head?

def agentInfo (byKey : Std.HashMap Term Node) (n : Node) : Option AgentInfo :=
  (agentKind? n).map fun kind => { kind, name := n.text? P.name, email := emailOf byKey n }

def agentInfos (byKey : Std.HashMap Term Node) (nodes : List Node) :
    Std.HashMap Term AgentInfo :=
  nodes.foldl (init := ∅) fun m n =>
    match agentInfo byKey n with
    | some a => m.insert n.subject a
    | none => m

/-- `Person: <name> (<email>)`, `Organization: …`, and `Tool: <name>`. With no
address, ` ()` follows a name that E3's reader would take for another name
and address. -/
def AgentInfo.string? (a : AgentInfo) : Option String := do
  let name ← a.name
  match a.kind with
  | .plain => none
  | .tool | .softwareAgent => some ("Tool: " ++ name)
  | k =>
    let head := if k == .person then "Person: " else "Organization: "
    match a.email with
    | some e => some (head ++ name ++ " (" ++ e ++ ")")
    | none =>
      some (head ++ name ++ (if splitEmail name == (name, none) then "" else " ()"))

/-- The name of the agent, with ` (<email>)` when it has one. -/
def AgentInfo.contributor? (a : AgentInfo) : Option String := do
  let name ← a.name
  return match a.email with
    | some e => name ++ " (" ++ e ++ ")"
    | none => name

end Bomsmith.Spdx3To2
