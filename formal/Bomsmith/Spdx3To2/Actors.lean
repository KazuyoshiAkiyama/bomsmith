import Bomsmith.Spdx3To2.Ctx
import Bomsmith.Spdx3To2.Hashes
import Bomsmith.Generated.Model

/-!
Actors as the strings of SPDX 2.3 (`creators`, `supplier`, `originator`,
`annotator`, `fileContributors`), `docs/conversion-rules.md` section 11, "Actors".
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Spdx2To3.Terms
open Bomsmith.Spdx2To3 (splitEmail isEmail)

def actorKind? (n : Node) : Option ActorType :=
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
    guard (isA e [C.externalIdentifier])
    guard ((e.first? P.externalIdentifierType) == some (.iri V.ExternalIdentifierType.email.iri))
    e.lit? P.identifier
  (sortedStrings (ids.filter validEmail)).head?

def actorInfo (byKey : Std.HashMap Term Node) (n : Node) : Option ActorInfo :=
  (actorKind? n).map fun kind => { kind, name := n.lit? P.name, email := emailOf byKey n }

def actorInfos (byKey : Std.HashMap Term Node) (nodes : List Node) :
    Std.HashMap Term ActorInfo :=
  nodes.foldl (init := ∅) fun m n =>
    match actorInfo byKey n with
    | some a => m.insert n.subject a
    | none => m

def ActorInfo.string? (a : ActorInfo) : Option String := do
  let name ← a.name
  let kind ← match a.kind with
    | .plain => none
    | .tool | .softwareAgent => some Spdx2To3.ActorKind.tool
    | .person => some .person
    | .organization => some .organization
  return Spdx2To3.Actor.text ⟨kind, name, a.email⟩

def ActorInfo.contributor? (a : ActorInfo) : Option String := do
  let name ← a.name
  return Spdx2To3.contributorText name a.email

def ActorInfo.contributorMisread (a : ActorInfo) : Bool :=
  a.contributor?.any fun s => some (Spdx2To3.splitContributor s) != a.name.map (·, a.email)

end Bomsmith.Spdx3To2
