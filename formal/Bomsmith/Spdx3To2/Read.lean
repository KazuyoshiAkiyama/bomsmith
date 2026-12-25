import Bomsmith.Spdx3To2.Context
import Bomsmith.Spdx3To2.Losses
import Bomsmith.Spdx3To2.MakeValid

/-!
How the conversion to SPDX 2.3 reads a node: one rule for each property of a
node of one kind. A property that no rule reads is the loss
`unsupported-property`, here and nowhere else, and a node that nothing reads is
a loss too (`Build.lean`), so no value of the input is dropped without a
declaration (`docs/conversion-rules.md` section 11).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (shortTerm localName)
open Bomsmith.Spdx2To3.Terms

structure St where
  losses : Array Spdx2.Loss := #[]
  synthesized : Array Synthesized := #[]
  visited : Std.HashSet Term := {}
  /-- The nodes that a loss declares as not written at all (`docs/p1/e4-contract.md` section 17). -/
  unwritten : Std.HashSet Term := {}

abbrev M := StateM St

def addLoss (k : LossKind) (subject : Term) (detail : String) (property : Option String := none) :
    M Unit :=
  modify fun s => { s with losses := s.losses.push { k.at subject detail with property } }

def addNodeLoss (subject : Term) (detail : String) : M Unit := do
  addLoss .unsupportedElement subject detail
  modify fun s => { s with unwritten := s.unwritten.insert subject }

def synthesize (loc : Loc) (value reason : String) : M Unit :=
  modify fun s => { s with synthesized := s.synthesized.push { loc, value, reason } }

def visit (t : Term) : M Unit := modify fun s => { s with visited := s.visited.insert t }

def visited? (t : Term) : M Bool := return (← get).visited.contains t

/-- Where the losses of a node are located: at the node with an IRI that owns
it, with the properties that lead from that node to a blank node in front of
the detail (`docs/conversion-rules.md` section 11, "The report"). -/
structure Site where
  owner : Term
  path : String := ""
  top : Option String := none

def Site.of (n : Node) : Site := { owner := n.subject }

def Site.under (s : Site) (p : String) (t : Term) : Site :=
  match t with
  | .bnode _ => { owner := s.owner, path := s.path ++ shortTerm p ++ "/", top := s.top <|> some p }
  | _ => { owner := t }

/-- A value inside the unit text of a blank node: a blank node is its types, never its label. -/
def Ctx.inner (c : Ctx) (t : Term) : String :=
  match t with
  | .bnode _ => ((c.node? t).map (·.typeTerms)).getD ""
  | _ => t.text

/-- A value as a loss detail: a literal as its lexical form, an IRI as it is,
and a blank node as its unit text (`docs/conversion-rules.md` section 11, "The report"). -/
def Ctx.unit (c : Ctx) (t : Term) : String :=
  match t with
  | .iri s => s
  | .literal l _ _ => l
  | .bnode _ =>
    match c.node? t with
    | none => ""
    | some n =>
      let v (p : String) : String := ((n.first? p).map c.inner).getD ""
      let name (p : String) : String := ((n.first? p).map fun o =>
        match o with
        | .bnode _ => c.inner o
        | _ => localName o.text).getD ""
      if isA n [C.hash, C.packageVerificationCode] then name P.algorithm ++ ":" ++ v P.hashValue
      else if isA n [C.externalIdentifier] then
        name P.externalIdentifierType ++ " " ++ v P.identifier
      else if isA n [C.externalRef] then
        name P.externalRefType ++ " " ++ " ".intercalate (sortedStrings ((n.values P.locator).map c.inner))
      else if isA n [C.contentIdentifier] then
        name P.contentIdentifierType ++ " " ++ v P.contentIdentifierValue
      else if isA n [C.externalMap] then v P.externalSpdxId
      else if isA n [C.namespaceMap] then v P.prefix ++ " " ++ v P.namespace
      else if isA n [C.dictionaryEntry] then v P.key ++ " " ++ v P.value
      else if isA n [C.cdxPropertyEntry] then v P.cdxPropName ++ " " ++ v P.cdxPropValue
      else if isA n [C.positiveIntegerRange] then
        v P.beginIntegerRange ++ "-" ++ v P.endIntegerRange
      else if isA n [C.creationInfo] then
        v P.created ++ " " ++ " ".intercalate
          (sortedStrings ((n.values P.createdBy ++ n.values P.createdUsing).map c.inner))
      else if n.types.isEmpty then " ".intercalate (sortedStrings (n.props.map (c.inner ·.2)))
      else n.typeTerms

def Ctx.detail (c : Ctx) (p : String) (o : Term) : String := shortTerm p ++ " " ++ c.unit o

def propLoss (c : Ctx) (site : Site) (p : String) (o : Term) : M Unit :=
  addLoss .unsupportedProperty site.owner (site.path ++ c.detail p o) (site.top <|> some p)

structure PropRule (α : Type) where
  predicate : String
  target : String
  losses : List LossKind := []
  apply : Ctx → Site → Node → List Term → α → M α

/-- What the document table prints for a rule. -/
structure RuleInfo where
  predicate : String
  target : String
  losses : List LossKind

def PropRule.info {α : Type} (r : PropRule α) : RuleInfo :=
  { predicate := r.predicate, target := r.target, losses := r.losses }

inductive NoRulePolicy where
  | lost
  | readElsewhere
  deriving DecidableEq

/-- The classes of `n` that its written form does not say. `says` is the class that it says; with
`none` it is the first class of `n` in the order of `N.writtenClasses`. A `SoftwareAgent` becomes a
`Tool`. With an IRI that is not the one of a generated `Tool`, the node comes back, or the loss
`node-iri` names its class. -/
def lostClasses (n : Node) (says : Option String) : List String :=
  let becomesTool := match n.subject with
    | .iri i => (i.splitOn "SPDXRef-Actor-Tool-").length > 1
    | _ => true
  let said := says <|> N.writtenClasses.find? fun t => n.types.contains t && !(t == C.softwareAgent && becomesTool)
  (n.types.toArray.qsort (· < ·)).toList.filter fun t => some t != said

/-- Apply every rule whose property the node has, and declare the classes of `lostClasses`. Each value of a property with
no rule is `unsupported-property`, unless `unruled` is `readElsewhere`, which says that other code
reads the whole node. -/
def readNode {α : Type} (rules : List (PropRule α)) (c : Ctx) (site : Site) (n : Node) (init : α)
    (unruled : NoRulePolicy := .lost) (says : Option String := none) : M α := do
  visit n.subject
  let mut a := init
  for r in rules do
    let vs := n.sorted r.predicate
    unless vs.isEmpty do a ← r.apply c site n vs a
  if unruled == .lost then
    for t in lostClasses n says do
      addLoss .unsupportedProperty site.owner (site.path ++ "type " ++ shortTerm t) (site.top <|> some rdfType)
    for (p, o) in n.props do
      unless p == rdfType || rules.any (·.predicate == p) do propLoss c site p o
  return a

/-- Properties whose value is an element of its own: a loss of the node that holds the
property does not declare that element. -/
def elementRefs : List String :=
  [P.from, P.to, P.subject, P.snippetFromFile, P.element, P.rootElement, P.createdBy, P.createdUsing,
   P.suppliedBy, P.originatedBy]

/-- The blank nodes that are parts of a node: its blank values, other than types and elements. -/
def Ctx.blankParts (c : Ctx) (t : Term) : List Term :=
  ((c.node? t).map fun n => n.props.filterMap fun (p, o) =>
    match o with
    | .bnode _ => if p == rdfType || elementRefs.contains p then none else some o
    | _ => none).getD []

/-- `seen` and the blank nodes that `start` reaches through its parts. -/
def reachBlanks (c : Ctx) (seen : Std.HashSet Term) (start : List Term) : Std.HashSet Term :=
  let rec go : Nat → Std.HashSet Term → List Term → Std.HashSet Term
    | 0, seen, _ => seen
    | _, seen, [] => seen
    | fuel + 1, seen, t :: rest =>
      if seen.contains t then go fuel seen rest
      else go fuel (seen.insert t) (c.blankParts t ++ rest)
  go (c.nodes.foldl (fun k n => k + n.props.length) 1) seen start

/-- Mark as read a node that one loss declares whole, and the blank nodes it reaches through
its parts. -/
def visitWithParts (c : Ctx) (t : Term) : M Unit := do
  visit t
  modify fun st => { st with visited := reachBlanks c st.visited (c.blankParts t) }

/-- Read the node of `t`, a value of the property `p` that takes a child node of the class `cls`,
below the owner (a blank node keeps the owner's location). A value that is not a node of that class
is not read and is `unsupported-property` at the property; the node it names keeps its own rule and
its own losses (`docs/p1/e4-contract.md` section 17). -/
def readChild {α : Type} (rules : List (PropRule α)) (c : Ctx) (site : Site) (p cls : String)
    (t : Term) (init : α) : M (Option α) :=
  match (c.node? t).filter (isA · [cls]) with
  | some n => some <$> readNode rules c (site.under p t) n init (says := cls)
  | none => do propLoss c site p t; pure none

def children (c : Ctx) (site : Site) (p cls : String) (vs : List Term) : M (List Term) := do
  for v in vs do
    unless c.hasType v [cls] do propLoss c site p v
  return vs.filter (c.hasType · [cls])

def readOnce {α : Type} (rules : List (PropRule α)) (c : Ctx) (n : Node) (init : α)
    (says : Option String := none) : M α := do
  if ← visited? n.subject then return init
  readNode rules c (Site.of n) n init (says := says)

/-- The value of a field that holds one: the smallest. Each other value is a loss. -/
def one (c : Ctx) (site : Site) (p : String) (vs : List Term) : M (Option Term) :=
  match vs with
  | [] => pure none
  | v :: rest => do
    for r in rest do propLoss c site p r
    return some v

def readElsewhere {α : Type} (p target : String) : PropRule α :=
  { predicate := p, target, apply := fun _ _ _ _ a => pure a }

/-- The literals among the values. A field of text takes a literal only, so each other value
is `unsupported-property`, and a blank node among them is not read. -/
def literals (c : Ctx) (site : Site) (p : String) (vs : List Term) : M (List Term) := do
  for v in vs do
    if v.lit?.isNone then propLoss c site p v
  return vs.filter (·.lit?.isSome)

/-- The numbers among the values (`numberOf`). Each other value is `unsupported-property`. -/
def numbers (c : Ctx) (site : Site) (p : String) (vs : List Term) : M (List Term) := do
  for v in vs do
    if (numberOf v).isNone then propLoss c site p v
  return vs.filter fun v => (numberOf v).isSome

def literalsReadElsewhere {α : Type} (p target : String) : PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do let _ ← literals c site p vs; pure a }

def textRule {α : Type} (p target : String) (set : α → String → α) : PropRule α :=
  { predicate := p, target,
    apply := fun c site _ vs a => do
      return ((← one c site p (← literals c site p vs)).map fun v => set a v.text).getD a }

/-- A field of text whose value SPDX 2.3 forbids to be one of `forbidden`
(`docs/mapping/spdx2-spdx3.md` §10.2, I1 and I7): each such value is `unsupported-property`,
and the field is then read as if the node had no such value. -/
def textRuleExcept {α : Type} (p target : String) (forbidden : List String) (set : α → String → α) :
    PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut kept := []
      for v in ← literals c site p vs do
        if forbidden.contains v.text then propLoss c site p v else kept := kept ++ [v]
      return ((← one c site p kept).map fun v => set a v.text).getD a }

def textsRule {α : Type} (p target : String) (set : α → List String → α) : PropRule α :=
  { predicate := p, target,
    apply := fun c site _ vs a => do
      return set a (sortedStrings ((← literals c site p vs).map (·.text))) }

/-- The element says who created it and when in the same words as the document. -/
def sameCreation (c : Ctx) (t : Term) : Bool :=
  some t == c.creation? ||
  match c.node? t, c.creation?.bind c.node? with
  | some a, some b =>
    let key (n : Node) := sortedStrings (n.props.map fun (p, o) => p ++ " " ++ o.key)
    key a == key b
  | _, _ => false

/-- SPDX 2.3 has one creation information, that of the document (clause 6). -/
def creationRule {α : Type} : PropRule α :=
  { predicate := P.creationInfo,
    target := "(none: the creation information of the document)",
    losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do
        if c.hasType v [C.creationInfo] then
          visit v
          unless sameCreation c v do propLoss c site P.creationInfo v
        else propLoss c site P.creationInfo v
      return a }

end Bomsmith.Spdx3To2
