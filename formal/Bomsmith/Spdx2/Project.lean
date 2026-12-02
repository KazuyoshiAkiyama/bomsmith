import Bomsmith.Spdx2.Document

/-!
W5: the document-level projection of an SPDX 3 graph to SPDX 2.3, following
the decisions D1–D11 of `docs/mapping/spdx2-spdx3.md` §10.1. Element
properties (names, versions, licenses, checksums) are not projected here.

Deliberate simplifications against bomsmith 0.1 (they show up in the
differential test, W7):
- D6: the checksum of another document comes only from its own
  `ExternalMap` (0.1 also takes one shared by all its elements' maps).
- D7: only the classes of the Core, Software and SimpleLicensing profiles are
  known; AI and Dataset packages are unsupported elements here.
- D10: a relationship whose `from` is NONE or NOASSERTION is a loss (0.1
  writes it reversed).
-/

namespace Bomsmith.Spdx2

open Bomsmith.Rdf Bomsmith.Model

def coreT (s : String) : String := "https://spdx.org/rdf/3.0.1/terms/Core/" ++ s

def hashId (s : String) : String := String.ofList (Nat.toDigits 16 (hash s).toNat)

/-- The string without the trailing characters `p` holds for. -/
def trimEnd (s : String) (p : Char → Bool) : String :=
  String.ofList (s.toList.reverse.dropWhile p).reverse

/-- D7: the elements SPDX 2.3 writes. -/
def writable? (n : Node) : Option Kind :=
  match n.cls? with
  | some .software_Package => some .package
  | some .software_File => some .file
  | some .software_Snippet => some .snippet
  | _ => none

/-- D11: classes whose nodes are written in another form (agents as creator
strings, creation information, hashes, maps, license expressions…) or are
the document and its relationships; they are not losses. -/
def absorbed : List Class :=
  [.SpdxDocument, .Relationship, .LifecycleScopedRelationship, .Annotation,
   .CreationInfo, .Agent, .Person, .Organization, .SoftwareAgent, .Tool,
   .Hash, .PackageVerificationCode, .ExternalIdentifier, .ExternalRef, .ExternalMap,
   .NamespaceMap, .DictionaryEntry, .PositiveIntegerRange, .IndividualElement,
   .software_Package, .software_File, .software_Snippet, .software_ContentIdentifier,
   .simplelicensing_LicenseExpression, .simplelicensing_SimpleLicensingText]

def collections : List Class := [.software_Sbom, .Bom, .Bundle, .ElementCollection]

/-- The node with the smallest key among those of one class. -/
def firstOf (m : Nodes) (c : Class) : Option Node :=
  (m.nodes.filter (·.cls? = some c)).foldl
    (fun acc n => match acc with
      | none => some n
      | some a => if n.subject.key < a.subject.key then some n else some a) none

/-- Another document (D6), with the namespace prefix its elements have. -/
structure ExtDoc where
  ref : ExternalDocumentRef
  base : String
  ids : List String
  deriving Repr, Inhabited

/-- Everything the projection decides once. -/
structure Ctx where
  m : Nodes
  /-- D1: the `SpdxDocument`, or an `Sbom` standing in for it. -/
  docNode? : Option Node
  docSubject : Term
  /-- D2: the namespace, ending with `#` or `/`. -/
  ns : String
  exts : List ExtDoc

namespace Ctx

def node? (c : Ctx) (x : Term) : Option Node := c.m.find? x

/-- D7: the element is written in this document. -/
def written? (c : Ctx) (x : Term) : Option Node :=
  c.m.nodes.find? fun n => n.subject = x ∧ (writable? n).isSome

/-- The node says nothing of its type (an element of another document). -/
def untyped (c : Ctx) (x : Term) : Bool :=
  match c.node? x with
  | some n => n.types.isEmpty
  | none => true

/-- D8: the SPDX 2 identifier of an element written here. -/
def localId (c : Ctx) : Term → String
  | .iri s =>
    if s.startsWith c.ns then
      let l := (s.drop c.ns.length).toString
      if l.startsWith "SPDXRef-" || l.startsWith "LicenseRef-" then l else "SPDXRef-" ++ hashId s
    else "SPDXRef-" ++ hashId s
  | t => "SPDXRef-" ++ hashId t.key

/-- D8: an element of a listed other document. -/
def extRef? (c : Ctx) : Term → Option Ref
  | .iri s => c.exts.findSome? fun e =>
      if s.startsWith e.base then
        let l := (s.drop e.base.length).toString
        if l.startsWith "SPDXRef-" then some (.ext e.ref.id l)
        else if s ∈ e.ids then some (.ext e.ref.id ("SPDXRef-" ++ hashId s)) else none
      else if s ∈ e.ids then some (.ext e.ref.id ("SPDXRef-" ++ hashId s)) else none
  | _ => none

def keyword? : Term → Option Ref
  | .iri s =>
    if s = coreT "NoneElement" then some .none
    else if s = coreT "NoAssertionElement" then some .noAssertion
    else none
  | _ => none

/-- D8, D10: the reference SPDX 2.3 can make to a node, if any. -/
def ref? (c : Ctx) (x : Term) : Option Ref :=
  if x = c.docSubject then some .doc
  else if (c.written? x).isSome then some (.here (c.localId x))
  else if c.untyped x then (keyword? x).orElse fun _ => c.extRef? x
  else none

/-- D7: the elements written here. -/
def elements (c : Ctx) : List Element :=
  c.m.nodes.filterMap fun n =>
    (writable? n).map fun k => { id := c.localId n.subject, kind := k, source := n.subject }

def relType (n : Node) : String :=
  match (n.values (coreT "relationshipType")).head? with
  | some (.iri s) => (s.splitOn "/").getLast!
  | _ => "OTHER"

def lossPattern : String := "spdx3-to-spdx2/unsupported-element"

/-- D10: the relationships one SPDX 3 relationship becomes, and its losses. -/
def relOut (c : Ctx) (n : Node) : List Relationship × List Loss :=
  let tos := n.values (coreT "to")
  let lossAll : List Loss :=
    if tos.length > 1 then [⟨lossPattern, n.subject, s!"relationship to {tos.length} elements"⟩]
    else tos.map fun t => ⟨lossPattern, n.subject, s!"relationship to {t.text}"⟩
  match (n.values (coreT "from")).head? with
  | none => ([], [⟨lossPattern, n.subject, "relationship without from"⟩])
  | some f =>
    match c.ref? f with
    | some rf =>
      if rf = .none ∨ rf = .noAssertion then ([], lossAll)
      else
        (tos.filterMap fun t => (c.ref? t).map fun rt =>
            { spdxElementId := rf, relationshipType := relType n, relatedSpdxElement := rt,
              source := n.subject, target := t },
         (tos.filter fun t => (c.ref? t).isNone).map fun t =>
            ⟨lossPattern, n.subject, s!"relationship to {t.text}"⟩)
    | none => ([], lossAll)

def isRel (n : Node) : Bool := n.cls? = some .Relationship || n.cls? = some .LifecycleScopedRelationship

/-- D9: the roots; a collection root stands for its own roots. -/
def roots (c : Ctx) : List Term :=
  match c.docNode? with
  | none => []
  | some d => (d.values (coreT "rootElement")).flatMap fun r =>
      match c.node? r with
      | some n => if n.cls?.any (· ∈ collections) then n.values (coreT "rootElement") else [r]
      | none => [r]

/-- D11: a node of a type SPDX 2.3 cannot hold, other than the document's
own `Sbom`. -/
def unsupported (c : Ctx) (n : Node) : Bool :=
  (match n.subject with | .iri _ => true | _ => false) &&
  !n.types.isEmpty &&
  !(n.cls?.any (· ∈ absorbed)) &&
  !(n.cls? = some .software_Sbom &&
    (some n.subject = c.docNode?.map (·.subject) ||
     c.docNode?.any fun d => (d.values (coreT "rootElement")).contains n.subject))

end Ctx

/-- D6: the other documents, from the document's `import`. -/
def extDocs (m : Nodes) (doc? : Option Node) : List ExtDoc :=
  match doc? with
  | none => []
  | some d =>
    let maps := (d.values (coreT "import")).filterMap m.find?
    let entries := maps.filterMap fun mp =>
      match (mp.values (coreT "externalSpdxId")).head? with
      | none => none
      | some idT =>
        let id := idT.text
        let parts := id.splitOn "SPDXRef-"
        let base :=
          if parts.length ≥ 2 && (parts.head!.endsWith "#" || parts.head!.endsWith "/") then parts.head!
          else match (mp.values (coreT "locationHint")).head? with
            | some h => if h.text.endsWith "#" then h.text else h.text ++ "#"
            | none => ""
        let sum := ((mp.values (coreT "verifiedUsing")).filterMap m.find?).head?.bind fun h =>
          match (h.values (coreT "algorithm")).head?, (h.values (coreT "hashValue")).head? with
          | some a, some v => some (((a.text.splitOn "/").getLast!).toUpper, v.text)
          | _, _ => none
        if base = "" then none else some (base, id, sum)
    let bases := (entries.map (·.1)).eraseDups
    let prefixes := (d.values (coreT "namespaceMap")).filterMap fun nm =>
      (m.find? nm).bind fun n =>
        match (n.values (coreT "prefix")).head?, (n.values (coreT "namespace")).head? with
        | some p, some ns => some (p.text, ns.text)
        | _, _ => none
    bases.map fun b =>
      let mine := entries.filter (·.1 = b)
      let name := match prefixes.find? (fun (p, ns) =>
          trimEnd ns (· == '#') = trimEnd b (· == '#') && p.startsWith "DocumentRef-") with
        | some (p, _) => p
        | none => "DocumentRef-" ++ hashId b
      { ref := { id := name, documentNamespace := trimEnd b (· == '#'),
                 checksum := (mine.find? (·.2.1.endsWith "SPDXRef-DOCUMENT")).bind (·.2.2) },
        base := b, ids := mine.map (·.2.1) }

/-- D1, D2: the context of a projection. -/
def context (m : Nodes) : Ctx :=
  let docNode? := (firstOf m .SpdxDocument).orElse fun _ => firstOf m .software_Sbom
  let docIri := match docNode? with
    | some { subject := .iri s, .. } => some s
    | _ => none
  -- D2: the document IRI up to its last `#`, or up to a `/` followed by
  -- `SPDXRef-`; else the prefix most element IRIs share (the smallest on a
  -- tie); else a name made from a hash of the subjects.
  let splitAt (s : String) : Option String :=
    let parts := s.splitOn "#"
    if parts.length ≥ 2 then some (String.intercalate "#" parts.dropLast ++ "#")
    else
      let sp := s.splitOn "/SPDXRef-"
      if sp.length ≥ 2 then some (String.intercalate "/SPDXRef-" sp.dropLast ++ "/") else none
  let prefixes := (m.nodes.map (·.subject)).filterMap fun t =>
    match t with | .iri s => splitAt s | _ => none
  let common := prefixes.eraseDups.foldl (fun (best : Option (String × Nat)) p =>
      let n := prefixes.count p
      match best with
      | none => some (p, n)
      | some (q, k) => if n > k || (n = k && p < q) then some (p, n) else some (q, k)) none
  let ns := match docIri.bind splitAt with
    | some p => p
    | none => match common with
      | some (p, _) => p
      | none => "https://spdx.org/spdxdocs/bomsmith-" ++ hashId (String.intercalate " " (m.nodes.map (·.subject.key))) ++ "#"
  { m, docNode?, ns,
    docSubject := match docNode? with
      | some d => d.subject
      | none => .iri (ns ++ "SPDXRef-DOCUMENT"),
    exts := extDocs m docNode? }

namespace Ctx

/-- D10: what each SPDX 3 relationship becomes. -/
def outs (c : Ctx) : List (List Relationship × List Loss) :=
  (c.m.nodes.filter isRel).map c.relOut

/-- A reference `documentDescribes` may hold. -/
def linkable : Ref → Bool
  | .here _ | .ext _ _ => true
  | _ => false

/-- D9: the roots SPDX 2.3 can name. -/
def rootRefs (c : Ctx) : List Ref := (c.roots.filterMap c.ref?).filter linkable

/-- D9: the roots, or without any, the elements nothing contains. -/
def describes (c : Ctx) : List Ref :=
  if c.rootRefs.isEmpty then
    let contained := (c.outs.flatMap (·.1)).filterMap fun r =>
      if r.relationshipType = "contains" then some r.relatedSpdxElement else none
    (c.elements.filter fun e => !(contained.contains (.here e.id))).map (Ref.here ·.id)
  else c.rootRefs

/-- D11: one loss per node of a type SPDX 2.3 cannot hold. -/
def elementLosses (c : Ctx) : List Loss :=
  (c.m.nodes.filter c.unsupported).map fun n =>
    { pattern := lossPattern, subject := n.subject,
      detail := s!"SPDX 3 element {n.types.headD ""} {n.subject.key}" }

end Ctx

/-- The document-level projection of SPDX 3 nodes to SPDX 2.3. -/
def project (m : Nodes) : Output :=
  let c := context m
  let ci := c.docNode?.bind fun d => (d.values (coreT "creationInfo")).head?.bind m.find?
  let doc : Document :=
    { documentNamespace := trimEnd c.ns (· == '#'),
      name := (c.docNode?.bind fun d => (d.values (coreT "name")).head?).map (·.text) |>.getD
        ((trimEnd c.ns (fun ch => ch == '#' || ch == '/')).splitOn "/").getLast!,
      created := (ci.bind fun n => (n.values (coreT "created")).head?).map (·.text),
      creators := (ci.map fun n => (n.values (coreT "createdBy")).map (·.text)).getD [],
      documentDescribes := c.describes,
      externalDocumentRefs := c.exts.map (·.ref),
      elements := c.elements,
      relationships := c.outs.flatMap (·.1) }
  { doc, losses := c.outs.flatMap (·.2) ++ c.elementLosses }

end Bomsmith.Spdx2
