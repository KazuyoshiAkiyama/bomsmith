import Bomsmith.Spdx3To2.Finish

/-!
What the rules make of the nodes of a graph, before the guard `sealDoc`
(`docs/mapping/spdx2-spdx3.md` §8 and §10, and `docs/conversion-rules.md` section 11).
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Stage1 Bomsmith.Rdf Bomsmith.Spdx2.Json Bomsmith.Model
open Bomsmith.Spdx2To3 (shortTerm unpatchVersion)
open Bomsmith.Spdx2To3.Terms

structure Built where
  doc : Doc
  losses : List Spdx2.Loss := []
  synthesized : List Synthesized := []
  /-- Where a loss of the guard is located. -/
  docSubject : Term

/-- The blank nodes that a node with an IRI for which `owner` holds reaches through its parts. -/
def ownedBlanks (c : Ctx) (owner : Node → Bool) : Std.HashSet Term :=
  let start := c.nodes.flatMap fun n => match n.subject with
    | .iri _ => if owner n then c.blankParts n.subject else []
    | _ => []
  let fuel := c.nodes.foldl (fun k n => k + n.props.length) 1
  let rec go : Nat → Std.HashSet Term → List Term → Std.HashSet Term
    | 0, seen, _ => seen
    | _, seen, [] => seen
    | fuel + 1, seen, t :: rest =>
      if seen.contains t then go fuel seen rest
      else go fuel (seen.insert t) (c.blankParts t ++ rest)
  go fuel {} start

/-- Every node that no rule read is a loss (`docs/conversion-rules.md` section 11, "Which nodes
are written"), except a blank node that a
node with an IRI that no rule read reaches: the loss of that node declares it. -/
def sweep (c : Ctx) : M Unit := do
  let read := (← get).visited
  let covered := ownedBlanks c fun n => !read.contains n.subject
  for n in c.nodes do
    unless read.contains n.subject || covered.contains n.subject do
      let untypedBlank := match n.subject with
        | .bnode _ => n.types.isEmpty
        | _ => false
      loseNode n.subject (if untypedBlank then c.unit n.subject else n.typeTerms)

/-- For each blank node that a node with an IRI reaches through blank nodes only: the nearest
such node, and the properties that lead from it to the blank node. Of two at the same
distance, the smaller IRI and then the smaller path is taken, so that the choice does not
depend on blank node labels. -/
def blankSites (c : Ctx) : Std.HashMap Term Site :=
  let better (a b : Site) : Bool :=
    a.owner.key < b.owner.key || (a.owner.key == b.owner.key && a.path < b.path)
  let step (known : Std.HashMap Term Site) (frontier : List (Node × Site)) :
      Std.HashMap Term Site :=
    frontier.foldl (init := ∅) fun m (n, s) =>
      n.props.foldl (init := m) fun m (p, o) =>
        match o with
        | .bnode _ =>
          if p == rdfType || known.contains o then m
          else
            let cand : Site := { owner := s.owner, path := s.path ++ shortTerm p ++ "/", top := s.top <|> some p }
            if (m.get? o).all (better cand ·) then m.insert o cand else m
        | _ => m
  let rec go : Nat → Std.HashMap Term Site → List (Node × Site) → Std.HashMap Term Site
    | 0, known, _ => known
    | fuel + 1, known, frontier =>
      let layer := step known frontier
      if layer.isEmpty then known
      else
        go fuel (layer.fold (init := known) fun k t s => k.insert t s)
          (layer.toList.filterMap fun (t, s) => (c.node? t).map (·, s))
  go (c.nodes.length + 1) ∅ (c.nodes.filterMap fun n => match n.subject with
    | .iri _ => some (n, { owner := n.subject })
    | _ => none)

/-- Where the losses of the document are located: its node, or the IRI of D1 when that node
is blank or missing. -/
def Ctx.docLocation (c : Ctx) : Term :=
  match c.docSubject with
  | .iri _ => c.docSubject
  | _ => .iri (c.ns ++ documentId)

/-- A loss at a blank node is located at the node with an IRI that reaches it, with the path in
front of the detail, or at the document when no such node exists, so that the report holds no
blank node label (contract R14). -/
def relocate (sites : Std.HashMap Term Site) (docAt : Term) (l : Spdx2.Loss) : Spdx2.Loss :=
  match l.subject with
  | .bnode _ =>
    match sites.get? l.subject with
    | some s => { l with subject := s.owner, detail := s.path ++ l.detail, property := s.top <|> l.property }
    | none => { l with subject := docAt }
  | _ => l

/-- The version of the License List, from the expressions that a written field uses. The
smallest value wins; a node whose value `unpatchVersion` writes otherwise is a loss. -/
def licenseListVersionOf (c : Ctx) : M (Option String) := do
  let mut found : List (Term × String) := []
  for n in c.nodes do
    if isA n [C.licenseExpression] then
      if ← visited? n.subject then
        for v in n.lits P.licenseListVersion do found := (n.subject, v) :: found
  match (sortOn (·.2) found).head? with
  | none => return none
  | some (_, chosen) =>
    for (t, v) in found do
      unless unpatchVersion v == unpatchVersion chosen do
        lose .unsupportedProperty t ("simplelicensing_licenseListVersion " ++ v) (some P.licenseListVersion)
    return some (unpatchVersion chosen)

def Ctx.lastSegment (c : Ctx) : String :=
  ((Spdx2.trimEnd c.ns (fun ch => ch == '#' || ch == '/')).splitOn "/").getLast?.getD ""

def earliestCreated (c : Ctx) : Option String :=
  (sortedStrings (c.nodes.flatMap fun n =>
    if isA n [C.creationInfo] then n.lits P.created else [])).head?

/-- The elements that a written relationship says the document describes. -/
def describedBy (rels : List Relationship) : Std.HashSet String :=
  rels.foldl (init := {}) fun s r =>
    if r.relationshipType == "DESCRIBES" && r.spdxElementId == documentId then
      s.insert r.relatedSpdxElement
    else if r.relationshipType == "DESCRIBED_BY" && r.relatedSpdxElement == documentId then
      s.insert r.spdxElementId
    else s

/-- D9. A member that no `describes` relationship from the document names is synthesized. -/
def describesOf (c : Ctx) (rels : List Relationship) : M (List String) := do
  let rooted := sortedStrings (c.roots.filterMap c.describable)
  let named := describedBy rels
  let members ←
    if rooted.isEmpty then
      let contained : Std.HashSet String := rels.foldl (init := {}) fun s r =>
        if r.relationshipType == "CONTAINS" then s.insert r.relatedSpdxElement
        else if r.relationshipType == "CONTAINED_BY" then s.insert r.spdxElementId
        else s
      let everything := c.nodes.filterMap fun n =>
        match c.written.get? n.subject with
        | some .snippet | none => none
        | some _ => c.ids.get? n.subject
      let members := sortedStrings (everything.filter (!contained.contains ·))
      let reason := if c.roots.isEmpty then "The document names no root element"
        else "No root element of the document is written here"
      for m in members do
        synthesize (.document "documentDescribes") m
          (reason ++ ", so it describes each element no other contains.")
      pure members
    else
      for m in rooted do
        unless named.contains m do
          synthesize (.document "documentDescribes") m
            "No describes relationship from the document names this root element."
      pure rooted
  return members

def relationshipSorted (l : List Relationship) : List Relationship := sortedOn relKey l

/-- The packages that contain a file written here. -/
def containers (c : Ctx) (rels : List Relationship) : Std.HashSet String :=
  let files : Std.HashSet String := c.nodes.foldl (init := {}) fun s n =>
    if c.written.get? n.subject == some .file then
      match c.ids.get? n.subject with
      | some id => s.insert id
      | none => s
    else s
  rels.foldl (init := {}) fun s r =>
    if r.relationshipType == "CONTAINS" && files.contains r.relatedSpdxElement then
      s.insert r.spdxElementId
    else s

structure Elems where
  packages : List Package := []
  files : List File := []
  snippets : List Snippet := []

def readElements (c : Ctx) (rels : List Relationship) (licensed : Std.HashMap Term Licensed)
    (annots : Annotated) : M Elems := do
  let filesIn := containers c rels
  let mut out : Elems := {}
  for n in c.nodes do
    let lic := lookupLicensed licensed n.subject
    match c.written.get? n.subject, c.ids.get? n.subject with
    | some .package, some id =>
      let p ← readNode packageRules c (Site.of n) n { spdxId := id, name := "" }
      out := { out with packages := (← finishPackage c n p lic filesIn annots) :: out.packages }
    | some .filePackage, some id =>
      let p ← readFilePackage c n id
      out := { out with packages := (← finishPackage c n p lic filesIn annots) :: out.packages }
    | some .file, some id =>
      let f ← readNode fileRules c (Site.of n) n { spdxId := id, fileName := "" }
      out := { out with files := (← finishFile c n f lic annots) :: out.files }
    | some .snippet, some id =>
      let file := ((n.first? P.snippetFromFile).bind c.ids.get?).getD ""
      let s ← readNode snippetRules c (Site.of n) n { spdxId := id, snippetFromFile := file }
      out := { out with snippets := (← finishSnippet c n s lic annots) :: out.snippets }
    | _, _ =>
      if isA n [C.snippet] then
        match n.subject with
        | .iri _ => skipSnippet c n
        | _ => pure ()
  return { packages := sortOn (·.spdxId) out.packages, files := sortOn (·.spdxId) out.files,
           snippets := sortOn (·.spdxId) out.snippets }

structure Relationships where
  canonical : List Relationship := []
  output : List Relationship := []

def readRelationships (c : Ctx) : M (Relationships × Std.HashMap Term Licensed) := do
  let mut rels : Relationships := {}
  let mut licensed : Std.HashMap Term Licensed := {}
  for n in c.nodes do
    if isA n N.relationshipClasses then
      match c.relKind n with
      | .absorbed | .snippetContains => discard <| readNode foldedRules c (Site.of n) n ()
      | .license concluded owner =>
        let cands ← readLicenseRelationship c n
        let l := lookupLicensed licensed owner
        licensed := licensed.insert owner
          (if concluded then { l with concluded := l.concluded ++ cands }
           else { l with declared := l.declared ++ cands })
      | .general =>
        let plan ← readRelationship c n
        rels := { canonical := plan.written ++ rels.canonical,
                  output := plan.restored.getD plan.written ++ rels.output }
  return ({ canonical := relationshipSorted rels.canonical, output := relationshipSorted rels.output }, licensed)

def readAnnotations (c : Ctx) : M (Annotated × List Review) := do
  let mut annots : Annotated := {}
  let mut reviews : List Review := []
  for n in c.nodes do
    if isA n [C.annotation] then
      let r ← readAnnotation c n
      if let some owner := r.owner then
        let old := annots.getD owner {}
        annots := annots.insert owner { annotations := r.annotations ++ old.annotations,
                                        licenseInfo := old.licenseInfo ++ r.licenseInfo }
      reviews := r.reviews ++ reviews
  return (annots, sortedReviews reviews)

/-- D3. -/
def documentName (c : Ctx) (acc : DocAcc) : M String := do
  match acc.name with
  | some n => return n
  | none =>
    match ((c.roots.head?.bind c.node?).bind (·.lit? P.name)).filter (!["", noAssertion].contains ·) with
    | some n =>
      synthesize (.document "name") n "The document has no name, so it takes the name of its first root."
      return n
    | none =>
      let seg := if c.lastSegment == noAssertion then "" else c.lastSegment
      unless seg.isEmpty do
        synthesize (.document "name") seg "The document and its first root have no name."
      return seg

/-- The checksum of a reference is written in lowercase; a value that no hash of the input
holds as written is synthesized. -/
def lowercasedChecksum (c : Ctx) (e : ExtDoc) : M Unit := do
  if let some sum := e.checksum then
    let hashes := e.maps.flatMap fun m => ((c.node? m).map (·.sorted P.verifiedUsing)).getD []
    let given := hashes.filterMap fun h =>
      if checksumOf c.byKey h == some sum then (c.node? h).bind (·.text? P.hashValue) else none
    unless given.contains sum.checksumValue do
      synthesize (.document "externalDocumentRefs") sum.checksumValue
        "SPDX 2.3 writes the value of a checksum in lowercase."

def externalRefsOf (c : Ctx) : M (List ExternalDocumentRef) := do
  let mut refs : List ExternalDocumentRef := []
  for e in c.exts do
    lowercasedChecksum c e
    for name in e.names do
      let spdxDocument := withoutHash e.base
      refs := { externalDocumentId := name, spdxDocument, checksum := e.checksum } :: refs
      if e.hashed then
        synthesize (.document "externalDocumentRefs") name
          (if e.prefixes.isEmpty then
            "No namespaceMap prefix of this namespace starts with DocumentRef-, so the name is made from a hash."
          else "Another namespace keeps each namespaceMap prefix of this namespace, so the name is made from a hash.")
      if e.checksum.isNone then
        lose .externalDocumentChecksum c.docSubject (name ++ " " ++ spdxDocument)
  return sortOn (·.externalDocumentId) refs

def buildM (c : Ctx) : M Doc := do
  let (annots, reviews) ← readAnnotations c
  let (rels, licensed) ← readRelationships c
  let elems ← readElements c rels.canonical licensed annots
  let customs ← readCustomLicenses c
  let acc ← match c.docNode? with
    | some d => readNode documentRules c (Site.of d) d {}
    | none => pure {}
  let ci := acc.ci.getD {}
  for creator in ci.creators do readAgent c creator.agent
  let name ← documentName c acc
  if let some n := c.rootSbom?.bind c.node? then discard <| readOnce sbomRules c n name
  let created ← match ci.created with
    | some t => pure (some t)
    | none =>
      match earliestCreated c with
      | some t =>
        synthesize (.document "creationInfo/created") t
          "The document has no creation time, so it takes the earliest of the graph."
        pure (some t)
      | none => pure none
  let describes ← describesOf c rels.canonical
  let refs ← externalRefsOf c
  let version ← licenseListVersionOf c
  synthesize (.document "spdxVersion") "SPDX-2.3" "SPDX 2.3 requires the version."
  unless acc.dataLicenseOk do
    synthesize (.document "dataLicense") "CC0-1.0" "SPDX 2.3 requires the data license CC0-1.0."
  unless c.docNode?.any (·.subject == .iri (c.ns ++ documentId)) do
    synthesize (.document "SPDXID") documentId "The document has no identifier SPDXRef-DOCUMENT."
  unless c.nsGiven do
    synthesize (.document "documentNamespace") (Spdx2.trimEnd c.ns (· == '#'))
      "No document gave the namespace."
  for (t, h) in c.idLosses do
    if c.ids.contains t then lose .elementId t h
  for (t, h) in c.licenseIdLosses do lose .elementId t h
  sweep c
  let unwritten := (← get).unwritten
  for n in c.docNode?.toList ++ (c.rootSbom?.bind c.node?).toList do
    rootLosses c unwritten (describedBy rels.canonical) n
  return { spdxVersion := "SPDX-2.3", dataLicense := "CC0-1.0", spdxId := documentId, name,
           documentNamespace := Spdx2.trimEnd c.ns (· == '#'),
           externalDocumentRefs := refs,
           creationInfo := { comment := ci.comment, created, creators := ci.strings,
                             licenseListVersion := version },
           comment := acc.comment, documentDescribes := describes,
           annotations := sortedAnnotations (annots.getD c.docSubject {}).annotations, revieweds := reviews,
           hasExtractedLicensingInfos := customs,
           packages := elems.packages, files := elems.files, snippets := elems.snippets,
           relationships := rels.output }

def build (m : Nodes) : Built :=
  let c := Ctx.ofNodes m
  let (doc, st) := (buildM c).run {}
  let sites := blankSites c
  { doc, losses := st.losses.toList.map (relocate sites c.docLocation),
    synthesized := st.synthesized.toList, docSubject := c.docLocation }

end Bomsmith.Spdx3To2
