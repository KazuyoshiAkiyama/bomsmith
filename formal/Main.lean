import Bomsmith
import Bomsmith.Spdx3To2.RoundtripCli
import Bomsmith.RestoreCli
import Lean.Data.Json

open Bomsmith.Rdf
open Bomsmith.Spdx2To3 (ctorName localName)

/-- `oracle decode FILE.nt`: read N-Triples, decode them into nodes and print
the counts (W3 / G0 condition 2). -/
def decodeCmd (path : String) : IO UInt32 := do
  let text ← IO.FS.readFile path
  match NTriples.parse text with
  | .error e => IO.eprintln s!"{path}: {e}"; return 2
  | .ok g =>
    match decode g with
    | none => IO.eprintln s!"{path}: a subject is a literal"; return 1
    | some m =>
      let known := m.nodes.filter (·.cls?.isSome)
      let unknown := (m.nodes.filter (fun n => n.cls?.isNone && !n.types.isEmpty)).flatMap (·.types)
      IO.println s!"{path}\ttriples={g.length}\tnodes={m.nodes.length}\tclassified={known.length}\tother-types={unknown.eraseDups}"
      return 0

open Bomsmith.Spdx2 Lean in
/-- `oracle project FILE.nt`: the document-level SPDX 2.3 summary (W7). -/
def projectCmd (path : String) : IO UInt32 := do
  let text ← IO.FS.readFile path
  match NTriples.parse text with
  | .error e => IO.eprintln s!"{path}: {e}"; return 2
  | .ok g =>
    match decode g with
    | none => IO.eprintln s!"{path}: a subject is a literal"; return 1
    | some m =>
      let o := project m
      let d := o.doc
      let isElem (l : Loss) := l.detail.startsWith "SPDX 3 element"
      let ids := d.elements.map (·.id)
      let json := Json.mkObj [
        ("documentNamespace", toJson d.documentNamespace),
        ("name", toJson d.name),
        ("created", toJson d.created),
        ("describes", toJson (d.documentDescribes.map Ref.render)),
        ("externalDocumentRefs", Json.arr (d.externalDocumentRefs.map fun r =>
          Json.mkObj [("id", toJson r.id), ("namespace", toJson r.documentNamespace)]).toArray),
        ("elements", toJson ids.length),
        ("relationships", toJson d.relationships.length),
        ("elementLosses", toJson ((o.losses.filter isElem).map (·.subject.key))),
        ("relationshipLosses", toJson (o.losses.filter (!isElem ·)).length),
        ("I1", toJson (d.name ≠ "" && d.name ≠ "NOASSERTION" && d.documentNamespace ≠ "" && d.created.isSome)),
        ("I5", toJson (ids.eraseDups.length == ids.length))]
      IO.println json.compress
      return 0

open Bomsmith.Spdx3 Lean in
/-- `oracle read-jsonld CONTEXT FILE [--nt]`: read SPDX 3 JSON-LD into
triples and report the time of each phase (W9). With `--nt`, print the
triples whose terms are not blank nodes, one per line. -/
def readJsonLdCmd (ctxPath path : String) (nt : Bool) : IO UInt32 := do
  let t0 ← IO.monoMsNow
  let ctxJson ← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath))
  let ctx ← IO.ofExcept (JsonLd.loadContext ctxJson)
  let t1 ← IO.monoMsNow
  let text ← IO.FS.readFile path
  let t2 ← IO.monoMsNow
  let json ← IO.ofExcept (Bomsmith.Json.parseSbom text)
  let t3 ← IO.monoMsNow
  let triples ← IO.ofExcept (JsonLd.read ctx json)
  let t4 ← IO.monoMsNow
  let groups := triples.foldl (init := (∅ : Std.HashMap Bomsmith.Rdf.Term Nat))
    fun m t => m.alter t.subject fun c => some (c.getD 0 + 1)
  let t5 ← IO.monoMsNow
  if nt then
    for t in triples do
      match t.subject, t.object with
      | .bnode _, _ | _, .bnode _ => pure ()
      | s, o => IO.println s!"{s.key}\t{t.predicate}\t{o.key}"
  else
    IO.println s!"triples={triples.size} subjects={groups.size} context_ms={t1-t0} read_ms={t2-t1} json_ms={t3-t2} triples_ms={t4-t3} group_ms={t5-t4} total_ms={t5-t0}"
  return 0

open Bomsmith.Spdx3 Lean in
/-- `oracle jsonld-roundtrip CONTEXT FILE… [--write]`: read each SPDX 3 JSON-LD
file, write it, render the text, parse it and read it again. The two triple
lists must have the same `mergedByContent` form, and writing the reversed list must
give the same JSON. With `--write`, print the written document of the first
file. -/
def jsonLdRoundtripCmd (ctxPath : String) (paths : List String) (printFirst : Bool) : IO UInt32 := do
  let ctx ← IO.ofExcept (JsonLd.loadContext (← IO.ofExcept (Json.parse (← IO.FS.readFile ctxPath))))
  let render (t : Triple) : String :=
    let o := match t.object with
      | .literal l d _ => s!"\"{l}\"^^{d}"
      | o => o.key
    s!"{t.subject.key}\t{t.predicate}\t{o}"
  let mut bad := 0
  let mut first := true
  for path in paths do
    match Bomsmith.Json.parseSbom (← IO.FS.readFile path) >>= JsonLd.read ctx with
    | .error e => IO.println s!"{path}\tREJECTED\t{e}"
    | .ok ts =>
      let written := JsonLd.write ctx ts.toList
      let text := JsonLd.render JsonLd.keyOrder written
      if printFirst && first then IO.println text
      first := false
      let ordered := JsonLd.render JsonLd.keyOrder (JsonLd.write ctx ts.toList.reverse) == text
      match Json.parse text >>= JsonLd.read ctx with
      | .error e => IO.println s!"{path}\tMISMATCH\tthe written text does not read: {e}"; bad := bad + 1
      | .ok back =>
        let a := mergedByContent ts.toList
        let b := mergedByContent back.toList
        let inB : Std.HashSet Triple := b.foldl (·.insert ·) {}
        let inA : Std.HashSet Triple := a.foldl (·.insert ·) {}
        let missing := a.filter (!inB.contains ·)
        let extra := b.filter (!inA.contains ·)
        let ok := missing.isEmpty && extra.isEmpty && ordered
        unless ok do bad := bad + 1
        IO.println s!"{path}\t{if ok then "OK" else "MISMATCH"}\tread={ts.size}\tcanonical={a.length}\tback={b.length}\torder-independent={ordered}"
        for t in missing.take 10 do IO.println s!"  - {render t}"
        for t in extra.take 10 do IO.println s!"  + {render t}"
  return if bad == 0 then 0 else 1

open Bomsmith.Mapping in
/-- `oracle tables`: the enumeration tables of the mapping (P1 E0) as TSV,
for comparison with bomsmith 0.1 (`scripts/compare_tables.py`). -/
def tablesCmd : IO UInt32 := do
  for a in Rel2.all do
    let r := a.toSpdx3
    let scope := match r.scope with | some s => localName s.iri | none => "-"
    IO.println s!"rel\t{ctorName a}\t{localName r.type.iri}\t{r.swap}\t{scope}"
  for a in Purpose2.all do
    IO.println s!"purpose\t{ctorName a}\t{localName a.toSpdx3.iri}"
  for (t, c, r) in RefTarget.known do
    let target := match r with
      | .identifier x => s!"identifier\t{localName x.iri}"
      | .content x => s!"content\t{localName x.iri}"
      | .reference x => s!"reference\t{localName x.iri}"
      | .other => "other\t-"
    IO.println s!"ref\t{t}\t{ctorName c}\t{target}"
  for a in FileType2.all do
    let target := match a.toSpdx3 with
      | .purpose p => s!"purpose\t{localName p.iri}"
      | .contentType m => s!"content\t{m}"
    IO.println s!"file\t{ctorName a}\t{target}"
  for a in Hash2.all do
    IO.println s!"hash\t{ctorName a}\t{localName a.toSpdx3.iri}"
  return 0

open Bomsmith.Mapping.Cdx in
def cdxTablesCmd : IO UInt32 := do
  for a in ComponentType.all do
    let target := match a.toSpdx3 with
      | .file => "File"
      | .package p => localName p.iri
    IO.println s!"component\t{ctorName a}\t{target}"
  for a in HashAlg.all do
    IO.println s!"hash\t{ctorName a}\t{localName a.toSpdx3.iri}"
  for a in RefType.all do
    IO.println s!"reference\t{ctorName a}\t{localName a.toSpdx3.iri}"
  for a in Phase.all do
    IO.println s!"phase\t{ctorName a}\t{(a.toSpdx3.map (localName ·.iri)).getD "-"}"
  for a in Aggregate.all do
    IO.println s!"aggregate\t{ctorName a}\t{localName a.toSpdx3.iri}"
  for a in AnalysisState.all do
    IO.println s!"state\t{ctorName a}\t{localName a.toSpdx3.toClass.iri} {localName a.toSpdx3.toRelationshipType.iri}"
  for a in Justification.all do
    IO.println s!"justification\t{ctorName a}\t{(a.toSpdx3.map (localName ·.iri)).getD "-"}"
  return 0

open Bomsmith.Json Bomsmith.Spdx2.Json in
/-- `oracle spdx2-json FILE…`: read SPDX 2.3 JSON, write it and read it back,
directly and through text. Reports the keys the model ignores. -/
def spdx2JsonCmd (paths : List String) : IO UInt32 := do
  let mut bad := 0
  for path in paths do
    let text ← IO.FS.readFile path
    match parseSbom text >>= ofLean >>= fun v => (Doc.read v).map (v, ·) with
    | .error e => IO.println s!"{path}\tERROR\t{e}"; bad := bad + 1
    | .ok (v, d) =>
      let direct := Doc.read d.write
      let viaText := Lean.Json.parse (toLean d.write).compress >>= ofLean >>= Doc.read
      let keys (j : JV) : List String := match j with
        | .obj kvs => kvs.map (·.1) | _ => []
      let known := keys d.write
      let elemKeys (k : String) (w : JV → List String) : List String :=
        match v with
        | .obj o => match o.find? (·.1 == k) with
          | some (_, .arr xs) => xs.flatMap w
          | _ => []
        | _ => []
      let ignoredTop := (keys v).filter (!known.contains ·)
      let pk := d.packages.flatMap (keys ∘ Package.write)
      let fk := d.files.flatMap (keys ∘ File.write)
      let ignoredPkg := (elemKeys "packages" keys).filter (!pk.contains ·)
      let ignoredFile := (elemKeys "files" keys).filter (!fk.contains ·)
      let same (r : Except String Doc) : Bool := match r with
        | .ok d' => d' == d
        | .error _ => false
      let ok := same direct && same viaText
      unless ok do bad := bad + 1
      IO.println s!"{path}\t{if ok then "OK" else "MISMATCH"}\tpackages={d.packages.length}\tfiles={d.files.length}\trelationships={d.relationships.length}\tignored={ignoredTop.eraseDups}\tpackageIgnored={ignoredPkg.eraseDups}\tfileIgnored={ignoredFile.eraseDups}"
  return if bad == 0 then 0 else 1

open Bomsmith.Json Bomsmith.Cdx.Json in
/-- `oracle cdx-json FILE…`: read CycloneDX JSON, write it and read it back, as values and through
text. `sameAsInput` compares the written document with the input as `Lean.Json.parse` reads it.
`notRead` lists the keys that the model does not hold, except a key whose value is `[]`. -/
def cdxJsonCmd (paths : List String) : IO UInt32 := do
  let mut bad := 0
  for path in paths do
    match parseSbom (← IO.FS.readFile path) >>= ofJson >>= fun v => (Doc.read v).map (v, ·) with
    | .error e => IO.println s!"{path}\tERROR\t{e}"; bad := bad + 1
    | .ok (v, d) =>
      let viaText := Lean.Json.parse (toJson d.write).compress >>= ofJson >>= Doc.read
      let ok := [Doc.read d.write, viaText].all (·.toOption.any (· == d))
      unless ok do bad := bad + 1
      let notRead := (Bomsmith.Spdx2To3.unreadKeys "" v d.write).map (·.path)
      IO.println s!"{path}\t{if ok then "OK" else "MISMATCH"}\tversion={d.specVersion}\tcomponents={(d.components.getD []).length}\tsameAsInput={toJson v == toJson d.write}\tnotRead={notRead}"
  return if bad == 0 then 0 else 1

def linesWithoutMark (text : String) : List String :=
  (text.dropPrefix "\uFEFF").toString.splitOn "\n"

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Spdx2 in
def readTagValue (text : String) : Except String (Doc × List TagValue.Warning) := do
  let lines := linesWithoutMark text
  let ranges := ["SnippetByteRange", "SnippetLineRange"]
  if lines.any fun l => ranges.any (l.trimAsciiStart.startsWith ·) then
    for (n, line) in (TagValue.lexLines lines).1 do
      if ranges.contains line.tag then ({} : Limits).checkDigits s!"line {n}" line.value
  let (d, warnings) := TagValue.readText text
  discard (parseSbom (toLean d.write).compress)
  return (d, warnings)

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Spdx2 in
/-- Read an SPDX 2.3 document as JSON or, with `tv`, as tag-value. -/
def readSpdx2 (tv : Bool) (path : String) : IO (Except String (Doc × List TagValue.Warning)) := do
  let text ← IO.FS.readFile path
  if tv then return readTagValue text
  else return (parseSbom text >>= ofLean >>= Doc.read).map (·, [])

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Spdx2 in
/-- `oracle spdx2-tv (json|tv) FILE…`: read a document, write it as tag-value
and read it back; report whether the result is `tvNorm` of the document, and
whether `tvOk` holds. -/
def spdx2TvCmd (tv : Bool) (paths : List String) : IO UInt32 := do
  let mut bad := 0
  for path in paths do
    match ← readSpdx2 tv path with
    | .error e => IO.println s!"{path}\tERROR\t{e}"; bad := bad + 1
    | .ok (d, warnings) =>
      let ok := TagValue.tvOk d
      let (d', w') := TagValue.readLines (TagValue.writeLines d)
      let same := d' == TagValue.tvNorm d && w'.isEmpty
      let (d'', _) := TagValue.readText (TagValue.writeText d)
      let sameText := d'' == TagValue.tvNorm d
      if ok && !(same && sameText) then bad := bad + 1
      IO.println s!"{path}\ttvOk={ok}\troundtrip={same}\ttext={sameText}\tpackages={d.packages.length}\tfiles={d.files.length}\trelationships={d.relationships.length}\twarnings={warnings.length}"
      for (n, m) in warnings.take 5 do IO.println s!"  line {n}: {m}"
  return if bad == 0 then 0 else 1

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Spdx2 in
/-- `oracle spdx2-convert (json|tv) (json|tv) FILE`: read one form and print
the other. -/
def spdx2ConvertCmd (fromTv toTv : Bool) (path : String) : IO UInt32 := do
  match ← readSpdx2 fromTv path with
  | .error e => IO.eprintln s!"{path}: {e}"; return 2
  | .ok (d, warnings) =>
    for (n, m) in warnings do IO.eprintln s!"{path}:{n}: warning: {m}"
    if toTv then IO.print (TagValue.writeText d) else IO.println (toLean d.write).pretty
    return 0

namespace TvFuzz
open Bomsmith.Spdx2.Json Bomsmith.Spdx2

def pick {α} [Inhabited α] (xs : Array α) : IO α := do return xs[(← IO.rand 0 (xs.size - 1))]!

/-- A string of characters that matter to the tag-value syntax. -/
def str : IO String := do
  match ← IO.rand 0 9 with
  | 0 => pick #["", " ", "a", "<text>", "</text>", "a\nb", "#x", "a: b", "x </text>", "\r"]
  | 1 => pick #["SPDXRef-a", "SPDXRef-b", "SPDXRef-c", "SPDXRef-DOCUMENT", "CONTAINS", "CONTAINED_BY", "DESCRIBES"]
  | _ =>
    let n ← IO.rand 0 6
    let mut cs : List Char := []
    for _ in [0:n] do
      cs := (← pick #['a', 'b', ' ', '\n', ':', '<', '/', '>', ',', '(', ')', '#', '\t', 't', 'x']) :: cs
    return String.ofList cs

def word : IO String := do
  match ← IO.rand 0 11 with
  | 0 => str
  | _ => pick #["SPDXRef-a", "SPDXRef-b", "SPDXRef-c", "SPDXRef-d", "SPDXRef-e", "SPDXRef-DOCUMENT",
                "CONTAINS", "CONTAINED_BY", "DESCRIBES", "SHA1", "x", "pkg:a/b@1"]

def text : IO String := do
  match ← IO.rand 0 5 with
  | 0 => str
  | _ => pick #["a", "b c", " lead", "trail ", "l1\nl2", "<text>x", "", "a: b", "# c", "x </text"]

def opt {α} (g : IO α) : IO (Option α) := do
  if (← IO.rand 0 2) == 0 then return some (← g) else return none

def list {α} (g : IO α) (max : Nat := 2) : IO (List α) := do
  let n ← IO.rand 0 max
  let mut xs := []
  for _ in [0:n] do xs := (← g) :: xs
  return xs

def checksum : IO Checksum := do return { algorithm := ← word, checksumValue := ← word }

def annotation : IO Annotation := do
  return { annotationDate := ← text, annotationType := ← text, annotator := ← text, comment := ← text }

def nat : IO Nat := IO.rand 0 99

def pointer (file : String) (byte : Bool) : IO Pointer := do
  if (← IO.rand 0 9) == 0 then
    return { reference := ← opt word, offset := ← opt nat, lineNumber := ← opt nat }
  else
    let n ← nat
    return { reference := some file, offset := if byte then some n else none,
             lineNumber := if byte then none else some n }

def package : IO Package := do
  return {
    spdxId := ← word, name := ← text, versionInfo := ← opt text, packageFileName := ← opt text,
    supplier := ← opt text, originator := ← opt text, downloadLocation := ← opt text,
    filesAnalyzed := ← opt (do return (← IO.rand 0 1) == 0),
    packageVerificationCode := ← opt (do return { value := ← word, excludedFiles := ← list text }),
    checksums := ← list checksum, homepage := ← opt text, sourceInfo := ← opt text,
    licenseConcluded := ← opt text, licenseInfoFromFiles := ← list text,
    licenseDeclared := ← opt text, licenseComments := ← opt text, copyrightText := ← opt text,
    summary := ← opt text, description := ← opt text, comment := ← opt text,
    externalRefs := ← list (do return { referenceCategory := ← word, referenceLocator := ← word,
                                         referenceType := ← word, comment := ← opt text }),
    attributionTexts := ← list text, primaryPackagePurpose := ← opt text,
    releaseDate := ← opt text, builtDate := ← opt text, validUntilDate := ← opt text,
    annotations := ← list annotation, hasFiles := ← list word 1 }

def file : IO File := do
  return {
    spdxId := ← word, fileName := ← text, fileTypes := ← list text, checksums := ← list checksum,
    licenseConcluded := ← opt text, licenseInfoInFiles := ← list text,
    licenseComments := ← opt text, copyrightText := ← opt text, comment := ← opt text,
    noticeText := ← opt text, fileContributors := ← list text, attributionTexts := ← list text,
    annotations := ← list annotation, fileDependencies := ← list text }

def snippet : IO Snippet := do
  let src ← word
  return {
    spdxId := ← word, snippetFromFile := src,
    ranges := ← list (do
      let byte := (← IO.rand 0 1) == 0
      return { startPointer := ← pointer src byte, endPointer := ← pointer src byte }),
    licenseConcluded := ← opt text, licenseInfoInSnippets := ← list text,
    licenseComments := ← opt text, copyrightText := ← opt text, comment := ← opt text,
    name := ← opt text, attributionTexts := ← list text, annotations := ← list annotation }

def doc : IO Doc := do
  return {
    spdxVersion := ← text, dataLicense := ← text, spdxId := ← word, name := ← text,
    documentNamespace := ← text,
    externalDocumentRefs := ← list (do
      return { externalDocumentId := ← word, spdxDocument := ← word, checksum := ← opt checksum }),
    creationInfo := { comment := ← opt text, created := ← opt text, creators := ← list text,
                      licenseListVersion := ← opt text },
    comment := ← opt text, documentDescribes := ← list word, annotations := ← list annotation,
    revieweds := ← list (do
      let reviewer ← text
      return { reviewer := if (← IO.rand 0 9) == 0 then none else some reviewer,
               reviewDate := ← text, comment := ← opt text }),
    hasExtractedLicensingInfos := ← list (do
      return { licenseId := ← text, extractedText := ← opt text, name := ← opt text,
               comment := ← opt text, seeAlsos := ← list text }),
    packages := ← list package, files := ← list file 3, snippets := ← list snippet 1,
    relationships := ← list (do
      return { spdxElementId := ← word, relatedSpdxElement := ← word, relationshipType := ← word,
               comment := ← opt text }) 3 }

/-- `oracle spdx2-tv-fuzz N SEED`: N random documents; whenever `tvOk` holds,
writing and reading must give `tvNorm` without warnings. -/
def run (n seed : Nat) : IO UInt32 := do
  IO.setRandSeed seed
  let mut ok := 0
  let mut bad := 0
  for i in [0:n] do
    let d ← doc
    if TagValue.tvOk d then
      ok := ok + 1
      let (d', w) := TagValue.readLines (TagValue.writeLines d)
      let (d'', _) := TagValue.readText (TagValue.writeText d)
      unless d' == TagValue.tvNorm d && w.isEmpty && d'' == TagValue.tvNorm d do
        bad := bad + 1
        if bad ≤ 3 then
          IO.println s!"counterexample {i}:\n{repr d}\nwarnings: {w}"
  IO.println s!"{n} documents, tvOk for {ok}, counterexamples {bad}"
  return if bad == 0 then 0 else 1

end TvFuzz

namespace ConvertCmd

open Bomsmith.Json Bomsmith.Spdx2.Json Bomsmith.Stage1
open Bomsmith.Spdx2To3 (Report ReportLoss jsonReaderLosses repeatedIdentifierLosses surrogateLosses tvReaderLosses registries noInfoRules
  lossPatterns ruleFor? relationshipRow kindName)

/-- The text comes back too: a pipe cannot be read a second time. -/
def load (tv : Bool) (path : String) : IO (Except String (Doc × List ReportLoss × String)) := do
  let text ← IO.FS.readFile path
  if tv then
    return do
      let (d, warnings) ← readTagValue text
      let losses := tvReaderLosses text d warnings
      let lines := (linesWithoutMark text).toArray
      for loss in losses do
        if let .inputLine n := loss.loc then
          ({} : Bomsmith.Json.Limits).checkString s!"line {n}" (Bomsmith.Spdx2To3.valueText lines n)
      return (d, losses ++ repeatedIdentifierLosses d, text)
  else
    return do
      let json ← parseSbom text
      let raw ← ofLean json
      let d ← Doc.read raw
      return (d, jsonReaderLosses raw d ++ surrogateLosses text json ++ repeatedIdentifierLosses d, text)

structure Options where
  nt : Option String := none
  verify : Bool := false
  loss : Bomsmith.LossFile.Options := {}

def Options.parse : List String → Option Options
  | [] => some {}
  | "--nt" :: f :: rest => (Options.parse rest).map ({ · with nt := some f })
  | "--verify" :: rest => (Options.parse rest).map ({ · with verify := true })
  | "--loss-list" :: f :: rest => (Options.parse rest).map fun o => { o with loss.path := some f }
  | "--fail-on-loss" :: rest => (Options.parse rest).map fun o => { o with loss.failOnLoss := true }
  | _ => none

structure ReadBack where
  missing : List Bomsmith.Rdf.Triple
  extra : List Bomsmith.Rdf.Triple

def readBack (ctx : Bomsmith.Spdx3.JsonLd.Context) (graph : Bomsmith.Rdf.Graph) (text : String) :
    Except String ReadBack := do
  let back ← Lean.Json.parse text >>= Bomsmith.Spdx3.JsonLd.read ctx
  let a := Bomsmith.Rdf.mergedByContent graph
  let b := Bomsmith.Rdf.mergedByContent back.toList
  let inA : Std.HashSet Bomsmith.Rdf.Triple := Std.HashSet.ofList a
  let inB : Std.HashSet Bomsmith.Rdf.Triple := Std.HashSet.ofList b
  return { missing := a.filter (!inB.contains ·), extra := b.filter (!inA.contains ·) }

/-- `oracle convert (json|tv) CONTEXT INPUT OUTPUT.json REPORT.json [--nt FILE] [--verify]`
With `--verify`, exit 1 when the written JSON-LD does not read back as
the triples of `toSpdx3`. -/
def convert (tv : Bool) (ctxPath inPath outPath reportPath : String) (opts : Options) :
    IO UInt32 := do
  match ← load tv inPath with
  | .error e => IO.eprintln s!"{inPath}: {e}"; return 2
  | .ok (d, reader, inputText) =>
    let ctx ← IO.ofExcept
      (Lean.Json.parse (← IO.FS.readFile ctxPath) >>= Bomsmith.Spdx3.JsonLd.loadContext)
    let graph := (toSpdx3 d).graph
    let doc3 := Bomsmith.Spdx3.JsonLd.write ctx graph
    let text := Bomsmith.Spdx3.JsonLd.render Bomsmith.Spdx3.JsonLd.keyOrder doc3 ++ "\n"
    let inputLines := (inputText.splitOn "\n").toArray
    let written := ((doc3.getObjValD "@graph").getArr?).toOption.getD #[]
    IO.FS.writeFile outPath text
    let report := Report.build d reader
    IO.FS.writeFile reportPath (Bomsmith.Spdx3.JsonLd.render Report.keyOrder report.toJson ++ "\n")
    let lossCode ← Bomsmith.LossFile.emit opts.loss
      { direction := "spdx2-to-spdx3",
        source := { Bomsmith.LossFile.spdx2Json with serialization := if tv then "tag-value" else "JSON" },
        target := Bomsmith.LossFile.spdx3JsonLd,
        inputId := d.documentNamespace, inputBytes := inputText.toUTF8,
        outputId := (Bomsmith.Spdx2To3.Ctx.ofDoc d).docIri, outputBytes := text.toUTF8 }
      (report.lossEntries d
        (fun ts => (Bomsmith.LossFile.asWritten written
          ((Bomsmith.Spdx3.JsonLd.write ctx ts).getObjValD "@graph")).compress)
        (fun n => some (Bomsmith.Spdx2To3.valueText inputLines n)))
    if let some f := opts.nt then IO.FS.writeFile f (Bomsmith.Rdf.NTriples.renderSorted graph)
    unless opts.verify do return lossCode
    match readBack ctx graph text with
    | .error e => IO.eprintln s!"{outPath}: the written text does not read: {e}"; return 1
    | .ok back =>
      for t in back.missing.take 10 do IO.eprintln s!"{outPath}: not read back: {repr t}"
      for t in back.extra.take 10 do IO.eprintln s!"{outPath}: read back but not converted: {repr t}"
      return if back.missing.isEmpty && back.extra.isEmpty then lossCode else 1

def cdxVersions : List String := ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"]

def loadCdx (text : String) : Except String (Bomsmith.Cdx.Json.O × String × List (String × Lean.Json)) := do
  let json ← parseSbom text
  let raw ← Bomsmith.Cdx.Json.ofJson json
  let d ← Bomsmith.Cdx.Json.Doc.read raw
  unless d.bomFormat == "CycloneDX" do throw s!"bomFormat is {repr d.bomFormat}, not CycloneDX"
  unless cdxVersions.contains d.specVersion do throw s!"CycloneDX {d.specVersion} is not supported"
  let fields ← asObj raw
  let refuse (o : Bomsmith.Cdx.Json.O) (isGenerated : String → Bool) : Except String Unit := do
    for (k, _) in o do
      if isGenerated k then
        throw s!"the key {k} is not a key of CycloneDX at this place, and the output gives this name to another value"
  refuse fields ("metadata.".isPrefixOf ·)
  for x in Bomsmith.CdxToSpdx3.rawComponents fields do
    refuse x.fields fun k => "dependency.".isPrefixOf k || k == "service" || k == "nestedService"
  return (fields, d.specVersion, loneSurrogateParts text json)

def convertCdx (ctxPath inPath outPath reportPath : String) (opts : Options) : IO UInt32 := do
  match loadCdx (← IO.FS.readFile inPath) with
  | .error e => IO.eprintln s!"{inPath}: {e}"; return 2
  | .ok (fields, version, surrogates) =>
    if version < "1.6" then
      IO.eprintln s!"{inPath}: warning: CycloneDX {version} is read as 1.6"
    let ctx ← IO.ofExcept
      (Lean.Json.parse (← IO.FS.readFile ctxPath) >>= Bomsmith.Spdx3.JsonLd.loadContext)
    let name := (System.FilePath.fileName inPath).getD inPath
    let graph := Bomsmith.CdxToSpdx3.toSpdx3 (.of fields name)
    let text := Bomsmith.Spdx3.JsonLd.render Bomsmith.Spdx3.JsonLd.keyOrder
      (Bomsmith.Spdx3.JsonLd.write ctx graph) ++ "\n"
    IO.FS.writeFile outPath text
    let losses := surrogates.map fun (path, v) =>
      Lean.Json.mkObj [("pattern", "cdx-to-spdx3/lone-surrogate"), ("location", path), ("detail", v.compress)]
    IO.FS.writeFile reportPath ((Lean.Json.mkObj [("losses", .arr losses.toArray)]).pretty ++ "\n")
    if let some f := opts.nt then IO.FS.writeFile f (Bomsmith.Rdf.NTriples.renderSorted graph)
    unless opts.verify do return 0
    match readBack ctx graph text with
    | .error e => IO.eprintln s!"{outPath}: the written text does not read: {e}"; return 1
    | .ok back =>
      for t in back.missing.take 10 do IO.eprintln s!"{outPath}: not read back: {repr t}"
      for t in back.extra.take 10 do IO.eprintln s!"{outPath}: read back but not converted: {repr t}"
      return if back.missing.isEmpty && back.extra.isEmpty then 0 else 1

def convertToCdx (ctxPath inPath outPath reportPath : String) : IO UInt32 := do
  let ctx ← IO.ofExcept
    (Lean.Json.parse (← IO.FS.readFile ctxPath) >>= Bomsmith.Spdx3.JsonLd.loadContext)
  let text ← IO.FS.readFile inPath
  let input : Except String (Lean.Json × Bomsmith.Rdf.Graph) := do
    let json ← parseSbom text
    return (json, (← Bomsmith.Spdx3.JsonLd.read ctx json).toList)
  match input with
  | .error e => IO.eprintln s!"{inPath}: {e}"; return 2
  | .ok (json, graph) =>
    let render (out : Bomsmith.Spdx3ToCdx.Out) := (Bomsmith.Cdx.Json.toJson (.obj out.fields)).pretty ++ "\n"
    let convert (usesKept : Bool) : Except String (Bomsmith.Spdx3ToCdx.Out × String) := do
      let some out := Bomsmith.Spdx3ToCdx.toCdx graph usesKept | throw "a subject is a literal"
      discard <| (loadCdx (render out)).mapError ("bomsmith does not read the output of this conversion: " ++ ·)
      return (out, render out)
    match convert true <|> convert false with
    | .error e => IO.eprintln s!"{inPath}: {e}"; return 2
    | .ok (out, output) =>
    IO.FS.writeFile outPath output
    let unread := Bomsmith.Spdx3.JsonLd.unread ctx json graph.toArray
    let report := Bomsmith.Spdx3ToCdx.reportJson graph out unread (loneSurrogateParts text json)
    IO.FS.writeFile reportPath (report.pretty ++ "\n")
    return 0

def lossesText (losses : List Bomsmith.Spdx2To3.LossKind) : String :=
  if losses.isEmpty then "-" else ",".intercalate (losses.map (·.name))

/-- `oracle rules`: the field tables, the fields that carry no information, and the loss patterns, as TSV. -/
def rules : IO UInt32 := do
  for (owner, rs) in registries do
    for r in rs do
      IO.println s!"field\t{owner.name}\t{r.key}\t{r.target}\t{lossesText r.losses}"
  IO.println s!"field\trelationship\t*\t{relationshipRow.target}\t{lossesText relationshipRow.losses}"
  for r in noInfoRules do
    IO.println s!"noinfo\t{r.owner.name}\t{r.key}\t{r.condition}\t{r.reason}"
  for (n, m) in lossPatterns do
    IO.println s!"pattern\tspdx2-to-spdx3/{n}\t{m}"
  return 0

/-- `oracle convert-fuzz N SEED`: N random documents. Fails when a rule forgets a
field (`unmapped-field`), when a loss has a pattern that is not in `lossPatterns` or that
its table row does not list, or when a triple has a predicate the conversion does not know. -/
def fuzz (n seed : Nat) : IO UInt32 := do
  IO.setRandSeed seed
  let known := lossPatterns.map (·.1)
  let predicates : Std.HashSet String := Std.HashSet.ofList
    (Bomsmith.Spdx2To3.Terms.P.all ++ [Bomsmith.Spdx2To3.Terms.P.seeAlso, Bomsmith.Rdf.rdfType])
  let mut unmapped := 0
  let mut unlisted := 0
  let mut badPredicate := 0
  let mut losses := 0
  for k in [0:n] do
    let d ← TvFuzz.doc
    let c := Bomsmith.Spdx2To3.Ctx.ofDoc d
    for i in items d do
      let e := Bomsmith.Stage1.ruleWith c i
      for l in e.losses do
        losses := losses + 1
        let name := kindName l.pattern
        let declared := match i.loc with
          | .relationship _ => relationshipRow.losses
          | loc => ((ruleFor? loc).map fun (r : Bomsmith.Spdx2To3.FieldRule) => r.losses).getD []
        if name == "unmapped-field" then
          unless i.loc == .document "creationInfo/licenseListVersion" do
            unmapped := unmapped + 1
            if unmapped ≤ 3 then IO.println s!"document {k}: unmapped-field at {repr i.loc}"
        else if l.pattern != "spdx2-to-spdx3/" ++ name || !known.contains name || !declared.any (·.name == name) then
          unlisted := unlisted + 1
          if unlisted ≤ 3 then IO.println s!"document {k}: loss {l.pattern} at {repr i.loc} is not listed by its row"
      for t in e.triples do
        unless predicates.contains t.predicate do
          badPredicate := badPredicate + 1
          if badPredicate ≤ 3 then IO.println s!"document {k}: unknown predicate {t.predicate} at {repr i.loc}"
  IO.println s!"{n} documents, {losses} losses, unmapped-field {unmapped}, unlisted {unlisted}, unknown predicates {badPredicate}"
  return if unmapped + unlisted + badPredicate == 0 then 0 else 1

end ConvertCmd

def main (args : List String) : IO UInt32 := do
  match args with
  | ["decode", path] => decodeCmd path
  | ["project", path] => projectCmd path
  | ["read-jsonld", ctx, path] => readJsonLdCmd ctx path false
  | ["read-jsonld", ctx, path, "--nt"] => readJsonLdCmd ctx path true
  | ["tables"] => tablesCmd
  | ["cdx-tables"] => cdxTablesCmd
  | "jsonld-roundtrip" :: ctx :: rest =>
    match rest.reverse with
    | "--write" :: files => jsonLdRoundtripCmd ctx files.reverse true
    | _ => jsonLdRoundtripCmd ctx rest false
  | "spdx2-json" :: paths => spdx2JsonCmd paths
  | "cdx-json" :: paths => cdxJsonCmd paths
  | "spdx2-tv" :: "json" :: paths => spdx2TvCmd false paths
  | "spdx2-tv" :: "tv" :: paths => spdx2TvCmd true paths
  | ["spdx2-convert", f, t, path] => spdx2ConvertCmd (f == "tv") (t == "tv") path
  | ["spdx2-tv-fuzz", n, seed] => TvFuzz.run n.toNat! seed.toNat!
  | ["rules"] => ConvertCmd.rules
  | ["rules-to-spdx2"] => Bomsmith.Spdx3To2.Cli.rulesToSpdx2
  | ["restore", ctx, output, losses, restored, report] => Bomsmith.RestoreCli.run ctx output losses restored report
  | "restore" :: _ => IO.eprintln Bomsmith.RestoreCli.usage; return 2
  | ["restore-fuzz", ctx, "spdx3", n, seed] => Bomsmith.RestoreCli.fuzzSpdx3 ctx n.toNat! seed.toNat!
  | ["restore-fuzz", ctx, n, seed] => Bomsmith.RestoreCli.fuzz ctx n.toNat! seed.toNat!
  | ["loss-list-schema"] => do IO.print Bomsmith.LossSchema.text; return 0
  | ["convert-fuzz", n, seed] => ConvertCmd.fuzz n.toNat! seed.toNat!
  | "convert" :: "spdx3" :: ctx :: input :: out :: report :: rest =>
    match Bomsmith.Spdx3To2.Cli.Options.parse rest with
    | some opts => Bomsmith.Spdx3To2.Cli.run ctx input out report opts
    | none => IO.eprintln Bomsmith.Spdx3To2.Cli.usage; return 2
  | "convert" :: "cdx" :: ctx :: input :: out :: report :: rest =>
    match ConvertCmd.Options.parse rest with
    | some { nt, verify, loss := { path := none, failOnLoss := false } } =>
      ConvertCmd.convertCdx ctx input out report { nt, verify }
    | _ =>
      IO.eprintln "usage: oracle convert cdx CONTEXT INPUT OUTPUT.json REPORT.json [--nt FILE] [--verify]"
      return 2
  | ["convert", "spdx3-to-cdx", ctx, input, out, report] => ConvertCmd.convertToCdx ctx input out report
  | "convert" :: "spdx3-to-cdx" :: _ =>
    IO.eprintln "usage: oracle convert spdx3-to-cdx CONTEXT INPUT OUTPUT.json REPORT.json"
    return 2
  | "convert" :: fmt :: ctx :: input :: out :: report :: rest =>
    match fmt == "json" || fmt == "tv", ConvertCmd.Options.parse rest with
    | true, some opts => ConvertCmd.convert (fmt == "tv") ctx input out report opts
    | _, _ =>
      IO.eprintln "usage: oracle convert (json|tv) CONTEXT INPUT OUTPUT.json REPORT.json [--nt FILE] [--verify] [--loss-list FILE] [--fail-on-loss]"
      return 2
  | ["compare-docs", d, e, a, b, mode] => Bomsmith.Spdx3To2.RoundtripCli.compareDocs d e a b mode
  | ["roundtrip", input] => Bomsmith.Spdx3To2.RoundtripCli.roundtrip input false
  | ["roundtrip", input, "--allow-loss-to-spdx2"] => Bomsmith.Spdx3To2.RoundtripCli.roundtrip input true
  | ["to-spdx2-orders", ctx, input, output] => Bomsmith.Spdx3To2.RoundtripCli.toSpdx2Orders ctx input output
  | "roundtrip-fuzz" :: n :: seed :: rest =>
    match Bomsmith.Spdx3To2.RoundtripCli.FuzzOptions.parse rest {}, n.toNat?, seed.toNat? with
    | some opts, some n, some seed => Bomsmith.Spdx3To2.RoundtripCli.roundtripFuzz n seed opts
    | _, _, _ => IO.eprintln "usage: oracle roundtrip-fuzz N SEED [--identity] [--print P]"; return 2
  | ["to-spdx2-fuzz", n, seed] => Bomsmith.Spdx3To2.RoundtripCli.toSpdx2Fuzz n.toNat! seed.toNat!
  | _ => IO.eprintln "usage: oracle decode|project FILE.nt"; return 2
