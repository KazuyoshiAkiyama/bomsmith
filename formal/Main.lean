import Bomsmith
import Lean.Data.Json

open Bomsmith.Rdf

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
        -- I1 and I5 as decision functions on the Lean output.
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
  let json ← IO.ofExcept (Json.parse text)
  let t3 ← IO.monoMsNow
  let triples ← IO.ofExcept (JsonLd.read ctx json)
  let t4 ← IO.monoMsNow
  -- Group by subject, as decode does, with a hash map.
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

/-- The name of a constructor, from its `Repr` (`Rel2.«AMENDS»` → `AMENDS`). -/
def ctorName {α} [Repr α] (a : α) : String :=
  let s := (reprStr a).splitOn "." |>.getLast!
  (s.replace "«" "").replace "»" ""

/-- The local name of a vocabulary member's IRI. -/
def localName (iri : String) : String := (iri.splitOn "/").getLast!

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

open Bomsmith.Json Bomsmith.Spdx2.Json in
/-- `oracle spdx2-json FILE…`: read SPDX 2.3 JSON, write it and read it back,
directly and through text (P1 E1). Reports the keys the model ignores. -/
def spdx2JsonCmd (paths : List String) : IO UInt32 := do
  let mut bad := 0
  for path in paths do
    let text ← IO.FS.readFile path
    match Lean.Json.parse text >>= ofLean >>= fun v => (Doc.read v).map (v, ·) with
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

def main (args : List String) : IO UInt32 := do
  match args with
  | ["decode", path] => decodeCmd path
  | ["project", path] => projectCmd path
  | ["read-jsonld", ctx, path] => readJsonLdCmd ctx path false
  | ["read-jsonld", ctx, path, "--nt"] => readJsonLdCmd ctx path true
  | ["tables"] => tablesCmd
  | "spdx2-json" :: paths => spdx2JsonCmd paths
  | _ => IO.eprintln "usage: oracle decode|project FILE.nt"; return 2
