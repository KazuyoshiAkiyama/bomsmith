import Bomsmith.Spdx2.TagValue
import Bomsmith.Spdx2.Document

/-!
P1 stage 1, statements for review (W5b style): the element-level mapping
between SPDX 2.3 and SPDX 3.0.1 (T1–T4, T6 of the plan).

What is fixed here, for E3 and E4 to implement:

* the type of the conversion `toSpdx3 : Doc → Out3` and its shape: the union,
  over the fields of the document (`items`), of what the mapping rule of each
  field produces (`rule`), plus the triples that hold the result together
  (`structural`);
* where a loss is located (`Loc`) and what equality the round trip is stated
  with (`≅`: arrays as sets, objects as maps);
* the invariants of a written SPDX 2.3 document on the JSON model (`Valid2`).

What is still a placeholder (`sorry` body, with the intended content in its
comment): `structural`, `rule`, `NoInformation`, `norm23`, `KnownValues`,
`toSpdx2`. They are definitions of E3/E4 and come back for review with their
bodies.

Not part of the build; checked with `lake env lean Drafts/Stage1.lean`.
-/

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json

/-! ### Losses and outputs -/

/-- Where in an SPDX 2.3 document something is: a field of the document or of
an element named by its identifier, or a relationship (which has none). -/
inductive Loc where
  | document (key : String)
  | package (spdxId key : String)
  | file (spdxId key : String)
  | snippet (spdxId key : String)
  | license (licenseId key : String)
  | relationship (r : Relationship)
  deriving DecidableEq, Repr

/-- A loss of the conversion to SPDX 3: a pattern of the catalog
(`spdx2-to-spdx3/…`, `docs/mapping/spdx2-spdx3.md`) at a place. -/
structure Loss23 where
  pattern : String
  loc : Loc
  detail : String := ""
  deriving Repr

structure Out3 where
  graph : Rdf.Graph
  losses : List Loss23

structure Out2 where
  doc : Doc
  losses : List Spdx2.Loss

/-! ### The fields of a document -/

/-- One field of the document or of one element, as JSON writes it: the unit a
mapping rule applies to. -/
structure Item where
  loc : Loc
  value : JV

def objItems (mk : String → Loc) (fields : Obj) : List Item :=
  fields.map fun (k, v) => ⟨mk k, v⟩

/-- Every field of a document. The elements' arrays are taken apart into the
fields of each element; `creationInfo` into its fields. Since `Doc.read_write`
holds, nothing of the document is outside these. -/
def items (d : Doc) : List Item :=
  objItems .document (d.fields.filter fun (k, _) =>
    !["creationInfo", "hasExtractedLicensingInfos", "packages", "files", "snippets",
      "relationships"].contains k) ++
  objItems (fun k => .document ("creationInfo/" ++ k)) d.creationInfo.fields ++
  d.hasExtractedLicensingInfos.flatMap (fun l => objItems (.license l.licenseId) l.fields) ++
  d.packages.flatMap (fun p => objItems (.package p.spdxId) p.fields) ++
  d.files.flatMap (fun f => objItems (.file f.spdxId) f.fields) ++
  d.snippets.flatMap (fun s => objItems (.snippet s.spdxId) s.fields) ++
  d.relationships.map (fun r => ⟨.relationship r, r.write⟩)

/-! ### SPDX 2.3 → SPDX 3 -/

/-- What a rule makes of a field. -/
structure Emit where
  triples : List Rdf.Triple := []
  losses : List Loss23 := []

/-- PLACEHOLDER (E3). The triples that are of no single field: the types and
IRIs of the elements (from `SPDXID` and the namespace, §1), the one
`CreationInfo` and its links (§2), the Sbom and the default roots (§1). -/
def structural (d : Doc) : List Rdf.Triple := sorry

/-- PLACEHOLDER (E3). The mapping tables §1–§7 of
`docs/mapping/spdx2-spdx3.md`, one case per row; the enumerations are
`Mapping/Relationship.lean` and `Mapping/Enums.lean`. The document is the
context (a package's `checksums` go to its file when it has a
`packageFileName`). -/
def rule (d : Doc) (i : Item) : Emit := sorry

/-- PLACEHOLDER (E3). The fields that say nothing SPDX 3 has to hold, listed
one by one: `SPDXID` and `spdxVersion` (they are in the IRIs and in
`specVersion`), `filesAnalyzed: true` (the default, 7.8), `dataLicense:
CC0-1.0` if it is not written. Every entry needs a reason. -/
def NoInformation (d : Doc) (i : Item) : Prop := sorry

/-- The conversion: what the rules make of the fields, and the structure.
Losses are returned, not acted on: annotate/drop/fail is a later layer. -/
def toSpdx3 (d : Doc) : Out3 :=
  { graph := structural d ++ (items d).flatMap fun i => (rule d i).triples,
    losses := (items d).flatMap fun i => (rule d i).losses }

/-- T1 (sound): every triple is of the structure or what a rule makes of a
field of the input. True by the shape of `toSpdx3`; its use is to trace a
triple to a field. -/
theorem toSpdx3_sound (d : Doc) :
    ∀ t ∈ (toSpdx3 d).graph, t ∈ structural d ∨ ∃ i ∈ items d, t ∈ (rule d i).triples := by
  intro t h
  simp only [toSpdx3, List.mem_append, List.mem_flatMap] at h
  exact h

/-- T2 (complete): what a rule makes of a field is in the output, and no
field is dropped silently: it gives triples, or a declared loss, or is listed
as carrying no information. The last part is the content. -/
theorem toSpdx3_complete (d : Doc) :
    ∀ i ∈ items d,
      (∀ t ∈ (rule d i).triples, t ∈ (toSpdx3 d).graph) ∧
      (∀ l ∈ (rule d i).losses, l ∈ (toSpdx3 d).losses) ∧
      ((rule d i).triples ≠ [] ∨ (rule d i).losses ≠ [] ∨ NoInformation d i) := by
  sorry

/-! ### Equality of documents: arrays as sets (decision of 2026-12-03) -/

mutual
/-- JSON values that are equal when the order and repetition of array members
and the order of object fields are ignored. -/
inductive Equiv : JV → JV → Prop where
  | null : Equiv .null .null
  | bool (b : Bool) : Equiv (.bool b) (.bool b)
  | num (n : Int) : Equiv (.num n) (.num n)
  | str (s : String) : Equiv (.str s) (.str s)
  | arr {xs ys : List JV} : Sub xs ys → Sub ys xs → Equiv (.arr xs) (.arr ys)
  | obj {a b : List (String × JV)} : SubKV a b → SubKV b a → Equiv (.obj a) (.obj b)
/-- Every member of the first list has an equal in the second. -/
inductive Sub : List JV → List JV → Prop where
  | nil {ys : List JV} : Sub [] ys
  | cons {x : JV} {xs ys : List JV} : Mem x ys → Sub xs ys → Sub (x :: xs) ys
inductive Mem : JV → List JV → Prop where
  | head {x y : JV} {ys : List JV} : Equiv x y → Mem x (y :: ys)
  | tail {x y : JV} {ys : List JV} : Mem x ys → Mem x (y :: ys)
inductive SubKV : List (String × JV) → List (String × JV) → Prop where
  | nil {b : List (String × JV)} : SubKV [] b
  | cons {k : String} {v : JV} {a b : List (String × JV)} :
      MemKV k v b → SubKV a b → SubKV ((k, v) :: a) b
inductive MemKV : String → JV → List (String × JV) → Prop where
  | head {k : String} {v w : JV} {b : List (String × JV)} : Equiv v w → MemKV k v ((k, w) :: b)
  | tail {k : String} {v : JV} {kw : String × JV} {b : List (String × JV)} :
      MemKV k v b → MemKV k v (kw :: b)
end

/-- Two SPDX 2.3 documents with the same content. -/
def DocEquiv (d e : Doc) : Prop := Equiv d.write e.write

@[inherit_doc] infix:50 " ≅ " => DocEquiv

/-! ### SPDX 3 → SPDX 2.3 and the round trip -/

/-- PLACEHOLDER (E4). The element-level extension of `Spdx2.project` (P0),
written to the JSON model; `none` only when a subject is a literal. -/
def toSpdx2 (g : Rdf.Graph) : Option Out2 := sorry

/-- PLACEHOLDER (E3/E4). What a document becomes when it goes to SPDX 3 and
back, said on the SPDX 2.3 side alone (like `tvNorm` for tag-value):
`PATCH_APPLIED` becomes `PATCH_FOR`; `downloadLocation: NONE` becomes
`NOASSERTION` and a `NONE`/`NOASSERTION` `homepage` goes (§3); `filesAnalyzed`
is recomputed (§8); `licenseInfoFromFiles`, `licenseComments`, `noticeText` and
the deprecated fields go; an external reference of an unknown type keeps the
category `OTHER`; … -/
def norm23 (d : Doc) : Doc := sorry

/-- A field of `d` is kept by `norm23`: the same place holds an equal value. -/
def Kept (d : Doc) (i : Item) : Prop := ∃ j ∈ items (norm23 d), j.loc = i.loc ∧ Equiv j.value i.value

/-! #### What a written SPDX 2.3 document satisfies (`docs/mapping/spdx2-spdx3.md` §10.2) -/

def elementIds (d : Doc) : List String :=
  d.packages.map (·.spdxId) ++ d.files.map (·.spdxId) ++ d.snippets.map (·.spdxId)

/-- `DocumentRef-x:…` with `DocumentRef-x` defined. -/
def ExternalRefTo (d : Doc) (x : String) : Prop :=
  ∃ r ∈ d.externalDocumentRefs, (r.externalDocumentId ++ ":").isPrefixOf x

/-- The reference names something the document holds (string form of
`Spdx2.Document.Resolves`). -/
def Resolves (d : Doc) (x : String) : Prop := x ∈ elementIds d ∨ ExternalRefTo d x

/-- I1: the mandatory fields of the document (6.1–6.5, 6.8, 6.9). -/
def I1 (d : Doc) : Prop :=
  d.spdxVersion = "SPDX-2.3" ∧ d.dataLicense = "CC0-1.0" ∧ d.spdxId = "SPDXRef-DOCUMENT" ∧
  d.name ≠ "" ∧ d.name ≠ "NOASSERTION" ∧ d.documentNamespace ≠ "" ∧
  d.creationInfo.created.isSome ∧ d.creationInfo.creators ≠ []

/-- I2: `documentDescribes` names elements written here or in a listed document. -/
def I2 (d : Doc) : Prop := ∀ x ∈ d.documentDescribes, Resolves d x

/-- I3: both ends of every relationship resolve; the related end may be `NONE`
or `NOASSERTION`. -/
def I3 (d : Doc) : Prop :=
  ∀ r ∈ d.relationships,
    (r.spdxElementId = d.spdxId ∨ Resolves d r.spdxElementId) ∧
    (r.relatedSpdxElement = d.spdxId ∨ Resolves d r.relatedSpdxElement ∨
      r.relatedSpdxElement = "NONE" ∨ r.relatedSpdxElement = "NOASSERTION")

/-- The license expressions of a document. -/
def licenseExpressions (d : Doc) : List String :=
  d.packages.flatMap (fun p =>
    p.licenseConcluded.toList ++ p.licenseDeclared.toList ++ p.licenseInfoFromFiles) ++
  d.files.flatMap (fun f => f.licenseConcluded.toList ++ f.licenseInfoInFiles) ++
  d.snippets.flatMap (fun s => s.licenseConcluded.toList ++ s.licenseInfoInSnippets)

/-- The operands of a license expression (Annex D): what is between white space
and parentheses. -/
def operands (e : String) : List String :=
  (Spdx2.TagValue.words (e.toList.map fun c => if c == '(' || c == ')' then ' ' else c)).map
    String.ofList

/-- I4: every `LicenseRef-` used in an expression is defined in
`hasExtractedLicensingInfos`, every `DocumentRef-` used is defined, and every
definition has a namespace. (The checksum of a definition: question Q4.) -/
def I4 (d : Doc) : Prop :=
  (∀ e ∈ licenseExpressions d, ∀ o ∈ operands e,
    ("LicenseRef-".isPrefixOf o → o ∈ d.hasExtractedLicensingInfos.map (·.licenseId)) ∧
    ("DocumentRef-".isPrefixOf o → ExternalRefTo d o)) ∧
  ∀ r ∈ d.externalDocumentRefs, r.spdxDocument ≠ ""

/-- I5: the identifiers of the elements, and those of the extracted licenses,
do not repeat. -/
def I5 (d : Doc) : Prop :=
  (elementIds d).Nodup ∧ (d.hasExtractedLicensingInfos.map (·.licenseId)).Nodup

/-- I7: the mandatory fields of the elements (7.1, 7.2, 7.7–7.9, 8.1, 8.2, 8.4,
9.1–9.3). A file has a checksum; that one is SHA1 waits for B19. -/
def I7 (d : Doc) : Prop :=
  (∀ p ∈ d.packages, p.name ≠ "" ∧ p.spdxId ≠ "" ∧ p.downloadLocation.isSome ∧
    (p.filesAnalyzed = some false → p.packageVerificationCode = none)) ∧
  (∀ f ∈ d.files, f.fileName ≠ "" ∧ f.spdxId ≠ "" ∧ f.checksums ≠ []) ∧
  (∀ s ∈ d.snippets, s.spdxId ≠ "" ∧ s.snippetFromFile ≠ "" ∧ s.ranges ≠ [])

def Valid2 (d : Doc) : Prop := I1 d ∧ I2 d ∧ I3 d ∧ I4 d ∧ I5 d ∧ I7 d

/-- PLACEHOLDER (E3). The enumerated values are those of the tables
(relationship types, purposes, file types, checksum algorithms), the dates are
dates and the license expressions follow Annex D. -/
def KnownValues (d : Doc) : Prop := sorry

/-- The documents the round trip is stated for: valid SPDX 2.3. -/
def WellFormed2 (d : Doc) : Prop := Valid2 d ∧ KnownValues d

/-- T3 (round trip): a valid SPDX 2.3 document converted to SPDX 3 and back
is `norm23` of itself, and the way back loses nothing. -/
theorem roundtrip_2_3_2 (d : Doc) (h : WellFormed2 d) :
    ∃ o, toSpdx2 (toSpdx3 d).graph = some o ∧ o.doc ≅ norm23 d ∧ o.losses = [] := by
  sorry

/-- T3, the losses: wherever `norm23` does not keep a field, a loss is declared
there (or the field carries no information). Together with T3: what does not
come back was declared. -/
theorem norm23_losses (d : Doc) (h : WellFormed2 d) :
    ∀ i ∈ items d, ¬ Kept d i → (∃ l ∈ (toSpdx3 d).losses, l.loc = i.loc) ∨ NoInformation d i := by
  sorry

/-- T4 (valid): whatever the SPDX 3 input, the SPDX 2.3 document written
satisfies I1–I5 and I7 (I6, the completeness of the losses, stays as in P0). -/
theorem toSpdx2_valid (g : Rdf.Graph) (o : Out2) (h : toSpdx2 g = some o) : Valid2 o.doc := by
  sorry

/-- T6: the result does not depend on the order of the triples. (So the
suffix that separates colliding hashed identifiers must not depend on it
either.) -/
theorem toSpdx2_respects_equiv (g g' : Rdf.Graph) (h : Rdf.Graph.Equiv g g') :
    (toSpdx2 g = none ↔ toSpdx2 g' = none) ∧
    ∀ o o', toSpdx2 g = some o → toSpdx2 g' = some o' → o.doc ≅ o'.doc := by
  sorry

end Bomsmith.Stage1
