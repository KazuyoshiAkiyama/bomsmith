import Bomsmith.Spdx2.Json
import Bomsmith.Spdx2.TagValue
import Bomsmith.Rdf.Graph

namespace Bomsmith.Stage1

open Bomsmith.Json Bomsmith.Spdx2.Json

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

/-- What owns a field: the document, an extracted license, an element, or a
relationship. -/
inductive OwnerKind where
  | document
  | license
  | package
  | file
  | snippet
  | relationship
  deriving DecidableEq, Repr

def OwnerKind.name : OwnerKind → String
  | .document => "document"
  | .license => "license"
  | .package => "package"
  | .file => "file"
  | .snippet => "snippet"
  | .relationship => "relationship"

def locParts : Loc → OwnerKind × String × String
  | .document k => (.document, "", k)
  | .package id k => (.package, id, k)
  | .file id k => (.file, id, k)
  | .snippet id k => (.snippet, id, k)
  | .license id k => (.license, id, k)
  | .relationship _ => (.relationship, "", "")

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

/-- What a rule makes of a field. -/
structure Emit where
  triples : List Rdf.Triple := []
  losses : List Loss23 := []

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

end Bomsmith.Stage1
