import Bomsmith.Spdx3To2.Document

/-!
What the nodes around an element add to it: licenses, annotations, the
distribution file, and `filesAnalyzed` (`docs/conversion-rules.md` section 11,
"Packages", "Licenses", and "Annotations").
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3.Terms

structure Notes where
  annotations : List Annotation := []
  licenseInfo : List String := []

abbrev Annotated := Std.HashMap Term Notes

def lookupLicensed (m : Std.HashMap Term Licensed) (t : Term) : Licensed := (m.get? t).getD {}

/-- The hashes are read by `addDistributionFile`: a hash SPDX 2.3 cannot write is a loss at the package,
and a spelling that is not in lowercase is a loss at the file. -/
def distributionFileRules : List (PropRule Unit) :=
  [readElsewhere P.name "packageFileName", readElsewhere P.fileKind "(none: file)",
   { readElsewhere P.verifiedUsing "checksums" with losses := [.unsupportedProperty] }, creationRule]

def addDistributionFile (c : Ctx) (n : Node) (p : Package) (ab : DistributionFile) : M Package := do
  match c.node? ab.file with
  | some f =>
    let _ ← readNode distributionFileRules c (Site.of f) f () (says := C.file)
    for h in f.sorted P.verifiedUsing do
      if c.hasType h [C.hash] then visit h
      match checksumOf c.byKey h, (c.node? h).bind (·.lit? P.hashValue) with
      | some _, some v =>
        if v != v.toLower then
          propLoss c (Site.of f) P.verifiedUsing h
          synthesize (.package p.spdxId "checksums") v.toLower
            "SPDX 2.3 writes the value of a checksum in lowercase."
      | _, _ => propLoss c (Site.of n) P.verifiedUsing h
  | none => pure ()
  return { p with packageFileName := some ab.name,
                  checksums := sortedChecksums (p.checksums ++ ab.checksums) }

def finishPackage (c : Ctx) (n : Node) (p : Package) (lic : Licensed)
    (filesIn : Std.HashSet String) (annots : Annotated) : M Package := do
  let concluded ← chooseOne c lic.concluded
  let declared ← chooseOne c lic.declared
  let p ← match c.distributionFiles.get? n.subject with
    | some ab => addDistributionFile c n p ab
    | none => pure p
  let licenseInfo := (annots.getD n.subject {}).licenseInfo
  let filesAnalyzed :=
    if p.packageVerificationCode.isNone && !filesIn.contains p.spdxId && licenseInfo.isEmpty then some false
    else none
  if filesAnalyzed.isSome then
    synthesize (.package p.spdxId "filesAnalyzed") "false"
      "The package has no verification code and contains no file that the output holds."
  return { p with licenseConcluded := concluded, licenseDeclared := declared, filesAnalyzed,
                  licenseInfoFromFiles := licenseInfo,
                  annotations := sortedAnnotations (annots.getD n.subject {}).annotations }

def finishFile (c : Ctx) (n : Node) (f : File) (lic : Licensed) (annots : Annotated) : M File := do
  let concluded ← chooseOne c lic.concluded
  let declared ← chooseAll c lic.declared
  return { f with licenseConcluded := concluded, licenseInfoInFiles := declared,
                  annotations := sortedAnnotations (annots.getD n.subject {}).annotations }

def finishSnippet (c : Ctx) (n : Node) (s : Snippet) (lic : Licensed) (annots : Annotated) :
    M Snippet := do
  let concluded ← chooseOne c lic.concluded
  let declared ← chooseAll c lic.declared
  return { s with licenseConcluded := concluded, licenseInfoInSnippets := declared,
                  annotations := sortedAnnotations (annots.getD n.subject {}).annotations }

/-- A snippet that lacks a part SPDX 2.3 requires is not written (D7). A value of a range that
gives no range has the losses it has in a snippet that is written (`readRange`). A complete range
has none: the loss of the snippet says that no part of the snippet is written (contract
section 19). -/
def skipSnippet (c : Ctx) (n : Node) : M Unit := do
  visitWithParts c n.subject
  for p in [P.byteRange, P.lineRange] do
    for v in n.sorted p do
      if (rangeOf c.byKey v).isNone then discard <| readRange c (Site.of n) p v
  unless (n.first? P.snippetFromFile).any fun f => c.written.get? f == some .file do
    addNodeLoss n.subject "no software_snippetFromFile"
  if (rangesOf c.byKey n).isEmpty then addNodeLoss n.subject "no software_byteRange"

end Bomsmith.Spdx3To2
