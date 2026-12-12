import Bomsmith.Spdx3To2.Integrity

/-!
The rules for a package, a file, and a snippet (`docs/conversion-rules.md` section 11,
"Packages", "Files", and "Snippets").
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Model Bomsmith.Mapping Bomsmith.Stage1 Bomsmith.Spdx2.Json
open Bomsmith.Spdx2To3 (ctorName localName shortTerm)
open Bomsmith.Spdx2To3.Terms

/-- The smallest value that `ok` accepts; each other value is a loss. -/
def validOne (c : Ctx) (site : Site) (p : String) (vs : List Term) (ok : Term → Option String) :
    M (Option String) := do
  let cands := vs.filterMap fun v => (ok v).map fun s => (v, s)
  let chosen := cands.head?
  for v in vs do
    unless some v == chosen.map (·.1) do propLoss c site p v
  return chosen.map (·.2)

def validRule {α : Type} (p target : String) (ok : Term → Option String) (set : α → String → α) :
    PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      return ((← validOne c site p vs ok).map (set a ·)).getD a }

/-- `[A-Za-z][A-Za-z0-9+.-]*:` at the start (the schemes of RFC 3986). -/
def hasScheme (s : String) : Bool :=
  match s.toList with
  | c :: rest =>
    c.isAlpha &&
      (rest.dropWhile fun d => d.isAlphanum || d == '+' || d == '.' || d == '-').head? == some ':'
  | [] => false

def urlOk (s : String) : Bool := hasScheme s || s == "NONE" || s == "NOASSERTION"

def urlRule {α : Type} (p target : String) (set : α → String → α) : PropRule α :=
  validRule p target (fun v => v.lit?.filter urlOk) set

def agentFieldRule {α : Type} (p target : String) (kinds : List AgentKind) (set : α → String → α) :
    PropRule α :=
  { predicate := p, target, losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let cands := vs.filterMap fun v => do
        let ag ← c.agents.get? v
        guard (kinds.contains ag.kind)
        let s ← ag.string?
        return (v, s)
      let chosen := (sortOn (·.2) cands).head?
      for v in vs do
        unless some v == chosen.map (·.1) do propLoss c site p v
      match chosen with
      | some (v, s) => readAgent c v; return set a s
      | none => return a }

def purposeOf (v : Term) : Option String :=
  (Purpose2.all.find? (·.toSpdx3.iri == v.text)).map ctorName

def packageRules : List (PropRule Package) :=
  [textRuleExcept P.name "name" [""] fun p v => { p with name := v },
   textRule P.packageVersion "versionInfo" fun p v => { p with versionInfo := some v },
   agentFieldRule P.suppliedBy "supplier" [.person, .organization] fun p v => { p with supplier := some v },
   agentFieldRule P.originatedBy "originator" [.person, .organization] fun p v => { p with originator := some v },
   urlRule P.downloadLocation "downloadLocation" fun p v => { p with downloadLocation := some v },
   urlRule P.homePage "homepage" fun p v => { p with homepage := some v },
   textRule P.sourceInfo "sourceInfo" fun p v => { p with sourceInfo := some v },
   textRule P.copyrightText "copyrightText" fun p v => { p with copyrightText := some v },
   textRule P.summary "summary" fun p v => { p with summary := some v },
   textRule P.description "description" fun p v => { p with description := some v },
   textRule P.comment "comment" fun p v => { p with comment := some v },
   textsRule P.attributionText "attributionTexts" fun p v => { p with attributionTexts := v },
   validRule P.primaryPurpose "primaryPackagePurpose" purposeOf fun p v => { p with primaryPackagePurpose := some v },
   textRule P.releaseTime "releaseDate" fun p v => { p with releaseDate := some v },
   textRule P.builtTime "builtDate" fun p v => { p with builtDate := some v },
   textRule P.validUntilTime "validUntilDate" fun p v => { p with validUntilDate := some v },
   hashRule (fun (p : Package) k => .package p.spdxId k)
     (fun p s => { p with checksums := sortedChecksums (s :: p.checksums) }) true,
   pvcRule fun p v => { p with packageVerificationCode := some v }] ++
  externalRefRules (fun (p : Package) r => { p with externalRefs := sortedRefs (r :: p.externalRefs) }) ++
  [creationRule]

/-- A file that SPDX 2.3 cannot write as a file is a package with the fields a package and a
file share. -/
def filePackageRules : List (PropRule Package) :=
  [textRuleExcept P.name "name" [""] fun p v => { p with name := v },
   textRule P.copyrightText "copyrightText" fun p v => { p with copyrightText := some v },
   textRule P.comment "comment" fun p v => { p with comment := some v },
   textsRule P.attributionText "attributionTexts" fun p v => { p with attributionTexts := v },
   hashRule (fun (p : Package) k => .package p.spdxId k)
     (fun p s => { p with checksums := sortedChecksums (s :: p.checksums) }) false,
   consumed P.fileKind "primaryPackagePurpose",
   creationRule]

def fileTypeOf (purpose : Bool) (v : Term) : Option String :=
  (FileType2.all.find? fun t =>
    match t.toSpdx3 with
    | .purpose p => purpose && p.iri == v.text
    | .contentType m => !purpose && v.lit? == some m).map ctorName

def fileTypeRule (p : String) (purpose : Bool) : PropRule File :=
  { predicate := p, target := "fileTypes", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        match fileTypeOf purpose v with
        | some t => a := { a with fileTypes := sortedStrings (t :: a.fileTypes) }
        | none => propLoss c site p v
      return a }

def contributorRule : PropRule File :=
  { predicate := P.originatedBy, target := "fileContributors", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      let mut a := a
      for v in vs do
        match (c.agents.get? v).bind (·.contributor?) with
        | some s =>
          readAgent c v (contributor := true)
          a := { a with fileContributors := sortedStrings (s :: a.fileContributors) }
          unless (c.agents.get? v).any (·.kind == .person) do propLoss c site P.originatedBy v
        | none => propLoss c site P.originatedBy v
      return a }

def fileKindRule : PropRule File :=
  { predicate := P.fileKind, target := "(none: file)", losses := [.unsupportedProperty],
    apply := fun c site _ vs a => do
      for v in vs do unless v.text == V.software_FileKindType.file.iri do propLoss c site P.fileKind v
      return a }

def fileRules : List (PropRule File) :=
  [textRuleExcept P.name "fileName" [""] fun f v => { f with fileName := v },
   fileTypeRule P.primaryPurpose true, fileTypeRule P.additionalPurpose true,
   fileTypeRule P.contentType false,
   hashRule (fun (f : File) k => .file f.spdxId k)
     (fun f s => { f with checksums := sortedChecksums (s :: f.checksums) }) false,
   textRule P.copyrightText "copyrightText" fun f v => { f with copyrightText := some v },
   textRule P.comment "comment" fun f v => { f with comment := some v },
   textsRule P.attributionText "attributionTexts" fun f v => { f with attributionTexts := v },
   contributorRule, fileKindRule, creationRule]

/-- The losses of the two numbers of a range: each value that is not a number, and each number
other than the first in text order, which `rangeOf` reads. -/
def rangeChildRules : List (PropRule Unit) :=
  [(P.beginIntegerRange, "ranges/startPointer"), (P.endIntegerRange, "ranges/endPointer")].map
    fun (p, target) =>
      { predicate := p, target,
        apply := fun c site _ vs a => do let _ ← one c site p (← numbers c site p vs); pure a }

/-- A value of a range of a snippet, in a snippet that is written or not (contract section 19):
the range it gives (`rangeOf`). A value that gives none is `unsupported-property`, after the
losses of its numbers. -/
def readRange (c : Ctx) (site : Site) (p : String) (v : Term) : M (Option (Nat × Nat)) := do
  let some _ ← readChild rangeChildRules c site p C.positiveIntegerRange v () | return none
  let r := rangeOf c.byKey v
  if r.isNone then propLoss c site p v
  return r

/-- One range of a snippet: both pointers hold `offset` (byte range) or
`lineNumber` (line range) and the identifier of the file. -/
def rangeRule (p : String) (bytes : Bool) : PropRule Snippet :=
  { predicate := p, target := "ranges", losses := [.unsupportedProperty],
    apply := fun c site n vs a => do
      let mut a := a
      let file := (n.first? P.snippetFromFile).bind c.ids.get?
      for v in vs do
        if let some (b, e) ← readRange c site p v then
          let ptr (k : Nat) : Pointer :=
            { reference := file, offset := if bytes then some k else none,
              lineNumber := if bytes then none else some k }
          a := { a with ranges := a.ranges ++ [{ startPointer := ptr b, endPointer := ptr e }] }
      return a }

def snippetRules : List (PropRule Snippet) :=
  [textRule P.name "name" fun s v => { s with name := some v },
   { predicate := P.snippetFromFile, target := "snippetFromFile", losses := [.unsupportedProperty],
     apply := fun c site _ vs a => do let _ ← one c site P.snippetFromFile vs; pure a },
   rangeRule P.byteRange true, rangeRule P.lineRange false,
   textRule P.copyrightText "copyrightText" fun s v => { s with copyrightText := some v },
   textRule P.comment "comment" fun s v => { s with comment := some v },
   textsRule P.attributionText "attributionTexts" fun s v => { s with attributionTexts := v },
   creationRule]

end Bomsmith.Spdx3To2
