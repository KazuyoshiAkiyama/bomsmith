import Bomsmith.Spdx3To2.Ctx
import Bomsmith.Spdx2To3.Types

/-!
The string of a license node (section 5 of the spec): the license of a
relationship as one SPDX 2.3 license expression.
-/

namespace Bomsmith.Spdx3To2

open Bomsmith.Rdf Bomsmith.Spdx2To3.Terms

/-- The one value of the properties together; two values leave the node without a part. -/
def onlyValue (n : Node) (ps : List String) : Option Term :=
  match sortedTerms (ps.flatMap n.values) with
  | [t] => some t
  | _ => none

def listedIdChar (c : Char) : Bool :=
  (c.isAlphanum && c.toNat < 128) || c == '.' || c == '-' || c == '+'

/-- The identifier of a license or an exception of the SPDX License List
(https://spdx.org/licenses/): the IRI is `https://spdx.org/licenses/<id>` or
`http://spdx.org/licenses/<id>`, and `<id>` is not empty and holds only ASCII letters,
digits, `.`, `-`, and `+`. -/
def listedId? (iri : String) : Option String :=
  let rest := ["https://spdx.org/licenses/", "http://spdx.org/licenses/"].findSome? fun pre =>
    if pre.isPrefixOf iri then some (iri.drop pre.length).toString else none
  rest.filter fun id => !id.isEmpty && id.all listedIdChar

def isNoAssertionLicense (t : Term) : Bool := t == .iri I.noAssertionLicense
def isNoneLicense (t : Term) : Bool := t == .iri I.noneLicense

def wrapIfCompound (many : Bool) (s : String) : String :=
  if many && hasSpace s then "(" ++ s ++ ")" else s

structure LicEnv where
  byKey : Std.HashMap Term Node
  customIds : Std.HashMap Term String

/-- The string of a license node and the nodes it is made of. `NONE` and
`NOASSERTION` are allowed only at the top. -/
def licBody (env : LicEnv) : Nat → List Term → Bool → Term → Option (String × List Term)
  | 0, _, _, _ => none
  | fuel + 1, path, top, t =>
    if isNoAssertionLicense t then (if top then some ("NOASSERTION", []) else none)
    else if isNoneLicense t then (if top then some ("NONE", []) else none)
    else if path.contains t then none
    else match env.byKey.get? t with
      | none => none
      | some n =>
        let sub := licBody env fuel (t :: path) false
        let set (sep : String) : Option (String × List Term) :=
          match n.sorted N.member with
          | [] => none
          | ms => do
            let parts ← ms.mapM sub
            let strs := sortedStrings (parts.map (·.1))
            let many := strs.length > 1
            return (sep.intercalate (strs.map (wrapIfCompound many)), t :: parts.flatMap (·.2))
        if isA n [C.licenseExpression] then
          (onlyValue n [P.licenseExpression]).bind fun v => v.lit?.bind fun s =>
            if s.all Char.isWhitespace then none else some (s, [t])
        else if isA n [N.listedLicense, N.listedLicenseException] then
          (t.iri?.bind listedId?).map fun i => (i, [t])
        else if isA n [C.customLicense] then (env.customIds.get? t).map fun i => (i, [t])
        else if isA n [N.conjunctiveLicenseSet] then set " AND "
        else if isA n [N.disjunctiveLicenseSet] then set " OR "
        else if isA n [N.orLaterOperator] then do
          let s ← onlyValue n [N.subjectLicense]
          let (str, r) ← sub s
          guard (!hasSpace str)
          return (str ++ "+", t :: r)
        else if isA n [N.withAdditionOperator] then do
          let s ← onlyValue n [N.subjectExtendableLicense]
          let a ← onlyValue n [N.subjectAddition]
          let (str, r) ← sub s
          guard (!hasSpace str)
          let an ← env.byKey.get? a
          guard (isA an [N.listedLicenseException])
          let (astr, ar) ← sub a
          return (str ++ " WITH " ++ astr, t :: (r ++ ar))
        else none

/-- Every operand `DocumentRef-x:…` names a document of the reference list. -/
def operandsDefined (names : List String) (s : String) : Bool :=
  (Stage1.operands s).all fun o =>
    !(documentRefPrefixText.isPrefixOf o) || names.any fun n => (n ++ ":").isPrefixOf o
where documentRefPrefixText : String := "DocumentRef-"

def computeLicenses (byKey : Std.HashMap Term Node) (customIds : Std.HashMap Term String)
    (names : List String) (nodes : List Node) : Std.HashMap Term Lic :=
  let env : LicEnv := { byKey, customIds }
  nodes.foldl (init := ∅) fun m n =>
    if isA n N.licenseClasses then
      let lic :=
        match licBody env 64 [] true n.subject with
        | some (s, r) => if operandsDefined names s then { str := some s, reached := r } else ⟨none, []⟩
        | none => ⟨none, []⟩
      m.insert n.subject lic
    else m

/-- The license of a node, or of one of the two individuals. -/
def Ctx.lic (c : Ctx) (t : Term) : Lic :=
  match c.licenses.get? t with
  | some l => l
  | none =>
    if isNoAssertionLicense t then ⟨some "NOASSERTION", []⟩
    else if isNoneLicense t then ⟨some "NONE", []⟩
    else ⟨none, []⟩

end Bomsmith.Spdx3To2
