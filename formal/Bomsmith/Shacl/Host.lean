import Bomsmith.Shacl.LicenseExpression
import Bomsmith.Sparql.Expr

/-! The functions that a pack calls: B15, J39, and J40 of `docs/open-questions.md`. -/

namespace Bomsmith.Shacl.Host

open Bomsmith.Rdf Bomsmith.Sparql LicenseExpression

/-- SPDX 2.3 annex F.2. The published pattern of `cpe23` has soft hyphens and line breaks, which are not in this one. -/
def cpe22 : String := "^c[pP][eE]:/[AHOaho]?(:[A-Za-z0-9._~%-]*){0,6}$"
def cpe23 : String := "^cpe:2[.]3:[aho*-](:(((\\?*|\\*?)([a-zA-Z0-9._-]|(\\\\[\\\\*?!\"#$%&'()+,/:;<=>@\\[\\]^`{|}~]))+(\\?*|\\*?))|[*-])){5}(:(([a-zA-Z]{2,3}(-([a-zA-Z]{2}|[0-9]{3}))?)|[*-]))(:(((\\?*|\\*?)([a-zA-Z0-9._-]|(\\\\[\\\\*?!\"#$%&'()+,/:;<=>@\\[\\]^`{|}~]))+(\\?*|\\*?))|[*-])){4}$"

/-- `docs/specification/lenient-ABNF-grammar.md` of https://github.com/package-url/purl-spec at commit 7c32581. -/
def purl : String := "^pkg:/*[A-Za-z][A-Za-z0-9.-]*/([^?#]*/)?[^/?#@]+/*(@[^?#]*)?(\\?([A-Za-z][A-Za-z0-9._-]*(=[^&#]*)?)?(&([A-Za-z][A-Za-z0-9._-]*(=[^&#]*)?)?)*)?(#[^\\x00]*)?$"

def semver : String := "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*)?(\\+[0-9a-zA-Z-]+(\\.[0-9a-zA-Z-]+)*)?$"

#guard [cpe22, cpe23, purl, semver].all fun p => (Generated.patterns.lookup p).isSome

def algorithmPrefix : String := "https://spdx.org/rdf/3.0.1/terms/Core/HashAlgorithm/"

def fixedDigestDigits : List (String × Nat) := [
  ("adler32", 8), ("md2", 32), ("md4", 32), ("md5", 32), ("sha1", 40),
  ("blake2b256", 64), ("blake2b384", 96), ("blake2b512", 128),
  ("sha224", 56), ("sha256", 64), ("sha384", 96), ("sha512", 128),
  ("sha3_224", 56), ("sha3_256", 64), ("sha3_384", 96), ("sha3_512", 128)]

def digits (algorithm : String) : Nat :=
  ((fixedDigestDigits.find? (algorithmPrefix ++ ·.1 == algorithm)).map (·.2)).getD 0

def isHex (c : Char) : Bool := c.isDigit || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

def host1 (name : String) (a : Term) : Option Term := do
  let s ← Term.string? a
  match name with
  | "purl.valid" => return Term.ofBool (← matchesWhole purl s)
  | "cpe.valid" => return Term.ofBool ((← matchesWhole cpe22 s) || (← matchesWhole cpe23 s))
  | "semver.valid" => return Term.ofBool (← matchesWhole semver s)
  | "license.valid" => return Term.ofBool (valid s)
  | "license.problem" => return Term.ofString (problem s)
  | "hash.digits" => return .literal (toString (digits s)) (xsd "integer") none
  | _ => none

def host2 (sets : List (String × List String)) (name : String) (a b : Term) : Option Term := do
  let s ← Term.string? a
  let t ← Term.string? b
  match name with
  | "hash.valid" => return Term.ofBool (t.length == digits s && t.all isHex)
  | "license.within" => return Term.ofBool (within s t)
  | "set.contains" => return Term.ofBool ((← sets.lookup s).contains t)
  | _ => none

def env (sets : List (String × List String)) : Env :=
  { host1, host2 := host2 sets, matchesPattern := matchesWhole }

end Bomsmith.Shacl.Host
