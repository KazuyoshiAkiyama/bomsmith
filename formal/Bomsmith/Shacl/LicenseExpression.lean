import Std.Data.HashSet
import Bomsmith.Generated.LicenseIds
import Bomsmith.Generated.Patterns

/-! SPDX license expressions: SPDX 3.0.1, annex "SPDX license expressions". -/

namespace Bomsmith.LicenseExpression

inductive Token where
  | openParen | closeParen | and | or | with
  | word (text : String)
  deriving Repr, Inhabited, DecidableEq

structure Names where
  isLicense : String → Bool
  isAddition : String → Bool

inductive IsExpression (names : Names) : List Token → Prop where
  | simple {s} : names.isLicense s = true → IsExpression names [.word s]
  | withAddition {s a} : names.isLicense s = true → names.isAddition a = true → IsExpression names [.word s, .with, .word a]
  | and {a b} : IsExpression names a → IsExpression names b → IsExpression names (a ++ .and :: b)
  | or {a b} : IsExpression names a → IsExpression names b → IsExpression names (a ++ .or :: b)
  | paren {a} : IsExpression names a → IsExpression names (.openParen :: (a ++ [.closeParen]))

mutual
def operand (names : Names) (depth : Nat) : List Token → Bool
  | .openParen :: ts => operand names (depth + 1) ts
  | .word s :: .with :: .word a :: ts => names.isLicense s && names.isAddition a && operator names depth ts
  | .word s :: ts => names.isLicense s && operator names depth ts
  | _ => false
termination_by ts => ts.length

def operator (names : Names) (depth : Nat) : List Token → Bool
  | [] => depth == 0
  | .and :: ts => operand names depth ts
  | .or :: ts => operand names depth ts
  | .closeParen :: ts => depth != 0 && operator names (depth - 1) ts
  | _ => false
termination_by ts => ts.length
end

def token (s : String) : Token :=
  if s = "AND" ∨ s = "and" then .and
  else if s = "OR" ∨ s = "or" then .or
  else if s = "WITH" ∨ s = "with" then .with
  else .word s

def tokens (text : String) : List Token :=
  let flush (word : List Char) (rest : List Token) : List Token :=
    if word.isEmpty then rest else token (String.ofList word) :: rest
  let rec go : List Char → List Char → List Token
    | [], word => flush word.reverse []
    | c :: cs, word =>
      if c = '(' then flush word.reverse (.openParen :: go cs [])
      else if c = ')' then flush word.reverse (.closeParen :: go cs [])
      else if c.isWhitespace then flush word.reverse (go cs [])
      else go cs (c :: word)
  go text.toList []

def matchesWhole (pattern text : String) : Option Bool := (Generated.patterns.lookup pattern).map (·.accepts text)

def licenseRef : String := "^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$"
def additionRef : String := "^(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$"

#guard [licenseRef, additionRef].all fun p => (Generated.patterns.lookup p).isSome

def lowerCase (ids : List String) : Std.HashSet String := .ofList (ids.map String.toLower)

def licenses : Std.HashSet String := lowerCase Generated.licenseIds
def exceptions : Std.HashSet String := lowerCase Generated.exceptionIds

def spdxNames : Names where
  isLicense s :=
    licenses.contains s.toLower || (s.endsWith "+" && licenses.contains (s.dropEnd 1).toString.toLower) ||
      matchesWhole licenseRef s == some true
  isAddition s :=
    exceptions.contains s.toLower || matchesWhole additionRef s == some true

def valid (text : String) : Bool := operand spdxNames 0 (tokens text)

def reason (text : String) : String :=
  let unknown := (tokens text).findSome? fun
    | .word s => if spdxNames.isLicense s || spdxNames.isAddition s then none else some s
    | _ => none
  match unknown with
  | some s => s!"unknown identifier {s}"
  | none => "syntax error"

def problem (text : String) : String := if valid text then "" else reason text

def within (text allowed : String) : Bool :=
  let allowed := lowerCase ((allowed.splitToList (fun c => c == ' ' || c == ',')).filter (!·.isEmpty))
  valid text && (tokens text).all fun
    | .word s => spdxNames.isAddition s || allowed.contains s.toLower
    | _ => true

end Bomsmith.LicenseExpression
