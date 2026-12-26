namespace Bomsmith

inductive Regex where
  | none
  | empty
  | char (ranges : List (Nat × Nat))
  | seq (a b : Regex)
  | alt (a b : Regex)
  | star (a : Regex)
  deriving Repr, Inhabited, DecidableEq

namespace Regex

def inRanges (rs : List (Nat × Nat)) (c : Char) : Bool := rs.any fun (lo, hi) => lo ≤ c.toNat && c.toNat ≤ hi

inductive Matches : Regex → List Char → Prop where
  | empty : Matches .empty []
  | char {rs c} : inRanges rs c = true → Matches (.char rs) [c]
  | seq {a b s t} : Matches a s → Matches b t → Matches (.seq a b) (s ++ t)
  | left {a b s} : Matches a s → Matches (.alt a b) s
  | right {a b s} : Matches b s → Matches (.alt a b) s
  | done {a} : Matches (.star a) []
  | more {a s t} : Matches a s → Matches (.star a) t → Matches (.star a) (s ++ t)

def rep (a : Regex) : Nat → Regex
  | 0 => .empty
  | n + 1 => .seq a (a.rep n)

def upTo (a : Regex) : Nat → Regex
  | 0 => .empty
  | n + 1 => .alt .empty (.seq a (a.upTo n))

def nullable : Regex → Bool
  | .none | .char _ => false
  | .empty | .star _ => true
  | .seq a b => a.nullable && b.nullable
  | .alt a b => a.nullable || b.nullable

def mkSeq : Regex → Regex → Regex
  | .none, _ => .none
  | .empty, b => b
  | a, b => .seq a b

def mkAlt : Regex → Regex → Regex
  | .none, b => b
  | a, .none => a
  | a, b => .alt a b

def deriv (c : Char) : Regex → Regex
  | .none | .empty => .none
  | .char rs => if inRanges rs c then .empty else .none
  | .seq a b => if a.nullable then mkAlt (mkSeq (a.deriv c) b) (b.deriv c) else mkSeq (a.deriv c) b
  | .alt a b => mkAlt (a.deriv c) (b.deriv c)
  | .star a => mkSeq (a.deriv c) (.star a)

def accepts (r : Regex) (s : String) : Bool := (s.toList.foldl (fun r c => r.deriv c) r).nullable

end Regex
end Bomsmith
