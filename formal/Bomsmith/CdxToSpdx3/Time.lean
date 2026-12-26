/-!
RFC 3339 times as the `created` of SPDX 3.0.1 writes them: UTC, whole seconds, and `Z`.
-/

namespace Bomsmith.CdxToSpdx3

def daysSinceMarchOfYear0 (y m d : Nat) : Nat :=
  let y := if m ≤ 2 then y - 1 else y
  let m := if m ≤ 2 then m + 9 else m - 3
  365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + (d - 1)

def dateOf (n : Nat) : Nat × Nat × Nat :=
  let era := n / 146097
  let doe := n % 146097
  let yoe := (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  let doy := doe - (365 * yoe + yoe / 4 - yoe / 100)
  let mp := (5 * doy + 2) / 153
  let m := if mp < 10 then mp + 3 else mp - 9
  (yoe + 400 * era + (if m ≤ 2 then 1 else 0), m, doy - (153 * mp + 2) / 5 + 1)

def digits (cs : List Char) : Option Nat :=
  if !cs.isEmpty && cs.all Char.isDigit then (String.ofList cs).toNat? else none

def pad (width n : Nat) : String :=
  let s := toString n
  String.ofList (List.replicate (width - s.length) '0') ++ s

def offsetMinutes : List Char → Option Int
  | ['Z'] | ['z'] => some 0
  | [sign, h1, h2, ':', m1, m2] => do
    let h ← digits [h1, h2]
    let m ← digits [m1, m2]
    guard (h < 24 && m < 60)
    match sign with
    | '+' => some (h * 60 + m)
    | '-' => some (-(h * 60 + m : Int))
    | _ => none
  | _ => none

def dropFraction : List Char → Option (List Char)
  | '.' :: cs =>
    let rest := cs.dropWhile Char.isDigit
    if rest.length < cs.length then some rest else none
  | cs => some cs

def toUtc (s : String) : Option String :=
  match s.toList with
  | y1 :: y2 :: y3 :: y4 :: '-' :: m1 :: m2 :: '-' :: d1 :: d2 :: t :: h1 :: h2 :: ':' :: n1 :: n2 ::
      ':' :: s1 :: s2 :: rest => do
    let y ← digits [y1, y2, y3, y4]
    let mo ← digits [m1, m2]
    let d ← digits [d1, d2]
    let h ← digits [h1, h2]
    let mi ← digits [n1, n2]
    let sec ← digits [s1, s2]
    guard ((t == 'T' || t == 't') && 1 ≤ y && 1 ≤ mo && mo ≤ 12 && 1 ≤ d && h < 24 && mi < 60 && sec ≤ 60)
    guard (dateOf (daysSinceMarchOfYear0 y mo d) == (y, mo, d))
    let offset ← offsetMinutes (← dropFraction rest)
    let minutes := ((daysSinceMarchOfYear0 y mo d * 1440 + h * 60 + mi : Nat) : Int) - offset
    let minutes := minutes.toNat
    let (y, mo, d) := dateOf (minutes / 1440)
    guard (1 ≤ y && y ≤ 9999)
    some s!"{pad 4 y}-{pad 2 mo}-{pad 2 d}T{pad 2 (minutes % 1440 / 60)}:{pad 2 (minutes % 60)}:{pad 2 (min sec 59)}Z"
  | _ => none

end Bomsmith.CdxToSpdx3
