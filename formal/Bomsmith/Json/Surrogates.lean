import Lean.Data.Json

/-!
A `\u` escape of a surrogate with no partner names no Unicode character (RFC 8259 section 8.2,
https://www.rfc-editor.org/rfc/rfc8259#section-8.2). `Lean.Json.parse` reads U+FFFD in its place.
-/

namespace Bomsmith.Json

open Lean (Json)

def isBackslash (b : ByteArray) (i : Nat) : Bool := i < b.size && b.get! i == '\\'.toUInt8

def hexAt (b : ByteArray) (i : Nat) : Option Nat :=
  if i + 4 ≤ b.size then
    (List.range 4).foldlM (init := 0) fun v k =>
      let c := Char.ofNat (b.get! (i + k)).toNat
      if c.isDigit then some (16 * v + (c.toNat - '0'.toNat))
      else if 'a' ≤ c && c ≤ 'f' then some (16 * v + (c.toNat - 'a'.toNat + 10))
      else if 'A' ≤ c && c ≤ 'F' then some (16 * v + (c.toNat - 'A'.toNat + 10))
      else none
  else none

def unicodeEscapeAt (b : ByteArray) (i : Nat) : Option Nat :=
  if isBackslash b i && i + 1 < b.size && b.get! (i + 1) == 'u'.toUInt8 then hexAt b (i + 2) else none

partial def loneSurrogateOffsets (b : ByteArray) (i : Nat := 0) (out : Array Nat := #[]) : Array Nat :=
  if i ≥ b.size then out
  else if !isBackslash b i then loneSurrogateOffsets b (i + 1) out
  else match unicodeEscapeAt b i with
    | none => loneSurrogateOffsets b (i + 2) out
    | some v =>
      if v < 0xD800 || 0xE000 ≤ v then loneSurrogateOffsets b (i + 6) out
      else if v < 0xDC00 && (unicodeEscapeAt b (i + 6)).any (fun w => 0xDC00 ≤ w && w < 0xE000) then
        loneSurrogateOffsets b (i + 12) out
      else loneSurrogateOffsets b (i + 6) (out.push i)

def replaceBytesAt (b : ByteArray) (offsets : Array Nat) (new : ByteArray) : ByteArray :=
  let (out, last) := offsets.foldl (init := (ByteArray.empty, 0)) fun (out, last) i =>
    (out ++ b.extract last i ++ new, i + 1)
  out ++ b.extract last b.size

/-- A private use character that the text holds neither as a character nor as an escape. -/
def unusedMark? (text : String) : Option Char :=
  let lower := text.toLower
  ((List.range 0x1900).map (Char.ofNat <| 0xE000 + ·)).find? fun c =>
    !text.contains c && !lower.contains ("\\u" ++ String.ofList (Nat.toDigits 16 c.toNat))

partial def replaceMark (mark : Char) : Json → Json
  | .str s => .str (s.replace mark "\\")
  | .arr xs => .arr (xs.map (replaceMark mark))
  | .obj kvs => Json.mkObj (kvs.toList.map fun (k, v) => (k.replace mark "\\", replaceMark mark v))
  | x => x

partial def markedDifferences (path : String) (read marked : Json) : List (String × Json) :=
  match read, marked with
  | .str s, .str t => if s == t then [] else [(path, marked)]
  | .arr xs, .arr ys => (xs.toList.zip ys.toList).zipIdx.flatMap fun ((x, y), i) => markedDifferences s!"{path}/{i}" x y
  | .obj xs, .obj ys => ys.toList.flatMap fun (k, y) =>
    let here := path ++ "/" ++ (k.replace "~" "~0").replace "/" "~1"
    match xs.get? k with
    | some x => markedDifferences here x y
    | none => [(here, y)]
  | _, _ => []

def loneSurrogateParts (text : String) (read : Json) : List (String × Json) :=
  let bytes := text.toUTF8
  let offsets := loneSurrogateOffsets bytes
  if offsets.isEmpty then []
  else
    let parts : Option (List (String × Json)) := do
      let mark ← unusedMark? text
      let marked ← (Json.parse (← String.fromUTF8? (replaceBytesAt bytes offsets mark.toString.toUTF8))).toOption
      return (markedDifferences "" read marked).map fun (path, v) => (path.replace mark "\\", replaceMark mark v)
    match parts.getD [] with
    | [] => [("", .null)]
    | parts => parts

theorem loneSurrogateParts_eq_nil (text : String) (read : Json) :
    loneSurrogateParts text read = [] ↔ loneSurrogateOffsets text.toUTF8 = #[] := by
  unfold loneSurrogateParts
  simp only []
  split
  · simp_all
  · split <;> simp_all

end Bomsmith.Json
