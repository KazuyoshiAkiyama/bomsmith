import Lean.Data.Json
import Bomsmith.Convert.Sha256
import Bomsmith.Spdx3.JsonLd

/-! `docs/loss-list.md`, "Canonical text". -/

namespace Bomsmith.LossList

open Lean (Json)

def quoted (s : String) : String :=
  let escaped (c : Char) : String :=
    match c with
    | '"' => "\\\""
    | '\\' => "\\\\"
    | '\n' => "\\n"
    | '\r' => "\\r"
    | '\t' => "\\t"
    | '\x08' => "\\b"
    | '\x0c' => "\\f"
    | c => "\\u00" ++ String.ofList [Nat.digitChar (c.toNat / 16), Nat.digitChar (c.toNat % 16)]
  let plain (c : Char) : Bool := c.toNat ≥ 0x20 && c != '"' && c != '\\'
  "\"" ++ (if s.all plain then s else s.foldl (fun out c => if plain c then out.push c else out ++ escaped c) "") ++ "\""

def withoutRepeats (sorted : List String) : List String :=
  (sorted.foldl (init := (#[] : Array String)) fun out s => if out.back? == some s then out else out.push s).toList

partial def canonicalText : Json → String
  | .null => "null"
  | .bool b => toString b
  | .num n => if n.mantissa == 0 then "0" else Spdx3.JsonLd.decimalText n
  | .str s => quoted s
  | .arr xs => "[" ++ ",".intercalate (withoutRepeats (xs.toList.map canonicalText).mergeSort) ++ "]"
  | .obj kvs => "{" ++ ",".intercalate (kvs.toList.map fun (k, v) => quoted k ++ ":" ++ canonicalText v) ++ "}"

def canonicalDigest (j : Json) : String := Convert.Sha256.digest (canonicalText j).toUTF8

#guard canonicalText (.arr #["b", "a\t\x01\"é", "b", .num ⟨-150, 2⟩, .num ⟨0, 3⟩, .mkObj [("b", .null), ("a", true)]]) ==
  "[\"a\\t\\u0001\\\"é\",\"b\",-1.5,0,{\"a\":true,\"b\":null}]"

end Bomsmith.LossList
