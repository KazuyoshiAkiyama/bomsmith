/-!
The identifier hash of the conversion (`docs/mapping/spdx2-spdx3.md` §2 and §6
say "a hash"): FNV-1a, 64 bits (http://www.isthe.com/chongo/tech/comp/fnv/), over
the UTF-8 bytes of the fields joined by the byte `0x1F`.
-/

namespace Bomsmith.Convert

def fnv1a64 (fields : List String) : UInt64 :=
  let bytes := (fields.map fun f => f.toUTF8.toList).intersperse [0x1F] |>.flatten
  bytes.foldl (fun h b => (h ^^^ b.toUInt64) * 0x100000001b3) 0xcbf29ce484222325

/-- 16 lowercase hexadecimal digits, zero padded. -/
def hex16 (h : UInt64) : String :=
  let ds := Nat.toDigits 16 h.toNat
  String.ofList (List.replicate (16 - ds.length) '0' ++ ds)

/-- The first 8 digits of `hex16`. -/
def hex8 (h : UInt64) : String := String.ofList ((hex16 h).toList.take 8)

/-- `hex16 (fnv1a64 fields)`. -/
def hash16 (fields : List String) : String := hex16 (fnv1a64 fields)

def hash8 (fields : List String) : String := hex8 (fnv1a64 fields)

end Bomsmith.Convert
