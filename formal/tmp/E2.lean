import Bomsmith.Proofs.TagValue.Lex
open Bomsmith.Spdx2.Json
namespace Bomsmith.Spdx2.TagValue

def withPkg (st : St) (q : Package) : St := { st with cur := .package q }

set_option profiler true in
theorem step_PackageVersion (st : St) (q : Package) (v : String) (n : Nat) :
    step (withPkg st q) n ⟨"PackageVersion", v⟩ = withPkg st { q with versionInfo := some v } := by
  rfl

set_option profiler true in
theorem step_ValidUntilDate (st : St) (q : Package) (v : String) (n : Nat) :
    step (withPkg st q) n ⟨"ValidUntilDate", v⟩ = withPkg st { q with validUntilDate := some v } := rfl

set_option profiler true in
theorem step_Checksum (st : St) (q : Package) (v : String) (n : Nat) (c : Checksum) (h : checksumOf v.toList = some c) :
    step (withPkg st q) n ⟨"PackageChecksum", v⟩ = withPkg st { q with checksums := q.checksums ++ [c] } := by
  show (match checksumOf v.toList with
    | some c => withPkg st { q with checksums := q.checksums ++ [c] }
    | none => (withPkg st q).warn n s!"malformed PackageChecksum `{v}`; it is not read") = _
  rw [h]
