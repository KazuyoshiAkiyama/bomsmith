import Bomsmith.Generated.Model

/-!
P1 E0: the enumeration tables of `docs/mapping/spdx2-spdx3.md` as data:
`primaryPackagePurpose` (§3), external reference types (§4) and file types
(§5). SPDX 2.3 values are those of clauses 7.21, 7.24 and 8.3
(https://github.com/spdx/spdx-spec tag `v2.3`); the SPDX 3 side names members
of the generated vocabularies only.
-/

namespace Bomsmith.Mapping

open Bomsmith.Model

/-! ### `primaryPackagePurpose` (§3) -/

/-- SPDX 2.3 `primaryPackagePurpose` (7.24). `OPERATING-SYSTEM` is the
spelling written (open question B20); readers also accept `OPERATING_SYSTEM`. -/
inductive Purpose2 where
  | «APPLICATION» | «FRAMEWORK» | «LIBRARY» | «CONTAINER» | «OPERATING-SYSTEM» | «DEVICE»
  | «FIRMWARE» | «SOURCE» | «ARCHIVE» | «FILE» | «INSTALL» | «OTHER»
  deriving DecidableEq, Repr, Inhabited

def Purpose2.all : List Purpose2 :=
  [.«APPLICATION», .«FRAMEWORK», .«LIBRARY», .«CONTAINER», .«OPERATING-SYSTEM», .«DEVICE»,
   .«FIRMWARE», .«SOURCE», .«ARCHIVE», .«FILE», .«INSTALL», .«OTHER»]

open V.software_SoftwarePurpose in
/-- §3, the table below the package table, in its order. -/
def Purpose2.toSpdx3 : Purpose2 → V.software_SoftwarePurpose
  | .«APPLICATION» => .«application»
  | .«FRAMEWORK» => .«framework»
  | .«LIBRARY» => .«library»
  | .«CONTAINER» => .«container»
  | .«OPERATING-SYSTEM» => .«operatingSystem»
  | .«DEVICE» => .«device»
  | .«FIRMWARE» => .«firmware»
  | .«SOURCE» => .«source»
  | .«ARCHIVE» => .«archive»
  | .«FILE» => .«file»
  | .«INSTALL» => .«install»
  | .«OTHER» => .«other»

def Purpose2.ofSpdx3 (p : V.software_SoftwarePurpose) : Option Purpose2 :=
  Purpose2.all.find? (·.toSpdx3 == p)

theorem Purpose2.mem_all (a : Purpose2) : a ∈ Purpose2.all := by cases a <;> decide

/-- Every purpose comes back as itself. -/
theorem Purpose2.ofSpdx3_toSpdx3 (a : Purpose2) : Purpose2.ofSpdx3 a.toSpdx3 = some a := by
  cases a <;> decide

/-! ### External reference types (§4) -/

/-- SPDX 2.3 `referenceCategory` (7.21). -/
inductive RefCategory where
  | «SECURITY» | «PACKAGE-MANAGER» | «PERSISTENT-ID» | «OTHER»
  deriving DecidableEq, Repr, Inhabited

/-- What an SPDX 2.3 external reference becomes in SPDX 3 (§4). -/
inductive RefTarget where
  | identifier (t : V.ExternalIdentifierType)
  | content (t : V.software_ContentIdentifierType)
  | reference (t : V.ExternalRefType)
  /-- `externalRef` of type `other`, with the loss `spdx2-to-spdx3/external-ref-type`. -/
  | other
  deriving DecidableEq, Repr, Inhabited

/-- The `referenceType`s that §4 names, with the category written for them
(Annex F of SPDX 2.3 lists the types and their categories). -/
def RefTarget.known : List (String × RefCategory × RefTarget) :=
  [("purl", .«PACKAGE-MANAGER», .identifier .«packageUrl»),
   ("cpe22Type", .«SECURITY», .identifier .«cpe22»),
   ("cpe23Type", .«SECURITY», .identifier .«cpe23»),
   ("swid", .«SECURITY», .identifier .«swid»),
   ("gitoid", .«PERSISTENT-ID», .content .«gitoid»),
   ("swh", .«PERSISTENT-ID», .content .«swhid»),
   ("advisory", .«SECURITY», .reference .«securityAdvisory»),
   ("fix", .«SECURITY», .reference .«securityFix»),
   ("url", .«SECURITY», .reference .«securityOther»),
   ("maven-central", .«PACKAGE-MANAGER», .reference .«mavenCentral»),
   ("npm", .«PACKAGE-MANAGER», .reference .«npm»),
   ("nuget", .«PACKAGE-MANAGER», .reference .«nuget»),
   ("bower", .«PACKAGE-MANAGER», .reference .«bower»)]

/-- §4, SPDX 2.3 → SPDX 3: a type outside the table is `other`. -/
def RefTarget.ofType2 (t : String) : RefTarget :=
  match RefTarget.known.find? (·.1 == t) with
  | some (_, _, r) => r
  | none => .other

/-- SPDX 3 → SPDX 2.3: the category and type written back. -/
def RefTarget.toType2 (r : RefTarget) : Option (RefCategory × String) :=
  (RefTarget.known.find? (·.2.2 == r)).map fun (t, c, _) => (c, t)

/-- The SPDX 3 targets of the table are all different, so every known type
comes back as itself, with its category. -/
theorem RefTarget.toType2_ofType2 :
    ∀ k ∈ RefTarget.known, (RefTarget.ofType2 k.1).toType2 = some (k.2.1, k.1) := by
  decide

/-! ### File types (§5) -/

/-- SPDX 2.3 `fileTypes` (8.3). -/
inductive FileType2 where
  | «SOURCE» | «BINARY» | «ARCHIVE» | «APPLICATION» | «AUDIO» | «IMAGE» | «TEXT» | «VIDEO»
  | «DOCUMENTATION» | «SPDX» | «OTHER»
  deriving DecidableEq, Repr, Inhabited

def FileType2.all : List FileType2 :=
  [.«SOURCE», .«BINARY», .«ARCHIVE», .«APPLICATION», .«AUDIO», .«IMAGE», .«TEXT», .«VIDEO»,
   .«DOCUMENTATION», .«SPDX», .«OTHER»]

/-- Where a file type goes in SPDX 3: a purpose or a content type (§5). -/
inductive FileTarget where
  | purpose (p : V.software_SoftwarePurpose)
  | contentType (mediaType : String)
  deriving DecidableEq, Repr, Inhabited

open V.software_SoftwarePurpose in
/-- §5, the table below the file table, in its order. -/
def FileType2.toSpdx3 : FileType2 → FileTarget
  | .«ARCHIVE» => .purpose .«archive»
  | .«BINARY» => .contentType "application/octet-stream"
  | .«SOURCE» => .purpose .«source»
  | .«TEXT» => .contentType "text/plain"
  | .«APPLICATION» => .purpose .«application»
  | .«AUDIO» => .contentType "audio/*"
  | .«IMAGE» => .contentType "image/*"
  | .«VIDEO» => .contentType "video/*"
  | .«DOCUMENTATION» => .purpose .«documentation»
  | .«SPDX» => .contentType "text/spdx"
  | .«OTHER» => .purpose .«other»

def FileType2.ofSpdx3 (t : FileTarget) : Option FileType2 :=
  FileType2.all.find? (·.toSpdx3 == t)

theorem FileType2.mem_all (a : FileType2) : a ∈ FileType2.all := by cases a <;> decide

/-- Every file type comes back as itself. -/
theorem FileType2.ofSpdx3_toSpdx3 (a : FileType2) : FileType2.ofSpdx3 a.toSpdx3 = some a := by
  cases a <;> decide

/-! ### Checksum algorithms (§5, added 2026-12-03) -/

/-- SPDX 2.3 checksum algorithms (7.10). -/
inductive Hash2 where
  | «ADLER32» | «BLAKE2b-256» | «BLAKE2b-384» | «BLAKE2b-512» | «BLAKE3» | «MD2» | «MD4» | «MD5»
  | «MD6» | «SHA1» | «SHA224» | «SHA256» | «SHA3-256» | «SHA3-384» | «SHA3-512» | «SHA384»
  | «SHA512»
  deriving DecidableEq, Repr, Inhabited

def Hash2.all : List Hash2 :=
  [.«ADLER32», .«BLAKE2b-256», .«BLAKE2b-384», .«BLAKE2b-512», .«BLAKE3», .«MD2», .«MD4», .«MD5»,
   .«MD6», .«SHA1», .«SHA224», .«SHA256», .«SHA3-256», .«SHA3-384», .«SHA3-512», .«SHA384»,
   .«SHA512»]

open V.HashAlgorithm in
/-- §5, the checksum algorithm table. -/
def Hash2.toSpdx3 : Hash2 → V.HashAlgorithm
  | .«ADLER32» => .«adler32»
  | .«BLAKE2b-256» => .«blake2b256»
  | .«BLAKE2b-384» => .«blake2b384»
  | .«BLAKE2b-512» => .«blake2b512»
  | .«BLAKE3» => .«blake3»
  | .«MD2» => .«md2»
  | .«MD4» => .«md4»
  | .«MD5» => .«md5»
  | .«MD6» => .«md6»
  | .«SHA1» => .«sha1»
  | .«SHA224» => .«sha224»
  | .«SHA256» => .«sha256»
  | .«SHA3-256» => .«sha3_256»
  | .«SHA3-384» => .«sha3_384»
  | .«SHA3-512» => .«sha3_512»
  | .«SHA384» => .«sha384»
  | .«SHA512» => .«sha512»

def Hash2.ofSpdx3 (h : V.HashAlgorithm) : Option Hash2 := Hash2.all.find? (·.toSpdx3 == h)

theorem Hash2.mem_all (a : Hash2) : a ∈ Hash2.all := by cases a <;> decide

/-- Every SPDX 2.3 algorithm comes back as itself. -/
theorem Hash2.ofSpdx3_toSpdx3 (a : Hash2) : Hash2.ofSpdx3 a.toSpdx3 = some a := by
  cases a <;> decide

/-- The SPDX 3 algorithms with no SPDX 2.3 form are exactly these five. -/
theorem Hash2.ofSpdx3_eq_none (h : V.HashAlgorithm) :
    Hash2.ofSpdx3 h = none ↔ h ∈ [.«sha3_224», .«crystalsDilithium», .«crystalsKyber», .«falcon», .«other»] := by
  cases h <;> decide

end Bomsmith.Mapping
