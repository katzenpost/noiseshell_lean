/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # Protocol instances and their Noise protocol strings (spec section 1)

A protocol instance names the handshake's primitives: `kind = "pqnoise"` selects `pqXX` over a
KEM, `kind = "noise"` selects `XX` over a NIKE, both with a cipher and a hash. Its canonical
string is Noise's own convention, `Noise_<pattern>_<scheme>_<cipher>_<hash>`, with the scheme
spelled as hpqc's registry spells it; lookups ignore case.

`kemNames` and `nikeNames` are hpqc's registries as noiseshell_go builds them (hpqc
`v0.0.97-0.20261211205942-8a19ffd628e9`, printed by `kem/schemes.All()` and
`nike/schemes.All()`), so that this implementation spells and accepts every name Go does. Which of
them this implementation can run is `Schemes.supported`. -/

namespace Noisesh

inductive Kind where
  | pqnoise
  | noise
  deriving DecidableEq, Repr

def Kind.name : Kind → String
  | .pqnoise => "pqnoise"
  | .noise => "noise"

/-- The handshake pattern a kind selects (PLAN D7). -/
def Kind.pattern : Kind → String
  | .pqnoise => "pqXX"
  | .noise => "XX"

inductive CipherName where
  | chaChaPoly
  | aesGCM
  deriving DecidableEq, Repr

def CipherName.name : CipherName → String
  | .chaChaPoly => "ChaChaPoly"
  | .aesGCM => "AESGCM"

def CipherName.all : List CipherName := [.chaChaPoly, .aesGCM]

inductive HashName where
  | blake2b
  | blake2s
  | sha256
  | sha512
  deriving DecidableEq, Repr

def HashName.name : HashName → String
  | .blake2b => "BLAKE2b"
  | .blake2s => "BLAKE2s"
  | .sha256 => "SHA256"
  | .sha512 => "SHA512"

def HashName.all : List HashName := [.blake2b, .blake2s, .sha256, .sha512]

/-- hpqc's KEM registry, in its order. -/
def kemNames : List String :=
  ["x25519", "x448", "MLKEM512", "MLKEM768", "MLKEM1024", "sntrup761", "sntrup4591761", "HQC-128",
   "HQC-192", "HQC-256", "FrodoKEM-640-SHAKE", "mceliece348864", "mceliece348864f",
   "mceliece460896", "mceliece460896f", "mceliece6688128", "mceliece6688128f", "mceliece6960119",
   "mceliece6960119f", "mceliece8192128", "mceliece8192128f", "XWING", "Kyber768-X25519",
   "MLKEM512-X25519", "MLKEM768-X25519", "MLKEM1024-X25519", "MLKEM1024-X448", "HQC-128-X25519",
   "HQC-192-X25519", "HQC-256-X25519", "HQC-256-X448", "MLKEM768-X25519-HQC",
   "FrodoKEM-640-SHAKE-X448", "sntrup761-X25519", "sntrup761-X448", "sntrup4591761-X448",
   "mceliece348864-X25519", "mceliece348864f-X25519", "mceliece460896-X25519",
   "mceliece460896f-X25519", "mceliece6688128-X25519", "mceliece6688128f-X25519",
   "mceliece6960119-X25519", "mceliece6960119f-X25519", "mceliece8192128-X25519",
   "mceliece8192128f-X25519", "MLKEM768-mceliece348864-X25519", "ctidh511", "ctidh512",
   "ctidh1024", "ctidh2048", "CTIDH512-X25519", "CTIDH1024-X448", "X448-CTIDH1024-sntrup761-HQC128",
   "X448-CTIDH1024-sntrup761-HQC192", "X448-CTIDH1024-sntrup761-HQC256"]

/-- hpqc's NIKE registry, in its order. -/
def nikeNames : List String :=
  ["x25519", "x448", "ctidh511", "ctidh512", "ctidh1024", "ctidh2048", "CTIDH512-X25519",
   "CTIDH512-X448", "CTIDH1024-X25519", "X25519-CTIDH1024", "CTIDH1024-X448", "CTIDH2048-X448"]

/-- The canonical spelling of `name` in `names`, ignoring case. -/
def canonicalIn (names : List String) (name : String) : Option String :=
  names.find? (·.toLower == name.toLower)

/-- A protocol instance: the `[protocol]` table of the spec, with its scheme already resolved to
a KEM (`pqnoise`) or a NIKE (`noise`) name. `name` is a label, not part of the wire identity. -/
structure Instance where
  name : String := ""
  kind : Kind
  scheme : String
  cipher : CipherName
  hash : HashName
  deriving DecidableEq, Repr

/-- The registry the instance's scheme comes from. -/
def Kind.registry : Kind → List String
  | .pqnoise => kemNames
  | .noise => nikeNames

def Kind.schemeField : Kind → String
  | .pqnoise => "kem"
  | .noise => "nike"

/-- The instance with its scheme spelled canonically, or why it is invalid. -/
def Instance.validate (i : Instance) : Except String Instance :=
  match canonicalIn i.kind.registry i.scheme with
  | some s => pure { i with scheme := s }
  | none => throw s!"protocol: unknown {i.kind.schemeField} {i.scheme.quote}; valid: {", ".intercalate i.kind.registry}"

/-- The canonical protocol string, `Noise_<pattern>_<scheme>_<cipher>_<hash>`. -/
def Instance.protocolString (i : Instance) : Except String String := do
  let i ← i.validate
  return s!"Noise_{i.kind.pattern}_{i.scheme}_{i.cipher.name}_{i.hash.name}"

/-- The instance a canonical protocol string names; only `pqXX` and `XX` are accepted. Cipher and
hash names must be spelled exactly; scheme names are looked up ignoring case. -/
def Instance.parse (name s : String) : Except String Instance := do
  let [noise, pat, scheme, c, h] := s.splitOn "_"
    | throw s!"protocol: {s.quote} is not Noise_<pattern>_<scheme>_<cipher>_<hash>"
  unless noise == "Noise" do throw s!"protocol: {s.quote} does not start with Noise_"
  let kind ← match pat with
    | "pqXX" => pure Kind.pqnoise
    | "XX" => pure Kind.noise
    | _ => throw s!"protocol: pattern {pat.quote} is not selectable; want pqXX or XX"
  let some cipher := CipherName.all.find? (·.name == c) | throw s!"protocol: unknown cipher {c.quote}"
  let some hash := HashName.all.find? (·.name == h) | throw s!"protocol: unknown hash {h.quote}"
  Instance.validate { name, kind, scheme, cipher, hash }

end Noisesh
