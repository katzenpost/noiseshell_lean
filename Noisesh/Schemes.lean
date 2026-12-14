/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Uproar.Suites
import Cryptlib.Primitives.KEM.Schemes
import Noisesh.Instance

/-! # The hpqc schemes this implementation runs

hpqc names many schemes (`kemNames`, `nikeNames`); Cryptlib implements few of them. This module
binds the ones it has to the names and byte layouts hpqc uses, so that keys and handshakes
match noiseshell_go's byte for byte:

- `x25519`, the NIKE: a private key is the raw 32 bytes, as hpqc's `x25519` marshals it.
- `MLKEM768-X25519`, the KEM: hpqc's split-PRF combiner of its X25519 KEM adapter and ML-KEM-768,
  in that order. Cryptlib's `kemMLKEM768X25519Blake2b` is that construction (hpqc's
  `kem/combiner/lean_vectors_test.go` checks Cryptlib's vectors). A key pair comes from hpqc's
  96-byte `DeriveKeyPair` seed: the first 32 bytes are the adapter's, which takes the X25519
  private key from BLAKE2b-XOF(BLAKE2b-256(seed)); the other 64 are ML-KEM's `d ‖ z`. -/

namespace Noisesh.Schemes

open Uproar
open Cryptlib.Primitives
open Cryptlib.Util.Bytes (ofVector)

def x25519 : DH := ⟨NIKE.X25519_montgomery_ladder.LadderScheme, "x25519"⟩

def mlkem768X25519 : KEMFn := ⟨KEM.kemMLKEM768X25519Blake2b, "MLKEM768-X25519"⟩

/-- The KEMs this implementation runs, by canonical hpqc name. -/
def kems : List KEMFn := [mlkem768X25519]

/-- The NIKEs this implementation runs, by canonical hpqc name. -/
def nikes : List DH := [x25519]

def kem? (name : String) : Option KEMFn := kems.find? (·.name == name)

def nike? (name : String) : Option DH := nikes.find? (·.name == name)

/-- Whether this implementation runs an instance's scheme. -/
def supported (i : Instance) : Bool :=
  match i.kind with
  | .pqnoise => (kem? i.scheme).isSome
  | .noise => (nike? i.scheme).isSome

/-- hpqc's `SeedSize` of the KEMs here. -/
def kemSeedSize : Nat := 96

private def zeros (n : Nat) : ByteArray := ⟨Array.replicate n 0⟩

/-- The private key bytes, as `mlkem768X25519` decodes them, of the key pair hpqc's
`DeriveKeyPair` makes from `seed`. ML-KEM's part is `ek ‖ d ‖ z` with `ek` re-derived on use, so
it is left zero here. -/
def mlkem768X25519PrivateOfSeed (seed : ByteArray) : Except String ByteArray := do
  unless seed.size == kemSeedSize do throw s!"MLKEM768-X25519 seed is {seed.size} bytes, want 96"
  let x := Hash.Blake2b.xof ByteArray.empty 0 32 (ofVector (Hash.Blake2b.hash256 (seed.extract 0 32)))
  return x ++ zeros KEM.MLKEM768.params.publicKeyBytes ++ seed.extract 32 96

/-- The key pair hpqc derives from a KEM seed, for a KEM this implementation runs. -/
def kemKeyPairOfSeed (k : KEMFn) (seed : ByteArray) : Except String KeyPair := do
  unless k.name == mlkem768X25519.name do throw s!"{k.name}: no seed derivation"
  let priv ← mlkem768X25519PrivateOfSeed seed
  match k.ofPrivate priv with
  | .ok kp => pure kp
  | .error _ => throw s!"{k.name}: bad private key"

/-- The public key of a NIKE private key. -/
def nikeKeyPair (d : DH) (priv : ByteArray) : Except String KeyPair :=
  match d.ofPrivate priv with
  | .ok kp => pure kp
  | .error _ => throw s!"{d.name}: private key is {priv.size} bytes, want {d.nike.privateKeySize}"

end Noisesh.Schemes
