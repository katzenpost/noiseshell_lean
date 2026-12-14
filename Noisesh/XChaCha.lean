/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Cryptlib.Primitives.Cipher.ChaCha20
import Cryptlib.Primitives.Cipher.ChaChaPoly

/-! # XChaCha20-Poly1305

draft-irtf-cfrg-xchacha-03: HChaCha20 turns the key and the first 16 bytes of a 24-byte nonce
into a subkey, and ChaCha20-Poly1305 (RFC 8439) runs under that subkey with the nonce
`0x00000000 ‖ nonce[16..24]`. The key files of the noisesh spec (section 7) seal their private
key with it. Built on Cryptlib's ChaCha20 rounds and ChaCha20-Poly1305; Cryptlib has no
XChaCha of its own yet. -/

namespace Noisesh.XChaCha

open Cryptlib.Primitives.Cipher

abbrev Key := Vector UInt8 32
abbrev Nonce := Vector UInt8 24

private def le32 {n : Nat} (b : Vector UInt8 n) (i : Nat) : UInt32 :=
  b[i]!.toUInt32 ||| (b[i + 1]!.toUInt32 <<< 8) ||| (b[i + 2]!.toUInt32 <<< 16) |||
    (b[i + 3]!.toUInt32 <<< 24)

private def leBytes (w : UInt32) : Array UInt8 :=
  #[w.toUInt8, (w >>> 8).toUInt8, (w >>> 16).toUInt8, (w >>> 24).toUInt8]

/-- HChaCha20 (draft section 2.2): the ChaCha20 state with the 16-byte input in words 12 to 15,
20 rounds and no final addition, then words 0 to 3 and 12 to 15. -/
def hchacha20 (key : Key) (input : Vector UInt8 16) : Key :=
  let w := ChaCha20.initWords key.toArray (input.toArray.extract 8 16) (le32 input 0) (le32 input 4)
  let r := ChaCha20.rounds 10 w
  let out := #[r.x0, r.x1, r.x2, r.x3, r.x12, r.x13, r.x14, r.x15].foldl (· ++ leBytes ·) #[]
  Vector.ofFn fun i => out[i.val]!

/-- The subkey and the 12-byte ChaCha20-Poly1305 nonce for a key and a 24-byte nonce. -/
def subkeyAndNonce (key : Key) (nonce : Nonce) : Key × ChaChaPoly.Nonce :=
  let sub := hchacha20 key (Vector.ofFn fun i => nonce[i.val])
  (sub, Vector.ofFn fun i => if i.val < 4 then 0 else nonce[i.val + 12]!)

/-- Seal `pt` with associated data `ad`: the ciphertext followed by the 16-byte tag. -/
def encrypt (key : Key) (nonce : Nonce) (ad pt : ByteArray) : ByteArray :=
  let (k, n) := subkeyAndNonce key nonce
  ChaChaPoly.encrypt k n ad pt

/-- Open what `encrypt` made, or `none` when the tag does not match. -/
def decrypt (key : Key) (nonce : Nonce) (ad ct : ByteArray) : Option ByteArray :=
  let (k, n) := subkeyAndNonce key nonce
  ChaChaPoly.decrypt k n ad ct

end Noisesh.XChaCha
