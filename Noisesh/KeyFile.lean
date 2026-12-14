/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Cryptlib.Primitives.KDF.Argon2
import Noisesh.Cbor
import Noisesh.Pem
import Noisesh.XChaCha
import Noisesh.Schemes

/-! # Key files (spec section 7)

A private key file is PEM labelled `NOISESH PRIVATE KEY` around a deterministic CBOR map with
text keys:

    {"v": 1, "kind": "nike"/"kem", "scheme", "pub", "comment",
     "kdf": {"name": "argon2id", "salt", "t", "m_kib", "p"},
     "aead": "xchacha20poly1305", "nonce", "ct"}

    key = Argon2id(passphrase, salt, t, m_kib, p, 32 bytes)
    ct  = XChaCha20-Poly1305(key, nonce, private, ad = CBOR(the map without "ct"))

`private` is the raw NIKE private key or the KEM's 96-byte `DeriveKeyPair` seed, and the public
key is derived again on opening and must equal `pub`. A public key file is hpqc's PEM: the label
`<SCHEME NAME UPPERCASED> PUBLIC KEY` around the raw public key. A fingerprint is
`"BLAKE2b:" ‖ base64_nopad(BLAKE2b-256(scheme ‖ pub))`. -/

namespace Noisesh.KeyFile

open Cryptlib.Primitives
open Cryptlib.Util.Bytes (ofVector)

def pemLabel : String := "NOISESH PRIVATE KEY"
def formatVersion : Nat := 1
def kdfName : String := "argon2id"
def aeadName : String := "xchacha20poly1305"
def saltSize : Nat := 16
def nonceSize : Nat := 24

/-- Argon2id parameters: `t` passes, `mKiB` KiB of memory, `p` lanes. -/
structure Kdf where
  t : Nat := 3
  mKiB : Nat := 65536
  p : Nat := 4
  deriving DecidableEq, Repr

/-- The caps a key file's parameters must meet before anything is derived from them. -/
def Kdf.check (k : Kdf) : Except String Unit := do
  unless 1 ≤ k.t && k.t ≤ 48 do throw s!"keyfile: argon2id t={k.t} outside 1..48"
  unless 1 ≤ k.mKiB && k.mKiB ≤ 1048576 do throw s!"keyfile: argon2id m_kib={k.mKiB} outside 1..1048576"
  unless 1 ≤ k.p && k.p ≤ 64 do throw s!"keyfile: argon2id p={k.p} outside 1..64"
  unless 8 * k.p ≤ k.mKiB do throw s!"keyfile: argon2id m_kib={k.mKiB} below 8*p={8 * k.p}"

inductive KeyKind where
  | nike
  | kem
  deriving DecidableEq, Repr

def KeyKind.name : KeyKind → String
  | .nike => "nike"
  | .kem => "kem"

/-- A key pair as a key file holds it. -/
structure Key where
  kind : KeyKind
  scheme : String
  pub : ByteArray
  priv : ByteArray
  comment : String := ""

/-- The key whose private half is `priv`, its public half derived and its scheme name made
canonical. -/
def Key.ofPrivate (kind : KeyKind) (scheme : String) (priv : ByteArray) (comment := "") :
    Except String Key := do
  match kind with
  | .nike =>
    let some s := canonicalIn nikeNames scheme | throw s!"keyfile: unknown nike {scheme.quote}"
    let some d := Schemes.nike? s | throw s!"keyfile: nike {s} is not implemented here"
    let kp ← Schemes.nikeKeyPair d priv
    return { kind, scheme := s, pub := kp.pub, priv, comment }
  | .kem =>
    let some s := canonicalIn kemNames scheme | throw s!"keyfile: unknown kem {scheme.quote}"
    let some k := Schemes.kem? s | throw s!"keyfile: kem {s} is not implemented here"
    let kp ← Schemes.kemKeyPairOfSeed k priv
    return { kind, scheme := s, pub := kp.pub, priv, comment }

/-- The cleartext fields of a key file. -/
structure Header where
  kind : KeyKind
  scheme : String
  pub : ByteArray
  comment : String
  kdf : Kdf
  salt : ByteArray
  nonce : ByteArray

def Header.kdfCbor (h : Header) : Cbor :=
  .map #[(.text "name", .text kdfName), (.text "salt", .bytes h.salt), (.text "t", .uint h.kdf.t),
    (.text "m_kib", .uint h.kdf.mKiB), (.text "p", .uint h.kdf.p)]

def Header.fields (h : Header) : Array (Cbor × Cbor) :=
  #[(.text "v", .uint formatVersion), (.text "kind", .text h.kind.name), (.text "scheme", .text h.scheme),
    (.text "pub", .bytes h.pub), (.text "comment", .text h.comment), (.text "kdf", h.kdfCbor),
    (.text "aead", .text aeadName), (.text "nonce", .bytes h.nonce)]

/-- The associated data: the header's deterministic CBOR encoding. -/
def Header.aad (h : Header) : ByteArray := (Cbor.map h.fields).encode

def deriveKey (pass : ByteArray) (salt : ByteArray) (k : Kdf) : Except String XChaCha.Key := do
  k.check
  let params : KDF.Argon2.Params :=
    { variant := .id, parallelism := k.p, tagLength := 32, memoryKiB := k.mKiB, passes := k.t }
  let out ← KDF.Argon2.hash params pass salt
  unless out.size == 32 do throw "keyfile: argon2id output size"
  return Vector.ofFn fun i => out[i.val]!

private def toNonce (b : ByteArray) : XChaCha.Nonce := Vector.ofFn fun i => b[i.val]!

/-- The PEM key file for `key` under `pass`, with the given salt and nonce. -/
def encryptWith (key : Key) (pass : ByteArray) (kdf : Kdf) (salt nonce : ByteArray) :
    Except String String := do
  unless salt.size == saltSize && nonce.size == nonceSize do throw "keyfile: salt or nonce size"
  let canon ← Key.ofPrivate key.kind key.scheme key.priv key.comment
  let h : Header :=
    { kind := canon.kind, scheme := canon.scheme, pub := canon.pub, comment := key.comment, kdf,
      salt, nonce }
  let k ← deriveKey pass salt kdf
  let ct := XChaCha.encrypt k (toNonce nonce) h.aad key.priv
  let body := (Cbor.map (h.fields.push (.text "ct", .bytes ct))).encode
  return Pem.encode pemLabel body

private def kdfOf (c : Cbor) : Except String (Kdf × ByteArray) := do
  let kvs ← Cbor.textMap ["name", "salt", "t", "m_kib", "p"] c
  let name ← Cbor.asText (← Cbor.field kvs "name")
  unless name == kdfName do throw s!"keyfile: kdf {name.quote}, want {kdfName}"
  let salt ← Cbor.asBytes (← Cbor.field kvs "salt")
  let t ← Cbor.asUInt (← Cbor.field kvs "t")
  let mKiB ← Cbor.asUInt (← Cbor.field kvs "m_kib")
  let p ← Cbor.asUInt (← Cbor.field kvs "p")
  let kdf : Kdf := { t, mKiB, p }
  return (kdf, salt)

/-- The header and ciphertext of a key file, checked against the format and the KDF caps but
not yet opened. -/
def parse (text : String) : Except String (Header × ByteArray) := do
  let body ← Pem.decodeLabel pemLabel text
  let kvs ← Cbor.textMap ["v", "kind", "scheme", "pub", "comment", "kdf", "aead", "nonce", "ct"]
    (← Cbor.decode body)
  let v ← Cbor.asUInt (← Cbor.field kvs "v")
  unless v == formatVersion do throw s!"keyfile: version {v}, want {formatVersion}"
  let kind ← match ← Cbor.asText (← Cbor.field kvs "kind") with
    | "nike" => pure KeyKind.nike
    | "kem" => pure KeyKind.kem
    | k => throw s!"keyfile: unknown kind {k.quote}"
  let aead ← Cbor.asText (← Cbor.field kvs "aead")
  unless aead == aeadName do throw s!"keyfile: aead {aead.quote}, want {aeadName}"
  let (kdf, salt) ← kdfOf (← Cbor.field kvs "kdf")
  let nonce ← Cbor.asBytes (← Cbor.field kvs "nonce")
  unless salt.size == saltSize && nonce.size == nonceSize do throw "keyfile: salt or nonce size"
  kdf.check
  let scheme ← Cbor.asText (← Cbor.field kvs "scheme")
  let pub ← Cbor.asBytes (← Cbor.field kvs "pub")
  let comment ← Cbor.asText (← Cbor.field kvs "comment")
  let h : Header := { kind, scheme, pub, comment, kdf, salt, nonce }
  return (h, ← Cbor.asBytes (← Cbor.field kvs "ct"))

/-- Open a key file. A wrong passphrase and a changed header fail alike. -/
def decrypt (text : String) (pass : ByteArray) : Except String Key := do
  let (h, ct) ← parse text
  let k ← deriveKey pass h.salt h.kdf
  let some priv := XChaCha.decrypt k (toNonce h.nonce) h.aad ct
    | throw "keyfile: wrong passphrase or corrupted key file"
  let key ← Key.ofPrivate h.kind h.scheme priv h.comment
  unless key.pub == h.pub do throw "keyfile: the public key does not match the private key"
  return key

/-- hpqc's public key PEM label for a scheme. -/
def publicLabel (scheme : String) : String := s!"{scheme.toUpper} PUBLIC KEY"

/-- hpqc's public key file. -/
def publicPem (scheme : String) (pub : ByteArray) : String := Pem.encode (publicLabel scheme) pub

/-- The public key in an hpqc public key file for `scheme`; the label's case is ignored, as hpqc
ignores it. -/
def parsePublicPem (scheme text : String) : Except String ByteArray := do
  let (label, body) ← Pem.decode text
  unless label.toUpper == publicLabel scheme do
    throw s!"keyfile: PEM block is {label}, want {publicLabel scheme}"
  return body

def fingerprintPrefix : String := "BLAKE2b:"

/-- `BLAKE2b:` and the unpadded base64 of BLAKE2b-256(scheme ‖ pub). -/
def fingerprint (scheme : String) (pub : ByteArray) : String :=
  fingerprintPrefix ++ Base64.encodeNoPad (ofVector (Hash.Blake2b.hash256 (scheme.toUTF8 ++ pub)))

end Noisesh.KeyFile
