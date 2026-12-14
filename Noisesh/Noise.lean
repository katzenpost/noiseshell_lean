/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Uproar.HandshakeState
import Uproar.Patterns
import Cryptlib.Primitives.Hash.Blake2b
import Noisesh.Schemes

/-! # The spec's Noise handshake (sections 2 and 3)

The handshake is `XX` or `pqXX` over the instance's primitives, run by uproar, with

    prologue = BLAKE2b-256(protocol string) ‖ binding

where the binding is the transport's channel binding (the TLS exporter on QUIC, empty on TCP).
Its results are the handshake hash and the two Split keys, `k1` from initiator to responder and
`k2` back. On QUIC every stream other than the control stream has keys of its own,

    key_dir(id) = BLAKE2b-256(key = k_dir, msg = "noisesh-stream-v1" ‖ u64be(id))

uproar's `initialize` checks the protocol name against Noise's character set, which has no `-`;
hpqc's scheme names have one (`MLKEM768-X25519`), and nyquist accepts them. `start` therefore
builds the state with `HandshakeState.ofConfig`, which hashes the same name and prologue, after
checking the pattern and exchange itself. `XX` and `pqXX` have no pre-messages. -/

namespace Noisesh.Noise

open Uproar
open Cryptlib.Primitives.Hash
open Cryptlib.Util.Bytes (ofVector)

/-- The most bytes one handshake or transport message may have (spec section 2). -/
def maxMessageSize : Nat := 4194304

def cipher : CipherName → Cipher
  | .chaChaPoly => Suites.chaChaPoly
  | .aesGCM => Suites.aesGCM

def hash : HashName → HashFn
  | .blake2b => Suites.blake2b
  | .blake2s => Suites.blake2s
  | .sha256 => Suites.sha256
  | .sha512 => Suites.sha512

/-- The uproar protocol for an instance this implementation runs. Its `name` is the instance's
canonical protocol string. -/
def protocol (i : Instance) : Except String Protocol :=
  match i.validate with
  | .error e => throw e
  | .ok i =>
  match i.kind with
  | .pqnoise => do
    let some k := Schemes.kem? i.scheme | throw s!"{i.scheme}: not implemented here"
    pure ⟨Patterns.pqXX, .kem k k, cipher i.cipher, hash i.hash⟩
  | .noise => do
    let some d := Schemes.nike? i.scheme | throw s!"{i.scheme}: not implemented here"
    pure ⟨Patterns.XX, .dh d, cipher i.cipher, hash i.hash⟩

/-- BLAKE2b-256 of the protocol string, followed by the binding. -/
def prologue (protocolString : String) (binding : ByteArray) : ByteArray :=
  ofVector (Blake2b.hash256 protocolString.toUTF8) ++ binding

/-- A handshake state ready for its first message. -/
def start (P : Protocol) (cfg : Config) : Except String HandshakeState := do
  match validate P.pattern with
  | .error r => throw s!"handshake: invalid pattern: {r}"
  | .ok () => pure ()
  match P.exchange with
  | .dh _ => if P.pattern.isKEM then throw "handshake: a KEM pattern needs a KEM"
  | .kem _ _ => if P.pattern.messages.any (·.any Token.isDH) then throw "handshake: a DH pattern needs a NIKE"
  unless P.pattern.preInitiator.isEmpty && P.pattern.preResponder.isEmpty do
    throw "handshake: pre-messages are not supported"
  return HandshakeState.ofConfig P cfg

/-- `k1` and `k2`, the keys `Split` gives a finished handshake. -/
def splitKeys (P : Protocol) (st : HandshakeState) : Except String (Vector UInt8 32 × Vector UInt8 32) :=
  match SymmetricState.split P.hash st.ss with
  | (⟨some k1, _⟩, ⟨some k2, _⟩) => pure (k1, k2)
  | _ => throw "handshake: no split keys"

def streamLabel : ByteArray := "noisesh-stream-v1".toUTF8

private def u64be (n : Nat) : ByteArray :=
  ⟨(List.range 8).reverse.toArray.map fun i => (n >>> (8 * i)).toUInt8⟩

/-- The key of stream `id` in the direction whose Split key is `k`. -/
def streamKey (k : Vector UInt8 32) (id : Nat) : Vector UInt8 32 :=
  Blake2b.hash256Keyed (ofVector k) (streamLabel ++ u64be id)

end Noisesh.Noise
