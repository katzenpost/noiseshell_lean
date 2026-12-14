/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Noise

/-! # Records and the handshake over a byte stream (spec sections 2 and 4.1)

Every handshake message and every record travels as `u32be length ‖ message`, the length at most
`MaxMessageSize` (4 MiB) and checked before the message is read. After the handshake a record is
`ENCRYPT(k, n, ad = "", plaintext)` under the sending direction's cipher state, whose nonce
counts the records sent. `rekey` replaces the key with `ENCRYPT(k, 2^64 - 1, "", zeros[32])[0:32]`
and resets the nonce to 0: the spec's deliberate deviation from Noise's `Rekey()`, which leaves
the nonce alone.

The initiator checks the responder's static key the moment message 2 reveals it, before message
3 would reveal its own, so a refused server learns nothing about the client. -/

namespace Noisesh.Record

open Uproar
open Cryptlib.Util.Bytes (ofVector toVecN)

def maxMessageSize : Nat := Noise.maxMessageSize

/-- The last nonce a message may use; `2^64 - 1` is the rekey's. -/
def maxNonce : Nat := 2 ^ 64 - 2

/-- One direction's transport cipher state. The cipher is named, not held, so the state lives in
`IO.Ref`s. -/
structure CipherState where
  cipher : CipherName
  k : Vector UInt8 32
  n : Nat := 0

namespace CipherState

def encrypt (cs : CipherState) (pt : ByteArray) : Except String (ByteArray × CipherState) := do
  if cs.n > maxNonce then throw "noise: nonce exhausted; rekey was due"
  if pt.size + 16 > maxMessageSize then throw "noise: message exceeds MaxMessageSize"
  return ((Noise.cipher cs.cipher).encrypt cs.k cs.n ByteArray.empty pt, { cs with n := cs.n + 1 })

def decrypt (cs : CipherState) (ct : ByteArray) : Except String (ByteArray × CipherState) := do
  if cs.n > maxNonce then throw "noise: nonce exhausted; rekey was due"
  if ct.size > maxMessageSize then throw "noise: message exceeds MaxMessageSize"
  match (Noise.cipher cs.cipher).decrypt cs.k cs.n ByteArray.empty ct with
  | some pt => return (pt, { cs with n := cs.n + 1 })
  | none => throw "noise: decryption failed"

/-- The spec's rekey: the new key, and the nonce back to 0. -/
def rekey (cs : CipherState) : CipherState :=
  let zeros : ByteArray := ⟨Array.replicate 32 0⟩
  let k := (Noise.cipher cs.cipher).encrypt cs.k (2 ^ 64 - 1) ByteArray.empty zeros
  { cs with k := toVecN 32 (k.extract 0 32), n := 0 }

end CipherState

/-- A connected byte stream: `recv` returns some bytes, or none at the end of the stream. -/
structure Conn where
  send : ByteArray → IO Unit
  recv : IO ByteArray
  close : IO Unit
  /-- The transport's channel binding: the TLS exporter on QUIC, empty on TCP. -/
  binding : ByteArray := .empty

/-- Exact reads over a `Conn`, keeping what a read brought beyond what was asked for. -/
structure Reader where
  conn : Conn
  buf : IO.Ref ByteArray

def Reader.new (c : Conn) : IO Reader := return ⟨c, ← IO.mkRef .empty⟩

/-- Exactly `n` bytes, or `none` if the stream ends before the first of them. A stream that ends
inside them is an error. -/
partial def Reader.exact (r : Reader) (n : Nat) : IO (Option ByteArray) := do
  let b ← r.buf.get
  if b.size ≥ n then
    r.buf.set (b.extract n b.size)
    return some (b.extract 0 n)
  let more ← r.conn.recv
  if more.isEmpty then
    if b.isEmpty then return none
    throw (IO.userError "noise: the stream ended inside a message")
  r.buf.set (b ++ more)
  r.exact n

private def u32be (n : Nat) : ByteArray :=
  ⟨#[(n >>> 24).toUInt8, (n >>> 16).toUInt8, (n >>> 8).toUInt8, n.toUInt8]⟩

/-- Send `msg` as one length-prefixed message. -/
def writeMessage (c : Conn) (msg : ByteArray) : IO Unit := do
  if msg.size > maxMessageSize then throw (IO.userError "noise: message exceeds MaxMessageSize")
  c.send (u32be msg.size ++ msg)

/-- The next length-prefixed message, or `none` at the end of the stream. -/
def readMessage (r : Reader) : IO (Option ByteArray) := do
  let some hdr ← r.exact 4 | return none
  let n := hdr.foldl (fun acc b => acc * 256 + b.toNat) 0
  if n > maxMessageSize then throw (IO.userError s!"noise: message of {n} bytes exceeds MaxMessageSize")
  if n == 0 then return some .empty
  let some msg ← r.exact n | throw (IO.userError "noise: the stream ended inside a message")
  return some msg

/-- What a finished handshake gives. -/
structure Session where
  hash : ByteArray
  peerStatic : ByteArray
  k1 : Vector UInt8 32
  k2 : Vector UInt8 32
  send : CipherState
  recv : CipherState
  /-- The payloads of the peer's messages, in order. -/
  payloads : Array ByteArray

/-- Run the handshake `st` of protocol `P` over the stream: `payloads` are this side's message
payloads in order (empty when absent), and `verify` judges the peer's static key the moment it
arrives; refusing it closes the connection and fails before this side sends anything more. -/
def handshake (P : Protocol) (cipher : CipherName) (st : HandshakeState) (r : Reader)
    (payloads : Array ByteArray) (verify : ByteArray → IO Bool) : IO Session := do
  let mut st := st
  let mut writing := st.initiator
  let mut sentCount := 0
  let mut got : Array ByteArray := #[]
  let mut checked := false
  while !st.isFinished P do
    if writing then
      let p := payloads.getD sentCount .empty
      sentCount := sentCount + 1
      match HandshakeState.writeMessage P st p with
      | .ok (msg, st') => writeMessage r.conn msg; st := st'
      | .error e => throw (IO.userError s!"noise: write handshake message: {repr e}")
    else
      let some msg ← readMessage r
        | throw (IO.userError "protocol mismatch (peer closed the connection during the handshake)")
      match HandshakeState.readMessage P st msg with
      | .ok (p, st') =>
        st := st'
        got := got.push p
      | .error .decryptFailed => throw (IO.userError "protocol mismatch (decryption failed)")
      | .error e => throw (IO.userError s!"noise: read handshake message: {repr e}")
      if let some rs := st.rs then
        if !checked then
          checked := true
          unless ← verify rs do
            r.conn.close
            throw (IO.userError "noise: the peer's static key was refused")
    writing := !writing
  let some rs := st.rs | throw (IO.userError "noise: no peer static key")
  let (k1, k2) ← IO.ofExcept ((Noise.splitKeys P st).mapError IO.userError)
  let c1 : CipherState := { cipher, k := k1 }
  let c2 : CipherState := { cipher, k := k2 }
  return { hash := st.handshakeHash, peerStatic := rs, k1, k2,
           send := if st.initiator then c1 else c2, recv := if st.initiator then c2 else c1,
           payloads := got }

/-- A static key pair from a key file's key, for the protocol's scheme. -/
def staticKey (inst : Instance) (kind : String) (scheme : String) (priv : ByteArray) :
    Except String KeyPair := do
  unless scheme == inst.scheme do throw s!"key is {scheme}, the protocol uses {inst.scheme}"
  match inst.kind, kind with
  | .pqnoise, "kem" =>
    let some k := Schemes.kem? scheme | throw s!"{scheme}: not implemented here"
    Schemes.kemKeyPairOfSeed k priv
  | .noise, "nike" =>
    let some d := Schemes.nike? scheme | throw s!"{scheme}: not implemented here"
    Schemes.nikeKeyPair d priv
  | _, _ => throw s!"a {kind} key does not fit a {inst.kind.name} protocol"

/-- A fresh handshake for `inst` with static key `s`, ephemeral keys and coins drawn from the
system's randomness. -/
def start (P : Protocol) (inst : Instance) (initiator : Bool) (s : KeyPair) (binding : ByteArray) :
    IO HandshakeState := do
  let ps ← IO.ofExcept (inst.protocolString.mapError IO.userError)
  let seed ← IO.getRandomBytes 32
  let seeds : Nat → Vector UInt8 32 := fun i =>
    Cryptlib.Primitives.Hash.Blake2b.hash256Keyed seed ⟨#[i.toUInt8, (i >>> 8).toUInt8]⟩
  let cfg : Config := { initiator, prologue := Noise.prologue ps binding, s := some s, seeds }
  IO.ofExcept ((Noise.start P cfg).mapError IO.userError)

end Noisesh.Record
