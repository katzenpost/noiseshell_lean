/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Uproar.Suites

/-! # The noisesh protocol: pqXX over hybrid ML-KEM-768 + X25519 -/

namespace Noisesh

open Uproar

def kem : KEMFn := ⟨Cryptlib.Primitives.KEM.kemMLKEMHedged768X25519, "MLKEM768HedgedX25519"⟩

/-- The handshake pattern. A name of its own, so that theorems about it need not mention the KEM,
whose definition carries cryptlib's X25519 axiom. -/
def pattern : HandshakePattern := Patterns.pqXX

def protocol : Protocol := ⟨pattern, .kem kem kem, Suites.chaChaPoly, Suites.blake2s⟩

def prologue : ByteArray := "huh/1".toUTF8

/-- Each direction rekeys after this many transport messages. -/
def rekeyInterval : Nat := 2 ^ 20

/-- The largest session message that fits in one transport message. -/
def maxPayload : Nat := maxMessageLen - 16

/-- The most data one `stdin`, `stdout` or `stderr` message carries. -/
def maxData : Nat := maxPayload - 1

/-- The two ends of a session: the client starts the handshake and the server answers. -/
inductive Side where
  | client
  | server
  deriving DecidableEq, Repr

/-- The other end. -/
def Side.peer : Side → Side
  | .client => .server
  | .server => .client

def handshakeTimeoutMs : UInt32 := 30000

end Noisesh
