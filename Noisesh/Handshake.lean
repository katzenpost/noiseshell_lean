/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Keys
import Noisesh.Frame
import Uproar.Transport
import Uproar.IO

/-! # The pqXX handshake, a message at a time

`Handshake s n` is side `s`'s handshake after `n` of pqXX's four messages. Writing message `n`
takes a proof that `s` sends it, and reading one a proof that the peer does, so no side can send
or read out of turn; for a concrete step `decide` finds the proof.

The peer's static key arrives with message 2 for the client and message 3 for the server. `read`
checks it then, before this side sends anything more, and keeps it as an `Accepted` key, which
only `read` makes. A finished handshake is `Established`, the one source of the `Sender` and
`Receiver` that seal and open session messages.

The laws the steps rely on are the fields of a `Schedule`, which pqXX's `schedule` discharges. -/

namespace Noisesh

open Uproar

/-- The order of a two-party handshake under `p`: after how many messages each side holds its
peer's static key, with the laws `Handshake` relies on. Who sends each message is the pattern's.
A schedule cannot be built without its laws, so `schedule` is itself the proof that pqXX keeps
them. -/
structure Schedule (p : HandshakePattern) where
  learnsPeerAt : Side → Nat
  /-- Each side holds its peer's key by the end. -/
  learns_by_end : ∀ s, learnsPeerAt s ≤ p.messages.length
  /-- A side learns its peer's key from a message it reads, so it checks the key before it writes
  again. -/
  learns_on_read : ∀ s, ∀ n < p.messages.length, p.initiatorSends n = (s == .client) →
    learnsPeerAt s ≠ n + 1

/-- pqXX's schedule: the client learns the server's key from message 2, the server the client's
from message 3. -/
def schedule : Schedule pattern where
  learnsPeerAt
    | .client => 2
    | .server => 3
  learns_by_end s := by cases s <;> decide
  learns_on_read s := by cases s <;> decide

/-- The messages of the handshake. -/
abbrev handshakeLength : Nat := pattern.messages.length

/-- `s` sends message `n` of the handshake. -/
def Side.Sends (s : Side) (n : Nat) : Prop :=
  n < handshakeLength ∧ pattern.initiatorSends n = (s == .client)

instance (s : Side) (n : Nat) : Decidable (s.Sends n) := by unfold Side.Sends; infer_instance

/-- A message `s` does not send, its peer does. -/
theorem Side.peer_sends {s : Side} {n : Nat} (hn : n < handshakeLength) (h : ¬ s.Sends n) :
    s.peer.Sends n := by
  cases s <;> cases hp : pattern.initiatorSends n <;> simp_all [Side.Sends, Side.peer]

/-- Each message has one sender. -/
theorem Side.sends_peer {s : Side} {n : Nat} (h : s.Sends n) : ¬ s.peer.Sends n := by
  cases s <;> simp_all [Side.Sends, Side.peer]

/-- In pqXX the client sends the even messages and the server the odd ones. -/
theorem Side.sends_iff {s : Side} {n : Nat} : s.Sends n ↔ n < 4 ∧ (n % 2 = 0 ↔ s = .client) := by
  cases s <;> simp [Side.Sends, handshakeLength, pattern, Patterns.pqXX,
    HandshakePattern.initiatorSends]

/-- A peer's static key that the verifier accepted. Only `Handshake.read` makes one. -/
structure Accepted where
  private mk ::
  key : PublicKey

structure Handshake (s : Side) (n : Nat) where
  private mk ::
  state : HandshakeState
  peer : Option Accepted
  le : n ≤ handshakeLength
  known : schedule.learnsPeerAt s ≤ n → peer.isSome

namespace Handshake

variable {s : Side} {n : Nat}

def liftNoise {α : Type} (x : Result α) : IO α :=
  IO.ofExcept (x.mapError fun e => IO.userError s!"noise: {reprStr e}")

/-- A handshake for `s` with static key `key`, before any message. -/
def start (s : Side) (key : Identity) : IO (Handshake s 0) := do
  let state ← liftNoise (HandshakeState.initialize protocol
    { initiator := s == .client, prologue, s := some key.keyPair, seeds := ← randomSeeds })
  return ⟨state, none, Nat.zero_le _, by cases s <;> decide⟩

theorem known_of_sends {h : Handshake s n} (turn : s.Sends n) :
    schedule.learnsPeerAt s ≤ n + 1 → h.peer.isSome := fun hl =>
  h.known (by have := schedule.learns_on_read s n turn.1 turn.2; omega)

/-- Message `n`, which `s` sends. -/
def write (h : Handshake s n) (turn : s.Sends n) : IO (Frame × Handshake s (n + 1)) := do
  let (msg, state) ← liftNoise (HandshakeState.writeMessage protocol h.state ByteArray.empty)
  let some f := Frame.ofBytes? msg | throw (IO.userError "noise: message too long")
  return (f, ⟨state, h.peer, turn.1, known_of_sends turn⟩)

/-- Message `n`, which the peer sends. When it brings the peer's static key, `verify` must accept
the key, or the handshake ends here. -/
def read (h : Handshake s n) (turn : s.peer.Sends n) (f : Frame) (verify : PublicKey → IO Bool) :
    IO (Handshake s (n + 1)) := do
  let (payload, state) ← liftNoise (HandshakeState.readMessage protocol h.state f.bytes)
  if payload.size != 0 then throw (IO.userError "unexpected handshake payload")
  let peer : {p : Option Accepted // schedule.learnsPeerAt s ≤ n + 1 → p.isSome} ←
    if hl : schedule.learnsPeerAt s = n + 1 then do
      let some rs := state.rs | throw (IO.userError "handshake ended without a peer key")
      let some key := vectorOf? _ rs | throw (IO.userError "peer key of the wrong size")
      unless ← verify key do throw (IO.userError "peer key rejected")
      pure ⟨some ⟨key⟩, fun _ => rfl⟩
    else pure ⟨h.peer, fun hl' => h.known (by omega)⟩
  return ⟨state, peer.1, turn.1, peer.2⟩

end Handshake

/-- A finished handshake: the transport and the peer's accepted key. -/
structure Established (s : Side) where
  private mk ::
  transport : TransportState
  peer : Accepted

namespace Established

variable {s : Side}

def remoteStatic (e : Established s) : PublicKey := e.peer.key

end Established

/-- The finished handshake. -/
def Handshake.finish {s : Side} (h : Handshake s handshakeLength) : IO (Established s) := do
  let t ← Handshake.liftNoise (TransportState.ofHandshake protocol h.state)
  return ⟨t, h.peer.get (h.known (schedule.learns_by_end s))⟩

/-- Run the handshake for `s` over `send` and `recv` from message `n` on. `verify` sees the
peer's static key as soon as it arrives, before this side sends anything more. -/
def Handshake.run {s : Side} {n : Nat} (h : Handshake s n) (send : Frame → IO Unit)
    (recv : IO (Option Frame)) (verify : PublicKey → IO Bool) : IO (Established s) :=
  if hn : n < handshakeLength then
    if turn : s.Sends n then do
      let (f, h) ← h.write turn
      send f
      h.run send recv verify
    else do
      let some f ← recv | throw (IO.userError "connection closed during handshake")
      (← h.read (Side.peer_sends hn turn) f verify).run send recv verify
  else
    have : n = handshakeLength := by have := h.le; omega
    (this ▸ h).finish
termination_by handshakeLength - n

/-- The whole handshake for `s` with static key `key`. -/
def handshake (s : Side) (key : Identity) (send : Frame → IO Unit) (recv : IO (Option Frame))
    (verify : PublicKey → IO Bool) : IO (Established s) := do
  (← Handshake.start s key).run send recv verify

end Noisesh
