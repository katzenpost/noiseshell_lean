/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Handshake
import Noisesh.Msg

/-! # Sealing and opening session messages

An established handshake splits into a sending half and a receiving half, so the two directions
can be owned by different tasks. Each half rekeys every `rekeyInterval` messages. Their
constructors are private: `Established.split` is the only way to get one, so session messages
are sealed only under keys a finished, verified handshake produced. The side `s` seals only the
messages it sends, `Msg s`, and opens only its peer's, `Msg s.peer`. -/

namespace Noisesh

open Uproar

structure Sender (s : Side) where
  private mk ::
  t : TransportState
  interval : Nat
  count : Nat

structure Receiver (s : Side) where
  private mk ::
  t : TransportState
  interval : Nat
  count : Nat

variable {s : Side}

/-- The two halves of the transport, rekeying every `sendInterval` and `recvInterval` messages. -/
def Established.split (e : Established s) (sendInterval : Nat := rekeyInterval)
    (recvInterval : Nat := sendInterval) : Sender s × Receiver s :=
  (⟨{ e.transport with recv := none }, sendInterval, 0⟩,
   ⟨{ e.transport with send := none }, recvInterval, 0⟩)

/-- `m`, encrypted. The one length a message's type does not bound is its total, which an
`open_` with a long terminal name and command could take past `maxPayload`. -/
def Sender.seal (snd : Sender s) (m : Msg s) : Except String (Frame × Sender s) := do
  let pt := m.encode
  if pt.size > maxPayload then throw "message too long"
  let (ct, t) ← (snd.t.writeMessage protocol.cipher pt).mapError reprStr
  let count := snd.count + 1
  let t := if count % snd.interval == 0 then t.rekeySend protocol.cipher else t
  let some f := Frame.ofBytes? ct | throw "message too long"
  return (f, ⟨t, snd.interval, count⟩)

def Receiver.open (rcv : Receiver s) (ct : Frame) : Except String (Msg s.peer × Receiver s) := do
  let (pt, t) ← (rcv.t.readMessage protocol.cipher ct.bytes).mapError reprStr
  let some m := Msg.decode s.peer pt | throw "malformed message"
  let count := rcv.count + 1
  let t := if count % rcv.interval == 0 then t.rekeyRecv protocol.cipher else t
  return (m, ⟨t, rcv.interval, count⟩)

end Noisesh
