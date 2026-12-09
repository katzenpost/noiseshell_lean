/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Huh.Protocol
import Huh.Msg
import Huh.Frame
import Uproar.Transport

/-! # Sealing and opening session messages

A transport splits into a sending half and a receiving half, so the two directions can be owned by
different tasks. Each half rekeys every `rekeyInterval` messages. The side `s` seals only the
messages it sends, `Msg s`, and opens only its peer's, `Msg s.peer`. -/

namespace Huh

open Uproar

structure Sender (s : Side) where
  t : TransportState
  interval : Nat := rekeyInterval
  count : Nat := 0

structure Receiver (s : Side) where
  t : TransportState
  interval : Nat := rekeyInterval
  count : Nat := 0

variable {s : Side}

def split (t : TransportState) (interval : Nat := rekeyInterval) : Sender s × Receiver s :=
  ({ t := { t with recv := none }, interval }, { t := { t with send := none }, interval })

/-- `m`, encrypted. The one length a message's type does not bound is its total, which an
`open_` with a long terminal name and command could take past `maxPayload`. -/
def Sender.seal (snd : Sender s) (m : Msg s) : Except String (Frame × Sender s) := do
  let pt := m.encode
  if pt.size > maxPayload then throw "message too long"
  let (ct, t) ← (snd.t.writeMessage protocol.cipher pt).mapError reprStr
  let count := snd.count + 1
  let t := if count % snd.interval == 0 then t.rekeySend protocol.cipher else t
  let some f := Frame.ofBytes? ct | throw "message too long"
  return (f, { snd with t, count })

def Receiver.open (rcv : Receiver s) (ct : Frame) : Except String (Msg s.peer × Receiver s) := do
  let (pt, t) ← (rcv.t.readMessage protocol.cipher ct.bytes).mapError reprStr
  let some m := Msg.decode s.peer pt | throw "malformed message"
  let count := rcv.count + 1
  let t := if count % rcv.interval == 0 then t.rekeyRecv protocol.cipher else t
  return (m, { rcv with t, count })

end Huh
