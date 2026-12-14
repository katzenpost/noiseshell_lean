/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Std.Sync.Mutex
import Noisesh.Mux.Core
import Noisesh.Record

/-! # The in-band multiplexer over a connection (spec section 4.1)

`Inband` runs a `Core` over one connection after the handshake: a reader task decrypts each
record, hands its frames to the core and rekeys the receiving cipher state after a record that
ended in `rekey`; every change sends what the core queued, batched into records of at most
65535 bytes of ciphertext, in the order the frames were made. The calls block, under the core's
mutex and a condition variable, until what they wait for has happened or the connection ended.

Frames are sent as soon as they are made. That is one of the orders the spec allows (a
receiver may assume nothing about records), not the send clock of section 4.1, which batches
data for up to a clock tick. -/

namespace Noisesh.Mux

/-- The most bytes of ciphertext a record carries when this side sends it. -/
def recordSize : Nat := 65535

structure Inband where
  core : Std.Mutex Core
  cond : Std.Condvar
  conn : Record.Conn
  reader : Record.Reader
  /-- The sending cipher state; holding it also keeps records in the order they were sealed. -/
  sendCs : Std.Mutex Record.CipherState
  recvCs : IO.Ref Record.CipherState
  /-- Why the connection ended, once it did. -/
  why : IO.Ref (Option String)

namespace Inband

private def u32be (n : Nat) : ByteArray :=
  ⟨#[(n >>> 24).toUInt8, (n >>> 16).toUInt8, (n >>> 8).toUInt8, n.toUInt8]⟩

/-- The frames in groups that each fit one record. -/
def batches (fs : Array Frame) : Array (Array Frame) := Id.run do
  let room := recordSize - 16 - 3
  let mut out : Array (Array Frame) := #[]
  let mut cur : Array Frame := #[]
  let mut size := 0
  for f in fs do
    let n := f.encode.size
    if size + n > room && !cur.isEmpty then
      out := out.push cur
      cur := #[]
      size := 0
    cur := cur.push f
    size := size + n
  if !cur.isEmpty then out := out.push cur
  return out

/-- Send what the core has queued. -/
def flush (m : Inband) : IO Unit := do
  m.sendCs.atomically do
    let (frames, violated) ← m.core.atomically do
      let c ← get
      let (c, out) := c.takeOut
      set c
      return (out, c.violation.isSome)
    for b in batches frames do
      let cs ← get
      let (ct, cs) ← IO.ofExcept ((cs.encrypt (encodeBatch b)).mapError IO.userError)
      set cs
      m.conn.send (u32be ct.size ++ ct)
    if violated then m.conn.close
  m.cond.notifyAll

/-- Apply a local call to the core, then send what it queued. -/
def update {α} (m : Inband) (f : Core → Except Error (Core × α)) : IO α := do
  let r ← m.core.atomically do
    match f (← get) with
    | .ok (c, a) => set c; pure (Except.ok a)
    | .error e => pure (.error e)
  m.flush
  match r with
  | .ok a => pure a
  | .error e => throw (IO.userError s!"mux: {repr e}")

def update_ (m : Inband) (f : Core → Except Error Core) : IO Unit :=
  m.update fun c => (f c).map (·, ())

/-- Wait until `pred` holds of the core, then run `k` on it. -/
def waitThen {α} (m : Inband) (pred : Core → Bool) (k : Core → Core × α) : IO α := do
  let a ← m.core.atomicallyOnce m.cond (return pred (← get)) do
    let (c, a) := k (← get)
    set c
    return a
  m.flush
  return a

/-- Read records until the connection ends or breaks the protocol. -/
partial def readLoop (m : Inband) : IO Unit := do
  let ending ← try
      let mut ending := "connection closed"
      repeat
        let some ct ← Record.readMessage m.reader | break
        let cs ← m.recvCs.get
        let (pt, cs) ← IO.ofExcept ((cs.decrypt ct).mapError IO.userError)
        m.recvCs.set cs
        let frames ← IO.ofExcept ((decodeBatch pt).mapError IO.userError)
        let (violation, rekey) ← m.core.atomically do
          let c := frames.foldl Core.receive (← get)
          set { c with rekeyIn := false }
          return (c.violation, c.rekeyIn)
        if rekey then m.recvCs.modify (·.rekey)
        m.flush
        if let some v := violation then ending := v; break
      pure ending
    catch e => pure (toString e)
  m.why.modify fun w => w <|> some ending
  m.core.atomically (modify Core.closeAll)
  m.cond.notifyAll
  m.conn.close

/-- Start the multiplexer on a connection whose handshake gave `sess`. -/
def start (conn : Record.Conn) (reader : Record.Reader) (sess : Record.Session) : IO Inband := do
  let core ← Std.Mutex.new ({} : Core)
  let cond ← Std.Condvar.new
  let sendCs ← Std.Mutex.new sess.send
  let recvCs ← IO.mkRef sess.recv
  let why ← IO.mkRef none
  let m : Inband := { core, cond, conn, reader, sendCs, recvCs, why }
  discard <| IO.asTask (prio := .dedicated) m.readLoop
  return m

private def ended (m : Inband) : IO IO.Error := do
  return IO.userError s!"mux: {(← m.why.get).getD "connection closed"}"

/-- Open a channel of `type` and wait for the peer's answer. -/
def «open» (m : Inband) (type : String) (params : ByteArray := .empty) : IO UInt32 := do
  let id ← m.update fun c => .ok (c.open type params)
  let (res, refused) ← m.waitThen (fun c => c.ended || c.refused || ((c.find? id).bind (·.openResult)).isSome)
    fun c => (c, ((c.find? id).bind (·.openResult), c.refused))
  if refused then throw (IO.userError "authentication refused")
  match res with
  | some none => return id
  | some (some e) => throw (IO.userError s!"mux: open {type}: {e}")
  | none => throw (← m.ended)

/-- Wait for the peer to open a channel: its id, type and params, not yet accepted. -/
def nextIncoming (m : Inband) : IO (UInt32 × String × ByteArray) := do
  let r ← m.waitThen (fun c => c.ended || c.takeIncoming.isSome) fun c => c.popIncoming
  match r with
  | some ch => return (ch.id, ch.type, ch.params)
  | none => throw (← m.ended)

def accept (m : Inband) (id : UInt32) : IO Unit := m.update_ (·.accept id)

def reject (m : Inband) (id : UInt32) (code : Nat) (msg : String) : IO Unit :=
  m.update_ (·.reject id code msg)

/-- Write `b` (as `stderr` when `err`) and wait until the window let all of it go. -/
def write (m : Inband) (id : UInt32) (b : ByteArray) (err : Bool := false) : IO Unit := do
  m.update_ (·.write id b err)
  m.waitThen (fun c => c.ended || c.drained id ||
      ((c.find? id).map (·.st.writable.isSome)).getD true) fun c => (c, ())

/-- Up to `n` bytes of data (or stderr), waiting for some; empty at the end of the stream. -/
def read (m : Inband) (id : UInt32) (n : Nat := maxPayload) (err : Bool := false) : IO ByteArray := do
  let r ← m.waitThen (fun c => c.ended || match (c.readData id n err).2 with | .wait => false | _ => true)
    fun c => c.readData id n err
  match r with
  | .bytes b _ => return b
  | _ => return .empty

/-- Everything up to the end of the stream. -/
partial def readAll (m : Inband) (id : UInt32) (acc : ByteArray := .empty) : IO ByteArray := do
  let b ← m.read id
  if b.isEmpty then return acc else m.readAll id (acc ++ b)

def closeWrite (m : Inband) (id : UInt32) : IO Unit := m.update_ (·.closeWrite id)

def closeRead (m : Inband) (id : UInt32) : IO Unit := m.update_ (·.closeRead id)

def close (m : Inband) (id : UInt32) : IO Unit := m.update_ (·.close id)

/-- Send a request and wait for its reply. -/
def request (m : Inband) (id : UInt32) (kind : String) (params : ByteArray := .empty) :
    IO (Bool × ByteArray) := do
  let rid ← m.update (·.request id kind params)
  let r ← m.waitThen (fun c => c.ended || ((c.find? id).map fun ch =>
        ch.replies.any (·.1 == rid) || ch.st.failed).getD true)
    fun c => c.takeReply id rid
  match r with
  | some r => return r
  | none => throw (IO.userError s!"mux: request {kind}: the channel closed")

/-- Wait for the peer's next request on the channel; `none` once no more can come. -/
def nextRequest (m : Inband) (id : UInt32) : IO (Option (UInt32 × String × ByteArray)) :=
  m.waitThen (fun c => c.ended || ((c.find? id).map fun ch =>
      !ch.requests.isEmpty || ch.st.failed || !ch.live).getD true)
    fun c => c.takeRequest id

def reply (m : Inband) (id : UInt32) (rid : UInt32) (ok : Bool) (params : ByteArray := .empty) :
    IO Unit :=
  m.update_ (·.reply id rid.toNat ok params)

/-- Send `ping` and wait for its `pong`. -/
def ping (m : Inband) : IO Unit := do
  let before ← m.update fun c => .ok (c.ping, c.pongs)
  let ok ← m.waitThen (fun c => c.ended || c.pongs > before) fun c => (c, decide (c.pongs > before))
  unless ok do throw (← m.ended)

/-- Wait until the channel is gone from the table: both closes are through. -/
def waitClosed (m : Inband) (id : UInt32) : IO Unit :=
  m.waitThen (fun c => c.ended || ((c.find? id).map (!·.live)).getD true) fun c => (c, ())

/-- Queue the peer's `global` requests for `nextGlobal` instead of refusing them. -/
def serveGlobals (m : Inband) : IO Unit :=
  m.core.atomically (modify fun c => { c with servesGlobals := true })

/-- Wait for the peer's next `global` request; `none` once the connection ended. -/
def nextGlobal (m : Inband) : IO (Option (UInt32 × String × ByteArray)) :=
  m.waitThen (fun c => c.ended || !c.globals.isEmpty) fun c => c.takeGlobal

def replyGlobal (m : Inband) (gid : UInt32) (ok : Bool) (params : ByteArray := .empty) : IO Unit :=
  m.update_ fun c => .ok (c.replyGlobal gid ok params)

/-- Send a `global` request and wait for its reply. -/
def global (m : Inband) (kind : String) (params : ByteArray) : IO (Bool × ByteArray) := do
  let gid ← m.update fun c => .ok (c.global kind params)
  let r ← m.waitThen (fun c => c.ended || c.globalReplies.any (·.1 == gid)) fun c => c.takeGlobalReply gid
  match r with
  | some r => return r
  | none => throw (← m.ended)

/-- Close the connection. -/
def shutdown (m : Inband) : IO Unit := do
  m.why.modify fun w => w <|> some "closed by this side"
  m.conn.close

end Inband

end Noisesh.Mux
