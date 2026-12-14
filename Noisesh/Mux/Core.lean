/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Mux.Frame
import Noisesh.Mux.Chan

/-! # The in-band multiplexer as a pure state machine (spec section 4.1)

`Core` holds every channel of one connection: our id and the peer's, the `Chan.State` that
decides what each event may do, the send and receive windows, the received bytes the
application has not read, and the echo markers among them. Its operations take a local call or
a received frame and return the next `Core`; the frames to send accumulate in `out`, in order.
Nothing here does I/O: `Noisesh.Mux.Inband` runs a `Core` over a connection, and the channel
vectors replay against it directly.

Ids: our first channel is 1. A frame names the recipient's id, except `open`, which names the
opener's. Every channel starts with a 2 MiB window each way; a receiver credits what the
application has consumed (or what was discarded) once that reaches half a window. A sender
never exceeds the window it was given: data beyond it waits in the channel's queue, and every
later frame of that channel waits behind it, so a channel's frames leave in the order they were
made. -/

namespace Noisesh.Mux

/-- The window every `open` and `open_ok` announces. -/
def initialWindow : Nat := 2097152

/-- The most echo markers a channel keeps. -/
def maxEchoMarks : Nat := 64

structure Channel where
  /-- Our id. -/
  id : UInt32
  /-- The peer's id, once known. -/
  peer : UInt32 := 0
  type : String
  params : ByteArray := .empty
  st : Chan.State := {}
  /-- Still in the table: frames may arrive for it. -/
  live : Bool := true
  sendWindow : Nat := 0
  /-- What the peer may still send before our next credit. -/
  recvAvail : Nat := initialWindow
  /-- Bytes consumed or discarded since our last credit. -/
  uncredited : Nat := 0
  /-- `data` bytes we have queued; an `echo_ack`'s output offset. -/
  dataSent : Nat := 0
  /-- Received `data` bytes not yet read. -/
  dataBuf : ByteArray := .empty
  /-- Received `stderr` bytes not yet read. -/
  stderrBuf : ByteArray := .empty
  /-- `data` bytes received so far, and read so far. -/
  received : Nat := 0
  read : Nat := 0
  /-- The newest input sequence an `echo_ack` brought. -/
  newestEcho : Nat := 0
  /-- Echo markers ahead of the reader: the data position and the input sequence. -/
  marks : List (Nat × Nat) := []
  /-- Frames waiting behind the send window. -/
  queue : Array Frame := #[]
  /-- The peer's requests not yet taken: id, kind, params. -/
  requests : Array (UInt32 × String × ByteArray) := #[]
  /-- Replies to our requests not yet taken: id, ok, params. -/
  replies : Array (Nat × Bool × ByteArray) := #[]
  /-- How our open ended: `none` while waiting, then `none` inside for success. -/
  openResult : Option (Option String) := none
  /-- The peer's `open_err` code, when it refused our open. -/
  openErrCode : Nat := 0
  deriving Inhabited

structure Core where
  chans : Array Channel := #[]
  nextId : UInt32 := 1
  /-- Our ids of the peer's channels waiting for accept or reject, oldest first. -/
  incoming : Array UInt32 := #[]
  /-- Frames to send, in order. -/
  out : Array Frame := #[]
  /-- Set when the peer broke the protocol; the connection must close. -/
  violation : Option String := none
  pongs : Nat := 0
  /-- Whether the peer's `global` requests are queued for this side to answer (a server that
  forwards); otherwise each is answered `false`. -/
  servesGlobals : Bool := false
  /-- The peer's `global` requests not yet taken: id, kind, params. -/
  globals : Array (UInt32 × String × ByteArray) := #[]
  nextGlobal : UInt32 := 1
  /-- Our `global` requests awaiting their reply, and the replies that came: id, ok, params. -/
  pendingGlobals : Array UInt32 := #[]
  globalReplies : Array (UInt32 × Bool × ByteArray) := #[]
  /-- A `rekey` arrived: the receiving cipher state rekeys after this record. -/
  rekeyIn : Bool := false
  /-- The server sent `refused`. -/
  refused : Bool := false
  /-- The connection ended; nothing more will arrive. -/
  ended : Bool := false
  deriving Inhabited

/-- What a local call can be refused with. -/
inductive Error where
  | closed
  | peerStoppedReading
  | unknownChannel
  deriving DecidableEq, Repr

def Error.ofRefusal : Chan.Refusal → Error
  | .closed => .closed
  | .peerStoppedReading => .peerStoppedReading

namespace Core

def find? (c : Core) (id : UInt32) : Option Channel := c.chans.find? (·.id == id)

/-- The live channel with our id `id`. -/
def live? (c : Core) (id : UInt32) : Option Channel := (c.find? id).filter (·.live)

def set (c : Core) (ch : Channel) : Core :=
  { c with chans := c.chans.map fun x => if x.id == ch.id then ch else x }

private def violate (c : Core) (msg : String) : Core :=
  if c.violation.isSome then c else { c with violation := some msg }

/-- Queue `f`, a frame of channel `ch`, behind the channel's waiting frames. -/
private def enqueue (ch : Channel) (f : Frame) : Channel := { ch with queue := ch.queue.push f }

/-- Move the channel's waiting frames to `out` while the send window allows. -/
partial def flush (c : Core) (ch : Channel) : Core × Channel :=
  match ch.queue[0]? with
  | none => (c, ch)
  | some f =>
    let need := match f with
      | .data _ b | .stderr _ b => b.size
      | _ => 0
    if need > ch.sendWindow then (c, ch)
    else
      flush { c with out := c.out.push f }
        { ch with queue := ch.queue.extract 1 ch.queue.size, sendWindow := ch.sendWindow - need }

/-- Queue a frame of `ch` and send what the window allows. -/
private def emit (c : Core) (ch : Channel) (f : Frame) : Core × Channel :=
  c.flush (enqueue ch f)

/-- Credit what the application consumed, once it is half a window, unless nothing more may be
sent on the channel. -/
private def credit (c : Core) (ch : Channel) (n : Nat) : Core × Channel :=
  let ch := { ch with uncredited := ch.uncredited + n }
  if ch.uncredited ≥ initialWindow / 2 && ch.live && !ch.st.localClosed && !ch.st.peerClosed then
    let k := ch.uncredited
    c.emit { ch with uncredited := 0, recvAvail := ch.recvAvail + k } (.credit ch.peer k.toUInt32)
  else (c, ch)

/-- Carry out a channel's effects. `build` makes the frame for a `send` of a kind. -/
private def apply (c : Core) (ch : Channel) (effs : Array Chan.Effect)
    (build : Chan.Kind → Nat → Option Frame) (payload : Nat := 0) (body : ByteArray := .empty) :
    Except Error (Core × Channel) := do
  let mut c := c
  let mut ch := ch
  for e in effs do
    match e with
    | .send k id =>
      if let some f := build k id then
        let (c', ch') := c.emit ch f
        c := c'; ch := ch'
    | .closeWrite | .wake | .failWaiters => pure ()
    | .release => ch := { ch with live := false }
    | .openDone err => ch := { ch with openResult := some err }
    | .deliver .data _ =>
      ch := { ch with dataBuf := ch.dataBuf ++ body, received := ch.received + body.size }
    | .deliver .stderr _ => ch := { ch with stderrBuf := ch.stderrBuf ++ body }
    | .deliver .credit _ =>
      let (c', ch') := c.flush { ch with sendWindow := ch.sendWindow + payload }
      c := c'; ch := ch'
    | .deliver _ _ => pure ()
    | .discard _ =>
      let (c', ch') := c.credit ch body.size
      c := c'; ch := ch'
    | .reject why => throw (Error.ofRefusal why)
    | .violation msg => c := c.violate msg
  return (c, ch)

/-- Step the channel's state machine and carry out the effects. -/
private def run (c : Core) (ch : Channel) (e : Chan.Event) (build : Chan.Kind → Nat → Option Frame)
    (payload : Nat := 0) (body : ByteArray := .empty) : Except Error (Core × Channel) := do
  let (st, effs) := ch.st.step e
  c.apply { ch with st } effs build payload body

private def noFrame : Chan.Kind → Nat → Option Frame := fun _ _ => none

/-! ## Local calls -/

/-- Open a channel of `type`; its id is returned. -/
def «open» (c : Core) (type : String) (params : ByteArray := .empty) : Core × UInt32 :=
  let id := c.nextId
  let ch : Channel := { id, type, params }
  let build : Chan.Kind → Nat → Option Frame
    | .open, _ => some (.open id type initialWindow.toUInt32 params)
    | _, _ => none
  match c.run ch .localOpen build with
  | .ok (c', ch') => ({ c' with chans := c'.chans.push ch', nextId := id + 1 }, id)
  | .error _ => (c, id)

/-- Run a local event on a channel that must exist. -/
private def localOn (c : Core) (id : UInt32) (e : Chan.Event)
    (build : Channel → Chan.Kind → Nat → Option Frame) : Except Error Core := do
  let some ch := c.find? id | throw .unknownChannel
  let (c, ch) ← c.run ch e (build ch)
  return c.set ch

private def basic (ch : Channel) : Chan.Kind → Nat → Option Frame
  | .eof, _ => some (.eof ch.peer)
  | .eor, _ => some (.eor ch.peer)
  | .close, _ => some (.close ch.peer)
  | _, _ => none

def cancelOpen (c : Core) (id : UInt32) : Except Error Core := c.localOn id .localCancelOpen basic

/-- Accept the peer's channel `id`. -/
def accept (c : Core) (id : UInt32) : Except Error Core := do
  let c := { c with incoming := c.incoming.filter (· != id) }
  c.localOn id .localAccept fun ch => fun
    | .openOk, _ => some (.openOk ch.peer ch.id initialWindow.toUInt32)
    | _, _ => none

/-- Refuse the peer's channel `id`. -/
def reject (c : Core) (id : UInt32) (code : Nat) (msg : String) : Except Error Core := do
  let c := { c with incoming := c.incoming.filter (· != id) }
  c.localOn id .localReject fun ch => fun
    | .openErr, _ => some (.openErr ch.peer code.toUInt32 msg)
    | _, _ => none

/-- Write `b` to the channel as `data`, or as `stderr` when `err`, in frames of at most
`maxPayload` bytes. What the window does not allow yet waits in the channel's queue. -/
def write (c : Core) (id : UInt32) (b : ByteArray) (err : Bool := false) : Except Error Core := do
  let some ch := c.find? id | throw .unknownChannel
  let k : Chan.Kind := if err then .stderr else .data
  if let some why := ch.st.writable then throw (Error.ofRefusal why)
  let mut c := c
  let mut ch := ch
  let mut off := 0
  while off < b.size do
    let piece := b.extract off (min b.size (off + maxPayload))
    off := off + piece.size
    let f := if err then Frame.stderr ch.peer piece else Frame.data ch.peer piece
    let (c', ch') ← c.run ch (.localData k) (fun _ _ => some f)
    c := c'
    ch := if err then ch' else { ch' with dataSent := ch'.dataSent + piece.size }
  return c.set ch

/-- How many bytes of `data` may be written now without waiting for credit. -/
def writable (c : Core) (id : UInt32) : Nat :=
  match c.find? id with
  | some ch => if ch.queue.isEmpty then ch.sendWindow else 0
  | none => 0

/-- Whether everything written on the channel has been handed to `out`. -/
def drained (c : Core) (id : UInt32) : Bool :=
  match c.find? id with
  | some ch => ch.queue.isEmpty
  | none => true

/-- Send an `echo_ack` for input up to `seq`, after the data written so far. -/
def echoAck (c : Core) (id : UInt32) (seq : Nat) : Except Error Core := do
  let some ch := c.find? id | throw .unknownChannel
  if let some why := ch.st.writable then throw (Error.ofRefusal why)
  let (c, ch) := c.emit ch (.echoAck ch.peer seq.toUInt64 ch.dataSent.toUInt64)
  return c.set ch

def closeWrite (c : Core) (id : UInt32) : Except Error Core := c.localOn id .localEOF basic

def closeRead (c : Core) (id : UInt32) : Except Error Core := c.localOn id .localEOR basic

def close (c : Core) (id : UInt32) : Except Error Core := c.localOn id .localClose basic

/-- Send a request; its id is returned. -/
def request (c : Core) (id : UInt32) (kind : String) (params : ByteArray) :
    Except Error (Core × Nat) := do
  let some ch := c.find? id | throw .unknownChannel
  let (c, ch) ← c.run ch .localRequest fun
    | .request, rid => some (.request ch.peer rid.toUInt32 kind params)
    | _, _ => none
  return (c.set ch, ch.st.nextReq)

def cancelRequest (c : Core) (id : UInt32) (rid : Nat) : Except Error Core :=
  c.localOn id (.localCancelRequest rid) basic

/-- Answer the peer's request `rid`. -/
def reply (c : Core) (id : UInt32) (rid : Nat) (ok : Bool) (params : ByteArray := .empty) :
    Except Error Core :=
  c.localOn id (.localReply rid) fun ch => fun
    | .reply, r => some (.reply ch.peer r.toUInt32 ok params)
    | _, _ => none

/-- What a read gives. -/
inductive Read where
  /-- Bytes, and the input sequence of an echo marker the reader reached with them (0 if none). -/
  | bytes (b : ByteArray) (echo : Nat)
  | eof
  | wait
  deriving Inhabited

/-- Read up to `n` bytes of the channel's `data` (or `stderr` when `err`), never past the next
echo marker, crediting what was read. -/
def readData (c : Core) (id : UInt32) (n : Nat) (err : Bool := false) : Core × Read :=
  match c.find? id with
  | none => (c, .eof)
  | some ch =>
    let buf := if err then ch.stderrBuf else ch.dataBuf
    let limit := if err then n else
      match ch.marks.head? with
      | some (pos, _) => min n (pos - ch.read)
      | none => n
    let k := min limit buf.size
    let ready := !err && ch.marks.any (·.1 == ch.read)
    if k == 0 && !ready then
      if buf.isEmpty && !ch.st.readable then (c, .eof) else (c, .wait)
    else
      let rest := buf.extract k buf.size
      let ch := if err then { ch with stderrBuf := rest } else { ch with dataBuf := rest }
      let (ch, seq) := if err then (ch, 0) else
        let read := ch.read + k
        let reached := ch.marks.filter (·.1 ≤ read)
        ({ ch with read, marks := ch.marks.filter (·.1 > read) },
         (reached.getLast?.map (·.2)).getD 0)
      let (c, ch) := c.credit ch k
      (c.set ch, .bytes (buf.extract 0 k) seq)

/-- The peer's oldest request on the channel not yet taken. -/
def takeRequest (c : Core) (id : UInt32) : Core × Option (UInt32 × String × ByteArray) :=
  match c.find? id with
  | some ch =>
    match ch.requests[0]? with
    | some r => (c.set { ch with requests := ch.requests.extract 1 ch.requests.size }, some r)
    | none => (c, none)
  | none => (c, none)

/-- The reply to our request `rid`, once it came. -/
def takeReply (c : Core) (id : UInt32) (rid : Nat) : Core × Option (Bool × ByteArray) :=
  match c.find? id with
  | some ch =>
    match ch.replies.find? (·.1 == rid) with
    | some (_, ok, p) => (c.set { ch with replies := ch.replies.filter (·.1 != rid) }, some (ok, p))
    | none => (c, none)
  | none => (c, none)

/-- The oldest channel the peer opened that is waiting for accept or reject. -/
def takeIncoming (c : Core) : Option Channel := c.incoming[0]?.bind c.find?

/-- Take the oldest channel the peer opened off the waiting list, to accept or reject it. -/
def popIncoming (c : Core) : Core × Option Channel :=
  match c.incoming[0]? with
  | some id => ({ c with incoming := c.incoming.extract 1 c.incoming.size }, c.find? id)
  | none => (c, none)

def ping (c : Core) : Core := { c with out := c.out.push .ping }

/-- Send a `global` request; its id is returned. -/
def global (c : Core) (kind : String) (params : ByteArray) : Core × UInt32 :=
  let gid := c.nextGlobal
  ({ c with nextGlobal := gid + 1, pendingGlobals := c.pendingGlobals.push gid,
            out := c.out.push (.global gid kind params) }, gid)

/-- The reply to our `global` request `gid`, once it came. -/
def takeGlobalReply (c : Core) (gid : UInt32) : Core × Option (Bool × ByteArray) :=
  match c.globalReplies.find? (·.1 == gid) with
  | some (_, ok, p) => ({ c with globalReplies := c.globalReplies.filter (·.1 != gid) }, some (ok, p))
  | none => (c, none)

/-- The peer's oldest `global` request not yet taken. -/
def takeGlobal (c : Core) : Core × Option (UInt32 × String × ByteArray) :=
  match c.globals[0]? with
  | some g => ({ c with globals := c.globals.extract 1 c.globals.size }, some g)
  | none => (c, none)

/-- Answer the peer's `global` request `gid`. -/
def replyGlobal (c : Core) (gid : UInt32) (ok : Bool) (params : ByteArray := .empty) : Core :=
  { c with out := c.out.push (.globalReply gid ok params) }

/-- The frames to send now, taken out of the core. -/
def takeOut (c : Core) : Core × Array Frame := ({ c with out := #[] }, c.out)

/-! ## Received frames -/

/-- A frame from the peer. -/
def receive (c : Core) (f : Frame) : Core :=
  if c.violation.isSome then c else
  let onChan (id : UInt32) (e : Chan.Event) (payload : Nat) (body : ByteArray)
      (pre : Channel → Except String Channel := pure) : Core :=
    match c.live? id with
    | none => c.violate s!"protocol violation: {f.kindName} for unknown channel {id}"
    | some ch =>
      match pre ch with
      | .error msg => c.violate msg
      | .ok ch =>
        match c.run ch e (basic ch) payload body with
        | .ok (c, ch) => c.set ch
        | .error _ => c.violate "protocol violation"
  match f with
  | .open peer type window params =>
    let id := c.nextId
    let ch : Channel := { id, peer, type, params, sendWindow := window.toNat }
    match c.run ch .openReceived noFrame with
    | .ok (c', ch') =>
      if c'.violation.isSome then c'
      else { c' with chans := c'.chans.push ch', nextId := id + 1, incoming := c'.incoming.push id }
    | .error _ => c.violate "protocol violation"
  | .openOk id peer window =>
    onChan id .openOkReceived 0 .empty fun ch => pure { ch with peer, sendWindow := window.toNat }
  | .openErr id code _ =>
    onChan id .openErrReceived 0 .empty fun ch => pure { ch with openErrCode := code.toNat }
  | .data id b | .stderr id b =>
    let k : Chan.Kind := if f.kind == 4 then .data else .stderr
    onChan id (.dataReceived k) 0 b fun ch =>
      if b.size > ch.recvAvail then .error s!"protocol violation: window overrun on channel {id}"
      else pure { ch with recvAvail := ch.recvAvail - b.size }
  | .credit id n => onChan id .creditReceived n.toNat .empty
  | .eof id => onChan id .eofReceived 0 .empty
  | .eor id => onChan id .eorReceived 0 .empty
  | .close id => onChan id .closeReceived 0 .empty
  | .request id rid kind params =>
    match c.live? id with
    | none => c.violate s!"protocol violation: request for unknown channel {id}"
    | some ch =>
      match c.run ch (.requestReceived rid.toNat) noFrame with
      | .ok (c', ch') =>
        let took := ch'.st.localClosed == false && c'.violation.isNone
        c'.set (if took then { ch' with requests := ch'.requests.push (rid, kind, params) } else ch')
      | .error _ => c.violate "protocol violation"
  | .reply id rid ok params =>
    match c.live? id with
    | none => c.violate s!"protocol violation: reply for unknown channel {id}"
    | some ch =>
      let wasPending := (ch.st.pending.lookup rid.toNat) == some false
      match c.run ch (.replyReceived rid.toNat) noFrame with
      | .ok (c', ch') =>
        c'.set (if wasPending then { ch' with replies := ch'.replies.push (rid.toNat, ok, params) } else ch')
      | .error _ => c.violate "protocol violation"
  | .echoAck id seq off =>
    match c.live? id with
    | none => c.violate s!"protocol violation: echo_ack for unknown channel {id}"
    | some ch =>
      if !ch.st.readable then c
      else if off.toNat != ch.received then
        c.violate s!"protocol violation: echo_ack at output offset {off} after {ch.received} data bytes"
      else if seq.toNat ≤ ch.newestEcho then c
      else
        let pos := max off.toNat ch.read
        -- a later marker of older input is superseded
        let kept := ch.marks.filter (·.1 < pos)
        let kept := if kept.length ≥ maxEchoMarks then kept.dropLast else kept
        c.set { ch with newestEcho := seq.toNat, marks := kept ++ [(pos, seq.toNat)] }
  | .ping => { c with out := c.out.push .pong }
  | .pong => { c with pongs := c.pongs + 1 }
  | .global gid kind params =>
    if c.servesGlobals then { c with globals := c.globals.push (gid, kind, params) }
    else { c with out := c.out.push (.globalReply gid false .empty) }
  | .globalReply gid ok params =>
    if c.pendingGlobals.contains gid then
      { c with pendingGlobals := c.pendingGlobals.filter (· != gid),
               globalReplies := c.globalReplies.push (gid, ok, params) }
    else c
  | .rekey => { c with rekeyIn := true }
  | .refused => { c with refused := true }

/-- The connection ended: every channel finishes. -/
def closeAll (c : Core) : Core :=
  let c := { c with ended := true }
  c.chans.foldl (fun c ch =>
    if !ch.live then c
    else match c.run ch .muxClosed noFrame with
      | .ok (c, ch) => c.set ch
      | .error _ => c) c

end Core

end Noisesh.Mux
