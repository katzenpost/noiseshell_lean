/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # One channel's lifecycle (spec section 4.1)

A port of noiseshell_go's `chanfsm`, the state machine both of Go's multiplexers drive: a pure
`step` from a state and a normalized event to the next state and the effects the multiplexer
carries out, in order. It knows nothing of ids, windows or bytes; `Noisesh.Mux.Core` does. -/

namespace Noisesh.Mux.Chan

inductive Phase where
  /-- Nothing sent or received yet. -/
  | idle
  /-- We sent `open` and wait for `open_ok` or `open_err`. -/
  | opening
  /-- The peer sent `open` and waits for our accept or reject. -/
  | offered
  /-- Both sides agreed; data may flow subject to half-close. -/
  | «open»
  /-- We sent `close` and wait for the peer's. -/
  | closing
  /-- Both closes are through, or the open failed, or the mux closed. -/
  | done
  deriving DecidableEq, Repr, Inhabited

/-- What a channel's frames are, for the effects that send or deliver one. -/
inductive Kind where
  | «open» | openOk | openErr | data | stderr | credit | eof | eor | close | request | reply
  deriving DecidableEq, Repr, Inhabited

inductive Event where
  | localOpen
  | localAccept
  | localReject
  /-- The opener gave up before or as the answer arrived. -/
  | localCancelOpen
  /-- The application writes `data` or `stderr`. -/
  | localData (k : Kind)
  | localEOF
  | localEOR
  | localClose
  | localRequest
  | localCancelRequest (id : Nat)
  | localReply (id : Nat)
  | openReceived
  | openOkReceived
  | openErrReceived
  | dataReceived (k : Kind)
  | eofReceived
  | eorReceived
  | closeReceived
  | creditReceived
  | requestReceived (id : Nat)
  | replyReceived (id : Nat)
  /-- The transport stream ended without the peer's `close` (nativemux). -/
  | streamClosed
  /-- The whole connection ended. -/
  | muxClosed
  deriving Repr, Inhabited

def Event.isLocal : Event → Bool
  | .localOpen | .localAccept | .localReject | .localCancelOpen | .localData _ | .localEOF
  | .localEOR | .localClose | .localRequest | .localCancelRequest _ | .localReply _ => true
  | _ => false

/-- Why a local call fails. -/
inductive Refusal where
  | closed
  | peerStoppedReading
  deriving DecidableEq, Repr

inductive Effect where
  /-- Send a frame of this kind on the channel; `id` for requests and replies. -/
  | send (k : Kind) (id : Nat := 0)
  /-- Half-close the transport stream after the frames before it (nativemux only). -/
  | closeWrite
  /-- Forget the channel. Emitted once, last. -/
  | release
  /-- Report how the open ended; `none` is success. -/
  | openDone (err : Option String)
  /-- Hand a received frame of this kind to the application. -/
  | deliver (k : Kind) (id : Nat := 0)
  /-- Drop received data the application will not read; its window is still credited. -/
  | discard (k : Kind)
  /-- A half-close changed; wake blocked readers and writers. -/
  | wake
  /-- The local side is finished: every waiter fails. Emitted at most once. -/
  | failWaiters
  /-- The local call is not allowed now. -/
  | reject (why : Refusal)
  /-- The peer broke the protocol; the connection fails. -/
  | violation (msg : String)
  deriving Repr, Inhabited

structure State where
  phase : Phase := .idle
  /-- The opener gave up before the answer; an `open_ok` is met with `close`. -/
  abandoned : Bool := false
  localEOF : Bool := false
  peerEOF : Bool := false
  localEOR : Bool := false
  peerEOR : Bool := false
  /-- We sent `close`. -/
  localClosed : Bool := false
  /-- The peer sent `close`, or its stream ended. -/
  peerClosed : Bool := false
  /-- `failWaiters` was emitted. -/
  failed : Bool := false
  nextReq : Nat := 0
  /-- Our requests awaiting a reply, each `true` once the requester stopped waiting, so that its
  late reply is dropped rather than taken for an unknown one. -/
  pending : List (Nat × Bool) := []
  deriving Repr, Inhabited

namespace State

/-- Why the application may not send data now, or `none`. -/
def writable (s : State) : Option Refusal :=
  if s.phase != .open || s.failed || s.localEOF || s.localClosed then some .closed
  else if s.peerEOR then some .peerStoppedReading
  else none

/-- Whether more data may still arrive for the application. -/
def readable (s : State) : Bool :=
  (s.phase == .open || s.phase == .opening || s.phase == .offered) &&
    !s.peerEOF && !s.peerClosed && !s.localEOR && !s.localClosed && !s.failed

private def violation (e : Event) (s : State) : Array Effect :=
  #[.violation s!"protocol violation: {repr e} in state {repr s.phase}"]

/-- Our `close` and the stream's half-close, once. -/
private def closeLocal (s : State) (effs : Array Effect) : State × Array Effect :=
  if s.localClosed then (s, effs)
  else ({ s with localClosed := true }, effs.push (.send .close) |>.push .closeWrite)

/-- Wake every waiter, once; our outstanding requests are given up. -/
private def fail (s : State) (effs : Array Effect) : State × Array Effect :=
  if s.failed then (s, effs)
  else ({ s with failed := true, pending := s.pending.map fun (id, _) => (id, true) },
        effs.push .failWaiters)

/-- End the channel: waiters fail, then it is released. -/
private def finish (s : State) (effs : Array Effect) : State × Array Effect :=
  let (s, effs) := s.fail effs
  ({ s with phase := .done }, effs.push .release)

private def «local» (s : State) (e : Event) : State × Array Effect :=
  match s.phase with
  | .idle =>
    match e with
    | .localOpen => ({ s with phase := .opening }, #[.send .open])
    | _ => (s, #[.reject .closed])
  | .opening =>
    match e with
    | .localCancelOpen =>
      if s.abandoned then (s, #[]) else { s with abandoned := true }.fail #[]
    | _ => (s, #[.reject .closed])
  | .offered =>
    match e with
    | .localAccept => ({ s with phase := .open }, #[.send .openOk])
    | .localReject => { s with localClosed := true }.finish #[.send .openErr, .closeWrite]
    | _ => (s, #[.reject .closed])
  | .done =>
    match e with
    | .localClose | .localEOF | .localEOR | .localCancelOpen | .localCancelRequest _ => (s, #[])
    | _ => (s, #[.reject .closed])
  | .open | .closing =>
    match e with
    | .localData k =>
      match s.writable with
      | some why => (s, #[.reject why])
      | none => (s, #[.send k])
    | .localEOF =>
      if s.localEOF || s.localClosed then (s, #[])
      else ({ s with localEOF := true }, #[.send .eof, .wake])
    | .localEOR =>
      if s.localEOR || s.localClosed then (s, #[])
      else ({ s with localEOR := true }, #[.send .eor, .wake])
    | .localClose | .localCancelOpen =>
      if s.localClosed then (s, #[])
      else
        let (s, effs) := s.closeLocal #[]
        let (s, effs) := s.fail effs
        ({ s with phase := .closing }, effs)
    | .localRequest =>
      if s.localClosed || s.failed then (s, #[.reject .closed])
      else
        let id := s.nextReq + 1
        ({ s with nextReq := id, pending := s.pending ++ [(id, false)] }, #[.send .request id])
    | .localCancelRequest id =>
      match s.pending.lookup id with
      | some false => ({ s with pending := s.pending.map fun (i, c) => (i, c || i == id) }, #[])
      | _ => (s, #[])
    | .localReply id =>
      -- our close went first; the peer drops the channel on it and would take a reply as a
      -- protocol violation
      if s.localClosed then (s, #[.reject .closed]) else (s, #[.send .reply id])
    | _ => (s, #[.reject .closed])

private def peer (s : State) (e : Event) : State × Array Effect :=
  match e with
  | .muxClosed =>
    if s.phase == .done then (s, #[])
    else
      let effs := if s.phase == .opening && !s.abandoned then #[.openDone (some "closed")] else #[]
      { s with peerClosed := true }.finish effs
  | _ =>
  match s.phase with
  | .idle =>
    match e with
    | .openReceived => ({ s with phase := .offered }, #[])
    | _ => (s, violation e s)
  | .opening =>
    match e with
    | .openOkReceived =>
      if s.abandoned then
        -- tell the peer and wait for its close
        let (s, effs) := { s with phase := .open }.closeLocal #[]
        ({ s with phase := .closing }, effs)
      else ({ s with phase := .open }, #[.openDone none])
    | .openErrReceived =>
      let effs := if s.abandoned then #[] else #[.openDone (some "open refused")]
      { s with localClosed := true, peerClosed := true }.finish effs
    | .streamClosed =>
      let effs := if s.abandoned then #[] else #[.openDone (some "closed")]
      { s with peerClosed := true }.finish effs
    | _ => (s, violation e s)
  | .offered =>
    match e with
    | .streamClosed => { s with peerClosed := true }.finish #[]
    | _ => (s, violation e s)
  | .done => (s, violation e s)
  | .open | .closing =>
    match e with
    | .dataReceived k =>
      if s.peerEOF then (s, violation e s)
      else if s.localEOR || s.localClosed || s.failed then (s, #[.discard k])
      else (s, #[.deliver k])
    | .eofReceived =>
      if s.peerEOF then (s, violation e s) else ({ s with peerEOF := true }, #[.wake])
    | .eorReceived =>
      if s.peerEOR then (s, violation e s) else ({ s with peerEOR := true }, #[.wake])
    | .creditReceived => if s.localClosed then (s, #[]) else (s, #[.deliver .credit])
    | .closeReceived | .streamClosed =>
      let (s, effs) := { s with peerClosed := true }.closeLocal #[]
      s.finish effs
    | .requestReceived id =>
      -- nothing follows our close; the request dies with it
      if s.localClosed then (s, #[]) else (s, #[.deliver .request id])
    | .replyReceived id =>
      match s.pending.lookup id with
      | none => (s, violation e s)
      | some cancelled =>
        let s := { s with pending := s.pending.filter (·.1 != id) }
        -- a late reply to a request we gave up on is dropped
        if cancelled then (s, #[]) else (s, #[.deliver .reply id])
    | _ => (s, violation e s)

/-- Apply one event: the next state, and the effects in the order they must be carried out. -/
def step (s : State) (e : Event) : State × Array Effect :=
  if e.isLocal then s.local e else s.peer e

end State

end Noisesh.Mux.Chan
