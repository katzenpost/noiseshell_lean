import Lean.Data.Json
import Tests.Util

/-! # noiseshell_go's channel frame sequences, replayed against `Mux.Core`

`testdata/channel.json` is Go's `testdata/interop/channel.json`: given these inbound frames and
local calls, an implementation sends these outbound frames, in this order, and nothing else
(its README is the format). Each vector runs against a fresh `Core`: `in` frames are received,
`out` frames must be the next ones the core sends, `act` steps are local calls and `expect`
steps check what the application sees. The two `serve_session` vectors need the session server
and are skipped until it is ported. -/

open Noisesh Lean
open Cryptlib.Util.HexBytes (hexStringToByteArray byteArrayToHex)

namespace Tests.ChannelVectors

def hexOf (j : Json) (k : String) : ByteArray :=
  match j.getObjValAs? String k with
  | .ok s => (hexStringToByteArray s).getD .empty
  | .error _ => .empty

def natOf (j : Json) (k : String) : Nat := (j.getObjValAs? Nat k).toOption.getD 0

def strOf (j : Json) (k : String) : String := (j.getObjValAs? String k).toOption.getD ""

def boolOf (j : Json) (k : String) : Bool := (j.getObjValAs? Bool k).toOption.getD false

def frameOf (j : Json) : Except String Mux.Frame := do
  let ch := (natOf j "ch").toUInt32
  match strOf j "kind" with
  | "open" => pure (.open ch (strOf j "type") (natOf j "window").toUInt32 (hexOf j "params"))
  | "open_ok" => pure (.openOk ch (natOf j "peer_ch").toUInt32 (natOf j "window").toUInt32)
  | "open_err" => pure (.openErr ch (natOf j "code").toUInt32 (strOf j "msg"))
  | "data" => pure (.data ch (hexOf j "data"))
  | "stderr" => pure (.stderr ch (hexOf j "data"))
  | "credit" => pure (.credit ch (natOf j "n").toUInt32)
  | "eof" => pure (.eof ch)
  | "eor" => pure (.eor ch)
  | "close" => pure (.close ch)
  | "request" => pure (.request ch (natOf j "id").toUInt32 (strOf j "req") (hexOf j "params"))
  | "reply" => pure (.reply ch (natOf j "id").toUInt32 (boolOf j "ok") (hexOf j "params"))
  | "echo_ack" => pure (.echoAck ch (natOf j "input_seq").toUInt64 (natOf j "output_offset").toUInt64)
  | k => throw s!"vector frame kind {k}"

structure Replay where
  core : Mux.Core := {}
  /-- Frames the core sent that no `out` step has checked yet. -/
  sent : Array Mux.Frame := #[]
  ch : UInt32 := 0
  incoming : UInt32 := 0
  myReq : Nat := 0
  peerReq : Nat := 0
  violated : Bool := false

def Replay.collect (r : Replay) : Replay :=
  let (core, out) := r.core.takeOut
  { r with core, sent := r.sent ++ out }

def Replay.lift (r : Replay) (what : String) (x : Except Mux.Error Mux.Core) : Except String Replay :=
  match x with
  | .ok core => pure { r with core }
  | .error e => throw s!"{what}: {repr e}"

/-- Read exactly `n` bytes of data, stopping early at an echo marker. -/
partial def readN (r : Replay) (n : Nat) (acc : ByteArray := .empty) : Replay × ByteArray × Nat :=
  if acc.size ≥ n then (r, acc, 0) else
  match r.core.readData r.ch (n - acc.size) with
  | (core, .bytes b seq) =>
    let r := { r with core }
    if seq != 0 then (r, acc ++ b, seq)
    else if b.isEmpty then (r, acc, 0) else readN r n (acc ++ b)
  | (core, _) => ({ r with core }, acc, 0)

/-- Run one step. -/
def step (r : Replay) (s : Json) : Except String Replay := do
  if let .ok f := s.getObjVal? "in" then
    let r := { r with core := r.core.receive (← frameOf f) }
    return r.collect
  if let .ok f := s.getObjVal? "out" then
    let want ← frameOf f
    let r := r.collect
    let some got := r.sent[0]? | throw s!"want {want.kindName}, the core sent nothing"
    unless got == want do
      throw s!"core sent {byteArrayToHex got.encode}, want {byteArrayToHex want.encode}"
    return { r with sent := r.sent.extract 1 r.sent.size }
  match strOf s "act", strOf s "expect" with
  | "open", _ =>
    let (core, ch) := r.core.open (strOf s "type")
    return { r with core, ch }.collect
  | "cancel_open", _ => return (← r.lift "cancel_open" (r.core.cancelOpen r.ch)).collect
  | "accept", _ => do
    let r' ← r.lift "accept" (r.core.accept r.incoming)
    return { r' with ch := r.incoming }.collect
  | "reject", _ =>
    return (← r.lift "reject" (r.core.reject r.incoming (natOf s "code") (strOf s "msg"))).collect
  | "write", _ | "write_stderr", _ =>
    let err := strOf s "act" == "write_stderr"
    match r.core.write r.ch (hexOf s "data") err, strOf s "error" with
    | .ok core, "" => return { r with core }.collect
    | .ok _, e => throw s!"write succeeded, want {e}"
    | .error .closed, "closed" | .error .peerStoppedReading, "peer_stopped_reading" => return r
    | .error e, want => throw s!"write: {repr e}, want {want}"
  | "echo_ack", _ => return (← r.lift "echo_ack" (r.core.echoAck r.ch (natOf s "input_seq"))).collect
  | "close_write", _ => return (← r.lift "close_write" (r.core.closeWrite r.ch)).collect
  | "close_read", _ => return (← r.lift "close_read" (r.core.closeRead r.ch)).collect
  | "close", _ => return (← r.lift "close" (r.core.close r.ch)).collect
  | "request", _ =>
    match r.core.request r.ch (strOf s "req") (hexOf s "params") with
    | .ok (core, rid) => return { r with core, myReq := rid }.collect
    | .error e => throw s!"request: {repr e}"
  | "cancel_request", _ => return (← r.lift "cancel_request" (r.core.cancelRequest r.ch r.myReq)).collect
  | "reply", _ => return (← r.lift "reply" (r.core.reply r.ch r.peerReq (boolOf s "ok"))).collect
  | "", "open_ok" =>
    match r.core.find? r.ch with
    | some ch => if ch.openResult == some none then return r else throw "open did not succeed"
    | none => throw "no channel"
  | "", "open_err" =>
    match r.core.find? r.ch with
    | some ch =>
      if (ch.openResult.bind id).isSome && ch.openErrCode == natOf s "code" then return r
      else throw s!"open did not fail with code {natOf s "code"}"
    | none => throw "no channel"
  | "", "incoming" =>
    match r.core.takeIncoming with
    | some ch => if ch.type == strOf s "type" then return { r with incoming := ch.id }
                 else throw s!"incoming {ch.type}"
    | none => throw "no incoming channel"
  | "", "read" =>
    let want := hexOf s "data"
    let (r, got, _) := readN r want.size
    if got == want then return r.collect else throw s!"read {byteArrayToHex got}"
  | "", "read_echo" =>
    let want := hexOf s "data"
    let (r, got, seq) := readN r (want.size + 1)
    if got == want && seq == natOf s "input_seq" then return r.collect
    else throw s!"read {byteArrayToHex got} then echo {seq}"
  | "", "read_eof" =>
    match r.core.readData r.ch 4096 with
    | (core, .eof) => return { r with core }.collect
    | (_, .bytes b _) => throw s!"want eof, read {byteArrayToHex b}"
    | (_, .wait) => throw "want eof, the read would wait"
  | "", "reply" =>
    match r.core.takeReply r.ch r.myReq with
    | (core, some (ok, _)) =>
      if ok == boolOf s "ok" then return { r with core } else throw s!"reply {ok}"
    | (_, none) => throw "no reply"
  | "", "request" =>
    match r.core.takeRequest r.ch with
    | (core, some (rid, kind, _)) =>
      if kind == strOf s "req" then return { r with core, peerReq := rid.toNat }
      else throw s!"request {kind}"
    | (_, none) => throw "no request"
  | "", "quiet" =>
    let r := r.collect
    unless r.sent.isEmpty do throw s!"{r.sent.size} frames pending, want none"
    let r := { r with core := r.core.receive .ping }.collect
    unless r.sent.size == 1 && r.sent[0]! == .pong do throw "a ping was not answered with only a pong"
    return { r with sent := #[] }
  | "", "violation" =>
    let r := r.collect
    if r.core.violation.isNone then throw "no violation"
    unless r.sent.isEmpty do throw s!"{r.sent.size} frames sent with the violation"
    return { r with violated := true }
  | a, e => throw s!"unknown step act={a.quote} expect={e.quote}"

def run : IO Nat := do
  let t ← Suite.new "channel vectors"
  let j ← IO.ofExcept (Json.parse (← IO.FS.readFile "testdata/channel.json"))
  t.expect ((j.getObjValAs? Nat "window").toOption == some Mux.initialWindow) "the vectors' window is ours"
  let vectors ← IO.ofExcept (j.getObjValAs? (Array Json) "vectors")
  let mut ran := 0
  for v in vectors do
    let name := strOf v "name"
    let steps ← IO.ofExcept (v.getObjValAs? (Array Json) "steps")
    if steps.any (strOf · "act" == "serve_session") then continue
    ran := ran + 1
    let mut r : Replay := {}
    let mut failed := false
    for (s, i) in steps.zipIdx do
      match step r s with
      | .ok r' => r := r'
      | .error e => t.expect false s!"{name}: step {i}: {e}"; failed := true; break
    unless failed || r.violated do
      let left := r.collect.sent
      t.expect left.isEmpty s!"{name}: {left.size} frames left over"
  t.expect (ran == vectors.size - 2) s!"ran {ran} of {vectors.size} vectors"
  IO.println s!"channel vectors: {ran} replayed, 2 session vectors skipped"
  t.finish

end Tests.ChannelVectors
