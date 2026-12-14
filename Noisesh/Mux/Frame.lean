/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Cbor

/-! # Frames (spec section 4.1)

A frame is the CBOR map `{0: kind, 1: body}`; each kind's body is a map with small integer keys.
Encoding is Go's `frame.Marshal`: deterministic CBOR, every field written except `params`, which
is left out when empty. Decoding follows Go's `frame.Unmarshal`: a field that is absent is zero
(or false, or empty), a key the kind does not define is refused, numbers must fit their width,
and `data` and `stderr` carry at most 32768 bytes. `params` is the request's own CBOR item,
carried as the bytes it arrived in. A record's plaintext is a CBOR array of frames, at most
16384 of them. -/

namespace Noisesh.Mux

/-- The most bytes one `data` or `stderr` frame carries. -/
def maxPayload : Nat := 32768

/-- The largest encoded frame a decoder accepts. -/
def maxFrameSize : Nat := maxPayload + 256

/-- The most frames one record carries. -/
def maxFramesPerRecord : Nat := 16384

inductive Frame where
  | «open» (ch : UInt32) (type : String) (window : UInt32) (params : ByteArray)
  | openOk (ch peerCh window : UInt32)
  | openErr (ch code : UInt32) (msg : String)
  | data (ch : UInt32) (bytes : ByteArray)
  | stderr (ch : UInt32) (bytes : ByteArray)
  | credit (ch n : UInt32)
  | eof (ch : UInt32)
  | eor (ch : UInt32)
  | close (ch : UInt32)
  | request (ch id : UInt32) (kind : String) (params : ByteArray)
  | reply (ch id : UInt32) (ok : Bool) (params : ByteArray)
  | global (id : UInt32) (kind : String) (params : ByteArray)
  | globalReply (id : UInt32) (ok : Bool) (params : ByteArray)
  | rekey
  | ping
  | pong
  | echoAck (ch : UInt32) (inputSeq out : UInt64)
  | refused
  deriving Inhabited, BEq

namespace Frame

def kind : Frame → Nat
  | .open .. => 1 | .openOk .. => 2 | .openErr .. => 3 | .data .. => 4 | .stderr .. => 5
  | .credit .. => 6 | .eof .. => 7 | .eor .. => 8 | .close .. => 9 | .request .. => 10
  | .reply .. => 11 | .global .. => 12 | .globalReply .. => 13 | .rekey => 14 | .ping => 15
  | .pong => 16 | .echoAck .. => 17 | .refused => 18

def kindName : Frame → String
  | .open .. => "open" | .openOk .. => "open_ok" | .openErr .. => "open_err" | .data .. => "data"
  | .stderr .. => "stderr" | .credit .. => "credit" | .eof .. => "eof" | .eor .. => "eor"
  | .close .. => "close" | .request .. => "request" | .reply .. => "reply"
  | .global .. => "global" | .globalReply .. => "global_reply" | .rekey => "rekey"
  | .ping => "ping" | .pong => "pong" | .echoAck .. => "echo_ack" | .refused => "refused"

/-- The channel a channel-scoped frame names, the recipient's id. -/
def channel? : Frame → Option UInt32
  | .open ch .. | .openOk ch .. | .openErr ch .. | .data ch _ | .stderr ch _ | .credit ch _
  | .eof ch | .eor ch | .close ch | .request ch .. | .reply ch .. | .echoAck ch .. => some ch
  | _ => none

private def u (n : UInt32) : Cbor := .uint n.toNat

private def withParams (fields : Array (Cbor × Cbor)) (key : Nat) (params : ByteArray) :
    Array (Cbor × Cbor) :=
  if params.isEmpty then fields else fields.push (.uint key, .raw params)

/-- The body map. -/
def body : Frame → Array (Cbor × Cbor)
  | .open ch t w p => withParams #[(.uint 0, u ch), (.uint 1, .text t), (.uint 2, u w)] 3 p
  | .openOk ch pc w => #[(.uint 0, u ch), (.uint 1, u pc), (.uint 2, u w)]
  | .openErr ch c m => #[(.uint 0, u ch), (.uint 1, u c), (.uint 2, .text m)]
  | .data ch b | .stderr ch b => #[(.uint 0, u ch), (.uint 1, .bytes b)]
  | .credit ch n => #[(.uint 0, u ch), (.uint 1, u n)]
  | .eof ch | .eor ch | .close ch => #[(.uint 0, u ch)]
  | .request ch id k p => withParams #[(.uint 0, u ch), (.uint 1, u id), (.uint 2, .text k)] 3 p
  | .reply ch id ok p => withParams #[(.uint 0, u ch), (.uint 1, u id), (.uint 2, .bool ok)] 3 p
  | .global id k p => withParams #[(.uint 0, u id), (.uint 1, .text k)] 2 p
  | .globalReply id ok p => withParams #[(.uint 0, u id), (.uint 1, .bool ok)] 2 p
  | .rekey | .ping | .pong | .refused => #[]
  | .echoAck ch i o => #[(.uint 0, u ch), (.uint 1, .uint i.toNat), (.uint 2, .uint o.toNat)]

/-- The encoded frame. -/
def encode (f : Frame) : ByteArray :=
  (Cbor.map #[(.uint 0, .uint f.kind), (.uint 1, .map f.body)]).encode

/-! ## Decoding -/

/-- A body's fields by key, each with its value and the bytes it arrived in. -/
abbrev Fields := List (Nat × Cbor × ByteArray)

private def fieldsOf (raw : ByteArray) (keys : Nat) : Except String Fields := do
  let kvs ← Cbor.decodeMapRaw raw
  kvs.toList.mapM fun (k, v, r) => do
    let .uint k := k | throw "frame: body key is not an unsigned integer"
    unless k < keys do throw s!"frame: unknown body field {k}"
    pure (k, v, r)

private def get (fs : Fields) (k : Nat) : Option Cbor := (fs.lookup k).map (·.1)

private def u32 (fs : Fields) (k : Nat) : Except String UInt32 :=
  match get fs k with
  | none => pure 0
  | some (.uint n) => if n < 2 ^ 32 then pure n.toUInt32 else throw s!"frame: field {k} exceeds 32 bits"
  | some _ => throw s!"frame: field {k} is not an unsigned integer"

private def u64 (fs : Fields) (k : Nat) : Except String UInt64 :=
  match get fs k with
  | none => pure 0
  | some (.uint n) => if n < 2 ^ 64 then pure n.toUInt64 else throw s!"frame: field {k} exceeds 64 bits"
  | some _ => throw s!"frame: field {k} is not an unsigned integer"

private def text (fs : Fields) (k : Nat) : Except String String :=
  match get fs k with
  | none => pure ""
  | some (.text s) => pure s
  | some _ => throw s!"frame: field {k} is not a text string"

private def bytesField (fs : Fields) (k : Nat) : Except String ByteArray :=
  match get fs k with
  | none => pure .empty
  | some (.bytes b) => pure b
  | some _ => throw s!"frame: field {k} is not a byte string"

private def bool (fs : Fields) (k : Nat) : Except String Bool :=
  match get fs k with
  | none => pure false
  | some (.bool b) => pure b
  | some _ => throw s!"frame: field {k} is not a boolean"

private def params (fs : Fields) (k : Nat) : ByteArray :=
  match fs.lookup k with
  | some (_, raw) => raw
  | none => .empty

private def payload (b : ByteArray) : Except String ByteArray :=
  if b.size > maxPayload then throw "frame: payload exceeds 32768 bytes" else pure b

/-- The frame `b` encodes. -/
def decode (b : ByteArray) : Except String Frame := do
  if b.size > maxFrameSize then throw "frame: encoded frame exceeds the largest frame"
  let env ← Cbor.decodeMapRaw b
  let mut kind : Nat := 0
  let mut body : ByteArray := .empty
  for (k, v, raw) in env do
    match k, v with
    | .uint 0, .uint n => kind := n
    | .uint 0, _ => throw "frame: kind is not an unsigned integer"
    | .uint 1, _ => body := raw
    | _, _ => throw "frame: unknown envelope field"
  match kind with
  | 1 => do let fs ← fieldsOf body 4; return .open (← u32 fs 0) (← text fs 1) (← u32 fs 2) (params fs 3)
  | 2 => do let fs ← fieldsOf body 3; return .openOk (← u32 fs 0) (← u32 fs 1) (← u32 fs 2)
  | 3 => do let fs ← fieldsOf body 3; return .openErr (← u32 fs 0) (← u32 fs 1) (← text fs 2)
  | 4 => do let fs ← fieldsOf body 2; return .data (← u32 fs 0) (← payload (← bytesField fs 1))
  | 5 => do let fs ← fieldsOf body 2; return .stderr (← u32 fs 0) (← payload (← bytesField fs 1))
  | 6 => do let fs ← fieldsOf body 2; return .credit (← u32 fs 0) (← u32 fs 1)
  | 7 => do let fs ← fieldsOf body 1; return .eof (← u32 fs 0)
  | 8 => do let fs ← fieldsOf body 1; return .eor (← u32 fs 0)
  | 9 => do let fs ← fieldsOf body 1; return .close (← u32 fs 0)
  | 10 => do
    let fs ← fieldsOf body 4
    return .request (← u32 fs 0) (← u32 fs 1) (← text fs 2) (params fs 3)
  | 11 => do
    let fs ← fieldsOf body 4
    return .reply (← u32 fs 0) (← u32 fs 1) (← bool fs 2) (params fs 3)
  | 12 => do let fs ← fieldsOf body 3; return .global (← u32 fs 0) (← text fs 1) (params fs 2)
  | 13 => do let fs ← fieldsOf body 3; return .globalReply (← u32 fs 0) (← bool fs 1) (params fs 2)
  | 14 => do discard <| fieldsOf body 0; return .rekey
  | 15 => do discard <| fieldsOf body 0; return .ping
  | 16 => do discard <| fieldsOf body 0; return .pong
  | 17 => do let fs ← fieldsOf body 3; return .echoAck (← u32 fs 0) (← u64 fs 1) (← u64 fs 2)
  | 18 => do discard <| fieldsOf body 0; return .refused
  | k => throw s!"frame: unknown frame kind {k}"

end Frame

/-- A record's plaintext: the CBOR array of the frames. -/
def encodeBatch (fs : Array Frame) : ByteArray :=
  fs.foldl (fun acc f => acc ++ f.encode) (Cbor.head 4 fs.size)

/-- The frames of a record's plaintext. -/
def decodeBatch (b : ByteArray) : Except String (Array Frame) := do
  (← Cbor.decodeArrayRaw b maxFramesPerRecord).mapM Frame.decode

end Noisesh.Mux
