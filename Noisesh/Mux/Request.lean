/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Mux.Frame

/-! # Session request bodies (spec section 4.1) and the hello (section 2)

The `params` of a `session` channel's requests, encoded as Go's `channel.EncodeRequest` does:
fields marked optional in the CDDL are left out when zero, false or empty. Decoding reads an
absent field as zero and refuses keys the request does not define; empty `params` decode to the
request with every field zero, as Go's `DecodeRequest` does. -/

namespace Noisesh.Mux

inductive Request where
  | pty (term : String) (cols rows xpixels ypixels : UInt32) (modes : List (UInt8 × UInt32))
      (echoAck : Bool)
  | env (name value : String)
  | shell
  | exec (command : String)
  | subsystem (name : String)
  | winch (cols rows xpixels ypixels : UInt32)
  | signal (name : String)
  | exitStatus (status : UInt32)
  | exitSignal (signal : String) (coreDumped : Bool) (message : String)
  deriving Inhabited, BEq

namespace Request

def name : Request → String
  | .pty .. => "pty" | .env .. => "env" | .shell => "shell" | .exec .. => "exec"
  | .subsystem .. => "subsystem" | .winch .. => "winch" | .signal .. => "signal"
  | .exitStatus .. => "exit_status" | .exitSignal .. => "exit_signal"

private def u (n : UInt32) : Cbor := .uint n.toNat

private def opt (cond : Bool) (k : Nat) (v : Cbor) : Array (Cbor × Cbor) :=
  if cond then #[(.uint k, v)] else #[]

def fields : Request → Array (Cbor × Cbor)
  | .pty t c r x y m e =>
    #[(.uint 0, .text t), (.uint 1, u c), (.uint 2, u r)] ++ opt (x != 0) 3 (u x) ++
      opt (y != 0) 4 (u y) ++
      opt (!m.isEmpty) 5 (.map (m.toArray.map fun (k, v) => (.uint k.toNat, u v))) ++
      opt e 6 (.bool true)
  | .env n v => #[(.uint 0, .text n), (.uint 1, .text v)]
  | .shell => #[]
  | .exec c => #[(.uint 0, .text c)]
  | .subsystem n => #[(.uint 0, .text n)]
  | .winch c r x y => #[(.uint 0, u c), (.uint 1, u r)] ++ opt (x != 0) 2 (u x) ++ opt (y != 0) 3 (u y)
  | .signal n => #[(.uint 0, .text n)]
  | .exitStatus s => #[(.uint 0, u s)]
  | .exitSignal s c m => #[(.uint 0, .text s)] ++ opt c 1 (.bool true) ++ opt (!m.isEmpty) 2 (.text m)

/-- The request's `params`. -/
def encode (r : Request) : ByteArray := (Cbor.map r.fields).encode

private def fieldsOf (p : ByteArray) (keys : Nat) : Except String (List (Nat × Cbor)) := do
  if p.isEmpty then return []
  let .map kvs ← Cbor.decode p | throw "request: params are not a map"
  kvs.toList.mapM fun (k, v) => do
    let .uint k := k | throw "request: key is not an unsigned integer"
    unless k < keys do throw s!"request: unknown field {k}"
    pure (k, v)

private def u32 (fs : List (Nat × Cbor)) (k : Nat) : Except String UInt32 :=
  match fs.lookup k with
  | none => pure 0
  | some (.uint n) => if n < 2 ^ 32 then pure n.toUInt32 else throw s!"request: field {k} exceeds 32 bits"
  | some _ => throw s!"request: field {k} is not an unsigned integer"

private def text (fs : List (Nat × Cbor)) (k : Nat) : Except String String :=
  match fs.lookup k with
  | none => pure ""
  | some (.text s) => pure s
  | some _ => throw s!"request: field {k} is not a text string"

private def bool (fs : List (Nat × Cbor)) (k : Nat) : Except String Bool :=
  match fs.lookup k with
  | none => pure false
  | some (.bool b) => pure b
  | some _ => throw s!"request: field {k} is not a boolean"

private def modes (fs : List (Nat × Cbor)) : Except String (List (UInt8 × UInt32)) :=
  match fs.lookup 5 with
  | none => pure []
  | some (.map kvs) => kvs.toList.mapM fun (k, v) => do
    match k, v with
    | .uint k, .uint v =>
      unless k < 256 && v < 2 ^ 32 do throw "request: pty mode out of range"
      pure (k.toUInt8, v.toUInt32)
    | _, _ => throw "request: pty mode is not a pair of unsigned integers"
  | some _ => throw "request: pty modes are not a map"

/-- The request of kind `kind` whose `params` are `p`. -/
def decode (kind : String) (p : ByteArray) : Except String Request := do
  match kind with
  | "pty" => do
    let fs ← fieldsOf p 7
    return .pty (← text fs 0) (← u32 fs 1) (← u32 fs 2) (← u32 fs 3) (← u32 fs 4) (← modes fs)
      (← bool fs 6)
  | "env" => do let fs ← fieldsOf p 2; return .env (← text fs 0) (← text fs 1)
  | "shell" => do discard <| fieldsOf p 0; return .shell
  | "exec" => do let fs ← fieldsOf p 1; return .exec (← text fs 0)
  | "subsystem" => do let fs ← fieldsOf p 1; return .subsystem (← text fs 0)
  | "winch" => do
    let fs ← fieldsOf p 4
    return .winch (← u32 fs 0) (← u32 fs 1) (← u32 fs 2) (← u32 fs 3)
  | "signal" => do let fs ← fieldsOf p 1; return .signal (← text fs 0)
  | "exit_status" => do let fs ← fieldsOf p 1; return .exitStatus (← u32 fs 0)
  | "exit_signal" => do
    let fs ← fieldsOf p 3
    return .exitSignal (← text fs 0) (← bool fs 1) (← text fs 2)
  | k => throw s!"request: unknown request kind {k.quote}"

end Request

/-- The most bytes of a user name in the hello. -/
def maxUserLen : Nat := 256

/-- The hello, `{0: user}`, the initiator's payload in its second handshake message. -/
def encodeHello (user : String) : Except String ByteArray := do
  unless 1 ≤ user.utf8ByteSize && user.utf8ByteSize ≤ maxUserLen do
    throw s!"hello: user must be 1 to {maxUserLen} bytes"
  return (Cbor.map #[(.uint 0, .text user)]).encode

def decodeHello (b : ByteArray) : Except String String := do
  let .map kvs ← Cbor.decode b | throw "hello: not a map"
  let mut user := ""
  for (k, v) in kvs do
    match k, v with
    | .uint 0, .text s => user := s
    | .uint 0, _ => throw "hello: user is not a text string"
    | _, _ => throw "hello: unknown field"
  unless 1 ≤ user.utf8ByteSize && user.utf8ByteSize ≤ maxUserLen do
    throw s!"hello: user must be 1 to {maxUserLen} bytes"
  return user

end Noisesh.Mux
