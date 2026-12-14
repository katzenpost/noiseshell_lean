/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Codec

/-! # Session messages

A message is a tag byte and big-endian fields. Byte strings carry a 16-bit length, except the
data of `stdin`, `stdout` and `stderr`, which runs to the end of the message.

`Msg s` is a message the side `s` sends, so a server cannot be written to send `stdin` nor a
client `exit`, and each side decodes only its peer's messages. Every field fits the wire by its
type, so every message can be encoded and decoded back (`Msg.codec`). -/

namespace Noisesh

structure PtyReq where
  term : Bytes16
  rows : UInt16
  cols : UInt16

inductive ExitStatus where
  | code (c : UInt8)
  | signal (name : Bytes16)

/-- A session message sent by `s`. -/
inductive Msg : Side → Type where
  | open_ (pty : Option PtyReq) (cmd : Option Bytes16) : Msg .client
  | stdin (data : Chunk) : Msg .client
  | stdinEof : Msg .client
  | windowChange (rows cols : UInt16) : Msg .client
  | signal (name : Bytes16) : Msg .client
  | stdout (data : Chunk) : Msg .server
  | stderr (data : Chunk) : Msg .server
  | exit (status : ExitStatus) : Msg .server

def PtyReq.encode (p : PtyReq) : ByteArray := Enc.bytes16 p.term ++ Enc.u16 p.rows ++ Enc.u16 p.cols

def PtyReq.decode : Dec PtyReq := do
  let term ← Dec.bytes16
  let rows ← Dec.u16
  let cols ← Dec.u16
  pure { term, rows, cols }

namespace Msg

variable {s : Side}

def encode : Msg s → ByteArray
  | open_ pty cmd => Enc.u8 1 ++ Enc.opt PtyReq.encode pty ++ Enc.opt Enc.bytes16 cmd
  | stdin d => Enc.u8 2 ++ d.bytes
  | stdinEof => Enc.u8 3
  | windowChange r c => Enc.u8 4 ++ Enc.u16 r ++ Enc.u16 c
  | signal n => Enc.u8 5 ++ Enc.bytes16 n
  | stdout d => Enc.u8 6 ++ d.bytes
  | stderr d => Enc.u8 7 ++ d.bytes
  | exit (.code c) => Enc.u8 8 ++ Enc.u8 0 ++ Enc.u8 c
  | exit (.signal n) => Enc.u8 8 ++ Enc.u8 1 ++ Enc.bytes16 n

def exitBody : UInt8 → Dec (Msg .server)
  | 0 => do let c ← Dec.u8; Dec.eof; pure (exit (.code c))
  | 1 => do let n ← Dec.bytes16; Dec.eof; pure (exit (.signal n))
  | _ => Dec.fail

/-- What follows a tag, for each side's messages. -/
def body : (s : Side) → UInt8 → Dec (Msg s)
  | .client, 1 => do
    let pty ← Dec.opt PtyReq.decode
    let cmd ← Dec.opt Dec.bytes16
    Dec.eof
    pure (open_ pty cmd)
  | .client, 2 => do pure (stdin (← Dec.chunk))
  | .client, 3 => do Dec.eof; pure stdinEof
  | .client, 4 => do
    let r ← Dec.u16
    let c ← Dec.u16
    Dec.eof
    pure (windowChange r c)
  | .client, 5 => do let n ← Dec.bytes16; Dec.eof; pure (signal n)
  | .server, 6 => do pure (stdout (← Dec.chunk))
  | .server, 7 => do pure (stderr (← Dec.chunk))
  | .server, 8 => do exitBody (← Dec.u8)
  | _, _ => Dec.fail

def decoder (s : Side) : Dec (Msg s) := do body s (← Dec.u8)

/-- A message from `s`, if `b` is exactly one. -/
def decode (s : Side) (b : ByteArray) : Option (Msg s) := (decoder s b).map (·.1)

end Msg

end Noisesh
