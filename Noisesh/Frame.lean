/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Codec
import Uproar.Crypto

/-! # Frames: a 16-bit big-endian length, then a Noise message

A `Frame` holds at most `maxMessageLen` bytes, the most a Noise message may have, so its length
always fits the header and writing one cannot fail. Bytes become a frame through `ofBytes?`, once,
where they come from: a read from the network, or a message Noise wrote. -/

namespace Noisesh

open Uproar (maxMessageLen)

structure Frame where
  bytes : ByteArray
  size_le : bytes.size ≤ maxMessageLen

namespace Frame

instance : BEq Frame := ⟨fun a b => a.bytes == b.bytes⟩

def empty : Frame := ⟨.empty, Nat.zero_le _⟩

instance : Inhabited Frame := ⟨empty⟩

/-- `b`, if it fits a frame. -/
def ofBytes? (b : ByteArray) : Option Frame :=
  if h : b.size ≤ maxMessageLen then some ⟨b, h⟩ else none

theorem ext {a b : Frame} (h : a.bytes = b.bytes) : a = b := by
  cases a; cases b; cases h; rfl

theorem ofBytes?_bytes (f : Frame) : ofBytes? f.bytes = some f := by
  simp [ofBytes?, f.size_le]

/-- The body with its length before it. -/
def encode (f : Frame) : ByteArray :=
  Enc.bytes16 ⟨f.bytes, Nat.lt_of_le_of_lt f.size_le (by decide)⟩

/-- `b` as exactly one frame, if it is one. -/
def decode (b : ByteArray) : Option Frame := do
  let (body, _) ← (do let body ← Dec.bytes16; Dec.eof; pure body : Dec Bytes16) b
  ofBytes? body.bytes

theorem decode_encode (f : Frame) : decode f.encode = some f := by
  have h := Dec.self_of_append (Dec.bytes16_append ⟨f.bytes, Nat.lt_of_le_of_lt f.size_le (by decide)⟩ .empty)
  simp only [decode, encode, Dec.bind_apply, h, Option.bind_some]
  exact ofBytes?_bytes f

/-- The frame format. -/
def codec : Codec Frame := ⟨encode, decode, decode_encode⟩

/-- How long the body is, by a header's two bytes. -/
def length (hdr : ByteArray) : Nat := hdr[0]!.toNat * 256 + hdr[1]!.toNat

end Frame

/-- Up to `n` bytes from `read`, fewer only at end of stream. `read k` returns at most `k` bytes,
and empty at end of stream. -/
partial def readExactWith (read : USize → IO ByteArray) (n : Nat) (acc : ByteArray := ByteArray.empty) :
    IO ByteArray := do
  if acc.size ≥ n then return acc
  let chunk ← read (n - acc.size).toUSize
  if chunk.size == 0 then return acc
  readExactWith read n (acc ++ chunk)

/-- The next frame, or `none` at a clean end of stream. -/
def readFrameWith (read : USize → IO ByteArray) : IO (Option Frame) := do
  let hdr ← readExactWith read 2
  if hdr.size == 0 then return none
  if hdr.size < 2 then throw (IO.userError "truncated frame header")
  let n := Frame.length hdr
  let body ← readExactWith read n
  if body.size < n then throw (IO.userError "truncated frame")
  let some f := Frame.decode (hdr ++ body) | throw (IO.userError "malformed frame")
  return some f

def readFrame (s : IO.FS.Stream) : IO (Option Frame) := readFrameWith s.read

def writeFrame (s : IO.FS.Stream) (f : Frame) : IO Unit := do
  s.write f.encode
  s.flush

/-- Sending and receiving whole frames; `recv` is `none` at end of stream. -/
structure Frames where
  send : Frame → IO Unit
  recv : IO (Option Frame)

def Frames.ofStreams (inp out : IO.FS.Stream) : Frames := ⟨writeFrame out, readFrame inp⟩

end Noisesh
