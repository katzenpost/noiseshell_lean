/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Protocol

/-! # Bytes whose size is in their type

Keys, seeds, salts and hashes are `Vector UInt8 n`, with `n` taken from the scheme that uses
them, as in cryptlib. A field the wire format prefixes with a 16-bit length is a `Bytes16`, and
the data of one session message is a `Chunk`: each carries its bound as a field, so a value too
long for the wire cannot be built. Bytes from elsewhere become these only through `ofBytes?`,
which checks the size once. -/

namespace Noisesh

open Cryptlib.Util.Bytes (ofVector)

/-- `b` as `n` bytes, if it has exactly `n`. -/
def vectorOf? (n : Nat) (b : ByteArray) : Option (Vector UInt8 n) :=
  if h : b.size = n then some ⟨b.data, h⟩ else none

@[simp] theorem vectorOf?_ofVector {n : Nat} (v : Vector UInt8 n) : vectorOf? n (ofVector v) = some v := by
  obtain ⟨a, h⟩ := v
  simp [vectorOf?, ofVector, ByteArray.size, h]

theorem ofVector_of_vectorOf? {n : Nat} {b : ByteArray} {v : Vector UInt8 n}
    (h : vectorOf? n b = some v) : ofVector v = b := by
  unfold vectorOf? at h
  split at h
  · cases h; rfl
  · cases h

/-- Bytes that fit a 16-bit length prefix. -/
structure Bytes16 where
  bytes : ByteArray
  size_lt : bytes.size < 2 ^ 16

namespace Bytes16

instance : BEq Bytes16 := ⟨fun a b => a.bytes == b.bytes⟩

def empty : Bytes16 := ⟨.empty, by decide⟩

/-- `b`, if it fits a 16-bit length. -/
instance : Inhabited Bytes16 := ⟨empty⟩

def ofBytes? (b : ByteArray) : Option Bytes16 := if h : b.size < 2 ^ 16 then some ⟨b, h⟩ else none

/-- The first `2 ^ 16 - 1` bytes of `b`: all of it, for anything a 16-bit length can carry. -/
def clip (b : ByteArray) : Bytes16 := ⟨b.extract 0 (2 ^ 16 - 1), by simp⟩

/-- The UTF-8 of `s`, if it fits a 16-bit length. -/
def ofString? (s : String) : Option Bytes16 := ofBytes? s.toUTF8

theorem ext {a b : Bytes16} (h : a.bytes = b.bytes) : a = b := by
  cases a; cases b; cases h; rfl

end Bytes16

/-- At most `maxData` bytes: the data of one `stdin`, `stdout` or `stderr` message. -/
structure Chunk where
  bytes : ByteArray
  size_le : bytes.size ≤ maxData

namespace Chunk

theorem maxData_pos : 0 < maxData := by decide

instance : BEq Chunk := ⟨fun a b => a.bytes == b.bytes⟩

def empty : Chunk := ⟨.empty, Nat.zero_le _⟩

instance : Inhabited Chunk := ⟨empty⟩

/-- `b`, if it fits one message. -/
def ofBytes? (b : ByteArray) : Option Chunk := if h : b.size ≤ maxData then some ⟨b, h⟩ else none

/-- `b` in order, cut into chunks of at most `maxData` bytes; none for empty `b`. -/
def split (b : ByteArray) : List Chunk :=
  if h : b.size ≤ maxData then if b.size = 0 then [] else [⟨b, h⟩]
  else ⟨b.extract 0 maxData, by simp⟩ :: split (b.extract maxData b.size)
termination_by b.size
decreasing_by have := maxData_pos; simp; omega

theorem ext {a b : Chunk} (h : a.bytes = b.bytes) : a = b := by
  cases a; cases b; cases h; rfl

end Chunk

end Noisesh
