/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Bytes

/-! # Codecs

A `Codec` is a wire format together with its law: decoding what it encodes gives the value back.
The law is a field, so a codec that breaks it cannot be built, and each codec is itself the proof
of its round trip. Formats are built from the decoders `Dec` and encoders `Enc` here, each of
which undoes the other whatever bytes follow. -/

namespace Noisesh

open ByteArray

structure Codec (α : Type) where
  encode : α → ByteArray
  decode : ByteArray → Option α
  decode_encode : ∀ a, decode (encode a) = some a

/-- A decoder consumes a prefix of its input and returns the rest. -/
abbrev Dec (α : Type) := ByteArray → Option (α × ByteArray)

namespace Dec

instance : Monad Dec where
  pure a b := some (a, b)
  bind m f b := (m b).bind fun (a, rest) => f a rest

def fail {α : Type} : Dec α := fun _ => none

def u8 : Dec UInt8 := fun b =>
  if h : 0 < b.size then some (b[0], b.extract 1 b.size) else none

def u16 : Dec UInt16 := do
  let hi ← u8
  let lo ← u8
  pure (UInt16.ofNat (hi.toNat * 256 + lo.toNat))

/-- Exactly `n` bytes. -/
def take (n : Nat) : Dec {x : ByteArray // x.size = n} := fun b =>
  if h : n ≤ b.size then some (⟨b.extract 0 n, by simp; omega⟩, b.extract n b.size) else none

def bytes16 : Dec Bytes16 := do
  let n ← u16
  let x ← take n.toNat
  pure ⟨x.1, by rw [x.2]; exact n.toNat_lt⟩

/-- The rest of the input, as one message's data. -/
def chunk : Dec Chunk := fun b =>
  if h : b.size ≤ maxData then some (⟨b, h⟩, ByteArray.empty) else none

def eof : Dec Unit := fun b => if b.size = 0 then some ((), b) else none

def flag : Dec Bool := do
  match ← u8 with
  | 0 => pure false
  | 1 => pure true
  | _ => fail

def opt {α : Type} (d : Dec α) : Dec (Option α) := do
  if ← flag then some <$> d else pure none

end Dec

namespace Enc

def u8 (v : UInt8) : ByteArray := ⟨#[v]⟩

def u16 (v : UInt16) : ByteArray :=
  ⟨#[UInt8.ofNat (v.toNat / 256), UInt8.ofNat (v.toNat % 256)]⟩

def bytes16 (b : Bytes16) : ByteArray := u16 (UInt16.ofNat b.bytes.size) ++ b.bytes

def flag (b : Bool) : ByteArray := u8 (if b then 1 else 0)

def opt {α : Type} (e : α → ByteArray) : Option α → ByteArray
  | none => flag false
  | some a => flag true ++ e a

end Enc

/-! ## Each decoder undoes its encoder -/

namespace Dec

theorem bind_apply {α β : Type} (m : Dec α) (f : α → Dec β) (b : ByteArray) :
    (m >>= f) b = (m b).bind fun (a, rest) => f a rest := rfl

theorem pure_apply {α : Type} (a : α) (b : ByteArray) : (pure a : Dec α) b = some (a, b) := rfl

theorem u8_append (v : UInt8) (r : ByteArray) : u8 (Enc.u8 v ++ r) = some (v, r) := by
  have hs : (Enc.u8 v).size = 1 := rfl
  have h0 : 0 < (Enc.u8 v ++ r).size := by rw [size_append, hs]; omega
  simp only [u8, h0, dite_true, Option.some.injEq, Prod.mk.injEq]
  refine ⟨?_, extract_append_eq_right hs.symm (by simp [size_append])⟩
  rw [getElem_append_left (by simp [hs])]
  rfl

theorem u16_append (v : UInt16) (r : ByteArray) : u16 (Enc.u16 v ++ r) = some (v, r) := by
  have : Enc.u16 v ++ r = Enc.u8 (UInt8.ofNat (v.toNat / 256)) ++
      (Enc.u8 (UInt8.ofNat (v.toNat % 256)) ++ r) := by
    rw [← append_assoc]; rfl
  simp only [u16, bind_apply, this, u8_append, Option.bind_some, pure_apply, Option.some.injEq,
    Prod.mk.injEq, and_true]
  have hv := v.toNat_lt
  apply UInt16.toNat_inj.mp
  simp only [UInt16.toNat_ofNat', UInt8.toNat_ofNat']
  omega

theorem bytes16_append (x : Bytes16) (r : ByteArray) : bytes16 (Enc.bytes16 x ++ r) = some (x, r) := by
  have hn : (UInt16.ofNat x.bytes.size).toNat = x.bytes.size := by
    have := x.size_lt
    simp only [UInt16.toNat_ofNat']; omega
  simp only [bytes16, Enc.bytes16, bind_apply, append_assoc, u16_append, Option.bind_some]
  simp [take, hn, size_append, extract_append_eq_left, extract_append_eq_right, pure_apply]

theorem chunk_self (x : Chunk) : chunk x.bytes = some (x, ByteArray.empty) := by
  simp [chunk, x.size_le]

theorem eof_empty : eof ByteArray.empty = some ((), ByteArray.empty) := rfl

theorem flag_append (v : Bool) (r : ByteArray) : flag (Enc.flag v ++ r) = some (v, r) := by
  cases v <;> simp [flag, Enc.flag, bind_apply, u8_append] <;> rfl

theorem opt_append {α : Type} (d : Dec α) (e : α → ByteArray)
    (hd : ∀ a r, d (e a ++ r) = some (a, r)) (o : Option α) (r : ByteArray) :
    opt d (Enc.opt e o ++ r) = some (o, r) := by
  cases o with
  | none => simp [opt, Enc.opt, bind_apply, flag_append, pure_apply]
  | some a =>
    simp only [opt, Enc.opt, bind_apply, append_assoc, flag_append, Option.bind_some, ↓reduceIte,
      Functor.map]
    rw [hd a r]
    rfl

theorem self_of_append {α : Type} {d : Dec α} {e : ByteArray} {a : α}
    (h : d (e ++ ByteArray.empty) = some (a, ByteArray.empty)) : d e = some (a, ByteArray.empty) := by
  rwa [append_empty] at h

end Dec

end Noisesh
