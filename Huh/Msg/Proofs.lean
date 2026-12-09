/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Huh.Msg

/-! # Decoding inverts encoding

Each decoder undoes its encoder whatever follows, so `Msg.codec` holds for every message of
either side, with no condition on its fields: their types already bound them. -/

namespace Huh

open ByteArray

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

end Dec

theorem self_of_append {α : Type} {d : Dec α} {e : ByteArray} {a : α}
    (h : d (e ++ ByteArray.empty) = some (a, ByteArray.empty)) : d e = some (a, ByteArray.empty) := by
  rwa [append_empty] at h

namespace Msg

open Dec

theorem decoder_tag (s : Side) (t : UInt8) (r : ByteArray) : decoder s (Enc.u8 t ++ r) = body s t r := by
  simp [decoder, bind_apply, u8_append]

theorem ptyReq_append (p : PtyReq) (r : ByteArray) : PtyReq.decode (p.encode ++ r) = some (p, r) := by
  simp only [PtyReq.decode, PtyReq.encode, bind_apply, append_assoc, bytes16_append,
    Option.bind_some, u16_append, pure_apply]

/-- Decoding gives back every message encoded, of either side. -/
theorem decode_encode {s : Side} (m : Msg s) : decode s m.encode = some m := by
  cases m with
  | open_ pty cmd =>
    have hcmd := self_of_append (opt_append _ _ bytes16_append cmd ByteArray.empty)
    simp only [decode, encode, append_assoc, decoder_tag, body, bind_apply,
      opt_append _ _ ptyReq_append pty, Option.bind_some, hcmd]
    rfl
  | stdin d | stdout d | stderr d =>
    simp [decode, encode, decoder_tag, body, bind_apply, chunk_self]
    exact ⟨_, rfl⟩
  | stdinEof => rfl
  | windowChange r c =>
    have hc := self_of_append (u16_append c ByteArray.empty)
    simp only [decode, encode, append_assoc, decoder_tag, body, bind_apply, u16_append,
      Option.bind_some, hc]
    rfl
  | signal n =>
    have hn := self_of_append (bytes16_append n ByteArray.empty)
    simp only [decode, encode, decoder_tag, body, bind_apply, hn, Option.bind_some]
    rfl
  | exit s =>
    cases s with
    | code c =>
      have hc := self_of_append (u8_append c ByteArray.empty)
      simp only [decode, encode, append_assoc, decoder_tag, body, bind_apply, u8_append,
        Option.bind_some, exitBody, hc]
      rfl
    | signal n =>
      have hn := self_of_append (bytes16_append n ByteArray.empty)
      simp only [decode, encode, append_assoc, decoder_tag, body, bind_apply, u8_append,
        Option.bind_some, exitBody, hn]
      rfl

/-- The wire format of the messages `s` sends. -/
def codec (s : Side) : Codec (Msg s) := ⟨encode, decode s, decode_encode⟩

end Msg

end Huh
