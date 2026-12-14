/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Msg

/-! # Decoding inverts encoding

Each decoder undoes its encoder whatever follows, so `Msg.codec` holds for every message of
either side, with no condition on its fields: their types already bound them. -/

namespace Noisesh

open ByteArray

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

end Noisesh
