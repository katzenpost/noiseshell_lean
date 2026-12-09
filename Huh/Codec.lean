/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # Codecs

A `Codec` is a wire format together with its law: decoding what it encodes gives the value back.
The law is a field, so a codec that breaks it cannot be built, and each codec here is itself the
proof of its round trip. -/

namespace Huh

structure Codec (α : Type) where
  encode : α → ByteArray
  decode : ByteArray → Option α
  decode_encode : ∀ a, decode (encode a) = some a

end Huh
