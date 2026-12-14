/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # Base64 (RFC 4648 section 4, the standard alphabet)

The spec writes public keys in TOML files and host lines as padded base64, PEM bodies are padded
base64, and fingerprints use it without padding. Decoding is strict: only the alphabet, padding
only where it belongs, and no stray bits in the last character, so each byte string has exactly
one encoding. -/

namespace Noisesh.Base64

def alphabet : String := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

private def table : Array Char := alphabet.toList.toArray

private def sym (n : UInt32) : Char := table[(n &&& 63).toNat]!

/-- Encode `b`, with `=` padding when `pad`. -/
def encodeWith (pad : Bool) (b : ByteArray) : String := Id.run do
  let mut out : Array Char := #[]
  let mut i := 0
  while i + 3 ≤ b.size do
    let n := (b[i]!.toUInt32 <<< 16) ||| (b[i + 1]!.toUInt32 <<< 8) ||| b[i + 2]!.toUInt32
    out := out.push (sym (n >>> 18)) |>.push (sym (n >>> 12)) |>.push (sym (n >>> 6))
      |>.push (sym n)
    i := i + 3
  let rest := b.size - i
  if rest == 1 then
    let n := b[i]!.toUInt32 <<< 16
    out := out.push (sym (n >>> 18)) |>.push (sym (n >>> 12))
    if pad then out := out.push '=' |>.push '='
  else if rest == 2 then
    let n := (b[i]!.toUInt32 <<< 16) ||| (b[i + 1]!.toUInt32 <<< 8)
    out := out.push (sym (n >>> 18)) |>.push (sym (n >>> 12)) |>.push (sym (n >>> 6))
    if pad then out := out.push '='
  return String.ofList out.toList

/-- Padded base64. -/
def encode (b : ByteArray) : String := encodeWith true b

/-- Base64 without padding. -/
def encodeNoPad (b : ByteArray) : String := encodeWith false b

private def value (c : Char) : Option UInt32 :=
  if 'A' ≤ c && c ≤ 'Z' then some (c.toNat - 'A'.toNat).toUInt32
  else if 'a' ≤ c && c ≤ 'z' then some (c.toNat - 'a'.toNat + 26).toUInt32
  else if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat + 52).toUInt32
  else if c == '+' then some 62
  else if c == '/' then some 63
  else none

/-- Decode base64, padded when `pad` and unpadded otherwise; `none` on anything that `encodeWith
pad` would not have produced. -/
def decodeWith (pad : Bool) (s : String) : Option ByteArray := do
  let cs := s.toList.toArray
  let (body, padLen) ←
    if pad then
      if cs.size % 4 != 0 then none
      let padLen := if cs.size ≥ 2 && cs[cs.size - 1]! == '=' then
          (if cs[cs.size - 2]! == '=' then 2 else 1) else 0
      pure (cs.extract 0 (cs.size - padLen), padLen)
    else pure (cs, 0)
  let tail := body.size % 4
  if tail == 1 then none
  if pad && padLen != (4 - tail) % 4 then none
  let vals ← body.mapM value
  let mut out := ByteArray.empty
  let mut i := 0
  while i + 4 ≤ vals.size do
    let n := (vals[i]! <<< 18) ||| (vals[i + 1]! <<< 12) ||| (vals[i + 2]! <<< 6) ||| vals[i + 3]!
    out := out.push (n >>> 16).toUInt8 |>.push (n >>> 8).toUInt8 |>.push n.toUInt8
    i := i + 4
  if tail == 2 then
    if vals[i + 1]! &&& 15 != 0 then none
    out := out.push ((vals[i]! <<< 2) ||| (vals[i + 1]! >>> 4)).toUInt8
  else if tail == 3 then
    if vals[i + 2]! &&& 3 != 0 then none
    let n := (vals[i]! <<< 18) ||| (vals[i + 1]! <<< 12) ||| (vals[i + 2]! <<< 6)
    out := out.push (n >>> 16).toUInt8 |>.push (n >>> 8).toUInt8
  return out

/-- Decode padded base64. -/
def decode (s : String) : Option ByteArray := decodeWith true s

/-- Decode base64 without padding. -/
def decodeNoPad (s : String) : Option ByteArray := decodeWith false s

end Noisesh.Base64
