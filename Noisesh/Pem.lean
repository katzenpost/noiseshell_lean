/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Base64

/-! # PEM (RFC 7468) as Go's `encoding/pem` writes it

A block is `-----BEGIN <label>-----`, the base64 body in lines of 64 characters, and
`-----END <label>-----`, each line ending in a newline. Key files (spec section 7) and hpqc's
public key files are single blocks without headers. -/

namespace Noisesh.Pem

def lineLen : Nat := 64

/-- The block for `label` around `body`. -/
def encode (label : String) (body : ByteArray) : String := Id.run do
  let b64 := Noisesh.Base64.encode body
  let mut out := s!"-----BEGIN {label}-----\n"
  let mut i := 0
  while i < b64.length do
    out := out ++ String.ofList ((b64.toList.drop i).take lineLen) ++ "\n"
    i := i + lineLen
  return out ++ s!"-----END {label}-----\n"

private def trimCR (l : String) : String :=
  if l.endsWith "\r" then String.ofList l.toList.dropLast else l

/-- The label and body of the one PEM block in `text`. Blank lines before and after are
ignored; a header line, a body that is not base64 or a second block is refused. -/
def decode (text : String) : Except String (String × ByteArray) := do
  let lines := (text.splitOn "\n").map trimCR |>.filter (· ≠ "")
  let some first := lines.head? | throw "no PEM block"
  let some last := lines.getLast? | throw "no PEM block"
  unless first.startsWith "-----BEGIN " && first.endsWith "-----" do throw "no PEM BEGIN line"
  let label := String.ofList ((first.toList.drop 11).take (first.length - 16))
  unless last == s!"-----END {label}-----" do throw s!"no PEM END line for {label}"
  let body := lines.drop 1 |>.dropLast
  if body.any (·.contains ':') then throw "PEM headers are not supported"
  let some bytes := Noisesh.Base64.decode (String.join body) | throw "PEM body is not base64"
  return (label, bytes)

/-- The body of a block that must carry `label`. -/
def decodeLabel (label text : String) : Except String ByteArray := do
  let (l, body) ← decode text
  unless l == label do throw s!"PEM block is {l}, want {label}"
  return body

end Noisesh.Pem
