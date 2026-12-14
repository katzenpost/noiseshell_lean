/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Mux.Inband
import Noisesh.Mux.Request
import Noisesh.FFI

/-! # The `session` channel, client side (spec section 5.1)

Opens a `session` channel, sends the `env` requests, a `pty` request when a terminal is wanted,
then `exec` or `shell`. Its stdin goes to the channel, ending in `eof`; `data` goes to stdout and
`stderr` to stderr. The exit code is the remote status, `128 + signal number` for an
`exit_signal`, and 255 when the channel ended without either, as ssh's. -/

namespace Noisesh.Sess

structure ClientOptions where
  /-- `none` runs the login shell. -/
  command : Option String := none
  /-- The terminal type, columns and rows, when a pty is wanted. -/
  pty : Option (String × Nat × Nat) := none
  env : Array (String × String) := #[]

/-- Signal numbers shared by Linux, the BSDs and macOS. -/
def signalNumber : String → Option Nat
  | "HUP" => some 1 | "INT" => some 2 | "QUIT" => some 3 | "ILL" => some 4 | "TRAP" => some 5
  | "ABRT" => some 6 | "FPE" => some 8 | "KILL" => some 9 | "SEGV" => some 11
  | "PIPE" => some 13 | "ALRM" => some 14 | "TERM" => some 15
  | _ => none

/-- Run the session on a started multiplexer; the exit code. -/
partial def runClient (m : Mux.Inband) (opts : ClientOptions) : IO UInt32 := do
  let ch ← m.open "session"
  for (name, value) in opts.env do
    discard <| m.request ch "env" (Mux.Request.env name value).encode
  if let some (term, cols, rows) := opts.pty then
    let (ok, _) ← m.request ch "pty" (Mux.Request.pty term cols.toUInt32 rows.toUInt32 0 0 [] false).encode
    unless ok do IO.eprintln "noisesh: the server refused the pty request"
  let (ok, _) ← match opts.command with
    | some c => m.request ch "exec" (Mux.Request.exec c).encode
    | none => m.request ch "shell" Mux.Request.shell.encode
  unless ok do
    IO.eprintln "noisesh: the server refused to start the command"
    return 255
  let stdout ← IO.getStdout
  let stderr ← IO.getStderr
  let outTask ← IO.asTask (prio := .dedicated) do
    repeat
      let b ← m.read ch
      if b.isEmpty then break
      stdout.write b; stdout.flush
  let errTask ← IO.asTask (prio := .dedicated) do
    repeat
      let b ← m.read ch (err := true)
      if b.isEmpty then break
      stderr.write b; stderr.flush
  discard <| IO.asTask (prio := .dedicated) do
    repeat
      let b ← try FFI.read 0 32768 catch _ => pure .empty
      if b.isEmpty then break
      try m.write ch b catch _ => break
    try m.closeWrite ch catch _ => pure ()
  let code ← IO.mkRef (255 : UInt32)
  repeat
    let some (rid, kind, params) ← m.nextRequest ch | break
    match Mux.Request.decode kind params with
    | .ok (.exitStatus s) => code.set s; m.reply ch rid true
    | .ok (.exitSignal sig _ _) =>
      code.set ((signalNumber sig).map (128 + ·) |>.getD 255).toUInt32
      m.reply ch rid true
    | _ => m.reply ch rid false
  discard <| IO.wait outTask
  discard <| IO.wait errTask
  try m.close ch catch _ => pure ()
  code.get

end Noisesh.Sess
