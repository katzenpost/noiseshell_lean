/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Mux.Inband
import Noisesh.Mux.Request
import Noisesh.FFI

/-! # The `session` channel, server side (spec section 5.1)

Requests in the order a client sends them: any number of `env` (answered `true` for names on
the allowlist), at most one `pty`, then one `exec` or `shell`; `winch` after `pty`; `signal` to
the running command. A second `exec` or `shell`, a second `pty`, a `pty` or `winch` with a zero
dimension, a `winch` without a `pty`, `subsystem`, and exit reports from the client are answered
`false`.

`exec` runs `<shell> -c <command>` and `shell` runs the shell, in the account's home, with
`HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TERM` for a pty, and the accepted variables. The
start request is answered once the process runs; then the channel's data is its stdin and its
output is `data` (and `stderr` on pipes). When it has exited and its output has drained (or a
second has passed since, for output held open by its children), the server sends `eof`, one
`exit_status` or `exit_signal` request, waits up to a second for the reply, and closes. A client
that closes first gets nothing more; its command gets `SIGHUP`, and `SIGKILL` a second later.

Terminal modes in the `pty` request are not applied yet: the pseudo-terminal keeps its defaults,
which the spec allows for modes it does not mention. -/

namespace Noisesh.Sess

structure ServerOptions where
  user : String
  home : String
  shell : String
  acceptEnv : Array String := #["GIT_PROTOCOL"]
  log : String → IO Unit := fun _ => pure ()

def defaultPath : String := "/usr/local/bin:/usr/bin:/bin"

def hangupGraceMs : Nat := 1000
def drainGraceMs : Nat := 1000

/-- The running command. -/
structure Proc where
  pid : UInt32
  /-- stdin (pipes) or the pty master. -/
  input : UInt32
  stdout : UInt32
  stderr : Option UInt32
  pty : Bool

/-- Wait for `t`, up to `ms`; whether it finished. -/
def waitFor {α} (t : Task α) (ms : Nat) : IO Bool := do
  let start ← IO.monoMsNow
  while !(← IO.hasFinished t) do
    if (← IO.monoMsNow) - start ≥ ms then return false
    IO.sleep 10
  return true

partial def pump (fd : UInt32) (send : ByteArray → IO Unit) : IO Unit := do
  let b ← FFI.read fd 32768
  if b.isEmpty then return
  try send b catch _ => pure ()
  pump fd send

/-- Serve the session channel `ch` the multiplexer has accepted. -/
partial def serve (m : Mux.Inband) (ch : UInt32) (opts : ServerOptions) : IO Unit := do
  let env ← IO.mkRef (#[] : Array String)
  let ptyReq ← IO.mkRef (none : Option (String × UInt32 × UInt32))
  let proc ← IO.mkRef (none : Option Proc)
  let finished ← IO.Promise.new
  let reply (rid : UInt32) (ok : Bool) : IO Unit := try m.reply ch rid ok catch _ => pure ()
  let start (command : Option String) : IO (Option Proc) := do
    let path := (← IO.getEnv "PATH").getD defaultPath
    let path := if path.isEmpty then defaultPath else path
    let base := #[s!"HOME={opts.home}", s!"USER={opts.user}", s!"LOGNAME={opts.user}",
      s!"SHELL={opts.shell}", s!"PATH={path}"]
    let pty ← ptyReq.get
    let envp := (match pty with | some (term, _, _) => base.push s!"TERM={term}" | none => base) ++ (← env.get)
    let argv := match command with
      | some c => #[opts.shell, "-c", c]
      | none => #[opts.shell]
    try
      match pty with
      | some (_, cols, rows) =>
        let (pid, master) ← FFI.spawnPty opts.shell argv envp opts.home rows.toUInt16 cols.toUInt16
        return some { pid, input := master, stdout := master, stderr := none, pty := true }
      | none =>
        let (pid, i, o, e) ← FFI.spawnPipes opts.shell argv envp opts.home
        return some { pid, input := i, stdout := o, stderr := some e, pty := false }
    catch e => opts.log s!"start failed: {e}"; return none
  -- the command's input, output and exit, once its start was answered
  let run (p : Proc) : IO Unit := do
    let input ← IO.asTask (prio := .dedicated) do
      repeat
        let b ← try m.read ch catch _ => pure .empty
        if b.isEmpty then break
        try FFI.write p.input b catch _ => break
      unless p.pty do try FFI.close p.input catch _ => pure ()
    discard <| pure input
    let out ← IO.asTask (prio := .dedicated) (pump p.stdout (m.write ch ·))
    let err ← IO.asTask (prio := .dedicated) do
      if let some e := p.stderr then pump e (m.write ch · (err := true))
    let exit ← IO.ofExcept (← IO.wait (← IO.asTask (prio := .dedicated) (FFI.wait p.pid)))
    discard <| waitFor out drainGraceMs
    discard <| waitFor err drainGraceMs
    try
      m.closeWrite ch
      let (code, signal) := exit
      let req := if signal.isEmpty then Mux.Request.exitStatus code
        else Mux.Request.exitSignal signal false ""
      let acked ← IO.asTask (prio := .dedicated) (m.request ch req.name req.encode)
      discard <| waitFor acked hangupGraceMs
      m.close ch
    catch _ => pure ()
    finished.resolve ()
  let requests ← IO.asTask (prio := .dedicated) do
    repeat
      let some (rid, kind, params) ← (try m.nextRequest ch catch _ => pure none) | break
      match Mux.Request.decode kind params with
      | .error _ => reply rid false
      | .ok r =>
        match r with
        | .env name value =>
          let ok := opts.acceptEnv.contains name && !name.contains '='
          if ok then env.modify (·.push s!"{name}={value}")
          reply rid ok
        | .pty term cols rows _ _ _ _ =>
          let ok := (← proc.get).isNone && (← ptyReq.get).isNone && cols != 0 && rows != 0
          if ok then ptyReq.set (some (term, cols, rows))
          reply rid ok
        | .exec _ | .shell =>
          if (← proc.get).isSome then reply rid false
          else
            let command := match r with | .exec c => some c | _ => none
            match ← start command with
            | none => reply rid false
            | some p =>
              proc.set (some p)
              reply rid true
              discard <| IO.asTask (prio := .dedicated) (run p)
        | .signal name =>
          match ← proc.get with
          | some p => reply rid (← try FFI.killGroup p.pid name catch _ => pure false)
          | none => reply rid false
        | .winch cols rows _ _ =>
          match ← proc.get with
          | some p =>
            if p.pty && cols != 0 && rows != 0 then
              let ok ← try FFI.ptyResize p.input rows.toUInt16 cols.toUInt16; pure true catch _ => pure false
              reply rid ok
            else reply rid false
          | none => reply rid false
        | _ => reply rid false
    -- no more requests: the client closed the channel or the connection ended
    unless ← IO.hasFinished finished.result? do
      if let some p ← proc.get then
        discard <| try FFI.killGroup p.pid "HUP" catch _ => pure false
        IO.sleep hangupGraceMs.toUInt32
        unless ← IO.hasFinished finished.result? do
          discard <| try FFI.killGroup p.pid "KILL" catch _ => pure false
      finished.resolve ()
  discard <| IO.wait finished.result?
  discard <| pure requests

end Noisesh.Sess
