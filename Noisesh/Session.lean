/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Msg

/-! # Which messages each side accepts, and when

An `Action p q` is something a peer's message may ask for in phase `p`, leading to phase `q`.
Only legal transitions have a constructor: stdin cannot be written once closed, a terminal cannot
be resized without a PTY, nothing happens before `open_` but spawning, and nothing at all after
`exit`. `step` reads a message as such an action, or refuses it. -/

namespace Noisesh

namespace Server

inductive Phase where
  | awaitOpen
  | running (pty : Bool) (stdinOpen : Bool)

/-- What a client message asks the server to do. -/
inductive Action : Phase → Phase → Type where
  | spawn (pty : Option PtyReq) (cmd : Option Bytes16) : Action .awaitOpen (.running pty.isSome true)
  | stdin {pty : Bool} (data : Chunk) : Action (.running pty true) (.running pty true)
  | closeStdin {pty : Bool} : Action (.running pty true) (.running pty false)
  | resize {stdinOpen : Bool} (rows cols : UInt16) :
      Action (.running true stdinOpen) (.running true stdinOpen)
  | signal {pty stdinOpen : Bool} (name : Bytes16) :
      Action (.running pty stdinOpen) (.running pty stdinOpen)

/-- The message as an action legal in `p`; `none` is a protocol violation, which ends the
connection. -/
def step : (p : Phase) → Msg .client → Option ((q : Phase) × Action p q)
  | .awaitOpen, .open_ pty cmd => some ⟨_, .spawn pty cmd⟩
  | .running _ true, .stdin d => some ⟨_, .stdin d⟩
  | .running _ true, .stdinEof => some ⟨_, .closeStdin⟩
  | .running true _, .windowChange r c => some ⟨_, .resize r c⟩
  | .running _ _, .signal n => some ⟨_, .signal n⟩
  | _, _ => none

theorem step_awaitOpen {m : Msg .client} {r : (q : Phase) × Action .awaitOpen q}
    (h : step .awaitOpen m = some r) : ∃ pty cmd, m = .open_ pty cmd := by
  cases m <;> simp [step] at h ⊢

theorem step_running_ne_open {p s : Bool} {pty cmd} :
    step (.running p s) (.open_ pty cmd) = none := by cases p <;> cases s <;> rfl

theorem step_stdin_closed {p : Bool} {d : Chunk} : step (.running p false) (.stdin d) = none := by
  cases p <;> rfl

/-- Once running, a session never awaits `open_` again. -/
theorem Action.no_reopen {p s : Bool} : Action (.running p s) .awaitOpen → False := nofun

/-- Closed stdin stays closed. -/
theorem Action.stdin_stays_closed {p p' : Bool} : Action (.running p false) (.running p' true) → False :=
  nofun

/-- Without a PTY there is none to resize, and none is ever gained. -/
theorem Action.pty_fixed {s s' : Bool} : Action (.running false s) (.running true s') → False := nofun

end Server

namespace Client

inductive Phase where
  | running
  | exited

/-- What a server message asks the client to do. -/
inductive Action : Phase → Phase → Type where
  | stdout (data : Chunk) : Action .running .running
  | stderr (data : Chunk) : Action .running .running
  | exit (status : ExitStatus) : Action .running .exited

def step : (p : Phase) → Msg .server → Option ((q : Phase) × Action p q)
  | .running, .stdout d => some ⟨_, .stdout d⟩
  | .running, .stderr d => some ⟨_, .stderr d⟩
  | .running, .exit s => some ⟨_, .exit s⟩
  | .exited, _ => none

theorem step_exited {m : Msg .server} : step .exited m = none := rfl

/-- Nothing follows `exit`. -/
theorem Action.exited_final {q : Phase} : Action .exited q → False := nofun

end Client

end Noisesh
