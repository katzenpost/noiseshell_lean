import Noisesh

/-! # Programs that must not compile

Each example breaks a rule a type carries, and fails to compile with the error shown. -/

namespace Tests.Rejects

open Noisesh Uproar

/--
error: Type mismatch
  Msg.stdin Chunk.empty
has type
  Msg Side.client
but is expected to have type
  Msg Side.server
-/
#guard_msgs in
example : Msg .server := .stdin Chunk.empty

/--
error: Application type mismatch: The argument
  Msg.exit (ExitStatus.code 0)
has type
  Msg Side.server
but is expected to have type
  Msg Side.client
in the application
  snd.seal (Msg.exit (ExitStatus.code 0))
-/
#guard_msgs in
example (snd : Sender .client) : Except String (Frame × Sender .client) := snd.seal (.exit (.code 0))

/--
error: Type mismatch
  r.open f
has type
  Except String (Msg Side.server.peer × Receiver Side.server)
but is expected to have type
  Except String (Msg Side.server × Receiver Side.server)
-/
#guard_msgs in
example (r : Receiver .server) (f : Frame) : Except String (Msg .server × Receiver .server) := r.open f

/--
error: Type mismatch
  Vector.replicate 32 0
has type
  Vector UInt8 32
but is expected to have type
  PublicKey
-/
#guard_msgs in
example : PublicKey := Vector.replicate 32 (0 : UInt8)

/--
error: Type mismatch
  Server.Action.stdin Chunk.empty
has type
  Server.Action (Server.Phase.running ?m.1 true) (Server.Phase.running ?m.1 true)
but is expected to have type
  Server.Action (Server.Phase.running true false) (Server.Phase.running true false)
-/
#guard_msgs in
example : Server.Action (.running true false) (.running true false) := .stdin Chunk.empty

/--
error: Type mismatch
  Server.Action.resize 24 80
has type
  Server.Action (Server.Phase.running true ?m.1) (Server.Phase.running true ?m.1)
but is expected to have type
  Server.Action (Server.Phase.running false true) (Server.Phase.running false true)
-/
#guard_msgs in
example : Server.Action (.running false true) (.running false true) := .resize 24 80

/--
error: Type mismatch
  Client.Action.stdout Chunk.empty
has type
  Client.Action Client.Phase.running Client.Phase.running
but is expected to have type
  Client.Action Client.Phase.exited Client.Phase.exited
-/
#guard_msgs in
example : Client.Action .exited .exited := .stdout Chunk.empty

/--
error: Tactic `decide` proved that the proposition
  Side.server.Sends 0
is false
-/
#guard_msgs in
example (h : Handshake .server 0) : IO (Frame × Handshake .server 1) := h.write (by decide)

/--
error: Tactic `decide` proved that the proposition
  Side.client.peer.Sends 0
is false
-/
#guard_msgs in
example (h : Handshake .client 0) (f : Frame) : IO (Handshake .client 1) :=
  h.read (by decide) f (fun _ => pure true)

/--
error: Application type mismatch: The argument
  h
has type
  Handshake Side.client 3
but is expected to have type
  Handshake Side.client handshakeLength
in the application
  h.finish
-/
#guard_msgs in
example (h : Handshake .client 3) : IO (Established .client) := h.finish

/-- error: Invalid `⟨...⟩` notation: Constructor for `Noisesh.Accepted` is marked as private -/
#guard_msgs in
example (k : PublicKey) : Accepted := ⟨k⟩

/-- error: Invalid `⟨...⟩` notation: Constructor for `Noisesh.Handshake` is marked as private -/
#guard_msgs in
example (st : HandshakeState) : Handshake .client 4 := ⟨st, none, by decide, by decide⟩

/-- error: Invalid `⟨...⟩` notation: Constructor for `Noisesh.Established` is marked as private -/
#guard_msgs in
example (t : TransportState) (p : Accepted) : Established .client := ⟨t, p⟩

/-- error: Invalid `⟨...⟩` notation: Constructor for `Noisesh.Sender` is marked as private -/
#guard_msgs in
example (t : TransportState) : Sender .client := ⟨t, rekeyInterval, 0⟩

end Tests.Rejects
