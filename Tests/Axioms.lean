import Huh

/-! # Axioms

The main results depend on no axiom beyond Lean's standard ones. A change that adds one, or that
lets a key's size bring in the KEM and with it cryptlib's X25519 axiom, fails the build.
`scripts/check-axioms.sh` checks every theorem the same way. -/

namespace Tests.Axioms

open Huh

/-- info: 'Huh.Msg.decode_encode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Msg.decode_encode

/-- info: 'Huh.Msg.codec' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Msg.codec

/-- info: 'Huh.Frame.decode_encode' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Frame.decode_encode

/-- info: 'Huh.Frame.codec' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Frame.codec

/-- info: 'Huh.Dec.bytes16_append' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Dec.bytes16_append

/-- info: 'Huh.vectorOf?_ofVector' depends on axioms: [propext] -/
#guard_msgs in #print axioms vectorOf?_ofVector

/-- info: 'Huh.Chunk.split' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Chunk.split

/-- info: 'Huh.Server.step_awaitOpen' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms Server.step_awaitOpen

/-- info: 'Huh.Server.step_stdin_closed' depends on axioms: [propext] -/
#guard_msgs in #print axioms Server.step_stdin_closed

/-- info: 'Huh.Server.Action.stdin_stays_closed' depends on axioms: [propext] -/
#guard_msgs in #print axioms Server.Action.stdin_stays_closed

/-- info: 'Huh.Server.Action.pty_fixed' depends on axioms: [propext] -/
#guard_msgs in #print axioms Server.Action.pty_fixed

/-- info: 'Huh.Client.Action.exited_final' depends on axioms: [propext] -/
#guard_msgs in #print axioms Client.Action.exited_final

/-- info: 'Huh.schedule' does not depend on any axioms -/
#guard_msgs in #print axioms schedule

/-- info: 'Huh.Side.peer_sends' depends on axioms: [propext] -/
#guard_msgs in #print axioms Side.peer_sends

/-- info: 'Huh.Side.sends_iff' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms Side.sends_iff

/-- info: 'Huh.Handshake.known_of_sends' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms Handshake.known_of_sends

end Tests.Axioms
