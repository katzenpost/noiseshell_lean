import Tests.Util

open Noisesh

namespace Tests.Session

def serverRun (msgs : List (Msg .client)) : Option Server.Phase :=
  msgs.foldlM (fun ph m => (Server.step ph m).map (·.1)) .awaitOpen

def run : IO Nat := do
  let cases : List (String × List (Msg .client) × Bool) :=
    [("open then stdin", [.open_ none none, .stdin (chunk "a"), .stdinEof], true),
     ("stdin before open", [.stdin (chunk "a")], false),
     ("second open", [.open_ none none, .open_ none none], false),
     ("stdin after eof", [.open_ none none, .stdinEof, .stdin (chunk "a")], false),
     ("resize without pty", [.open_ none none, .windowChange 1 1], false),
     ("resize with pty", [.open_ (some ⟨Bytes16.empty, 1, 1⟩) none, .windowChange 2 2], true),
     ("signal", [.open_ none none, .signal (b16 "INT")], true)]
  let mut failed := 0
  for (why, msgs, ok) in cases do
    if (serverRun msgs).isSome != ok then failed := failed + 1; IO.println s!"  FAIL {why}"
  let clientRun (msgs : List (Msg .server)) : Option Client.Phase :=
    msgs.foldlM (fun ph m => (Client.step ph m).map (·.1)) .running
  let clientCases : List (String × List (Msg .server) × Bool) :=
    [("output then exit", [.stdout (chunk "a"), .stderr (chunk "b"), .exit (.code 0)], true),
     ("nothing after exit", [.exit (.code 0), .stdout (chunk "a")], false)]
  for (why, msgs, ok) in clientCases do
    if (clientRun msgs).isSome != ok then failed := failed + 1; IO.println s!"  FAIL client {why}"
  IO.println s!"session machine: {cases.length + clientCases.length} cases, {failed} failures"
  pure failed

end Tests.Session
