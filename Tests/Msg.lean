import Tests.Util

open Noisesh

namespace Tests.Msg

def clientSamples : List (Msg .client) :=
  [.open_ none none,
   .open_ (some { term := b16 "xterm-256color", rows := 50, cols := 132 }) none,
   .open_ none (some (b16 "ls -l /")),
   .open_ (some { term := Bytes16.empty, rows := 65535, cols := 0 }) (some (b16' ⟨#[0, 255, 10]⟩)),
   .stdin Chunk.empty, .stdin (chunk' ⟨#[1, 2, 3]⟩), .stdinEof, .windowChange 24 80,
   .signal (b16 "INT")]

def serverSamples : List (Msg .server) :=
  [.stdout (chunk' ⟨Array.replicate 65000 7⟩), .stdout (chunk' ⟨Array.replicate maxData 1⟩),
   .stderr (chunk "oops\n"), .exit (.code 0), .exit (.code 255), .exit (.signal (b16 "KILL"))]

def malformed : List (String × Side × ByteArray) :=
  [("empty", .client, ByteArray.empty),
   ("unknown tag", .client, ⟨#[0]⟩),
   ("unknown tag 9", .server, ⟨#[9]⟩),
   ("trailing byte after stdinEof", .client, ⟨#[3, 0]⟩),
   ("truncated windowChange", .client, ⟨#[4, 0, 24, 0]⟩),
   ("trailing byte after windowChange", .client, ⟨#[4, 0, 24, 0, 80, 1]⟩),
   ("bad option flag", .client, ⟨#[1, 2, 0]⟩),
   ("signal length past end", .client, ⟨#[5, 0, 9, 65]⟩),
   ("unknown exit kind", .server, ⟨#[8, 2, 0]⟩),
   ("open without cmd flag", .client, ⟨#[1, 0]⟩),
   ("server message from a client", .client, ⟨#[6, 1]⟩),
   ("client message from the server", .server, ⟨#[2, 1]⟩),
   ("data longer than a message holds", .server, ⟨#[6] ++ Array.replicate (maxData + 1) 0⟩)]

def roundTrips {s : Side} (ms : List (Msg s)) : IO Nat := do
  let mut failed := 0
  for m in ms do
    match Msg.decode s m.encode with
    | some m' => if !Msg.same m m' then failed := failed + 1; IO.println "  FAIL round trip mismatch"
    | none => failed := failed + 1; IO.println s!"  FAIL round trip rejected tag {m.encode[0]!}"
  return failed

def run : IO Nat := do
  let mut failed := (← roundTrips clientSamples) + (← roundTrips serverSamples)
  for (why, s, b) in malformed do
    if (Msg.decode s b).isSome then failed := failed + 1; IO.println s!"  FAIL accepted {why}"
  let wire := (Msg.signal (b16 "INT")).encode
  if wire != ⟨#[5, 0, 3, 73, 78, 84]⟩ then failed := failed + 1; IO.println "  FAIL wire layout"
  IO.println s!"msg codec: {clientSamples.length + serverSamples.length} round trips, {malformed.length} rejections, {failed} failures"
  pure failed

end Tests.Msg
