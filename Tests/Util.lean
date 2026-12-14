import Noisesh
import Std.Sync.Channel

open Noisesh Uproar

namespace Tests

/-- Collects failures for one test module. -/
structure Suite where
  name : String
  failures : IO.Ref Nat

def Suite.new (name : String) : IO Suite := return ⟨name, ← IO.mkRef 0⟩

def Suite.expect (s : Suite) (ok : Bool) (what : String) : IO Unit := do
  unless ok do
    s.failures.modify (· + 1)
    IO.println s!"  FAIL {s.name}: {what}"

/-- Expect `act` to throw. -/
def Suite.throws {α} (s : Suite) (what : String) (act : IO α) : IO Unit := do
  match ← act.toBaseIO with
  | .ok _ => s.expect false s!"{what}: expected an error"
  | .error _ => pure ()

def Suite.finish (s : Suite) : IO Nat := do
  let n ← s.failures.get
  IO.println s!"{s.name}: {n} failures"
  (← IO.getStdout).flush
  return n

def bytes (s : String) : ByteArray := s.toUTF8

/-- Data for one message. -/
def chunk' (b : ByteArray) : Chunk := (Chunk.ofBytes? b).get!

def chunk (s : String) : Chunk := chunk' s.toUTF8

/-- `b` as a frame. -/
def frame (b : ByteArray) : Frame := (Frame.ofBytes? b).get!

def b16' (b : ByteArray) : Bytes16 := (Bytes16.ofBytes? b).get!

def b16 (s : String) : Bytes16 := b16' s.toUTF8

/-- The key pair derived from `label`. -/
def keyOf (label : String) : IO Identity :=
  IO.ofExcept ((Identity.ofSeed (Cryptlib.Primitives.Hash.Blake2s.hash label.toUTF8)).mapError IO.userError)

abbrev Pipe := Std.CloseableChannel.Sync Frame

/-- Side `s`'s handshake over `out` and `inp`, closing `out` when it ends either way. -/
def party (s : Side) (out inp : Pipe) (key : Identity) (verify : PublicKey → IO Bool) :
    IO (Task (Except IO.Error (Established s))) :=
  IO.asTask (prio := .dedicated) do
    try handshake s key (fun f => out.send f) inp.recv verify
    finally out.close

/-- Both ends of a handshake between `c` and `s`, run in memory. -/
def establish (c s : Identity) : IO (Established .client × Established .server) := do
  let c2s : Pipe ← Std.CloseableChannel.Sync.new
  let s2c : Pipe ← Std.CloseableChannel.Sync.new
  let server ← party .server s2c c2s s (fun _ => pure true)
  let client ← party .client c2s s2c c (fun _ => pure true)
  return (← IO.ofExcept (← IO.wait client), ← IO.ofExcept (← IO.wait server))

/-- A sender for `s` and a receiver for its peer, from the two ends of one handshake. -/
def channel (e : Established .client × Established .server) (s : Side) (interval : Nat := rekeyInterval)
    (recvInterval : Nat := interval) : Sender s × Receiver s.peer :=
  match s with
  | .client => ((e.1.split interval).1, (e.2.split interval recvInterval).2)
  | .server => ((e.2.split interval).1, (e.1.split interval recvInterval).2)

def sealAll {s : Side} (snd : Sender s) (msgs : List (Msg s)) : IO (List Frame × Sender s) := do
  let mut snd := snd
  let mut out := #[]
  for m in msgs do
    let (ct, next) ← IO.ofExcept ((snd.seal m).mapError IO.userError)
    out := out.push ct
    snd := next
  return (out.toList, snd)

/-- Frames that replay `incoming` and record what is sent. -/
def scriptedFrames (incoming : List Frame) : IO (Frames × IO.Ref (Array Frame)) := do
  let pending ← IO.mkRef incoming
  let sent ← IO.mkRef #[]
  let recv := do
    match ← pending.get with
    | [] => return none
    | b :: rest => pending.set rest; return some b
  return (⟨fun b => sent.modify (·.push b), recv⟩, sent)

/-- Everything currently queued in an outbox. -/
partial def drain {α : Type} (out : Std.CloseableChannel.Sync α) (acc : Array α := #[]) : IO (Array α) := do
  match ← out.tryRecv with
  | some m => drain out (acc.push m)
  | none => return acc

def Msg.same {s : Side} (a b : Msg s) : Bool := a.encode == b.encode

def sameMsgs {s : Side} (a b : List (Msg s)) : Bool := a.length == b.length && (a.zip b).all fun (x, y) => Msg.same x y

end Tests
