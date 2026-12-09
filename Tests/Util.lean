import Huh

open Huh Uproar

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

def fixedKey (b : UInt8) : Vector UInt8 32 := Vector.replicate 32 b

/-- Data for one message. -/
def chunk' (b : ByteArray) : Chunk := (Chunk.ofBytes? b).get!

def chunk (s : String) : Chunk := chunk' s.toUTF8

/-- `b` as a frame. -/
def frame (b : ByteArray) : Frame := (Frame.ofBytes? b).get!

def b16' (b : ByteArray) : Bytes16 := (Bytes16.ofBytes? b).get!

def b16 (s : String) : Bytes16 := b16' s.toUTF8

/-- A sender for `s` and a receiver for its peer sharing a cipher key, without a handshake. -/
def channel (s : Side) (interval : Nat := rekeyInterval) (key : UInt8 := 1) (recvInterval := interval) :
    Sender s × Receiver s.peer :=
  let cs := CipherState.init (fixedKey key)
  ({ t := ⟨some cs, none, ByteArray.empty⟩, interval },
   { t := ⟨none, some cs, ByteArray.empty⟩, interval := recvInterval })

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
