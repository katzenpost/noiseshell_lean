import Tests.Util

open Noisesh Uproar

namespace Tests.Secure

def openAll {s : Side} (rcv : Receiver s) (cts : List Frame) : Except String (List (Msg s.peer)) := do
  let mut rcv := rcv
  let mut out := #[]
  for ct in cts do
    let (m, r) ← rcv.open ct
    out := out.push m
    rcv := r
  return out.toList

def msgs (n : Nat) : List (Msg .server) := (List.range n).map fun i => .stdout (chunk s!"message {i}")

def flipLast (f : Frame) : Frame :=
  frame (f.bytes.set! (f.bytes.size - 1) (f.bytes.get! (f.bytes.size - 1) ^^^ 1))

def run : IO Nat := do
  let t ← Suite.new "secure"
  let e ← establish (← keyOf "client") (← keyOf "server")
  let other ← establish (← keyOf "client") (← keyOf "other")
  let (snd, rcv) := channel e .server
  let (cts, _) ← sealAll snd (msgs 10)
  t.expect ((openAll rcv cts).toOption.map (sameMsgs · (msgs 10)) == some true) "round trip"
  let (snd, rcv) := channel e .server (interval := 3)
  let (cts, _) ← sealAll snd (msgs 10)
  t.expect ((openAll rcv cts).toOption.map (sameMsgs · (msgs 10)) == some true) "rekey every 3 messages"
  let (snd, rcv) := channel e .server (interval := 3) (recvInterval := 4)
  let (cts, _) ← sealAll snd (msgs 5)
  t.expect (openAll rcv (cts.take 3)).toBool "messages before the first rekey"
  t.expect (!(openAll rcv cts).toBool) "receiver that skips a rekey is rejected"
  let (snd, rcv) := channel e .server
  let (_, other) := channel other .server
  let (cts, _) ← sealAll snd (msgs 3)
  t.expect (!(openAll other cts).toBool) "wrong key"
  t.expect (!(openAll rcv [flipLast cts[0]!]).toBool) "tampered message"
  t.expect (!(openAll rcv [cts[1]!]).toBool) "skipped message"
  t.expect (!(openAll rcv (cts.take 1 ++ cts.take 1)).toBool) "replayed message"
  t.expect (snd.seal (.stdout (chunk' (ByteArray.mk (Array.replicate maxData 0))))).toBool "largest data message"
  t.expect (Chunk.ofBytes? (ByteArray.mk (Array.replicate (maxData + 1) 0))).isNone "oversize data"
  t.expect (Bytes16.ofBytes? (ByteArray.mk (Array.replicate 65536 65))).isNone "oversize name"
  t.expect ((Chunk.split (ByteArray.mk (Array.replicate (2 * maxData + 1) 0))).map (·.bytes.size) ==
    [maxData, maxData, 1]) "data split into messages"
  let (csnd, _) := channel e .client
  let big := b16' (ByteArray.mk (Array.replicate 65535 65))
  t.expect (!(csnd.seal (.open_ (some ⟨big, 1, 1⟩) (some big))).toBool) "open too long for one message"
  let (ct, _) ← IO.ofExcept ((snd.t.writeMessage protocol.cipher (ByteArray.mk #[0])).mapError (IO.userError ∘ reprStr))
  t.expect (!(rcv.open (frame ct)).toBool) "authentic but undecodable payload"
  t.finish

end Tests.Secure
