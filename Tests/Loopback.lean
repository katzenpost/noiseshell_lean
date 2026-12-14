import Tests.Util
import Tests.Secure

open Noisesh Uproar

namespace Tests.Loopback

def connect (verifyC verifyS : PublicKey → IO Bool) (c s : Identity) :
    IO (Except IO.Error (Established .client) × Except IO.Error (Established .server) × Nat) := do
  let c2s : Pipe ← Std.CloseableChannel.Sync.new
  let s2c : Pipe ← Std.CloseableChannel.Sync.new
  let counted : Pipe ← Std.CloseableChannel.Sync.new
  let seen ← IO.mkRef 0
  -- count what the server actually receives
  let relay ← IO.asTask (prio := .dedicated) do
    repeat
      let some b ← c2s.recv | break
      seen.modify (· + 1)
      counted.send b
    counted.close
  let server ← party .server s2c counted s verifyS
  let client ← party .client c2s s2c c verifyC
  let rc ← IO.wait client
  let rs ← IO.wait server
  let _ ← IO.wait relay
  return (rc, rs, ← seen.get)

def run : IO Nat := do
  let c ← keyOf "client"
  let s ← keyOf "server"
  let mut failed := 0
  let check (ok : Bool) (why : String) : IO Nat := do
    if ok then pure 0 else IO.println s!"  FAIL {why}"; pure 1
  -- honest run
  let (.ok ec, .ok es, _) ← connect (fun k => pure (k == s.pub)) (fun k => pure (k == c.pub)) c s
    | IO.println "  FAIL honest handshake"; return 1
  failed := failed + (← check (ec.remoteStatic == s.pub && es.remoteStatic == c.pub) "remote statics")
  failed := failed + (← check (ec.transport.handshakeHash == es.transport.handshakeHash) "handshake hash")
  let (cs, cr) := ec.split
  let (ss, sr) := es.split
  let m := Msg.stdin (chunk "hello")
  let (ct, _) ← IO.ofExcept ((cs.seal m).mapError IO.userError)
  match sr.open ct with
  | .ok (m', _) => failed := failed + (← check (m'.encode == m.encode) "client to server")
  | .error e => failed := failed + (← check false s!"client to server: {e}")
  failed := failed + (← check (sr.open (Tests.Secure.flipLast ct)).toBool.not "tampered message accepted")
  let (ct, _) ← IO.ofExcept ((ss.seal (.exit (.code 7))).mapError IO.userError)
  failed := failed + (← check (cr.open ct).toBool "server to client")
  -- unauthorized client: server refuses after message 3 and never sends message 4
  let (rc, rs, _) ← connect (fun k => pure (k == s.pub)) (fun _ => pure false) c s
  failed := failed + (← check (!rc.toBool && !rs.toBool) "unauthorized client accepted")
  -- changed host key: client stops after message 2, so the server sees only message 1
  let (rc, rs, seen) ← connect (fun _ => pure false) (fun k => pure (k == c.pub)) c s
  failed := failed + (← check (!rc.toBool && !rs.toBool) "changed host key accepted")
  failed := failed + (← check (seen == 1) s!"client sent {seen} messages to an unverified host")
  IO.println s!"loopback: {failed} failures"
  return failed

end Tests.Loopback
