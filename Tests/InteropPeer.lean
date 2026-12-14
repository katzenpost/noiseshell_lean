import Noisesh

/-! # The Lean side of `interop/session-interop.sh`

Dials a peer listening on `host:port` (noiseshell_go's or noiseshell_rust's), runs the spec's
handshake in the given role, and prints `handshake <hash>`; as responder it also prints the
initiator's hello, `hello <user>`. The initiator sends the hello `{0: "interop"}`. `session ok`
ends a successful run.

Usage: `noisesh-interop-peer <host:port> handshake <initiator|responder> <protocol string>
<unprotected key file>` -/

open Noisesh
open Cryptlib.Util.HexBytes (byteArrayToHex)

def usage : String :=
  "usage: noisesh-interop-peer <host:port> handshake <initiator|responder> <protocol> <key file>"

def tcpConn (c : Net.Socket) : Record.Conn where
  send b := (c.send b).block
  recv := Net.recvChunk c 65536
  close := try c.shutdown.block catch _ => pure ()

def runPeer (P : Uproar.Protocol) (inst : Instance) (host : String) (port : UInt16) (role : String)
    (keyPath : String) : IO UInt32 := do
  let key ← IO.ofExcept ((KeyFile.decrypt (← IO.FS.readFile keyPath) ByteArray.empty).mapError
    IO.userError)
  let s ← IO.ofExcept ((Record.staticKey inst key.kind.name key.scheme key.priv).mapError IO.userError)
  let initiator := role == "initiator"
  let st ← Record.start P inst initiator s ByteArray.empty
  let conn := tcpConn (← Net.dial host port)
  let r ← Record.Reader.new conn
  let hello ← IO.ofExcept ((Mux.encodeHello "interop").mapError IO.userError)
  let payloads := if initiator then #[ByteArray.empty, hello] else #[]
  let sess ← Record.handshake P inst.cipher st r payloads (fun _ => pure true)
  IO.println s!"handshake {byteArrayToHex sess.hash}"
  unless initiator do
    let some hello := sess.payloads.back? | throw (IO.userError "no hello")
    IO.println s!"hello {← IO.ofExcept ((Mux.decodeHello hello).mapError IO.userError)}"
  IO.println "session ok"
  (← IO.getStdout).flush
  conn.close
  return 0

def main (args : List String) : IO UInt32 := do
  let [address, "handshake", role, ps, keyPath] := args | IO.eprintln usage; return 2
  unless role == "initiator" || role == "responder" do IO.eprintln usage; return 2
  let parts := address.splitOn ":"
  let some port := (parts.getLast?.bind Net.parsePort) | IO.eprintln s!"{address}: want host:port"; return 2
  let host := ":".intercalate parts.dropLast
  try
    let inst ← IO.ofExcept ((Instance.parse "interop" ps).mapError IO.userError)
    match Noise.protocol inst with
    | .ok P => runPeer P inst host port role keyPath
    | .error e => IO.eprintln s!"lean peer: {e}"; return 1
  catch e =>
    IO.eprintln s!"lean peer: {e}"
    return 1
