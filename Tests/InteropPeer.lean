import Noisesh
import Noisesh.Mux.Inband

/-! # The Lean side of `interop/session-interop.sh`

Dials a peer listening on `host:port` (noiseshell_go's peer), or listens on a free loopback
port and prints `listening <address>` for one that dials (noiseshell_rust's), then runs the
spec's handshake in the given role and prints `handshake <hash>`. The initiator sends the hello
`{0: "interop"}`; the responder prints `hello <user>` when one came (noiseshell_rust's
peer sends none).

In `session` mode the in-band multiplexer then runs the exchange noiseshell_go's and
noiseshell_rust's peers run: the initiator opens a `session` channel with params `a10001`, sends
3 MiB (more than a window, so credit must flow) while reading it back, sends `eof`, makes an
`exec` request answered `true` with `a10000`, pings and closes; the responder accepts, echoes
until `eof`, answers the request, pings and waits for the close. `session ok` ends a run.

Usage: `noisesh-interop-peer <host:port | listen> <handshake|session> <initiator|responder>
<protocol string> <unprotected key file>` -/

open Noisesh
open Cryptlib.Util.HexBytes (byteArrayToHex hexStringToByteArray)

def usage : String :=
  "usage: noisesh-interop-peer <host:port|listen> <handshake|session> <initiator|responder> " ++
  "<protocol> <key file>"

def tcpConn (c : Net.Socket) : Record.Conn where
  send b := (c.send b).block
  recv := Net.recvChunk c 65536
  close := try c.shutdown.block catch _ => pure ()

def hex (s : String) : ByteArray := (hexStringToByteArray s).getD .empty

def payloadSize : Nat := 3 <<< 20

def payload : ByteArray := Id.run do
  let mut b := ByteArray.emptyWithCapacity payloadSize
  for i in [0:payloadSize] do b := b.push (i * 7).toUInt8
  return b

def check (ok : Bool) (what : String) : IO Unit :=
  unless ok do throw (IO.userError what)

/-- Open, send the payload while reading its echo, request, ping, close. -/
def openAndCheck (m : Mux.Inband) : IO Unit := do
  let ch ← m.open "session" (hex "a10001")
  let want := payload
  let echoed ← IO.asTask (prio := .dedicated) (m.readAll ch)
  m.write ch want
  m.closeWrite ch
  let got ← IO.ofExcept (← IO.wait echoed)
  check (got == want) s!"echo: got {got.size} bytes, want {want.size}"
  let (ok, p) ← m.request ch "exec" (hex "a100626c73")
  check (ok && p == hex "a10000") s!"reply {ok} {byteArrayToHex p}"
  m.ping
  m.close ch
  m.waitClosed ch

/-- Accept, echo until eof, answer the request, ping, wait for the close. -/
partial def acceptAndEcho (m : Mux.Inband) : IO Unit := do
  let (ch, type, params) ← m.nextIncoming
  check (type == "session" && params == hex "a10001") s!"open {type} {byteArrayToHex params}"
  m.accept ch
  let rec echo : IO Unit := do
    let b ← m.read ch
    unless b.isEmpty do
      m.write ch b
      echo
  echo
  m.closeWrite ch
  let some (rid, kind, p) ← m.nextRequest ch | throw (IO.userError "no request")
  check (kind == "exec" && p == hex "a100626c73") s!"request {kind} {byteArrayToHex p}"
  m.reply ch rid true (hex "a10000")
  m.ping
  m.waitClosed ch

def runPeer (P : Uproar.Protocol) (inst : Instance) (address mode role keyPath : String) :
    IO UInt32 := do
  let key ← IO.ofExcept ((KeyFile.decrypt (← IO.FS.readFile keyPath) ByteArray.empty).mapError
    IO.userError)
  let s ← IO.ofExcept ((Record.staticKey inst key.kind.name key.scheme key.priv).mapError IO.userError)
  let initiator := role == "initiator"
  let st ← Record.start P inst initiator s ByteArray.empty
  let sock ← if address == "listen" then do
      let srv ← Server.bind (.v4 ⟨Std.Net.IPv4Addr.ofParts 127 0 0 1, 0⟩)
      IO.println s!"listening 127.0.0.1:{(← srv.getSockName).port}"
      (← IO.getStdout).flush
      srv.accept.block
    else do
      let parts := address.splitOn ":"
      let some port := (parts.getLast?.bind Net.parsePort) | throw (IO.userError s!"{address}: want host:port")
      Net.dial (":".intercalate parts.dropLast) port
  let conn := tcpConn sock
  let r ← Record.Reader.new conn
  let hello ← IO.ofExcept ((Mux.encodeHello "interop").mapError IO.userError)
  let payloads := if initiator then #[ByteArray.empty, hello] else #[]
  let sess ← Record.handshake P inst.cipher st r payloads (fun _ => pure true)
  IO.println s!"handshake {byteArrayToHex sess.hash}"
  -- noiseshell_rust's peer sends no hello
  if let some hello := sess.payloads.back? then
    unless initiator || hello.isEmpty do
      IO.println s!"hello {← IO.ofExcept ((Mux.decodeHello hello).mapError IO.userError)}"
  (← IO.getStdout).flush
  if mode == "session" then
    let m ← Mux.Inband.start conn r sess
    if initiator then openAndCheck m else acceptAndEcho m
    m.shutdown
  else conn.close
  IO.println "session ok"
  (← IO.getStdout).flush
  return 0

def main (args : List String) : IO UInt32 := do
  let [address, mode, role, ps, keyPath] := args | IO.eprintln usage; return 2
  unless (mode == "handshake" || mode == "session") && (role == "initiator" || role == "responder") do
    IO.eprintln usage; return 2
  try
    let inst ← IO.ofExcept ((Instance.parse "interop" ps).mapError IO.userError)
    match Noise.protocol inst with
    | .ok P =>
      let code ← runPeer P inst address mode role keyPath
      -- the multiplexer's reader task may still be blocked on the socket
      IO.Process.exit code.toUInt8
    | .error e => IO.eprintln s!"lean peer: {e}"; return 1
  catch e =>
    IO.eprintln s!"lean peer: {e}"
    return 1
