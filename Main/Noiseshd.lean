import Noisesh.Conn
import Noisesh.Sess.Server
import Noisesh.Server
import Noisesh.Forward
import Noisesh.FileMode.Server

/-! # noiseshd: the server

    noiseshd [--config <noiseshd.toml>] [--no-privsep] [-v]
    noiseshd host-line [--config <noiseshd.toml>]

Reads `noiseshd.toml` (default `/etc/noisesh/noiseshd.toml`), its host key (a spec key file
without a passphrase) and each listener's protocol file, listens, and prints what it listens on,
the host line of each listener and the host key's fingerprint. It serves the account it runs
as, authorizing clients from that account's `$NOISESH_HOME/authorized.toml`; the hello must name
that account. Every role runs in this one process: privilege separation is not implemented, so
`--no-privsep` changes nothing. Only `tcp` listeners are implemented. `host-line` prints each
listener's host line, for `noisesh-keygen host add`. -/

open Noisesh

def usage : String :=
  "usage: noiseshd [--config <noiseshd.toml>] [--no-privsep] [-v]\n       noiseshd host-line [--config <noiseshd.toml>]"

structure Args where
  config : String := "/etc/noisesh/noiseshd.toml"
  hostLine : Bool := false
  verbose : Bool := false

def parseArgs (a : Args) : List String → Option Args
  | [] => some a
  | "host-line" :: rest => parseArgs { a with hostLine := true } rest
  | "--config" :: p :: rest => parseArgs { a with config := p } rest
  | "--no-privsep" :: rest => parseArgs a rest
  | "-v" :: rest | "--verbose" :: rest => parseArgs { a with verbose := true } rest
  | arg :: rest =>
    if arg.startsWith "--config=" then parseArgs { a with config := (arg.drop 9).toString } rest else none

/-- What the server needs of its config, loaded and checked. -/
structure Loaded where
  cfg : Config.Server
  key : KeyFile.Key
  listeners : Array (Config.Listener × Instance)

def load (path : String) : IO Loaded := do
  let cfg ← IO.ofExcept ((Config.decodeServer path (← IO.FS.readFile path)).mapError IO.userError)
  let key ← IO.ofExcept ((KeyFile.decrypt (← IO.FS.readFile cfg.hostKey) .empty).mapError fun e =>
    IO.userError s!"{cfg.hostKey}: {e} (host keys have no passphrase)")
  let listeners ← cfg.listeners.mapM fun l => do
    let inst ← IO.ofExcept ((Config.decodeProtocol (← IO.FS.readFile l.protocol)).mapError fun e =>
      IO.userError s!"{l.protocol}: {e}")
    let inst := if inst.name.isEmpty then { inst with name := (l.protocol.fileStem.getD "") } else inst
    unless inst.scheme.toLower == key.scheme.toLower do
      throw (IO.userError s!"{l.protocol}: the protocol uses {inst.scheme}, the host key is {key.scheme}")
    let t := if l.transport.isEmpty then "quic" else l.transport
    unless t == "tcp" do
      throw (IO.userError s!"listener {l.listen}: transport {t.quote} is not implemented here; use \"tcp\"")
    return (l, inst)
  return { cfg, key, listeners }

def hostLineOf (l : Config.Listener) (inst : Instance) (key : KeyFile.Key) : Except String String := do
  return Config.hostLine l.listen (← inst.protocolString) key.pub

/-- A `file` channel: open the account's file root and serve it (spec section 6); a root that
cannot be opened refuses the channel. -/
def serveFile (m : Mux.Inband) (ch : UInt32) (cfg : Config.Server) (home : String)
    (log : String → IO Unit) : IO Unit := do
  let path := cfg.fileRootFor home
  match ← (FileMode.Sys.openRoot path).toBaseIO with
  | .error e =>
    log s!"file root {path}: {e}"
    m.reject ch 2 "file mode is not available for this account"
  | .ok root =>
    m.accept ch
    let opts : FileMode.Options :=
      { readOnly := cfg.fileReadOnly, allow := cfg.fileAllow.toList, deny := cfg.fileDeny.toList }
    discard <| IO.asTask (prio := .dedicated) do
      try FileMode.serve opts root { recv := m.read ch, send := m.write ch }
      catch e => log s!"debug: file channel ended: {e}"
      try FFI.close root catch _ => pure ()
      try m.close ch catch _ => pure ()

/-- Serve one accepted connection. -/
def serveConn (P : Uproar.Protocol) (inst : Instance) (static : Uproar.KeyPair) (loaded : Loaded)
    (account home shell : String) (uid : UInt32) (authorized : System.FilePath)
    (log : String → IO Unit) (sock : Net.Socket) : IO Unit := do
  let conn := Conn.tcpConn sock
  let a ← try Conn.accept P inst static conn
    catch e => log s!"handshake failed: {e}"; return
  let fp := KeyFile.fingerprint inst.scheme a.session.peerStatic
  let verdict ← if a.user != account then
      pure (Except.error s!"conn: client key is not authorized for the requested user: user {a.user.quote} is not {account.quote}, the only account this server serves")
    else Conn.authorizeFile authorized uid a.user inst.scheme a.session.peerStatic
  match verdict with
  | .error e => log s!"refused user={a.user} key={fp}: {e}"; Conn.refuse a
  | .ok () =>
    log s!"authenticated user={a.user} key={fp}"
    let m ← Mux.Inband.start a.conn a.reader a.session
    let policy : Forward.Policy :=
      { allowLocal := loaded.cfg.allowLocal, allowRemote := loaded.cfg.allowRemote,
        gatewayPorts := loaded.cfg.gatewayPorts }
    m.serveGlobals
    discard <| IO.asTask (prio := .dedicated) (Forward.serveGlobals m policy log)
    try
      repeat
        let (ch, type, params) ← m.nextIncoming
        if type == "direct_tcp" then
          discard <| IO.asTask (prio := .dedicated) do
            try Forward.openDirect m policy ch params log catch e => log s!"direct_tcp: {e}"
        else if type == "file" then
          serveFile m ch loaded.cfg home log
        else if type == "session" then
          m.accept ch
          discard <| IO.asTask (prio := .dedicated) do
            try Sess.serve m ch { user := account, home, shell, acceptEnv := loaded.cfg.acceptEnv, log }
            catch e => log s!"session: {e}"
        else m.reject ch 1 s!"unknown channel type {type.quote}"
    catch _ => pure ()
    m.shutdown

def main (args : List String) : IO UInt32 := do
  FFI.ignoreSigpipe
  let some a := parseArgs {} args | IO.eprintln usage; return 2
  let loaded ← try load a.config catch e => IO.eprintln s!"noiseshd: {e}"; return 1
  if a.hostLine then
    for (l, inst) in loaded.listeners do
      match hostLineOf l inst loaded.key with
      | .ok line => IO.println line
      | .error e => IO.eprintln s!"noiseshd: {e}"; return 1
    return 0
  let (account, home, _) ← FFI.getpw
  let shell := match (← IO.getEnv "SHELL") with
    | some s => if s.isEmpty then "/bin/sh" else s
    | none => "/bin/sh"
  let uid ← FFI.getuid
  let authorized := (← Config.dir) / Config.authorizedFile
  let log (msg : String) : IO Unit := if a.verbose || !msg.startsWith "debug" then IO.eprintln msg else pure ()
  let mut servers := #[]
  for (l, inst) in loaded.listeners do
    let some addr := Net.parseAddr l.listen
      | IO.eprintln s!"noiseshd: listener {l.listen}: want ip:port"; return 1
    let srv ← try Server.bind addr catch e => IO.eprintln s!"noiseshd: listen on tcp {l.listen}: {e}"; return 1
    servers := servers.push (srv, l, inst)
    IO.eprintln s!"listening: tcp {l.listen} protocol={l.protocol}"
    match hostLineOf l inst loaded.key with
    | .ok line => IO.eprintln s!"host line: {line}"
    | .error e => IO.eprintln s!"noiseshd: {e}"; return 1
  IO.eprintln "privilege separation is not implemented here: every role runs in this process"
  IO.eprintln s!"host key: {KeyFile.fingerprint loaded.key.scheme loaded.key.pub} {loaded.key.scheme}, sessions run as {account}"
  let mut loops := #[]
  for (srv, _, inst) in servers do
    match Noise.protocol inst with
    | .error e => IO.eprintln s!"noiseshd: {e}"; return 1
    | .ok P =>
      let static ← IO.ofExcept ((Record.staticKey inst loaded.key.kind.name loaded.key.scheme loaded.key.priv).mapError
        IO.userError)
      loops := loops.push (← IO.asTask (prio := .dedicated) do
        repeat
          let sock ← srv.accept.block
          discard <| IO.asTask (prio := .dedicated)
            (serveConn P inst static loaded account home shell uid authorized log sock))
  for t in loops do discard <| IO.wait t
  return 0
