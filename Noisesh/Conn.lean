/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Config
import Noisesh.Net
import Noisesh.FFI
import Noisesh.Mux.Inband
import Noisesh.Mux.Request

/-! # Dialing and accepting (spec sections 2 and 9)

The client checks the server's static key the moment message 2 reveals it: against its pin in
`known_hosts.toml`, or, for an address with none, by the `StrictHostKeyChecking` policy (`ask`
prompts on the terminal, `accept-new` takes it, `yes` refused before dialing, `no` takes it and
records nothing). A refusal closes the connection before message 3 would reveal the client's
key. A new key is recorded after the handshake.

The server reads the hello from message 3, authorizes the client's key for the requested
account, and refuses a client it does not authorize with exactly one record holding the frame
`refused`, then waits up to 5 s for the client to close. An unprivileged server (the only kind
here) serves only the account it runs as, from that account's `$NOISESH_HOME/authorized.toml`,
read with sshd's strict modes: the file and its directory owned by the account or root, neither
group nor world writable, and the file a regular file. -/

namespace Noisesh.Conn

inductive Policy where
  | ask
  | acceptNew
  | strict
  | none
  deriving DecidableEq, Repr

def Policy.parse (s : String) : Except String Policy :=
  match s.toLower with
  | "ask" => pure .ask
  | "accept-new" => pure .acceptNew
  | "yes" => pure .strict
  | "no" => pure .none
  | _ => throw s!"conn: StrictHostKeyChecking must be ask, accept-new, yes or no: got {s.quote}"

def Policy.name : Policy → String
  | .ask => "ask" | .acceptNew => "accept-new" | .strict => "yes" | .none => "no"

/-- How long a refused client has to close before the server does. -/
def refusedLingerMs : Nat := 5000

def tcpConn (c : Net.Socket) : Record.Conn where
  send b := (c.send b).block
  recv := Net.recvChunk c 65536
  close := try c.shutdown.block catch _ => pure ()

/-- `host:port`, with the host bracketed for IPv6. -/
def splitAddress (a : String) : Except String (String × UInt16) := do
  let parts := a.splitOn ":"
  let some port := parts.getLast?.bind Net.parsePort | throw s!"{a}: want host:port"
  let host := ":".intercalate parts.dropLast
  let host := if host.startsWith "[" && host.endsWith "]" then ((host.drop 1).dropEnd 1).toString else host
  if host.isEmpty then throw s!"{a}: want host:port"
  return (host, port)

/-- What a client handshake gives. -/
structure Dialed where
  conn : Record.Conn
  reader : Record.Reader
  session : Record.Session
  /-- The host key was not known before and has now been recorded. -/
  newHostKey : Bool

/-- Dial `address` over TCP and run the handshake as initiator, asking to log in as `user`. -/
def dial (P : Uproar.Protocol) (inst : Instance) (address : String) (identity : Uproar.KeyPair)
    (user : String) (knownHostsPath : System.FilePath) (policy : Policy)
    (confirm : String → String → String → IO Bool) : IO Dialed := do
  let hs ← IO.ofExcept ((Config.decodeKnownHosts (← Config.readOptional knownHostsPath)).mapError IO.userError)
  let known := hs.find? (·.address == address)
  if let some k := known then
    unless k.scheme.toLower == inst.scheme.toLower do
      throw (IO.userError s!"conn: key scheme does not match the protocol instance: known_hosts has a {k.scheme} key for {address}, the protocol uses {inst.scheme}")
  else if policy == .strict then
    throw (IO.userError s!"conn: host key unknown; record it with noisesh-keygen host add or connect with -o StrictHostKeyChecking=accept-new ({address}, policy yes)")
  let (host, port) ← IO.ofExcept ((splitAddress address).mapError IO.userError)
  let conn := tcpConn (← Net.dial host port)
  let reader ← Record.Reader.new conn
  let st ← Record.start P inst true identity .empty
  let hello ← IO.ofExcept ((Mux.encodeHello user).mapError IO.userError)
  let verify (rs : ByteArray) : IO Bool := do
    match known with
    | some k =>
      unless rs == k.key do
        throw (IO.userError s!"conn: HOST KEY HAS CHANGED; the server is not the one recorded in known_hosts, or someone is in the middle: {address} (pinned {KeyFile.fingerprint inst.scheme k.key}, presented {KeyFile.fingerprint inst.scheme rs})")
      return true
    | none =>
      if policy != .ask then return true
      let fp := KeyFile.fingerprint inst.scheme rs
      unless ← confirm address inst.scheme fp do
        throw (IO.userError s!"conn: host key rejected: {address} {fp}")
      return true
  let session ← try Record.handshake P inst.cipher st reader #[.empty, hello] verify
    catch e => conn.close; throw e
  let newHostKey := known.isNone && policy != .none
  if newHostKey then
    let hs ← IO.ofExcept ((Config.decodeKnownHosts (← Config.readOptional knownHostsPath)).mapError IO.userError)
    Config.saveAtomic knownHostsPath (Config.encodeKnownHosts (Config.addKnownHost hs
      { address, scheme := inst.scheme, key := session.peerStatic }))
  return { conn, reader, session, newHostKey }

/-! ## Authorization -/

/-- sshd's strict modes for `path` and its directory, for the account with uid `uid`. A path that
does not exist passes; reading it then fails on its own. -/
def strictModes (path : System.FilePath) (uid : UInt32) : IO (Except String Unit) := do
  let check (p : System.FilePath) (wantDir : Bool) : IO (Except String Unit) := do
    let (kind, owner, mode) ← FFI.lstat p.toString
    if kind == 0 then return .ok ()
    if wantDir && kind != 2 then return .error s!"conn: authorized file ignored: bad ownership or modes: {p} is not a directory"
    if !wantDir && kind != 1 then return .error s!"conn: authorized file ignored: bad ownership or modes: {p} is not a regular file"
    if mode &&& 0o022 != 0 then return .error s!"conn: authorized file ignored: bad ownership or modes: {p} is group or world writable"
    if owner != uid && owner != 0 then return .error s!"conn: authorized file ignored: bad ownership or modes: {p} is owned by uid {owner}, not {uid} or root"
    return .ok ()
  match ← check (path.parent.getD ".") true with
  | .error e => return .error e
  | .ok () => check path false

/-- Whether the account's `authorized.toml` at `path` lists a key file holding `key` of
`scheme`. Key files that fail the strict modes or do not parse are skipped. -/
def authorizeFile (path : System.FilePath) (uid : UInt32) (user scheme : String) (key : ByteArray) :
    IO (Except String Unit) := do
  if let .error e ← strictModes path uid then return .error e
  let text ← try Config.readOptional path catch e => return .error (toString e)
  let keys ← match Config.decodeAuthorized path text with
    | .ok ks => pure ks
    | .error e => return .error e
  for k in keys do
    if let .error _ ← strictModes k.file uid then continue
    let pemText ← try IO.FS.readFile k.file catch _ => continue
    if let .ok pub := KeyFile.parsePublicPem scheme pemText then
      if pub == key then return .ok ()
  return .error s!"conn: client key is not authorized for the requested user: {KeyFile.fingerprint scheme key} {scheme} for {user}"

/-! ## The server side -/

/-- What a server handshake gives: the session, and the account the hello asks for. -/
structure Accepted where
  conn : Record.Conn
  reader : Record.Reader
  session : Record.Session
  user : String

/-- Run the handshake as responder on an accepted connection and read the hello. -/
def accept (P : Uproar.Protocol) (inst : Instance) (static : Uproar.KeyPair) (conn : Record.Conn) :
    IO Accepted := do
  let reader ← Record.Reader.new conn
  let st ← Record.start P inst false static conn.binding
  let session ← try Record.handshake P inst.cipher st reader #[] (fun _ => pure true)
    catch e => conn.close; throw e
  let some hello := session.payloads.back? | conn.close; throw (IO.userError "conn: client sent no valid hello")
  match Mux.decodeHello hello with
  | .ok user => return { conn, reader, session, user }
  | .error e => conn.close; throw (IO.userError s!"conn: client sent no valid hello: {e}")

private def u32be (n : Nat) : ByteArray :=
  ⟨#[(n >>> 24).toUInt8, (n >>> 16).toUInt8, (n >>> 8).toUInt8, n.toUInt8]⟩

/-- Send the one `refused` record and wait up to `refusedLingerMs` for the client to close. -/
def refuse (a : Accepted) : IO Unit := do
  try
    let (ct, _) ← IO.ofExcept ((a.session.send.encrypt (Mux.encodeBatch #[.refused])).mapError IO.userError)
    a.conn.send (u32be ct.size ++ ct)
    let waiting ← IO.asTask (prio := .dedicated) do
      repeat
        let some _ ← Record.readMessage a.reader | break
    let deadline ← IO.monoMsNow
    while !(← IO.hasFinished waiting) && (← IO.monoMsNow) - deadline < refusedLingerMs do
      IO.sleep 50
  catch _ => pure ()
  a.conn.close

end Noisesh.Conn
