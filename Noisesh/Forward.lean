/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Mux.Inband
import Noisesh.Net
import Noisesh.Server
import Std.Sync.CancellationToken

/-! # TCP port forwarding (spec section 5.2)

`direct_tcp` channels are opened by the client (ssh's `-L` and `-D`); the server connects to
`host:port` and bridges. `tcpip_forward` asks the server to listen (ssh's `-R`); the server opens a
`forwarded_tcp` channel for each connection it accepts there, and the client connects to the
destination it configured for that forward. The bytes of the TCP connection are the channel's
`data` each way, and each half-close propagates.

The server's `[forwarding]` policy: `allow_local` permits `direct_tcp`, `allow_remote` permits
`tcpip_forward`, and without `gateway_ports` a remote forward binds loopback whatever address it
names. Refusals are `open_err` code 2 and `global_reply` false. -/

namespace Noisesh.Forward

open Std Std.Async Std.Net

/-! ## Params -/

def directParams (host : String) (port : Nat) (origHost : String := "") (origPort : Nat := 0) : ByteArray :=
  (Cbor.map (#[(.uint 0, .text host), (.uint 1, .uint port)] ++
    (if origHost.isEmpty then #[] else #[(.uint 2, .text origHost)]) ++
    (if origPort == 0 then #[] else #[(.uint 3, .uint origPort)]))).encode

/-- `(host, port)` of `direct_tcp` or `forwarded_tcp` params (`bind_addr`, `bind_port`). -/
def parseHostPort (p : ByteArray) : Except String (String × Nat) := do
  if p.isEmpty then throw "forward: empty params"
  let .map kvs ← Cbor.decode p | throw "forward: params are not a map"
  let mut host := ""
  let mut port := 0
  for (k, v) in kvs do
    match k, v with
    | .uint 0, .text h => host := h
    | .uint 1, .uint n => port := n
    | .uint 2, .text _ | .uint 3, .uint _ => pure ()
    | _, _ => throw "forward: malformed params"
  return (host, port)

def tcpipForwardParams (addr : String) (port : Nat) : ByteArray :=
  (Cbor.map #[(.uint 0, .text addr), (.uint 1, .uint port)]).encode

def portReply (port : Nat) : ByteArray := (Cbor.map #[(.uint 0, .uint port)]).encode

def parsePortReply (p : ByteArray) : Except String Nat := do
  let .map kvs ← Cbor.decode p | throw "forward: reply is not a map"
  for (k, v) in kvs do
    if let (.uint 0, .uint n) := (k, v) then return n
  throw "forward: reply has no port"

/-! ## Specs -/

/-- A forward from the command line: listen on `bindAddr:bindPort`, and lead to `host:port`
(`-L`, `-R`) or wherever SOCKS asks (`-D`). -/
structure Spec where
  bindAddr : String := ""
  bindPort : Nat
  host : String := ""
  port : Nat := 0
  dynamic : Bool := false
  deriving Inhabited

private def splitSpec (s : String) : List String := Id.run do
  let sep := if s.contains '/' && !s.contains ':' then '/' else ':'
  let mut out : List String := []
  let mut cur := ""
  let mut depth := 0
  for c in s.toList do
    if c == '[' then depth := depth + 1
    else if c == ']' then depth := depth - 1
    else if c == sep && depth == 0 then out := out ++ [cur]; cur := ""
    else cur := cur.push c
  return out ++ [cur]

private def port? (s : String) : Option Nat := s.toNat?.filter (· ≤ 65535)

/-- `[bind:]port:host:hostport`, as `-L` and `-R` take it. -/
def parseSpec (s : String) : Except String Spec := do
  let fields := match splitSpec s with
    | [a, b, c] => ["", a, b, c]
    | fs => fs
  let [bind, bp, host, hp] := fields | throw s!"forward: bad forwarding specification: {s.quote}"
  let some bindPort := port? bp | throw s!"forward: bad forwarding specification: {s.quote}: port"
  let some port := (port? hp).filter (· != 0) | throw s!"forward: bad forwarding specification: {s.quote}: bad destination port"
  if host.isEmpty then throw s!"forward: bad forwarding specification: {s.quote}: empty host"
  return { bindAddr := bind, bindPort, host, port }

/-- `[bind:]port`, as `-D` takes it. -/
def parseDynamic (s : String) : Except String Spec := do
  let (bind, p) ← match splitSpec s with
    | [p] => pure ("", p)
    | [b, p] => pure (b, p)
    | _ => throw s!"forward: bad forwarding specification: {s.quote}"
  let some bindPort := port? p | throw s!"forward: bad forwarding specification: {s.quote}: port"
  return { bindAddr := bind, bindPort, dynamic := true }

/-- The address to listen on for a bind address: empty and `localhost` are loopback, `*`
every interface. -/
def listenAddr (bind : String) (port : Nat) : Option SocketAddress :=
  let ip := match bind with
    | "" | "localhost" => "127.0.0.1"
    | "*" => "0.0.0.0"
    | "::" => "[::]"
    | b => if b.contains ':' && !b.startsWith "[" then s!"[{b}]" else b
  Net.parseAddr s!"{ip}:{port}"

/-! ## Bridging -/

/-- Copy between the channel and the connection until both directions ended, then close the
channel. -/
def bridge (m : Mux.Inband) (ch : UInt32) (sock : Net.Socket) : IO Unit := do
  let up ← IO.asTask (prio := .dedicated) do
    repeat
      let b ← try Net.recvChunk sock 32768 catch _ => pure .empty
      if b.isEmpty then break
      try m.write ch b catch _ => break
    try m.closeWrite ch catch _ => pure ()
  let down ← IO.asTask (prio := .dedicated) do
    repeat
      let b ← try m.read ch catch _ => pure .empty
      if b.isEmpty then break
      try (sock.send b).block catch _ => break
    try sock.shutdown.block catch _ => pure ()
  discard <| IO.wait up
  discard <| IO.wait down
  try m.close ch catch _ => pure ()

/-! ## The server side -/

structure Policy where
  allowLocal : Bool := true
  allowRemote : Bool := true
  gatewayPorts : Bool := false

def maxRemoteForwards : Nat := 64

/-- Answer a `direct_tcp` open: connect and bridge, or refuse with code 2. -/
def openDirect (m : Mux.Inband) (policy : Policy) (ch : UInt32) (params : ByteArray)
    (log : String → IO Unit) : IO Unit := do
  unless policy.allowLocal do
    m.reject ch 2 "port forwarding is not allowed on this server"; return
  match parseHostPort params with
  | .error _ => m.reject ch 2 "malformed forwarding parameters"
  | .ok (host, port) =>
    if host.isEmpty || port == 0 || port > 65535 then
      m.reject ch 2 "malformed forwarding parameters"; return
    match ← (Net.dial host port.toUInt16).toBaseIO with
    | .error e =>
      log s!"direct_tcp to {host}:{port} failed: {e}"
      m.reject ch 2 s!"connect failed: {e}"
    | .ok sock =>
      m.accept ch
      bridge m ch sock

/-- Serve the client's `tcpip_forward` and `cancel_tcpip_forward` requests until the
connection ends. -/
partial def serveGlobals (m : Mux.Inband) (policy : Policy) (log : String → IO Unit) : IO Unit := do
  let listeners ← IO.mkRef (#[] : Array (String × Nat × CancellationToken))
  repeat
    let some (gid, kind, params) ← m.nextGlobal | break
    match kind with
    | "tcpip_forward" =>
      match parseHostPort params with
      | .error _ => m.replyGlobal gid false
      | .ok (addr, port) =>
        let bind := if !policy.gatewayPorts && addr != "localhost" && addr != "" then "localhost" else addr
        if !policy.allowRemote || port > 65535 || (← listeners.get).size ≥ maxRemoteForwards then
          m.replyGlobal gid false
        else match listenAddr bind port with
          | none => m.replyGlobal gid false
          | some sa =>
            match ← (Server.bind sa).toBaseIO with
            | .error e => log s!"tcpip_forward {bind}:{port} failed: {e}"; m.replyGlobal gid false
            | .ok srv =>
              let bound := (← srv.getSockName).port.toNat
              if (← listeners.get).any fun (a, p, _) => a == addr && p == bound then
                m.replyGlobal gid false
              else
                let token ← CancellationToken.new
                listeners.modify (·.push (addr, bound, token))
                m.replyGlobal gid true (portReply bound)
                discard <| IO.asTask (prio := .dedicated) do
                  repeat
                    let c ← (Selectable.one #[
                        .case srv.acceptSelector fun c => pure (some c),
                        .case token.selector fun _ => pure none]).block
                    let some sock := c | break
                    discard <| IO.asTask (prio := .dedicated) do
                      let ch ← try some <$> m.open "forwarded_tcp" (directParams addr bound)
                        catch _ => pure none
                      match ch with
                      | some ch => bridge m ch sock
                      | none => try sock.shutdown.block catch _ => pure ()
    | "cancel_tcpip_forward" =>
      match parseHostPort params with
      | .error _ => m.replyGlobal gid false
      | .ok (addr, port) =>
        match (← listeners.get).find? fun (a, p, _) => a == addr && p == port with
        | some (_, _, token) =>
          token.cancel
          listeners.modify (·.filter fun (a, p, _) => !(a == addr && p == port))
          m.replyGlobal gid true
        | none => m.replyGlobal gid false
    | _ => m.replyGlobal gid false
  for (_, _, token) in ← listeners.get do token.cancel

/-! ## The client side -/

/-- Accept on a local listener and open a `direct_tcp` channel for each connection. -/
partial def serveLocal (m : Mux.Inband) (srv : TCP.Socket.Server) (target : Net.Socket → IO (Option (String × Nat)))
    (onOpen : Net.Socket → Bool → IO Unit := fun _ _ => pure ()) : IO Unit := do
  repeat
    let sock ← try srv.accept.block catch _ => break
    discard <| IO.asTask (prio := .dedicated) do
      let some (host, port) ← target sock | try sock.shutdown.block catch _ => pure ()
      match ← (m.open "direct_tcp" (directParams host port)).toBaseIO with
      | .ok ch => onOpen sock true; bridge m ch sock
      | .error _ => onOpen sock false; try sock.shutdown.block catch _ => pure ()

/-- Exactly `n` bytes from a connection, keeping what came beyond. -/
partial def readExact (sock : Net.Socket) (buf : IO.Ref ByteArray) (n : Nat) : IO ByteArray := do
  let b ← buf.get
  if b.size ≥ n then buf.set (b.extract n b.size); return b.extract 0 n
  let more ← Net.recvChunk sock 4096
  if more.isEmpty then throw (IO.userError "socks: connection closed")
  buf.set (b ++ more)
  readExact sock buf n

/-- A SOCKS5 CONNECT request without authentication (RFC 1928): its target. -/
def socksTarget (sock : Net.Socket) : IO (Option (String × Nat)) := do
  let buf ← IO.mkRef ByteArray.empty
  try
    let hdr ← readExact sock buf 2
    unless hdr[0]! == 5 do return none
    let methods ← readExact sock buf hdr[1]!.toNat
    unless methods.toList.contains 0 do
      (sock.send ⟨#[5, 0xff]⟩).block; return none
    (sock.send ⟨#[5, 0]⟩).block
    let req ← readExact sock buf 4
    unless req[0]! == 5 && req[1]! == 1 do
      (sock.send ⟨#[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]⟩).block; return none
    let host ← match req[3]! with
      | 1 => do
        let a ← readExact sock buf 4
        pure s!"{a[0]!}.{a[1]!}.{a[2]!}.{a[3]!}"
      | 3 => do
        let n ← readExact sock buf 1
        let d ← readExact sock buf n[0]!.toNat
        pure ((String.fromUTF8? d).getD "")
      | 4 => do
        let a ← readExact sock buf 16
        let groups := (List.range 8).map fun i =>
          let w := a[2 * i]!.toNat * 256 + a[2 * i + 1]!.toNat
          String.ofList (Nat.toDigits 16 w)
        pure (":".intercalate groups)
      | _ => do
        (sock.send ⟨#[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]⟩).block; return none
    let p ← readExact sock buf 2
    let port := p[0]!.toNat * 256 + p[1]!.toNat
    unless (← buf.get).isEmpty do return none
    return some (host, port)
  catch _ => return none

/-- The SOCKS5 reply once the channel opened or failed. -/
def socksReply (sock : Net.Socket) (ok : Bool) : IO Unit :=
  try (sock.send ⟨#[5, if ok then 0 else 5, 0, 1, 0, 0, 0, 0, 0, 0]⟩).block catch _ => pure ()

/-- Listen for a `-L` or `-D` forward. -/
def startLocal (m : Mux.Inband) (sp : Spec) : IO Unit := do
  let some sa := listenAddr sp.bindAddr sp.bindPort
    | throw (IO.userError s!"forward: cannot listen on {sp.bindAddr}:{sp.bindPort}")
  let srv ← Server.bind sa
  discard <| IO.asTask (prio := .dedicated) do
    if sp.dynamic then serveLocal m srv socksTarget socksReply
    else serveLocal m srv (fun _ => pure (some (sp.host, sp.port)))

/-- Ask the server for a `-R` forward; the port it bound. -/
def startRemote (m : Mux.Inband) (sp : Spec) : IO Nat := do
  let (ok, reply) ← m.global "tcpip_forward" (tcpipForwardParams sp.bindAddr sp.bindPort)
  unless ok do throw (IO.userError s!"remote port forwarding failed for listen port {sp.bindPort}")
  if sp.bindPort != 0 then return sp.bindPort
  IO.ofExcept ((parsePortReply reply).mapError IO.userError)

/-- Answer a `forwarded_tcp` open from the server: connect to the destination configured for
its forward, or refuse. -/
def openForwarded (m : Mux.Inband) (forwards : Array (String × Nat × Spec)) (ch : UInt32)
    (params : ByteArray) : IO Unit := do
  match parseHostPort params with
  | .error _ => m.reject ch 2 "malformed forwarding parameters"
  | .ok (addr, port) =>
    match forwards.find? fun (a, p, _) => a == addr && p == port with
    | none => m.reject ch 2 "no such remote forward"
    | some (_, _, sp) =>
      match ← (Net.dial sp.host sp.port.toUInt16).toBaseIO with
      | .error e => m.reject ch 2 s!"connect failed: {e}"
      | .ok sock => m.accept ch; bridge m ch sock

end Noisesh.Forward
