/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Toml
import Noisesh.Base64
import Noisesh.KeyFile

/-! # The client and server files (spec section 9)

All TOML, strictly decoded: a key a file may not have is an error. Paths and names follow
noiseshell_go's `config` package, so either implementation reads what the other wrote:

- `$NOISESH_HOME`, default `~/.noisesh`, holds `config.toml`, `known_hosts.toml`,
  `authorized.toml`, `keys/` and one `<name>.toml` protocol file per protocol;
- a protocol file is the `[protocol]` table of spec section 1;
- `known_hosts.toml` pins one `[[host]]` per dialed `host:port` (`address`, `scheme`, base64
  `key`, optional `comment`);
- `authorized.toml` lists `[[key]]` public key files (`file`, relative to the file's
  directory, optional `comment`);
- the server's `noiseshd.toml` lists `[[listener]]`s and the host key;
- a host line is `noisesh://host:port/#proto=<protocol string>&key=<base64 or PEM key>`. -/

namespace Noisesh.Config

open Toml

def clientConfigFile : String := "config.toml"
def knownHostsFile : String := "known_hosts.toml"
def authorizedFile : String := "authorized.toml"
def keysDir : String := "keys"
def serverConfigFile : String := "noiseshd.toml"
def defaultPort : Nat := 7447

/-- `$NOISESH_HOME`, or `~/.noisesh`. -/
def dir : IO System.FilePath := do
  if let some d ← IO.getEnv "NOISESH_HOME" then
    unless d.isEmpty do return d
  let some home ← IO.getEnv "HOME" | throw (IO.userError "config: NOISESH_HOME and HOME are unset")
  return System.FilePath.mk home / ".noisesh"

/-- A protocol name must be a plain file name. -/
def protocolPath (dir : System.FilePath) (name : String) : Except String System.FilePath := do
  if name.isEmpty || name.contains '/' || name.startsWith "." then
    throw s!"config: protocol name {name.quote} is not a plain file name"
  return dir / (name ++ ".toml")

/-! ## Protocol files -/

/-- The `[protocol]` table as Go reads it: the scheme comes from `kem` for `pqnoise` and from
`nike` for `noise`, and the other must be absent. -/
def instanceOf (t : Table) : Except String Instance := do
  t.only "protocol" ["name", "kind", "kem", "nike", "cipher", "hash"]
  let name ← t.str "name"
  let kem ← t.str "kem"
  let nike ← t.str "nike"
  let (kind, scheme) ← match ← t.str "kind" with
    | "pqnoise" =>
      if kem.isEmpty then throw "invalid protocol instance: kind \"pqnoise\" requires kem"
      if !nike.isEmpty then throw "invalid protocol instance: kind \"pqnoise\" does not take nike"
      pure (Kind.pqnoise, kem)
    | "noise" =>
      if nike.isEmpty then throw "invalid protocol instance: kind \"noise\" requires nike"
      if !kem.isEmpty then throw "invalid protocol instance: kind \"noise\" does not take kem"
      pure (Kind.noise, nike)
    | k => throw s!"invalid protocol instance: unknown kind {k.quote}; valid: noise, pqnoise"
  let c ← t.str "cipher"
  let some cipher := CipherName.all.find? (·.name == c)
    | throw s!"invalid protocol instance: unknown cipher {c.quote}; valid: AESGCM, ChaChaPoly"
  let h ← t.str "hash"
  let some hash := HashName.all.find? (·.name == h)
    | throw s!"invalid protocol instance: unknown hash {h.quote}; valid: BLAKE2b, BLAKE2s, SHA256, SHA512"
  Instance.validate { name, kind, scheme, cipher, hash }

def decodeProtocol (text : String) : Except String Instance := do
  let t ← parse text
  t.only "protocol file" ["protocol"]
  instanceOf (← t.table "protocol")

/-- A protocol file, as noiseshell_go's `noisesh-keygen protocol new` lays it out. -/
def encodeProtocol (i : Instance) : String :=
  let field := match i.kind with
    | .pqnoise => s!"kem = {quote i.scheme}\n"
    | .noise => s!"nike = {quote i.scheme}\n"
  s!"[protocol]\nname = {quote i.name}\nkind = {quote i.kind.name}\n" ++ field ++
    s!"cipher = {quote i.cipher.name}\nhash = {quote i.hash.name}\n"

/-! ## Known hosts -/

structure KnownHost where
  address : String
  scheme : String
  key : ByteArray
  comment : String := ""
  deriving Inhabited

def decodeKnownHosts (text : String) : Except String (Array KnownHost) := do
  let t ← parse text
  t.only "known hosts" ["host"]
  (← t.tables "host").mapM fun h => do
    h.only "[[host]]" ["address", "scheme", "key", "comment"]
    let some key := Base64.decode (← h.str "key") | throw "config: key is not base64"
    return { address := ← h.str "address", scheme := ← h.str "scheme", key,
             comment := ← h.str "comment" }

def encodeKnownHosts (hs : Array KnownHost) : String :=
  hs.foldl (fun acc h =>
    acc ++ (if acc.isEmpty then "" else "\n") ++
      s!"[[host]]\naddress = {quote h.address}\nscheme = {quote h.scheme}\nkey = {quote (Base64.encode h.key)}\n" ++
      (if h.comment.isEmpty then "" else s!"comment = {quote h.comment}\n")) ""

/-- Add or replace the entry for `h.address`. -/
def addKnownHost (hs : Array KnownHost) (h : KnownHost) : Array KnownHost :=
  if hs.any (·.address == h.address) then hs.map fun x => if x.address == h.address then h else x
  else hs.push h

/-! ## Authorized keys -/

structure AuthorizedKey where
  file : System.FilePath
  comment : String := ""
  deriving Inhabited

/-- The entries of `authorized.toml` at `path`, each file made absolute against its directory. -/
def decodeAuthorized (path : System.FilePath) (text : String) : Except String (Array AuthorizedKey) := do
  let t ← parse text
  t.only "authorized keys" ["key"]
  let base := path.parent.getD "."
  (← t.tables "key").zipIdx.mapM fun (k, i) => do
    k.only "[[key]]" ["file", "comment"]
    let f ← k.str "file"
    if f.isEmpty then throw s!"config: authorized [[key]] needs file ({path}, entry {i + 1})"
    let file := if f.startsWith "/" then System.FilePath.mk f else base / f
    return { file, comment := ← k.str "comment" }

/-! ## Client config -/

structure Host where
  name : String
  address : String
  user : String := ""
  identity : String := ""
  transport : String := ""
  protocol : String := ""
  proxy : String := ""
  daemon : String := ""
  deriving Inhabited

structure Client where
  defaultProtocol : String := ""
  agent : Bool := false
  hosts : Array Host := #[]

def decodeClient (text : String) : Except String Client := do
  let t ← parse text
  t.only "client config" ["defaults", "host"]
  let d ← t.table "defaults"
  d.only "[defaults]" ["protocol", "agent"]
  let hosts ← (← t.tables "host").mapM fun h => do
    h.only "[[host]]" ["name", "address", "user", "identity", "transport", "protocol", "proxy", "daemon"]
    return { name := ← h.str "name", address := ← h.str "address", user := ← h.str "user",
             identity := ← h.str "identity", transport := ← h.str "transport",
             protocol := ← h.str "protocol", proxy := ← h.str "proxy", daemon := ← h.str "daemon" : Host }
  return { defaultProtocol := ← d.str "protocol", agent := ((← d.bool "agent").getD false), hosts }

/-! ## Server config -/

structure Listener where
  transport : String
  listen : String
  /-- The protocol file's path, made absolute against the config file's directory. -/
  protocol : System.FilePath
  deriving Inhabited

structure Server where
  listeners : Array Listener
  hostKey : System.FilePath
  acceptEnv : Array String := #["GIT_PROTOCOL"]
  sandbox : String := "required"
  sandboxAllowPartial : Array String := #[]
  /-- The `[forwarding]` table: `direct_tcp`, `tcpip_forward`, and remote forwards off loopback. -/
  allowLocal : Bool := true
  allowRemote : Bool := true
  gatewayPorts : Bool := false
  /-- The `[file]` table: the root (`~`, `~/<dir>` or an absolute path), read-only mode, and
  the operations allowed and denied. -/
  fileRoot : String := "~"
  fileReadOnly : Bool := false
  fileAllow : Array String := #[]
  fileDeny : Array String := #[]

/-- The file root for an account whose home is `home`. -/
def Server.fileRootFor (s : Server) (home : String) : String :=
  let root := if s.fileRoot.isEmpty then "~" else s.fileRoot
  if root == "~" then home
  else if root.startsWith "~/" then (System.FilePath.mk home / (root.drop 2).toString).toString
  else root

/-- `noiseshd.toml` at `path`. -/
def decodeServer (path : System.FilePath) (text : String) : Except String Server := do
  let t ← parse text
  t.only "server config" ["listener", "host_key", "accept_env", "sandbox", "sandbox_allow_partial",
    "file", "forwarding"]
  let file ← t.table "file"
  file.only "[file]" ["root", "read_only", "allow", "deny"]
  let fwd ← t.table "forwarding"
  fwd.only "[forwarding]" ["allow_local", "allow_remote", "gateway_ports"]
  let base := path.parent.getD "."
  let listeners ← (← t.tables "listener").zipIdx.mapM fun (l, i) => do
    l.only "[[listener]]" ["transport", "listen", "protocol", "daemon", "state_dir"]
    let p ← l.str "protocol"
    if p.isEmpty then throw s!"config: listener needs protocol, the path of its protocol file: listener {i + 1}"
    let listen ← l.str "listen"
    if listen.isEmpty then throw s!"config: no [[listener]] with a listen address; refusing to guess (listener {i + 1})"
    return { transport := ← l.str "transport", listen,
             protocol := if p.startsWith "/" then System.FilePath.mk p else base / p : Listener }
  if listeners.isEmpty then throw "config: no [[listener]] with a listen address; refusing to guess"
  let sandbox ← t.str "sandbox" "required"
  unless sandbox == "required" || sandbox == "best-effort" do
    throw s!"config: unknown sandbox policy: {sandbox.quote} (want \"required\" or \"best-effort\")"
  let hk ← t.str "host_key" "/etc/noisesh/host_key"
  return { listeners, hostKey := hk, acceptEnv := (← t.strs "accept_env").getD #["GIT_PROTOCOL"],
           sandbox, sandboxAllowPartial := (← t.strs "sandbox_allow_partial").getD #[],
           allowLocal := (← fwd.bool "allow_local").getD true,
           allowRemote := (← fwd.bool "allow_remote").getD true,
           gatewayPorts := (← fwd.bool "gateway_ports").getD false,
           fileRoot := ← file.str "root" "~", fileReadOnly := (← file.bool "read_only").getD false,
           fileAllow := (← file.strs "allow").getD #[], fileDeny := (← file.strs "deny").getD #[] }

/-! ## Host lines -/

private def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

/-- `application/x-www-form-urlencoded` decoding: `+` is a space, `%XX` a byte. -/
def formDecode (s : String) : Except String String := do
  let cs := s.toList.toArray
  let mut out := ByteArray.empty
  let mut i := 0
  while i < cs.size do
    let c := cs[i]!
    if c == '%' then
      let (some a, some b) := ((cs[i + 1]?).bind hexDigit, (cs[i + 2]?).bind hexDigit)
        | throw "host line: bad percent escape"
      out := out.push (a * 16 + b).toUInt8
      i := i + 3
    else
      out := out ++ (if c == '+' then " " else c.toString).toUTF8
      i := i + 1
  match String.fromUTF8? out with
  | some r => return r
  | none => throw "host line: not UTF-8"

/-- `application/x-www-form-urlencoded` encoding, as Go's `url.Values.Encode` writes it. -/
def formEncode (s : String) : String := Id.run do
  let mut out := ""
  for b in s.toUTF8.toList do
    let c := Char.ofNat b.toNat
    if c.isAlphanum || c == '-' || c == '_' || c == '.' || c == '~' then out := out.push c
    else if c == ' ' then out := out.push '+'
    else
      let h := Nat.toDigits 16 b.toNat |>.map Char.toUpper
      out := out ++ "%" ++ String.ofList (if h.length == 1 then '0' :: h else h)
  return out

structure HostLine where
  address : String
  protocol : Instance
  key : ByteArray

def hostLineScheme : String := "noisesh"

/-- A host line, with the protocol named `name`. -/
def parseHostLine (s name : String) : Except String HostLine := do
  let err := "host line must be noisesh://host:port/#proto=<Noise string>&key=<base64 or PEM public key>"
  unless s.startsWith "noisesh://" do throw err
  let rest := (s.drop 10).toString
  let [hostPart, fragment] := rest.splitOn "#" | throw err
  let address := if hostPart.endsWith "/" then (hostPart.dropEnd 1).toString else hostPart
  if address.isEmpty || fragment.isEmpty || address.contains '/' then throw err
  let parts := address.splitOn ":"
  unless parts.length ≥ 2 && (parts.getLast!.toNat?).isSome do throw s!"{err}: missing port"
  let mut proto := ""
  let mut key := ""
  for kv in fragment.splitOn "&" do
    match kv.splitOn "=" with
    | k :: vs =>
      let v ← formDecode ("=".intercalate vs)
      match ← formDecode k with
      | "proto" => if proto.isEmpty then proto := v
      | "key" => if key.isEmpty then key := v
      | _ => pure ()
    | [] => pure ()
  if proto.isEmpty || key.isEmpty then throw s!"{err}: proto and key are required"
  let inst ← Instance.parse name proto
  let pub ← if key.contains '-' && (key.splitOn "-----BEGIN").length > 1 then do
      let (label, body) ← Pem.decode key
      unless label.toUpper == KeyFile.publicLabel inst.scheme do
        throw s!"{err}: key is {label}, protocol needs {inst.scheme}"
      pure body
    else match Base64.decode key with
      | some b => pure b
      | none => throw s!"{err}: key: not base64"
  if pub.isEmpty then throw s!"{err}: empty key"
  return { address, protocol := inst, key := pub }

/-- The host line a server publishes for `address`, `inst` and its public key. -/
def hostLine (address : String) (protocolString : String) (key : ByteArray) : String :=
  s!"noisesh://{address}/#key={formEncode (Base64.encode key)}&proto={formEncode protocolString}"

/-! ## Files on disk -/

/-- Read a file that may be absent; absent reads as empty. -/
def readOptional (path : System.FilePath) : IO String := do
  if ← path.pathExists then IO.FS.readFile path else return ""

/-- Write `text` to `path` through a temporary file renamed over it, with mode `0600`. -/
def saveAtomic (path : System.FilePath) (text : String) : IO Unit := do
  if let some d := path.parent then IO.FS.createDirAll d
  let tmp : System.FilePath := path.toString ++ ".tmp"
  IO.FS.writeFile tmp ""
  IO.setAccessRights tmp ⟨⟨true, true, false⟩, {}, {}⟩
  IO.FS.writeFile tmp text
  IO.FS.rename tmp path

end Noisesh.Config
