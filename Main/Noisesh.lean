import Noisesh.Conn
import Noisesh.Sess.Client
import Noisesh.Passphrase
import Noisesh.Forward

/-! # noisesh: the client

    noisesh [-46NqTtv] [-D [bind:]port] [-i identity] [-L [bind:]port:host:hostport] [-l user]
            [-o option] [-p port] [-R [bind:]port:host:hostport] [user@]destination [command...]

The destination is a `[[host]]` name in `config.toml`, or `host` or `host:port` (port 7447 by
default) with the `[defaults]` protocol. The identity is `-i`, the host's `identity`, or
`$NOISESH_HOME/keys/id_<scheme>`; it is opened with the empty passphrase first, then by asking on
the terminal. `-o StrictHostKeyChecking=ask|accept-new|yes|no` sets the host key policy (`ask` by
default) and `-o SendEnv=NAME` passes a variable (wildcard patterns are not supported); other
`-o` options, such as `ControlMaster`, are accepted and ignored: connection sharing is not
implemented. `-T` never asks for a pty, `-tt` always, `-t` when stdin is a terminal. Other ssh
flags are refused. `-L`, `-R` and `-D` forward TCP (spec section 5.2) and `-N` runs no command.
Only the TCP transport is implemented. Exit codes are the remote
command's, `128 + signal`, or 255 when the connection or session failed. -/

open Noisesh

structure Invocation where
  user : String := ""
  host : String := ""
  port : Nat := 0
  options : Array (String × String) := #[]
  identities : Array String := #[]
  noPty : Bool := false
  forceTty : Nat := 0
  command : String := ""
  localForwards : Array String := #[]
  remoteForwards : Array String := #[]
  dynamicForwards : Array String := #[]
  noCommand : Bool := false

def usage : String :=
  "usage: noisesh [-46NqTtv] [-D [bind:]port] [-i identity] [-L [bind:]port:host:hostport] [-l user]\n" ++
  "               [-o option] [-p port] [-R [bind:]port:host:hostport] [user@]destination [command...]"

def splitOption (s : String) : String × String :=
  match s.splitOn "=" with
  | k :: v :: rest => (k, "=".intercalate (v :: rest))
  | _ => match s.splitOn " " with
    | k :: rest => (k, (" ".intercalate rest).trimAscii.toString)
    | [] => (s, "")

/-- ssh's flags as noiseshell_go's `sshcompat` reads them: options up to the destination, then
the command. -/
partial def parseInv (inv : Invocation) : List String → Except String Invocation
  | [] => throw "no destination given"
  | "--" :: dest :: cmd => finish inv dest cmd
  | "--" :: [] => throw "no destination given"
  | a :: rest =>
    if a.length < 2 || !a.startsWith "-" then finish inv a rest
    else cluster inv (a.drop 1).toString.toList rest
where
  finish (inv : Invocation) (dest : String) (cmd : List String) : Except String Invocation := do
    let (user, host) := match dest.splitOn "@" with
      | [h] => ("", h)
      | parts => ("@".intercalate parts.dropLast, parts.getLast!)
    if host.isEmpty then throw s!"empty hostname in {dest.quote}"
    return { inv with user := if inv.user.isEmpty then user else inv.user, host,
                      command := " ".intercalate cmd }
  cluster (inv : Invocation) : List Char → List String → Except String Invocation
    | [], rest => parseInv inv rest
    | c :: cs, rest =>
      if "lpoiLRD".toList.contains c then
        let (val, rest') := if cs.isEmpty then (rest.head?, rest.drop 1) else (some (String.ofList cs), rest)
        match val with
        | none => throw s!"option -{c} requires an argument"
        | some v => do
          let inv ← match c with
            | 'l' => pure { inv with user := v }
            | 'p' => match v.toNat? with
              | some n => if 1 ≤ n && n ≤ 65535 then pure { inv with port := n } else throw s!"bad port {v.quote}"
              | none => throw s!"bad port {v.quote}"
            | 'o' => pure { inv with options := inv.options.push (splitOption v) }
            | 'L' => pure { inv with localForwards := inv.localForwards.push v }
            | 'R' => pure { inv with remoteForwards := inv.remoteForwards.push v }
            | 'D' => pure { inv with dynamicForwards := inv.dynamicForwards.push v }
            | _ => pure { inv with identities := inv.identities.push v }
          parseInv inv rest'
      else if "46qv".toList.contains c then cluster inv cs rest
      else if c == 'T' then cluster { inv with noPty := true } cs rest
      else if c == 'N' then cluster { inv with noCommand := true } cs rest
      else if c == 't' then cluster { inv with forceTty := min 2 (inv.forceTty + 1) } cs rest
      else throw s!"unsupported option -{c}"

def option? (inv : Invocation) (k : String) : Option String :=
  (inv.options.filter (·.1.toLower == k.toLower)).back?.map (·.2)

/-- Ask on the terminal whether to trust an unknown host key. -/
def confirmHost (address scheme fp : String) : IO Bool := do
  let tty ← try IO.FS.Handle.mk "/dev/tty" .readWrite
    catch _ => throw (IO.userError s!"conn: host key unknown and no terminal to ask on ({address})")
  tty.putStr s!"The authenticity of host '{address}' can't be established.\n{scheme} key fingerprint is {fp}.\nAre you sure you want to continue connecting (yes/no)? "
  tty.flush
  let answer := (← tty.getLine).trimAscii.toString
  return answer == "yes"

def loadIdentity (paths : Array System.FilePath) (scheme : String) : IO KeyFile.Key := do
  for p in paths do
    unless ← p.pathExists do continue
    let text ← IO.FS.readFile p
    let (h, _) ← IO.ofExcept ((KeyFile.parse text).mapError IO.userError)
    unless h.scheme.toLower == scheme.toLower do continue
    match KeyFile.decrypt text .empty with
    | .ok k => return k
    | .error _ =>
      for _ in [0:3] do
        let pass ← readPassphrase s!"Enter passphrase for key '{p}': "
        if let .ok k := KeyFile.decrypt text pass.toUTF8 then return k
      throw (IO.userError s!"{p}: wrong passphrase")
  throw (IO.userError s!"no identity for {scheme} among {paths.toList}")

def connect (P : Uproar.Protocol) (inst : Instance) (inv : Invocation) (address user : String)
    (identity : Uproar.KeyPair) (policy : Conn.Policy) (dir : System.FilePath) : IO UInt32 := do
  let d ← Conn.dial P inst address identity user (dir / Config.knownHostsFile) policy confirmHost
  let m ← Mux.Inband.start d.conn d.reader d.session
  -- forwards: -L and -D listen here, -R asks the server, whose forwarded_tcp opens come back
  for s in inv.localForwards do Forward.startLocal m (← IO.ofExcept ((Forward.parseSpec s).mapError IO.userError))
  for s in inv.dynamicForwards do Forward.startLocal m (← IO.ofExcept ((Forward.parseDynamic s).mapError IO.userError))
  let mut remotes := #[]
  for s in inv.remoteForwards do
    let sp ← IO.ofExcept ((Forward.parseSpec s).mapError IO.userError)
    let bound ← Forward.startRemote m sp
    if sp.bindPort == 0 then IO.eprintln s!"Allocated port {bound} for remote forward to {sp.host}:{sp.port}"
    remotes := remotes.push (sp.bindAddr, bound, sp)
  let forwards := remotes
  discard <| IO.asTask (prio := .dedicated) do
    repeat
      let (ch, type, params) ← m.nextIncoming
      if type == "forwarded_tcp" then
        discard <| IO.asTask (prio := .dedicated) (Forward.openForwarded m forwards ch params)
      else m.reject ch 1 s!"unknown channel type {type.quote}"
  if inv.noCommand then
    m.waitThen (fun c => c.ended) fun c => (c, ())
    return 255
  let tty ← FFI.isatty 0
  -- ssh's rules: -T never, -tt always, -t when stdin is a terminal, else an interactive shell
  -- on a terminal
  let wantPty := !inv.noPty && (inv.forceTty ≥ 2 || (inv.forceTty == 1 && tty) || (tty && inv.command.isEmpty))
  -- -o SendEnv names variables to pass; patterns with wildcards are not supported
  let mut env := #[]
  for (k, v) in inv.options do
    if k.toLower == "sendenv" then
      for name in v.splitOn " " do
        if name.any (· == '*') || name.any (· == '?') then
          IO.eprintln s!"noisesh: SendEnv {name}: wildcard patterns are not supported"
        else if let some val ← IO.getEnv name then env := env.push (name, val)
  let pty ← if wantPty then do
      let (rows, cols) ← if tty then FFI.ttyWinsize 0 else pure (24, 80)
      pure (some ((← IO.getEnv "TERM").getD "dumb", cols.toNat, rows.toNat))
    else pure none
  let saved ← if wantPty && tty then some <$> FFI.ttyRaw 0 else pure none
  let opts : Sess.ClientOptions := { command := if inv.command.isEmpty then none else some inv.command, pty, env }
  let code ← try Sess.runClient m opts
    finally if let some s := saved then FFI.ttyRestore 0 s
  m.shutdown
  return code

def run (inv : Invocation) : IO UInt32 := do
  let dir ← Config.dir
  let cfgPath := dir / Config.clientConfigFile
  let cfg ← if ← cfgPath.pathExists then
      IO.ofExcept ((Config.decodeClient (← IO.FS.readFile cfgPath)).mapError IO.userError)
    else pure {}
  let (address, protoName, hostUser, hostIdentity) ← match cfg.hosts.find? (·.name == inv.host) with
    | some h =>
      let address := if inv.port == 0 then h.address else
        match Conn.splitAddress h.address with
        | .ok (host, _) => s!"{host}:{inv.port}"
        | .error _ => h.address
      pure (address, if h.protocol.isEmpty then cfg.defaultProtocol else h.protocol, h.user, h.identity)
    | none =>
      let hasPort := (Conn.splitAddress inv.host).isOk
      let address := if hasPort then
          (if inv.port == 0 then inv.host else s!"{((inv.host.splitOn ":").dropLast |> ":".intercalate)}:{inv.port}")
        else s!"{inv.host}:{if inv.port == 0 then Config.defaultPort else inv.port}"
      pure (address, cfg.defaultProtocol, "", "")
  if protoName.isEmpty then
    throw (IO.userError s!"{inv.host}: no protocol: set [defaults] protocol or the host's protocol in {cfgPath}")
  let protoPath ← IO.ofExcept ((Config.protocolPath dir protoName).mapError IO.userError)
  let inst ← IO.ofExcept ((Config.decodeProtocol (← IO.FS.readFile protoPath)).mapError IO.userError)
  let user ← if !inv.user.isEmpty then pure inv.user else if !hostUser.isEmpty then pure hostUser
    else pure ((← IO.getEnv "USER").getD (← FFI.getpw).1)
  let paths : Array System.FilePath := if !inv.identities.isEmpty then inv.identities.map (⟨·⟩)
    else if !hostIdentity.isEmpty then
      #[if hostIdentity.contains '/' then ⟨hostIdentity⟩ else dir / Config.keysDir / hostIdentity]
    else #[dir / Config.keysDir / s!"id_{inst.scheme.toLower}"]
  let key ← loadIdentity paths inst.scheme
  let policy ← IO.ofExcept (((option? inv "StrictHostKeyChecking").getD "ask" |> Conn.Policy.parse).mapError IO.userError)
  match Noise.protocol inst with
  | .error e => throw (IO.userError e)
  | .ok P =>
    let identity ← IO.ofExcept ((Record.staticKey inst key.kind.name key.scheme key.priv).mapError IO.userError)
    connect P inst inv address user identity policy dir

def main (args : List String) : IO UInt32 := do
  FFI.ignoreSigpipe
  if args == ["--version"] then IO.println "noisesh (noiseshell_lean) 0.2.0"; return 0
  if args == ["-h"] || args == ["--help"] then IO.println usage; return 0
  let inv ← match parseInv {} args with
    | .ok inv => pure inv
    | .error e => IO.eprintln s!"noisesh: {e}"; IO.eprintln usage; return 255
  let code ← try run inv catch e =>
    let msg := toString e
    if msg == "authentication refused" then IO.eprintln s!"noisesh: authentication refused by {inv.host}"
    else IO.eprintln s!"noisesh: {msg}"
    pure 255
  -- the multiplexer's reader and the stdin copier may still be blocked
  IO.Process.exit code.toUInt8
