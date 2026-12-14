import Noisesh.Keys
import Noisesh.QuicId
import Noisesh.Passphrase
import Noisesh.Cli.Key
import Noisesh.Cli.Protocol

open Noisesh

def usage : String :=
  "usage: noisesh-keygen [-f keyfile] [-C comment] [-N passphrase]\n" ++
  "       noisesh-keygen --host [-f keyfile] [-C comment]\n" ++
  "       noisesh-keygen -p [-f keyfile] [-N passphrase]\n" ++
  "       noisesh-keygen -H host:port [-f keyfile]\n" ++
  "       noisesh-keygen key new|pub|fingerprint|passwd ...   # the spec's key files\n" ++
  "       noisesh-keygen protocol show|import|new ...      # the spec's protocol files\n" ++
  "       noisesh-keygen host add <host line | ->           # pin a host from its host line"

structure Args where
  path : Option String := none
  comment : String := ""
  host : Option String := none
  pass : Option String := none
  change : Bool := false
  hostKey : Bool := false

def parseArgs (a : Args) : List String → Option Args
  | [] => some a
  | "-f" :: path :: rest => parseArgs { a with path := some path } rest
  | "-C" :: c :: rest => parseArgs { a with comment := c } rest
  | "-H" :: h :: rest => parseArgs { a with host := some h } rest
  | "-N" :: p :: rest => parseArgs { a with pass := some p } rest
  | "-p" :: rest => parseArgs { a with change := true } rest
  | "--host" :: rest => parseArgs { a with hostKey := true } rest
  | _ => none

/-- `host:port` as `noisesh` names a host: a non-empty host, a colon, then a port number. -/
def validHostId (h : String) : Bool :=
  let parts := h.splitOn ":"
  let portOk := match parts.getLast?.bind String.toNat? with
    | some n => decide (n < 65536)
    | none => false
  parts.length ≥ 2 && !(":".intercalate parts.dropLast).isEmpty && portOk

/-- Print a hashed known-hosts line for the public key of `keyfile`, or for `keyfile` itself
when it is a `.pub` file, with the host's QUIC pin. A host key's `.pub` file from before QUIC
has no pin, which is then derived from the private key beside it. -/
def printKnownHost (host : String) (keyfile : System.FilePath) : IO UInt32 := do
  unless validHostId host do IO.eprintln s!"{host}: expected host:port"; return 2
  let pubPath := if keyfile.extension == some "pub" then keyfile
    else publicPath (privatePath keyfile)
  let text ← try IO.FS.readFile pubPath catch e => IO.eprintln s!"{e}"; return 1
  let [pub] := parseAuthorized text | IO.eprintln s!"{pubPath}: expected one public key"; return 1
  let pin ← match (contentLines text).head?.map fields with
    | some (_ :: _ :: p :: _) => pure (parsePin p)
    | _ => pure none
  let pin ← match pin with
    | some pin => pure (some pin)
    | none => try pure (some (QuicId.pin (← readHostSeed (pubPath.withExtension "private"))))
              catch _ => pure none
  if pin.isNone then IO.eprintln s!"{pubPath}: no QUIC pin; the line works with noisesh --tcp only"
  IO.println (knownHostLine (← randomVector 32) host pub pin)
  return 0

/-- The new passphrase: `-N`, or asked for twice. Empty means none. -/
def newPassphrase (supplied : Option String) : IO String := do
  if let some p := supplied then return p
  let p ← readPassphrase "Enter passphrase (empty for none): "
  if p.isEmpty then return p
  unless (← readPassphrase "Enter the same passphrase again: ") == p do
    throw (IO.userError "the passphrases don't match")
  return p

/-- The key file's contents for `seed`: the seed itself without a passphrase, else encrypted. -/
def sealSeed (pass : String) (seed : Seed) : IO ByteArray := do
  if pass.isEmpty then return Cryptlib.Util.Bytes.ofVector seed
  IO.ofExcept ((encryptSeed defaultKdf (← randomVector 16) (← randomVector 12) pass
    seed).mapError IO.userError)

/-- Write `bytes` to a new file that only its owner can read. -/
def writePrivate (path : System.FilePath) (bytes : ByteArray) : IO Unit := do
  IO.FS.writeBinFile path ByteArray.empty
  IO.setAccessRights path ⟨⟨true, true, false⟩, {}, {}⟩
  IO.FS.writeBinFile path bytes

/-- `-p`: re-encrypt a client key under a new passphrase, or none. -/
def changePassphrase (path : System.FilePath) (supplied : Option String) : IO UInt32 := do
  let seed ← match ← readKeyFile path with
    | .plain seed => pure seed
    | .encrypted f =>
      unlockSeedWith f (readPassphrase s!"Old passphrase for {path}: ") (IO.eprintln ·)
  let tmp : System.FilePath := path.toString ++ ".tmp"
  writePrivate tmp (← sealSeed (← newPassphrase supplied) seed)
  IO.FS.rename tmp path
  IO.println s!"{path}: passphrase changed"
  return 0

def main (args : List String) : IO UInt32 := do
  let spec : Option (IO Unit) := match args with
    | "key" :: rest => some (Cli.Key.run rest)
    | "protocol" :: rest => some (Cli.Protocol.run rest)
    | "host" :: rest => some (Cli.Protocol.runHost rest)
    | _ => none
  if let some act := spec then
    try act; return 0
    catch e => IO.eprintln s!"noisesh-keygen: {e}"; return 1
  let some a := parseArgs {} args | IO.eprintln usage; return 2
  if a.hostKey && (a.pass.isSome || a.change) then
    IO.eprintln "noisesh-keygen: host keys are never encrypted"; IO.eprintln usage; return 2
  let dir ← noiseshDir
  let defaultName := if a.hostKey || a.host.isSome then "host_key" else "id"
  let supplied := a.path.map System.FilePath.mk
  if let some host := a.host then
    return ← printKnownHost host (supplied.getD (dir / defaultName))
  let path := privatePath (supplied.getD (dir / defaultName))
  try
    if a.change then return ← changePassphrase path a.pass
    if a.path.isNone then
      IO.FS.createDirAll dir
      IO.setAccessRights dir ⟨⟨true, true, true⟩, {}, {}⟩
    if ← path.pathExists then IO.eprintln s!"{path} already exists"; return 1
    let pass ← if a.hostKey then pure "" else newPassphrase a.pass
    let seed ← randomVector 32
    let kp ← IO.ofExcept ((Identity.ofSeed seed).mapError IO.userError)
    writePrivate path (← sealSeed pass seed)
    let line := if a.hostKey then hostPublicLine kp.pub (QuicId.pin seed) a.comment
      else publicLine kp.pub a.comment
    IO.FS.writeFile (publicPath path) (line ++ "\n")
    IO.println s!"{publicPath path} {fingerprint kp.pub}"
    return 0
  catch e =>
    IO.eprintln s!"noisesh-keygen: {e}"
    return 1
