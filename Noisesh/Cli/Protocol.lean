/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Config
import Noisesh.Cli.Key

/-! # `noisesh-keygen protocol` and `noisesh-keygen host`

noiseshell_go's subcommands and flags:

    protocol show <file.toml>
    protocol import <Noise_..._string> [--name <name>] [--out <file.toml>]
    protocol new --kind pqnoise|noise (--kem <name> | --nike <name>) [--cipher <c>] [--hash <h>]
                 [--name <name>] [--out <file.toml>]
    host add <host line | -> [--name <protocol name>]

`--name` defaults to `default` and `--out` to `$NOISESH_HOME/<name>.toml`; a protocol file is
never overwritten. `host add` pins the host key in `known_hosts.toml` under the line's
`host:port` and writes the protocol file unless an identical one is there. -/

namespace Noisesh.Cli.Protocol

open Noisesh.Cli.Key (parse Args)

/-- Write `inst`'s protocol file to `--out`, or `<dir>/<name>.toml`, refusing one that exists. -/
def writeProtocol (a : Args) (inst : Instance) : IO Unit := do
  let out ← match a.get? "out" with
    | some o => pure (System.FilePath.mk o)
    | none => IO.ofExcept ((Config.protocolPath (← Config.dir) inst.name).mapError IO.userError)
  let s ← IO.ofExcept (inst.protocolString.mapError IO.userError)
  if ← out.pathExists then throw (IO.userError s!"open {out}: file exists")
  if let some d := out.parent then IO.FS.createDirAll d
  IO.FS.writeFile out (Config.encodeProtocol inst)
  IO.println s!"{out}\n{s}"

def showFile (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: protocol show <file.toml>")
  let inst ← IO.ofExcept ((Config.decodeProtocol (← IO.FS.readFile path)).mapError IO.userError)
  IO.println (← IO.ofExcept (inst.protocolString.mapError IO.userError))

def «import» (args : List String) : IO Unit := do
  let a ← IO.ofExcept ((parse ["name", "out"] [] args {}).mapError IO.userError)
  let [s] := a.positional | throw (IO.userError "usage: protocol import <Noise_..._string>")
  let inst ← IO.ofExcept ((Instance.parse ((a.get? "name").getD "default") s).mapError IO.userError)
  writeProtocol a inst

def new (args : List String) : IO Unit := do
  let a ← IO.ofExcept ((parse ["name", "out", "kind", "kem", "nike", "cipher", "hash"] [] args {}).mapError
    IO.userError)
  unless a.positional.isEmpty do throw (IO.userError "protocol new takes no arguments")
  let field (k : String) (v : Option String) : List (String × Toml.Value) :=
    match v with
    | some s => [(k, .str s)]
    | none => []
  let t : Toml.Table := (field "name" (some ((a.get? "name").getD "default")) ++
    field "kind" (a.get? "kind") ++ field "kem" (a.get? "kem") ++ field "nike" (a.get? "nike") ++
    field "cipher" (some ((a.get? "cipher").getD "ChaChaPoly")) ++
    field "hash" (some ((a.get? "hash").getD "BLAKE2b"))).toArray
  let inst ← IO.ofExcept ((Config.instanceOf t).mapError IO.userError)
  writeProtocol a inst

def maxHostLineSize : Nat := 8 <<< 20

def hostAdd (args : List String) : IO Unit := do
  let a ← IO.ofExcept ((parse ["name"] [] args {}).mapError IO.userError)
  let [arg] := a.positional | throw (IO.userError "usage: host add <host line | -> [--name <name>]")
  let name := (a.get? "name").getD "default"
  let line ← if arg == "-" then do
      let b ← (← IO.getStdin).readBinToEnd
      if b.size > maxHostLineSize then throw (IO.userError "host line is too long")
      let some s := String.fromUTF8? b | throw (IO.userError "host line is not UTF-8")
      pure s.trimAscii.toString
    else pure arg
  let hl ← IO.ofExcept ((Config.parseHostLine line name).mapError IO.userError)
  let dir ← Config.dir
  let protoPath ← IO.ofExcept ((Config.protocolPath dir name).mapError IO.userError)
  let want ← IO.ofExcept (hl.protocol.protocolString.mapError IO.userError)
  if ← protoPath.pathExists then
    let existing ← IO.ofExcept ((Config.decodeProtocol (← IO.FS.readFile protoPath) >>= (·.protocolString)).mapError
      IO.userError)
    unless existing == want do
      throw (IO.userError s!"a different protocol file with that name exists; pass --name: {protoPath} has {existing}, host line says {want}")
  else
    IO.FS.createDirAll dir
    IO.FS.writeFile protoPath (Config.encodeProtocol hl.protocol)
  let khPath := dir / Config.knownHostsFile
  let hs ← IO.ofExcept ((Config.decodeKnownHosts (← Config.readOptional khPath)).mapError IO.userError)
  let hs := Config.addKnownHost hs { address := hl.address, scheme := hl.protocol.scheme, key := hl.key }
  Config.saveAtomic khPath (Config.encodeKnownHosts hs)
  IO.println s!"known host: {hl.address} {KeyFile.fingerprint hl.protocol.scheme hl.key} {hl.protocol.scheme}\nprotocol:   {protoPath} ({want})"

def run : List String → IO Unit
  | "show" :: rest => showFile rest
  | "import" :: rest => «import» rest
  | "new" :: rest => new rest
  | _ => throw (IO.userError "usage: noisesh-keygen protocol show|import|new ...")

def runHost : List String → IO Unit
  | "add" :: rest => hostAdd rest
  | _ => throw (IO.userError "usage: noisesh-keygen host add <host line | ->")

end Noisesh.Cli.Protocol
