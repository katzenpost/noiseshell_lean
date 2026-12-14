/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.KeyFile
import Noisesh.Passphrase

/-! # `noisesh-keygen key`: the spec's key files from the command line

The subcommands and flags of noiseshell_go's `noisesh-keygen key`, so that scripts drive either
implementation the same way:

    key new --kind kem|nike --scheme <hpqc name> [--out <file>] [--comment <text>]
            [--passphrase-file <file> | --no-passphrase] [--kdf-memory <KiB>] [--kdf-time <n>]
    key pub <keyfile>
    key fingerprint <keyfile|pubfile>
    key passwd <keyfile> [--passphrase-file <file> | --no-passphrase]
               [--new-passphrase-file <file> | --new-no-passphrase] [--kdf-memory] [--kdf-time]

A passphrase file's one trailing newline is stripped. Without a passphrase flag the passphrase
is asked for on the terminal, twice for a new one. Go's `--passphrase-fd`, `--new-passphrase-fd`
and `fingerprint --visual` are not implemented here. -/

namespace Noisesh.Cli.Key

/-- Parsed `--flag value`, `--flag=value` and bare `--flag` arguments, and the rest in order. -/
structure Args where
  flags : List (String × String) := []
  positional : List String := []

/-- Split `args` by the flags that take a value (`valued`) and those that do not (`bare`). -/
def parse (valued bare : List String) : List String → Args → Except String Args
  | [], a => pure { a with positional := a.positional.reverse }
  | arg :: rest, a =>
    if arg.startsWith "--" then
      let body := (arg.drop 2).toString
      match body.splitOn "=" with
      | [name] =>
        if bare.contains name then parse valued bare rest { a with flags := (name, "") :: a.flags }
        else if valued.contains name then
          match rest with
          | v :: rest' => parse valued bare rest' { a with flags := (name, v) :: a.flags }
          | [] => throw s!"--{name} needs a value"
        else throw s!"unknown flag --{name}"
      | name :: vs =>
        if valued.contains name then
          parse valued bare rest { a with flags := (name, "=".intercalate vs) :: a.flags }
        else throw s!"unknown flag --{name}"
      | [] => throw s!"bad flag {arg}"
    else parse valued bare rest { a with positional := arg :: a.positional }

def Args.get? (a : Args) (name : String) : Option String := a.flags.lookup name

def Args.has (a : Args) (name : String) : Bool := (a.flags.lookup name).isSome

def Args.nat (a : Args) (name : String) (default : Nat) : Except String Nat :=
  match a.get? name with
  | none => pure default
  | some s => match s.toNat? with
    | some n => pure n
    | none => throw s!"--{name}: {s.quote} is not a number"

def maxPassphraseSize : Nat := 4096

/-- A passphrase file's contents, less one trailing newline (and a carriage return before it). -/
def readPassFile (path : String) : IO ByteArray := do
  let b ← IO.FS.readBinFile path
  if b.size > maxPassphraseSize then throw (IO.userError s!"passphrase exceeds {maxPassphraseSize} bytes")
  let b := if b.size > 0 && b[b.size - 1]! == 10 then b.extract 0 (b.size - 1) else b
  return if b.size > 0 && b[b.size - 1]! == 13 then b.extract 0 (b.size - 1) else b

/-- The passphrase from `--<file>`, `--<none>` or the terminal. An empty one needs `--<none>`. -/
def passphrase (a : Args) (file noFlag prompt : String) (confirm : Bool) : IO ByteArray := do
  if a.has noFlag then return ByteArray.empty
  let p ← match a.get? file with
    | some path => readPassFile path
    | none => do
      let p ← readPassphrase prompt
      if confirm then
        unless (← readPassphrase "Enter same passphrase again: ") == p do
          throw (IO.userError "passphrases do not match")
      pure p.toUTF8
  if p.isEmpty then throw (IO.userError s!"empty passphrase; pass --{noFlag} to store the key unprotected")
  return p

/-- `$NOISESH_HOME`, or `~/.noisesh`. -/
def homeDir : IO System.FilePath := do
  if let some d ← IO.getEnv "NOISESH_HOME" then
    unless d.isEmpty do return d
  let some home ← IO.getEnv "HOME" | throw (IO.userError "HOME is not set")
  return System.FilePath.mk home / ".noisesh"

/-- Write a new file with mode `0600` (`priv`) or `0644`, refusing one that exists. -/
def writeNew (path : System.FilePath) (text : String) (priv : Bool) : IO Unit := do
  if ← path.pathExists then throw (IO.userError s!"{path}: file exists")
  IO.FS.writeFile path ""
  IO.setAccessRights path ⟨⟨true, true, false⟩, ⟨!priv, false, false⟩, ⟨!priv, false, false⟩⟩
  IO.FS.writeFile path text

def kdfOf (a : Args) : Except String KeyFile.Kdf := do
  let k : KeyFile.Kdf := { t := ← a.nat "kdf-time" 3, mKiB := ← a.nat "kdf-memory" 65536, p := 4 }
  k.check
  return k

/-- A key file for `key` under `pass` with a fresh salt and nonce. -/
def encrypt (key : KeyFile.Key) (pass : ByteArray) (kdf : KeyFile.Kdf) : IO String := do
  let salt ← IO.getRandomBytes KeyFile.saltSize.toUSize
  let nonce ← IO.getRandomBytes KeyFile.nonceSize.toUSize
  IO.ofExcept ((KeyFile.encryptWith key pass kdf salt nonce).mapError IO.userError)

def passFlags : List String := ["passphrase-file", "new-passphrase-file", "kdf-memory", "kdf-time"]

def keyNew (args : List String) : IO Unit := do
  let a ← IO.ofExcept ((parse (["kind", "scheme", "out", "comment"] ++ passFlags) ["no-passphrase"]
    args {}).mapError IO.userError)
  unless a.positional.isEmpty do throw (IO.userError "key new takes no arguments")
  let (some kindName, some scheme) := (a.get? "kind", a.get? "scheme")
    | throw (IO.userError "--kind and --scheme are required")
  let kdf ← IO.ofExcept (kdfOf a |>.mapError IO.userError)
  let (kind, size) ← match kindName with
    | "nike" => pure (KeyFile.KeyKind.nike, 32)
    | "kem" => pure (KeyFile.KeyKind.kem, Schemes.kemSeedSize)
    | k => throw (IO.userError s!"unknown kind {k.quote} (want kem or nike)")
  let priv ← IO.getRandomBytes size.toUSize
  let key ← IO.ofExcept ((KeyFile.Key.ofPrivate kind scheme priv ((a.get? "comment").getD "")).mapError
    IO.userError)
  let out ← match a.get? "out" with
    | some o => pure (System.FilePath.mk o)
    | none => do
      let dir := (← homeDir) / "keys"
      IO.FS.createDirAll dir
      pure (dir / s!"id_{key.scheme.toLower}")
  let pubPath : System.FilePath := out.toString ++ ".pub"
  for p in [out, pubPath] do
    if ← p.pathExists then throw (IO.userError s!"{p}: file exists")
  let pass ← passphrase a "passphrase-file" "no-passphrase" "Enter passphrase: " true
  writeNew out (← encrypt key pass kdf) true
  writeNew pubPath (KeyFile.publicPem key.scheme key.pub) false
  IO.println s!"private key: {out}\npublic key:  {pubPath}\nfingerprint: {KeyFile.fingerprint key.scheme key.pub} {key.scheme}"

def keyPub (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: key pub <keyfile>")
  let (h, _) ← IO.ofExcept ((KeyFile.parse (← IO.FS.readFile path)).mapError IO.userError)
  IO.print (KeyFile.publicPem h.scheme h.pub)

def ambiguous : String := "keyfile: scheme is registered as both a NIKE and a KEM"

def keyFingerprint (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: key fingerprint <keyfile|pubfile>")
  let text ← IO.FS.readFile path
  match KeyFile.parse text with
  | .ok (h, _) =>
    let line := s!"{KeyFile.fingerprint h.scheme h.pub} {h.scheme}"
    IO.println (if h.comment.isEmpty then line else s!"{line} {h.comment}")
  | .error _ =>
    let (label, body) ← IO.ofExcept ((Pem.decode text).mapError IO.userError)
    unless label.endsWith " PUBLIC KEY" && label.length > 11 do
      throw (IO.userError s!"keyfile: PEM label {label.quote} is not an hpqc public key")
    let name := String.ofList (label.toList.take (label.length - 11))
    let kinds := [canonicalIn nikeNames name, canonicalIn kemNames name].filterMap id
    let some scheme := kinds.head? | throw (IO.userError s!"keyfile: unknown scheme {name.quote}")
    let line := s!"{KeyFile.fingerprint scheme body} {scheme}"
    IO.println (if kinds.length > 1 then s!"{line} ({ambiguous})" else line)

def keyPasswd (args : List String) : IO Unit := do
  let a ← IO.ofExcept ((parse passFlags ["no-passphrase", "new-no-passphrase"] args {}).mapError
    IO.userError)
  let [path] := a.positional | throw (IO.userError "usage: key passwd <keyfile>")
  let kdf ← IO.ofExcept (kdfOf a |>.mapError IO.userError)
  let text ← IO.FS.readFile path
  discard <| IO.ofExcept ((KeyFile.parse text).mapError IO.userError)
  let old ← passphrase a "passphrase-file" "no-passphrase" "Enter old passphrase: " false
  let key ← IO.ofExcept ((KeyFile.decrypt text old).mapError IO.userError)
  let new ← passphrase a "new-passphrase-file" "new-no-passphrase" "Enter new passphrase: " true
  let tmp : System.FilePath := path ++ ".tmp"
  writeNew tmp (← encrypt key new kdf) true
  IO.FS.rename tmp path
  IO.println s!"passphrase changed: {path}"

/-- Run `key <subcommand> ...`. -/
def run : List String → IO Unit
  | "new" :: rest => keyNew rest
  | "pub" :: rest => keyPub rest
  | "fingerprint" :: rest => keyFingerprint rest
  | "passwd" :: rest => keyPasswd rest
  | _ => throw (IO.userError "usage: noisesh-keygen key new|pub|fingerprint|passwd ...")

end Noisesh.Cli.Key
