/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Std.Data.HashMap
import Noisesh.FFI
import Noisesh.FileMode.Wire
import Noisesh.FileMode.Sys

/-! # The file mode server (spec section 6)

Serves one `file` channel over a directory descriptor, the permitted root (handle 0): it sends
the hello, then answers each request in the order received, as noiseshell_go's
`filemode.Serve` does, with the same limits, policy checks and refusals. A frame it cannot
decode ends the channel. -/

namespace Noisesh.FileMode

/-- A byte stream in each direction: `recv` is empty at the end. -/
structure Stream where
  recv : IO ByteArray
  send : ByteArray → IO Unit

/-- Reads frames from a stream. -/
structure FrameReader where
  stream : Stream
  buf : IO.Ref ByteArray

def FrameReader.new (s : Stream) : IO FrameReader := return { stream := s, buf := ← IO.mkRef .empty }

private def u32 (b : ByteArray) : Nat :=
  (b[0]!.toNat <<< 24) ||| (b[1]!.toNat <<< 16) ||| (b[2]!.toNat <<< 8) ||| b[3]!.toNat

/-- The next frame's body, or `none` where the stream ends between frames. -/
partial def FrameReader.next (r : FrameReader) : IO (Option ByteArray) := do
  let b ← r.buf.get
  if b.size ≥ 4 then
    let n := u32 b
    if n > maxFrame then throw (IO.userError "filemode: frame exceeds MaxFrame")
    if b.size ≥ 4 + n then
      r.buf.set (b.extract (4 + n) b.size)
      return some (b.extract 4 (4 + n))
  let more ← r.stream.recv
  if more.isEmpty then
    if b.isEmpty then return none
    throw (IO.userError "filemode: the stream ended inside a frame")
  r.buf.set (b ++ more)
  r.next

def sendFrame (s : Stream) (c : Cbor) : IO Unit := do
  s.send (← IO.ofExcept ((frame c).mapError IO.userError))

/-! ## The server -/

structure Options where
  readOnly : Bool := false
  allow : List String := []
  deny : List String := []
  maxHandles : Nat := defaultMaxHandles

def maxWalk : Nat := 16
def maxNameLen : Nat := 255
def maxTargetLen : Nat := 4096
def maxTreeDepth : Nat := 64
def defaultPageBudget : Nat := 64 * 1024
def maxPageBudget : Nat := 1024 * 1024
/-- Pages are cut here as well, so that one page and its last entry fit a frame. -/
def pageCap : Nat := 192 * 1024
def defaultCreateMode : Nat := 0o666
def defaultMkdirMode : Nat := 0o777
def modeBits : Nat := 0o7777
def maxCopy : Nat := 2 ^ 40
def copyChunk : Nat := 1024 * 1024

structure Handle where
  fd : UInt32
  dir : Bool
  appends : Bool := false
  /-- A directory's names, read at its first `readdir`, and how many have been returned. -/
  listing : Option (Array String) := none
  pos : Nat := 0

structure Server where
  opts : Options
  hello : Hello
  stream : Stream
  handles : IO.Ref (Std.HashMap Nat Handle)
  next : IO.Ref Nat
  users : IO.Ref (Std.HashMap UInt32 String)
  groups : IO.Ref (Std.HashMap UInt32 String)

/-- An operation, failing with a spec error code and message. -/
abbrev Op := ExceptT (Nat × String) IO

def fail {α} (code : Nat) (msg : String) : Op α := throw (code, msg)

def errOf (e : IO.Error) : Nat × String :=
  match Sys.osCode e with
  | some c => ((Sys.errnoCode c).toNat, Sys.strerror c)
  | none => (Code.failure, toString e)

/-- A system call, its errno mapped to the spec's code. -/
def sys {α} (x : IO α) : Op α := ExceptT.mk do
  try return .ok (← x) catch e => return .error (errOf e)

/-- Undecodable params are `bad_message`. -/
def ex {α} (x : Except String α) : Op α :=
  match x with
  | .ok a => pure a
  | .error e => fail Code.badMessage e

def validName (n : String) : Op Unit := do
  if n.isEmpty || n.utf8ByteSize > maxNameLen || n == "." || n == ".." || n.any (fun c => c == '/' || c == '\x00') then
    fail Code.invalidFilename "name must be one non-empty component without '/' or NUL, not '.' or '..'"

def permitted (opts : Options) (op : String) : Bool :=
  !opts.deny.contains op && (opts.allow.isEmpty || opts.allow.contains op)

def makeHello (opts : Options) : Hello :=
  { maxHandles := if opts.maxHandles == 0 then defaultMaxHandles else opts.maxHandles,
    ops := ops.filter fun op => permitted opts op && !(opts.readOnly && writes op),
    readOnly := opts.readOnly }

namespace Server

def reply (s : Server) (r : Reply) : IO Unit := sendFrame s.stream r.cbor

def lookup (s : Server) (id : Nat) : Op Handle := do
  match (← s.handles.get)[id]? with
  | some h => pure h
  | none => fail Code.invalidHandle s!"handle {id}"

def dirHandle (s : Server) (id : Nat) : Op Handle := do
  let h ← s.lookup id
  unless h.dir do fail Code.notADirectory "handle is not a directory"
  return h

def fileHandle (s : Server) (id : Nat) : Op Handle := do
  let h ← s.lookup id
  if h.dir then fail Code.fileIsADirectory "handle is a directory"
  return h

/-- Check a requested handle id, or pick one, without taking it. -/
def reserve (s : Server) (want : Option Nat) : Op Nat := do
  let hs ← s.handles.get
  if hs.size ≥ s.hello.maxHandles then fail Code.tooManyHandles s!"{hs.size} handles open"
  match want with
  | some 0 => fail Code.invalidParameter "handle id 0 is the root"
  | some id => if hs.contains id then fail Code.invalidParameter "handle id already in use" else pure id
  | none =>
    let mut id ← s.next.get
    while id == 0 || hs.contains id do id := (id + 1) % 2 ^ 32
    s.next.set ((id + 1) % 2 ^ 32)
    return id

def insert (s : Server) (id : Nat) (h : Handle) : IO Unit := s.handles.modify (·.insert id h)

def user (s : Server) (uid : UInt32) : IO String := do
  if let some n := (← s.users.get)[uid]? then return n
  let n ← Sys.username uid
  s.users.modify (·.insert uid n)
  return n

def group (s : Server) (gid : UInt32) : IO String := do
  if let some n := (← s.groups.get)[gid]? then return n
  let n ← Sys.groupname gid
  s.groups.modify (·.insert gid n)
  return n

/-- The attributes `want` asks for, from a stat array. -/
def attrsOf (s : Server) (v : Array UInt64) (want : Nat) : IO Attrs := do
  let w (k : Nat) : Bool := want &&& wantBit k != 0
  let g (i : Nat) : UInt64 := v.getD i 0
  let t (i : Nat) : Option Time := some { sec := Sys.toInt (g i), nsec := (g (i + 1)).toNat }
  let owner ← if w 4 then some <$> s.user (g 3).toUInt32 else pure none
  let group ← if w 5 then some <$> s.group (g 4).toUInt32 else pure none
  return { type := (g 0).toNat, size := if w 2 then some (g 1).toNat else none,
           alloc := if w 3 then some (g 2).toNat else none, owner, group,
           mode := if w 6 then some ((g 5).toNat &&& modeBits) else none,
           atime := if w 7 then t 6 else none, mtime := if w 8 then t 8 else none,
           ctime := if w 9 then t 10 else none,
           btime := if w 10 && g 14 != 0 then t 12 else none,
           nlink := if w 11 then some (g 15).toNat else none }

def budget (b : Nat) : Nat := min pageCap (if b == 0 then defaultPageBudget else min b maxPageBudget)

def entrySize (e : Entry) : Nat := e.cbor.encode.size

/-! ## Operations -/

def walk (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let names ← ex (getTexts fs 1)
  if names.size > maxWalk then fail Code.invalidParameter s!"walk of {names.size} names exceeds {maxWalk}"
  for n in names do validName n
  let id ← s.reserve (← ex (getNat? fs 2))
  let mut cur ← sys (Sys.dup dir.fd)
  for n in names do
    let r ← (Sys.openDir cur n).toBaseIO
    FFI.close cur
    match r with
    | .ok fd => cur := fd
    | .error e =>
      let (c, m) := errOf e
      if c == Code.noSuchFile then fail Code.noSuchPath s!"{n}: {m}" else fail c m
  s.insert id { fd := cur, dir := true }
  return handleResult id

def openat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  validName name
  let access ← ex (getNat fs 2)
  if access &&& (2 ^ 32 - 1 - Access.known) != 0 then
    fail Code.invalidParameter s!"unknown access bits {access &&& (2 ^ 32 - 1 - Access.known)}"
  if s.opts.readOnly && access &&& Access.writes != 0 then fail Code.writeProtect "server is read-only"
  let mode := ((← ex (getNat? fs 3)).map (· &&& modeBits)).getD defaultCreateMode
  let id ← s.reserve (← ex (getNat? fs 4))
  let r ← sys (Sys.openat dir.fd name access.toUInt32 mode.toUInt32)
  s.insert id { fd := r.toUInt32, dir := r >>> 32 != 0, appends := access &&& Access.append != 0 }
  return handleResult id

def read (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.fileHandle (← ex (getNat fs 0))
  let off ← ex (getNat fs 1 (2 ^ 64))
  let len ← ex (getNat fs 2)
  if len > s.hello.maxRead then fail Code.invalidParameter s!"read of {len} exceeds max_read {s.hello.maxRead}"
  let data ← sys (Sys.pread h.fd off.toUInt64 len.toUInt32)
  return dataResult data (data.size < len)

def write (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.fileHandle (← ex (getNat fs 0))
  let off ← ex (getNat fs 1 (2 ^ 64))
  let data ← ex (getBytes fs 2)
  if data.size > s.hello.maxWrite then
    fail Code.invalidParameter s!"write of {data.size} exceeds max_write {s.hello.maxWrite}"
  sys (Sys.pwrite h.fd off.toUInt64 data h.appends)
  return .empty

def close (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let id ← ex (getNat fs 0)
  if id == 0 then fail Code.invalidParameter "the root handle cannot be closed"
  let h ← s.lookup id
  s.handles.modify (·.erase id)
  sys (FFI.close h.fd)
  return .empty

def stat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  validName name
  let want ← ex (getNat fs 2)
  return attrsResult (← s.attrsOf (← sys (Sys.fstatat dir.fd name)) want)

def fstat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.lookup (← ex (getNat fs 0))
  let want ← ex (getNat fs 1)
  return attrsResult (← s.attrsOf (← sys (Sys.fstat h.fd)) want)

def fsetstat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.lookup (← ex (getNat fs 0))
  let a ← match fs.lookup 1 with
    | some c => ex (Attrs.ofCbor c)
    | none => pure { type := 0 }
  if a.size.isSome || a.alloc.isSome || a.owner.isSome || a.group.isSome || a.ctime.isSome ||
      a.btime.isSome || a.nlink.isSome then
    fail Code.invalidParameter "fsetstat sets only mode, atime and mtime"
  if let some m := a.mode then sys (Sys.fchmod h.fd (m &&& modeBits).toUInt32)
  if a.atime.isSome || a.mtime.isSome then
    let atm := a.atime.getD { sec := 0, nsec := 0 }
    let mtm := a.mtime.getD { sec := 0, nsec := 0 }
    sys (Sys.futimens h.fd a.atime.isSome (Sys.ofInt atm.sec) atm.nsec.toUInt32 a.mtime.isSome
      (Sys.ofInt mtm.sec) mtm.nsec.toUInt32)
  return .empty

def readdir (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let id ← ex (getNat fs 0)
  let h ← s.dirHandle id
  let want ← ex (getNat fs 1)
  let limit := budget (← ex (getNat fs 2))
  let names ← match h.listing with
    | some ns => pure ns
    | none => sys (Sys.readdir h.fd)
  let mut pos := h.pos
  let mut size := 0
  let mut entries : Array Entry := #[]
  while size < limit && pos < names.size do
    let n := names[pos]!
    pos := pos + 1
    -- a name removed between the listing and the stat is skipped
    if let .ok st ← (Sys.fstatat h.fd n).toBaseIO then
      let e : Entry := { name := n, attrs := ← s.attrsOf st want }
      entries := entries.push e
      size := size + entrySize e
  s.insert id { h with listing := some names, pos }
  return entriesResult entries (pos ≥ names.size)

def mkdirat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  validName name
  let mode := ((← ex (getNat? fs 2)).map (· &&& modeBits)).getD defaultMkdirMode
  sys (Sys.mkdirat dir.fd name mode.toUInt32)
  return .empty

def unlinkat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  validName name
  let flags ← ex (getNat fs 2)
  if flags &&& (2 ^ 32 - 1 - unlinkRemoveDir) != 0 then fail Code.invalidParameter "unknown unlinkat flags"
  sys (Sys.unlinkat dir.fd name (flags &&& unlinkRemoveDir != 0))
  return .empty

/-- `renameat` or `linkat`: both names single components under directory handles. -/
def twoNames (s : Server) (fs : List (Nat × Cbor))
    (call : UInt32 → String → UInt32 → String → IO Unit) : Op ByteArray := do
  let old ← s.dirHandle (← ex (getNat fs 0))
  let oldName ← ex (getText fs 1)
  let nw ← s.dirHandle (← ex (getNat fs 2))
  let newName ← ex (getText fs 3)
  validName oldName
  validName newName
  sys (call old.fd oldName nw.fd newName)
  return .empty

def symlinkat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  let target ← ex (getText fs 2)
  validName name
  if target.isEmpty || target.utf8ByteSize > maxTargetLen || target.any (· == '\x00') then
    fail Code.invalidParameter "bad symlink target"
  sys (Sys.symlinkat target dir.fd name)
  return .empty

def readlinkat (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let name ← ex (getText fs 1)
  validName name
  let t ← sys (Sys.readlinkat dir.fd name)
  if t.utf8ByteSize > maxTargetLen then fail Code.invalidParameter "symlink target too long"
  return targetResult t

def fsync (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.lookup (← ex (getNat fs 0))
  sys (Sys.fsync h.fd)
  return .empty

def statvfs (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let h ← s.lookup (← ex (getNat fs 0))
  return statvfsResult ((← sys (Sys.fstatvfs h.fd)).toList.map (·.toNat))

def copyData (s : Server) (fs : List (Nat × Cbor)) : Op ByteArray := do
  let srcId ← ex (getNat fs 0)
  let srcOff ← ex (getNat fs 1 (2 ^ 64))
  let len ← ex (getNat fs 2 (2 ^ 64))
  let dstId ← ex (getNat fs 3)
  let dstOff ← ex (getNat fs 4 (2 ^ 64))
  let src ← s.fileHandle srcId
  let dst ← s.fileHandle dstId
  if dst.appends then fail Code.invalidParameter "destination was opened for append"
  let mut n := len
  if n == 0 then
    let size := ((← sys (Sys.fstat src.fd)).getD 1 0).toNat
    if size > srcOff then n := size - srcOff
  if n > maxCopy || srcOff > maxCopy || dstOff > maxCopy then fail Code.invalidParameter "copy range too large"
  if srcId == dstId && srcOff < dstOff + n && dstOff < srcOff + n then
    fail Code.invalidParameter "overlapping ranges in one file"
  let mut total := 0
  while total < n do
    let chunk := min (n - total) copyChunk
    let b ← sys (Sys.pread src.fd (srcOff + total).toUInt64 chunk.toUInt32)
    if b.size > 0 then
      sys (Sys.pwrite dst.fd (dstOff + total).toUInt64 b false)
      total := total + b.size
    if b.size < chunk then break
  return countResult total

/-- Pages of tree entries under construction. -/
structure TreePage where
  entries : Array Entry := #[]
  size : Nat := 0

def flushTree (s : Server) (id : Nat) (page : IO.Ref TreePage) (eol : Bool) : IO Unit := do
  let p ← page.get
  page.set {}
  s.reply { id, result := entriesResult p.entries eol }

/-- List `dirfd` (left open) and recurse into subdirectories, parents first; symlinks are
listed and not followed, and a subdirectory that cannot be opened is listed alone. -/
partial def treeWalk (s : Server) (id limit want : Nat) (page : IO.Ref TreePage) (dirfd : UInt32)
    (pre : List String) (depth : Nat) : Op Unit := do
  for n in ← sys (Sys.readdir dirfd) do
    let .ok st ← (Sys.fstatat dirfd n).toBaseIO | continue
    let comps := pre ++ [n]
    let a ← s.attrsOf st want
    let e : Entry := { components := comps, attrs := a }
    page.modify fun p => { entries := p.entries.push e, size := p.size + entrySize e }
    if (← page.get).size ≥ limit then s.flushTree id page false
    if a.type == FileType.directory && depth > 1 then
      if let .ok sub ← (Sys.openDir dirfd n).toBaseIO then
        try s.treeWalk id limit want page sub comps (depth - 1) finally FFI.close sub

def tree (s : Server) (id : Nat) (fs : List (Nat × Cbor)) : Op Unit := do
  let dir ← s.dirHandle (← ex (getNat fs 0))
  let d ← ex (getNat fs 1)
  let depth := if d == 0 || d > maxTreeDepth then maxTreeDepth else d
  let want ← ex (getNat fs 2)
  let limit := budget (← ex (getNat fs 3))
  let page ← IO.mkRef ({} : TreePage)
  s.treeWalk id limit want page dir.fd [] depth
  s.flushTree id page true

/-- One operation's result, or `none` when it wrote its own replies (`tree`). -/
def dispatch (s : Server) (req : Request) : Op (Option ByteArray) := do
  unless ops.contains req.op do fail Code.opUnsupported s!"unknown operation {req.op}"
  unless permitted s.opts req.op do fail Code.opDenied s!"{req.op} is not permitted on this server"
  if s.opts.readOnly && writes req.op then fail Code.writeProtect "server is read-only"
  let keys : Nat := match req.op with
    | "walk" | "openat" => 5 | "renameat" | "linkat" | "tree" => 4 | "copy_data" => 5
    | "stat" | "readdir" | "read" | "write" | "mkdirat" | "unlinkat" | "symlinkat" => 3
    | "fstat" | "fsetstat" | "readlinkat" => 2 | _ => 1
  let fs ← ex (decodeFields req.params keys)
  match req.op with
  | "walk" => some <$> s.walk fs
  | "openat" => some <$> s.openat fs
  | "read" => some <$> s.read fs
  | "write" => some <$> s.write fs
  | "close" => some <$> s.close fs
  | "stat" => some <$> s.stat fs
  | "fstat" => some <$> s.fstat fs
  | "fsetstat" => some <$> s.fsetstat fs
  | "readdir" => some <$> s.readdir fs
  | "mkdirat" => some <$> s.mkdirat fs
  | "unlinkat" => some <$> s.unlinkat fs
  | "renameat" => some <$> s.twoNames fs Sys.renameat
  | "linkat" => some <$> s.twoNames fs Sys.linkat
  | "symlinkat" => some <$> s.symlinkat fs
  | "readlinkat" => some <$> s.readlinkat fs
  | "fsync" => some <$> s.fsync fs
  | "statvfs" => some <$> s.statvfs fs
  | "copy_data" => some <$> s.copyData fs
  | "tree" => do s.tree req.id fs; pure none
  | op => fail Code.opUnsupported op

def handle (s : Server) (req : Request) : IO Unit := do
  match ← (s.dispatch req).run with
  | .ok (some r) => s.reply { id := req.id, result := r }
  | .ok none => pure ()
  | .error (code, msg) => s.reply { id := req.id, code, msg }

end Server

/-- Serve a `file` channel over `root` (left open) until the client's stream ends. -/
def serve (opts : Options) (root : UInt32) (stream : Stream) : IO Unit := do
  let s : Server :=
    { opts, hello := makeHello opts, stream,
      handles := ← IO.mkRef ((∅ : Std.HashMap Nat Handle).insert 0 { fd := root, dir := true }),
      next := ← IO.mkRef 1, users := ← IO.mkRef ∅, groups := ← IO.mkRef ∅ }
  let closeAll : IO Unit := do
    for (id, h) in (← s.handles.get).toList do
      if id != 0 then try FFI.close h.fd catch _ => pure ()
  try
    s.reply { id := 0, result := s.hello.encode }
    let r ← FrameReader.new stream
    repeat
      let some body ← r.next | break
      match Request.decode body with
      | .ok req => s.handle req
      | .error e => throw (IO.userError s!"filemode: protocol violation: {e}")
  finally closeAll

end Noisesh.FileMode
