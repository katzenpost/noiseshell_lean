/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

import Noisesh.Cbor

/-! # File mode's wire format (spec section 6)

On a `file` channel each direction is a sequence of frames, `u32be length ‖ CBOR`, the length
at most 256 KiB + 4096. The client sends requests `{0: id, 1: op, ? 2: params}`; the server
sends replies `{0: id, 1: code, ? 2: msg, ? 3: result}`, the first of them the hello (id 0).
`params` and `result` are per-operation maps with small integer keys, encoded as Go's encoder
writes them: optional fields left out when empty, `false` or absent. -/

namespace Noisesh.FileMode

def maxFrame : Nat := 256 * 1024 + 4096
def defaultMaxRead : Nat := 256 * 1024
def defaultMaxWrite : Nat := 256 * 1024
def defaultMaxHandles : Nat := 1024
def version : Nat := 1

/-- Every operation, in the order Go's hello lists them. -/
def ops : List String :=
  ["walk", "openat", "read", "write", "close", "stat", "fstat", "fsetstat", "readdir", "mkdirat",
   "unlinkat", "renameat", "linkat", "symlinkat", "readlinkat", "fsync", "statvfs", "copy_data", "tree"]

/-- The operations that write, refused in read-only mode. -/
def writes (op : String) : Bool :=
  ["write", "fsetstat", "mkdirat", "unlinkat", "renameat", "linkat", "symlinkat", "fsync",
   "copy_data"].contains op

namespace Access
def read : Nat := 1
def write : Nat := 2
def append : Nat := 4
def create : Nat := 8
def truncate : Nat := 16
def excl : Nat := 32
def directory : Nat := 64
def noFollow : Nat := 128
def known : Nat := 255
def writes : Nat := write ||| append ||| create ||| truncate
end Access

/-- `unlinkat` flag: remove a directory. -/
def unlinkRemoveDir : Nat := 1

/-! ## Attributes -/

def attrKeys : List Nat := [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]

/-- A `want` bit asks for the attribute with that key. -/
def wantBit (key : Nat) : Nat := 1 <<< key
def wantAll : Nat := attrKeys.foldl (fun acc k => acc ||| wantBit k) 0
def wantTransfer : Nat := wantBit 1 ||| wantBit 2 ||| wantBit 6 ||| wantBit 8

namespace FileType
def regular : Nat := 1
def directory : Nat := 2
def symlink : Nat := 3
def special : Nat := 4
def unknown : Nat := 5
def socket : Nat := 6
def charDevice : Nat := 7
def blockDevice : Nat := 8
def fifo : Nat := 9
end FileType

/-- `[sec, nsec]`. -/
structure Time where
  sec : Int
  nsec : Nat
  deriving DecidableEq, Repr, Inhabited

structure Attrs where
  type : Nat
  size : Option Nat := none
  alloc : Option Nat := none
  owner : Option String := none
  group : Option String := none
  mode : Option Nat := none
  atime : Option Time := none
  mtime : Option Time := none
  ctime : Option Time := none
  btime : Option Time := none
  nlink : Option Nat := none
  deriving DecidableEq, Repr, Inhabited

def Time.cbor (t : Time) : Cbor := .array #[Cbor.int t.sec, .uint t.nsec]

def Attrs.cbor (a : Attrs) : Cbor :=
  let opt {α} (k : Nat) (v : Option α) (f : α → Cbor) : Array (Cbor × Cbor) :=
    match v with | some x => #[(.uint k, f x)] | none => #[]
  .map (#[(.uint 1, .uint a.type)] ++ opt 2 a.size .uint ++ opt 3 a.alloc .uint ++
    opt 4 a.owner .text ++ opt 5 a.group .text ++ opt 6 a.mode .uint ++ opt 7 a.atime Time.cbor ++
    opt 8 a.mtime Time.cbor ++ opt 9 a.ctime Time.cbor ++ opt 10 a.btime Time.cbor ++
    opt 11 a.nlink .uint)

/-! ## Reading params -/

/-- A map with small integer keys, refusing keys at or above `keys`. A `null` value is an absent
field, as Go's and Rust's decoders read it: Go's encoder writes a nil slice, such as a `walk`
of no names, as `null`. -/
def fields (c : Cbor) (keys : Nat) : Except String (List (Nat × Cbor)) := do
  let .map kvs := c | throw "filemode: want a map"
  let fs ← kvs.toList.mapM fun (k, v) => do
    let .uint k := k | throw "filemode: map key is not an unsigned integer"
    unless k < keys do throw s!"filemode: unknown field {k}"
    pure (k, v)
  return fs.filter fun (_, v) => !(v matches .null)

def decodeFields (b : ByteArray) (keys : Nat) : Except String (List (Nat × Cbor)) := do
  if b.isEmpty then return []
  fields (← Cbor.decode b) keys

def getNat (fs : List (Nat × Cbor)) (k : Nat) (bound : Nat := 2 ^ 32) : Except String Nat :=
  match fs.lookup k with
  | none => pure 0
  | some (.uint n) => if n < bound then pure n else throw s!"filemode: field {k} out of range"
  | some _ => throw s!"filemode: field {k} is not an unsigned integer"

def getNat? (fs : List (Nat × Cbor)) (k : Nat) (bound : Nat := 2 ^ 32) : Except String (Option Nat) :=
  match fs.lookup k with
  | none => pure none
  | some _ => some <$> getNat fs k bound

def getText (fs : List (Nat × Cbor)) (k : Nat) : Except String String :=
  match fs.lookup k with
  | none => pure ""
  | some (.text s) => pure s
  | some _ => throw s!"filemode: field {k} is not a text string"

def getBytes (fs : List (Nat × Cbor)) (k : Nat) : Except String ByteArray :=
  match fs.lookup k with
  | none => pure .empty
  | some (.bytes b) => pure b
  | some _ => throw s!"filemode: field {k} is not a byte string"

def getBool (fs : List (Nat × Cbor)) (k : Nat) : Except String Bool :=
  match fs.lookup k with
  | none => pure false
  | some (.bool b) => pure b
  | some _ => throw s!"filemode: field {k} is not a boolean"

def getTexts (fs : List (Nat × Cbor)) (k : Nat) : Except String (Array String) :=
  match fs.lookup k with
  | none => pure #[]
  | some (.array xs) => xs.mapM fun
    | .text s => pure s
    | _ => throw s!"filemode: field {k} is not a list of text strings"
  | some _ => throw s!"filemode: field {k} is not a list"

def Time.ofCbor : Cbor → Except String Time
  | .array #[s, .uint n] => do
    let sec ← Cbor.asInt s
    unless n < 1000000000 do throw "filemode: nanoseconds out of range"
    return { sec, nsec := n }
  | _ => throw "filemode: want a time [sec, nsec]"

def Attrs.ofCbor (c : Cbor) : Except String Attrs := do
  let fs ← fields c 12
  let time? (k : Nat) : Except String (Option Time) :=
    match fs.lookup k with
    | none => pure none
    | some t => some <$> Time.ofCbor t
  let text? (k : Nat) : Except String (Option String) :=
    match fs.lookup k with
    | none => pure none
    | some _ => some <$> getText fs k
  return { type := ← getNat fs 1 256, size := ← getNat? fs 2 (2 ^ 64), alloc := ← getNat? fs 3 (2 ^ 64),
           owner := ← text? 4, group := ← text? 5, mode := ← getNat? fs 6,
           atime := ← time? 7, mtime := ← time? 8, ctime := ← time? 9, btime := ← time? 10,
           nlink := ← getNat? fs 11 }

/-! ## Requests, replies and frames -/

structure Request where
  id : Nat
  op : String
  params : ByteArray := .empty

structure Reply where
  id : Nat
  code : Nat := 0
  msg : String := ""
  result : ByteArray := .empty

def Request.cbor (r : Request) : Cbor :=
  .map (#[(.uint 0, .uint r.id), (.uint 1, .text r.op)] ++
    (if r.params.isEmpty then #[] else #[(.uint 2, .raw r.params)]))

def Reply.cbor (r : Reply) : Cbor :=
  .map (#[(.uint 0, .uint r.id), (.uint 1, .uint r.code)] ++
    (if r.msg.isEmpty then #[] else #[(.uint 2, .text r.msg)]) ++
    (if r.result.isEmpty then #[] else #[(.uint 3, .raw r.result)]))

private def u32be (n : Nat) : ByteArray :=
  ⟨#[(n >>> 24).toUInt8, (n >>> 16).toUInt8, (n >>> 8).toUInt8, n.toUInt8]⟩

/-- A frame: the length, then the CBOR item. -/
def frame (c : Cbor) : Except String ByteArray := do
  let body := c.encode
  if body.size > maxFrame then throw "filemode: frame exceeds MaxFrame"
  return u32be body.size ++ body

def Request.decode (b : ByteArray) : Except String Request := do
  let kvs ← Cbor.decodeMapRaw b
  let mut id := 0
  let mut op := ""
  let mut params := ByteArray.empty
  for (k, v, raw) in kvs do
    match k, v with
    | .uint 0, .uint n => if n < 2 ^ 32 then id := n else throw "filemode: id out of range"
    | .uint 1, .text s => op := s
    | .uint 2, _ => params := raw
    | _, _ => throw "filemode: malformed request"
  return { id, op, params }

def Reply.decode (b : ByteArray) : Except String Reply := do
  let kvs ← Cbor.decodeMapRaw b
  let mut r : Reply := { id := 0 }
  for (k, v, raw) in kvs do
    match k, v with
    | .uint 0, .uint n => if n < 2 ^ 32 then r := { r with id := n } else throw "filemode: id out of range"
    | .uint 1, .uint n => if n < 2 ^ 32 then r := { r with code := n } else throw "filemode: code out of range"
    | .uint 2, .text s => r := { r with msg := s }
    | .uint 3, _ => r := { r with result := raw }
    | _, _ => throw "filemode: malformed reply"
  return r

/-! ## Hello -/

structure Hello where
  version : Nat := version
  maxRead : Nat := defaultMaxRead
  maxWrite : Nat := defaultMaxWrite
  maxHandles : Nat := defaultMaxHandles
  ops : List String := ops
  attrs : List Nat := attrKeys
  readOnly : Bool := false

def Hello.encode (h : Hello) : ByteArray :=
  (Cbor.map (#[(.uint 0, .uint h.version), (.uint 1, .uint h.maxRead), (.uint 2, .uint h.maxWrite),
    (.uint 3, .uint h.maxHandles), (.uint 4, .array (h.ops.toArray.map .text)),
    (.uint 5, .bytes ⟨h.attrs.toArray.map (·.toUInt8)⟩)] ++
    (if h.readOnly then #[(.uint 6, .bool true)] else #[]))).encode

def Hello.decode (b : ByteArray) : Except String Hello := do
  let fs ← decodeFields b 7
  -- Go writes its []uint8 as a byte string and also reads an array of small integers
  let attrs ← match fs.lookup 5 with
    | some (.bytes b) => pure (b.toList.map (·.toNat))
    | some (.array xs) => xs.toList.mapM Cbor.asUInt
    | none => pure []
    | some _ => throw "filemode: hello attrs are neither bytes nor a list"
  return { version := ← getNat fs 0, maxRead := ← getNat fs 1, maxWrite := ← getNat fs 2,
           maxHandles := ← getNat fs 3, ops := (← getTexts fs 4).toList, attrs,
           readOnly := ← getBool fs 6 }

/-! ## Error codes (spec 6.4) -/

namespace Code
def ok : Nat := 0
def eof : Nat := 1
def noSuchFile : Nat := 2
def permissionDenied : Nat := 3
def failure : Nat := 4
def badMessage : Nat := 5
def opUnsupported : Nat := 8
def invalidHandle : Nat := 9
def noSuchPath : Nat := 10
def fileAlreadyExists : Nat := 11
def writeProtect : Nat := 12
def noSpace : Nat := 14
def quotaExceeded : Nat := 15
def dirNotEmpty : Nat := 18
def notADirectory : Nat := 19
def invalidFilename : Nat := 20
def linkLoop : Nat := 21
def invalidParameter : Nat := 23
def fileIsADirectory : Nat := 24
def tooManyHandles : Nat := 32
def opDenied : Nat := 33

def name : Nat → String
  | 0 => "ok" | 1 => "eof" | 2 => "no such file" | 3 => "permission denied" | 4 => "failure"
  | 5 => "bad message" | 8 => "operation unsupported" | 9 => "invalid handle"
  | 10 => "no such path" | 11 => "file already exists" | 12 => "write protected"
  | 13 => "no media" | 14 => "no space on filesystem" | 15 => "quota exceeded"
  | 16 => "unknown principal" | 17 => "lock conflict" | 18 => "directory not empty"
  | 19 => "not a directory" | 20 => "invalid filename" | 21 => "link loop"
  | 22 => "cannot delete" | 23 => "invalid parameter" | 24 => "is a directory"
  | 25 => "byte range lock conflict" | 26 => "byte range lock refused" | 27 => "delete pending"
  | 28 => "file corrupt" | 29 => "owner invalid" | 30 => "group invalid"
  | 31 => "no matching byte range lock" | 32 => "too many handles"
  | 33 => "operation denied by server policy"
  | n => s!"code {n}"
end Code

/-! ## Params and results -/

def m (kvs : List (Nat × Cbor)) : ByteArray :=
  (Cbor.map (kvs.toArray.map fun (k, v) => (.uint k, v))).encode

def opt {α} (k : Nat) (v : Option α) (f : α → Cbor) : List (Nat × Cbor) :=
  match v with | some x => [(k, f x)] | none => []

def walkParams (dir : Nat) (names : List String) (handle : Option Nat := none) : ByteArray :=
  m ([(0, .uint dir), (1, .array (names.toArray.map .text))] ++ opt 2 handle .uint)

def openatParams (dir : Nat) (name : String) (access : Nat) (mode : Option Nat := none)
    (handle : Option Nat := none) : ByteArray :=
  m ([(0, .uint dir), (1, .text name), (2, .uint access)] ++ opt 3 mode .uint ++ opt 4 handle .uint)

def handleResult (h : Nat) : ByteArray := m [(0, .uint h)]

def readParams (h off len : Nat) : ByteArray := m [(0, .uint h), (1, .uint off), (2, .uint len)]

def dataResult (data : ByteArray) (eof : Bool) : ByteArray :=
  m ([(0, .bytes data)] ++ (if eof then [(1, .bool true)] else []))

def writeParams (h off : Nat) (data : ByteArray) : ByteArray :=
  m [(0, .uint h), (1, .uint off), (2, .bytes data)]

def handleParams (h : Nat) (want : Nat := 0) : ByteArray :=
  m ([(0, .uint h)] ++ (if want == 0 then [] else [(1, .uint want)]))

def statParams (dir : Nat) (name : String) (want : Nat) : ByteArray :=
  m [(0, .uint dir), (1, .text name), (2, .uint want)]

def attrsResult (a : Attrs) : ByteArray := m [(0, a.cbor)]

def fsetstatParams (h : Nat) (a : Attrs) : ByteArray := m [(0, .uint h), (1, a.cbor)]

def readdirParams (h want : Nat) (budget : Nat := 0) : ByteArray :=
  m ([(0, .uint h), (1, .uint want)] ++ (if budget == 0 then [] else [(2, .uint budget)]))

/-- A directory entry: `name` (readdir) or `components` (tree), and its attributes. -/
structure Entry where
  name : String := ""
  components : List String := []
  attrs : Attrs
  deriving Inhabited

def Entry.cbor (e : Entry) : Cbor :=
  .map ((if e.name.isEmpty then #[] else #[(.uint 0, .text e.name)]) ++
    (if e.components.isEmpty then #[] else #[(.uint 1, .array (e.components.toArray.map .text))]) ++
    #[(.uint 2, e.attrs.cbor)])

def entriesResult (es : Array Entry) (endOfList : Bool) : ByteArray :=
  m ([(0, .array (es.map Entry.cbor))] ++ (if endOfList then [(1, .bool true)] else []))

def Entry.ofCbor (c : Cbor) : Except String Entry := do
  let fs ← fields c 3
  let some a := fs.lookup 2 | throw "filemode: entry without attributes"
  return { name := ← getText fs 0, components := (← getTexts fs 1).toList, attrs := ← Attrs.ofCbor a }

def decodeEntries (b : ByteArray) : Except String (Array Entry × Bool) := do
  let fs ← decodeFields b 2
  let es ← match fs.lookup 0 with
    | some (.array xs) => xs.mapM Entry.ofCbor
    | none => pure #[]
    | some _ => throw "filemode: entries are not a list"
  return (es, ← getBool fs 1)

def mkdiratParams (dir : Nat) (name : String) (mode : Option Nat := none) : ByteArray :=
  m ([(0, .uint dir), (1, .text name)] ++ opt 2 mode .uint)

def unlinkatParams (dir : Nat) (name : String) (flags : Nat := 0) : ByteArray :=
  m ([(0, .uint dir), (1, .text name)] ++ (if flags == 0 then [] else [(2, .uint flags)]))

def twoNamesParams (oldDir : Nat) (oldName : String) (newDir : Nat) (newName : String) : ByteArray :=
  m [(0, .uint oldDir), (1, .text oldName), (2, .uint newDir), (3, .text newName)]

def symlinkatParams (dir : Nat) (name target : String) : ByteArray :=
  m [(0, .uint dir), (1, .text name), (2, .text target)]

def nameParams (dir : Nat) (name : String) : ByteArray := m [(0, .uint dir), (1, .text name)]

def targetResult (t : String) : ByteArray := m [(0, .text t)]

def copyDataParams (src srcOff len dst dstOff : Nat) : ByteArray :=
  m [(0, .uint src), (1, .uint srcOff), (2, .uint len), (3, .uint dst), (4, .uint dstOff)]

def countResult (n : Nat) : ByteArray := m [(0, .uint n)]

def treeParams (dir depth want : Nat) (budget : Nat := 0) : ByteArray :=
  m ([(0, .uint dir), (1, .uint depth), (2, .uint want)] ++ (if budget == 0 then [] else [(3, .uint budget)]))

def statvfsResult (vals : List Nat) : ByteArray := m (vals.zipIdx.map fun (v, i) => (i, .uint v))

end Noisesh.FileMode
