/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # CBOR as the spec uses it (RFC 8949)

Output is core deterministic encoding (section 4.2.1): every head in its shortest form, definite
lengths, and map entries sorted by the bytes of their encoded keys. Input is decoded strictly,
as the spec's conventions ask: no indefinite lengths, no tags, no floats, no duplicate map keys,
text that is valid UTF-8, and nothing after the item. Unknown map keys are refused by the
decoders of each message, which know their keys. Only the item kinds the spec's messages use
are represented: integers, byte and text strings, arrays, maps, booleans and null. -/

namespace Noisesh

inductive Cbor where
  | uint (n : Nat)
  /-- The negative integer `-1 - n` (major type 1). -/
  | nint (n : Nat)
  | bytes (b : ByteArray)
  | text (s : String)
  | array (xs : Array Cbor)
  | map (kvs : Array (Cbor × Cbor))
  | bool (b : Bool)
  /-- `null` (simple value 22), which Go's encoder writes for a nil slice or map. -/
  | null
  /-- An item already encoded, written out as it is; `decode` never makes one. -/
  | raw (b : ByteArray)
  deriving Inhabited

namespace Cbor

private def be (n width : Nat) : ByteArray :=
  ⟨(List.range width).reverse.toArray.map fun i => (n >>> (8 * i)).toUInt8⟩

/-- The head of an item of major type `major` with argument `n`, in its shortest form. -/
def head (major : UInt8) (n : Nat) : ByteArray :=
  let m := major <<< 5
  if n < 24 then ⟨#[m ||| n.toUInt8]⟩
  else if n < 0x100 then ⟨#[m ||| 24]⟩ ++ be n 1
  else if n < 0x10000 then ⟨#[m ||| 25]⟩ ++ be n 2
  else if n < 0x100000000 then ⟨#[m ||| 26]⟩ ++ be n 4
  else ⟨#[m ||| 27]⟩ ++ be n 8

private def lexLt (a b : ByteArray) : Bool := Id.run do
  for i in [0:min a.size b.size] do
    if a[i]! != b[i]! then return a[i]! < b[i]!
  return a.size < b.size

partial def encode : Cbor → ByteArray
  | .uint n => head 0 n
  | .nint n => head 1 n
  | .bytes b => head 2 b.size ++ b
  | .text s => head 3 s.utf8ByteSize ++ s.toUTF8
  | .array xs => xs.foldl (fun acc x => acc ++ encode x) (head 4 xs.size)
  | .map kvs =>
    let es := kvs.map fun (k, v) => (encode k, encode v)
    let sorted := es.qsort fun a b => lexLt a.1 b.1
    sorted.foldl (fun acc (k, v) => acc ++ k ++ v) (head 5 kvs.size)
  | .bool b => ⟨#[if b then 0xf5 else 0xf4]⟩
  | .null => ⟨#[0xf6]⟩
  | .raw b => b

/-- The most items a decoder accepts in one array or map, which bounds the work a hostile input
can ask for before its bytes run out. -/
def maxItems : Nat := 1 <<< 20

/-- Nesting deeper than this is refused. -/
def maxDepth : Nat := 16

private structure Reader where
  buf : ByteArray
  pos : Nat

private abbrev M := StateT Reader (Except String)

private def byte : M UInt8 := do
  let r ← get
  if h : r.pos < r.buf.size then
    set { r with pos := r.pos + 1 }
    return r.buf[r.pos]
  else throw "cbor: unexpected end"

private def take (n : Nat) : M ByteArray := do
  let r ← get
  if r.pos + n ≤ r.buf.size then
    set { r with pos := r.pos + n }
    return r.buf.extract r.pos (r.pos + n)
  else throw "cbor: unexpected end"

private def argument (info : UInt8) : M Nat := do
  if info < 24 then return info.toNat
  let width ← match info with
    | 24 => pure 1 | 25 => pure 2 | 26 => pure 4 | 27 => pure 8
    | 31 => throw "cbor: indefinite length"
    | _ => throw "cbor: reserved additional information"
  let bs ← take width
  return bs.foldl (fun acc b => acc * 256 + b.toNat) 0

private partial def item (depth : Nat) : M Cbor := do
  if depth > maxDepth then throw "cbor: nested too deeply"
  let b ← byte
  let major := b >>> 5
  let info := b &&& 31
  match major with
  | 0 => return .uint (← argument info)
  | 1 => return .nint (← argument info)
  | 2 => return .bytes (← take (← argument info))
  | 3 =>
    let bs ← take (← argument info)
    match String.fromUTF8? bs with
    | some s => return .text s
    | none => throw "cbor: invalid UTF-8"
  | 4 =>
    let n ← argument info
    if n > maxItems then throw "cbor: array too long"
    let mut xs := #[]
    for _ in [0:n] do xs := xs.push (← item (depth + 1))
    return .array xs
  | 5 =>
    let n ← argument info
    if n > maxItems then throw "cbor: map too long"
    let mut kvs : Array (Cbor × Cbor) := #[]
    let mut keys : Array ByteArray := #[]
    for _ in [0:n] do
      let k ← item (depth + 1)
      let kb := encode k
      if keys.any (· == kb) then throw "cbor: duplicate map key"
      keys := keys.push kb
      kvs := kvs.push (k, ← item (depth + 1))
    return .map kvs
  | 6 => throw "cbor: tags are not allowed"
  | _ =>
    match info with
    | 20 => return .bool false
    | 21 => return .bool true
    | 22 => return .null
    | _ => throw "cbor: unsupported simple value or float"

/-- The one item `b` encodes, with nothing after it. -/
def decode (b : ByteArray) : Except String Cbor := do
  let (x, r) ← (item 0).run ⟨b, 0⟩
  unless r.pos == b.size do throw "cbor: trailing bytes"
  return x

/-- An item and the bytes that encoded it, as received. -/
private def itemRaw (depth : Nat) : M (Cbor × ByteArray) := do
  let start := (← get).pos
  let x ← item depth
  let r ← get
  return (x, r.buf.extract start r.pos)

/-- The entries of the map `b` encodes, each value with the bytes that encoded it, so that a
value carried opaquely (a request's `params`) is passed on as it was received. Strict as
`decode` is. -/
def decodeMapRaw (b : ByteArray) : Except String (Array (Cbor × Cbor × ByteArray)) := do
  let go : M (Array (Cbor × Cbor × ByteArray)) := do
    let h ← byte
    unless h >>> 5 == 5 do throw "cbor: want a map"
    let n ← argument (h &&& 31)
    if n > maxItems then throw "cbor: map too long"
    let mut out := #[]
    let mut keys : Array ByteArray := #[]
    for _ in [0:n] do
      let k ← item 1
      let kb := encode k
      if keys.any (· == kb) then throw "cbor: duplicate map key"
      keys := keys.push kb
      let vb ← itemRaw 1
      out := out.push (k, vb.1, vb.2)
    return out
  let (x, r) ← go.run ⟨b, 0⟩
  unless r.pos == b.size do throw "cbor: trailing bytes"
  return x

/-- The items of the array `b` encodes, each as the bytes that encoded it; at most `limit`. -/
def decodeArrayRaw (b : ByteArray) (limit : Nat) : Except String (Array ByteArray) := do
  let go : M (Array ByteArray) := do
    let h ← byte
    unless h >>> 5 == 4 do throw "cbor: want an array"
    let n ← argument (h &&& 31)
    if n > limit then throw "cbor: array too long"
    let mut out := #[]
    for _ in [0:n] do
      out := out.push (← itemRaw 1).2
    return out
  let (x, r) ← go.run ⟨b, 0⟩
  unless r.pos == b.size do throw "cbor: trailing bytes"
  return x

/-! ## Reading maps with known keys -/

/-- An integer, negative or not. -/
def int (i : Int) : Cbor := if i < 0 then .nint ((-i).toNat - 1) else .uint i.toNat

def asInt : Cbor → Except String Int
  | .uint n => pure n
  | .nint n => pure (-1 - (n : Int))
  | _ => throw "cbor: want an integer"

def asUInt : Cbor → Except String Nat
  | .uint n => pure n
  | _ => throw "cbor: want an unsigned integer"

def asBytes : Cbor → Except String ByteArray
  | .bytes b => pure b
  | _ => throw "cbor: want a byte string"

def asText : Cbor → Except String String
  | .text s => pure s
  | _ => throw "cbor: want a text string"

def asBool : Cbor → Except String Bool
  | .bool b => pure b
  | _ => throw "cbor: want a boolean"

def asArray : Cbor → Except String (Array Cbor)
  | .array xs => pure xs
  | _ => throw "cbor: want an array"

/-- The entries of a map whose keys are all text strings among `allowed`. -/
def textMap (allowed : List String) : Cbor → Except String (List (String × Cbor))
  | .map kvs => kvs.toList.mapM fun (k, v) => do
      let .text k := k | throw "cbor: map key is not text"
      unless allowed.contains k do throw s!"cbor: unknown field {k.quote}"
      pure (k, v)
  | _ => throw "cbor: want a map"

/-- The entries of a map whose keys are all unsigned integers below `bound`. -/
def uintMap (bound : Nat) : Cbor → Except String (List (Nat × Cbor))
  | .map kvs => kvs.toList.mapM fun (k, v) => do
      let .uint k := k | throw "cbor: map key is not an unsigned integer"
      unless k < bound do throw s!"cbor: unknown field {k}"
      pure (k, v)
  | _ => throw "cbor: want a map"

/-- The value under `k`, which must be there. -/
def field {κ} [BEq κ] [ToString κ] (kvs : List (κ × Cbor)) (k : κ) : Except String Cbor :=
  match kvs.lookup k with
  | some v => pure v
  | none => throw s!"cbor: missing field {k}"

end Cbor

end Noisesh
