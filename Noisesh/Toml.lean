/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # TOML, as far as the spec's files use it (spec section 9)

The client and server files are TOML, strictly decoded: unknown keys are errors. This reader
takes the part of TOML 1.0 those files are written in: comments, `[table]` and `[[array of
tables]]` headers with dotted keys, `key = value` with bare, quoted or dotted keys, basic and
literal strings (single and multi-line), integers (decimal, hex, octal, binary, with
underscores), booleans, arrays and inline tables. Floats and dates are refused with a message
saying so, as are duplicate keys and tables defined twice. `Table.get?` and friends read a
decoded table; `Table.only` refuses keys a file may not have. -/

namespace Noisesh.Toml

inductive Value where
  | str (s : String)
  | int (n : Int)
  | bool (b : Bool)
  | arr (xs : Array Value)
  | table (kvs : Array (String × Value))
  deriving Inhabited, Repr

abbrev Table := Array (String × Value)

/-! ## Parsing -/

private structure P where
  s : Array Char
  i : Nat
  line : Nat

private abbrev M := StateT P (Except String)

private def peek : M (Option Char) := do let p ← get; return p.s[p.i]?
private def peekAt (k : Nat) : M (Option Char) := do let p ← get; return p.s[p.i + k]?
private def bump : M Unit := modify fun p =>
  { p with i := p.i + 1, line := if p.s[p.i]? == some '\n' then p.line + 1 else p.line }
private def fail {α} (msg : String) : M α := do throw s!"toml: line {(← get).line}: {msg}"

private def startsWith (lit : String) : M Bool := do
  let p ← get
  return (lit.toList.zipIdx.all fun (c, k) => p.s[p.i + k]? == some c)

private def skip (n : Nat) : M Unit := do for _ in [0:n] do bump

/-- Spaces, tabs and a comment, not newlines. -/
private partial def skipWs : M Unit := do
  match ← peek with
  | some ' ' | some '\t' => bump; skipWs
  | some '#' =>
    let rec toEol : M Unit := do
      match ← peek with
      | some '\n' | none => pure ()
      | some _ => bump; toEol
    toEol
  | _ => pure ()

/-- Whitespace, comments and newlines. -/
private partial def skipAll : M Unit := do
  skipWs
  match ← peek with
  | some '\n' => bump; skipAll
  | some '\r' => if (← peekAt 1) == some '\n' then skip 2; skipAll else pure ()
  | _ => pure ()

/-- The end of a line: whitespace, a comment, then a newline or the end of input. -/
private def eol : M Unit := do
  skipWs
  match ← peek with
  | none => pure ()
  | some '\n' => bump
  | some '\r' => if (← peekAt 1) == some '\n' then skip 2 else fail "stray carriage return"
  | some c => fail s!"unexpected {c.quote} after a value"

private def isBare (c : Char) : Bool := c.isAlphanum || c == '_' || c == '-'

private def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def escape : M Char := do
  let some c ← peek | fail "unterminated escape"
  bump
  match c with
  | 'b' => return '\x08' | 't' => return '\t' | 'n' => return '\n' | 'f' => return '\x0c'
  | 'r' => return '\r' | 'e' => return '\x1b' | '"' => return '"' | '\\' => return '\\'
  | 'u' | 'U' =>
    let n := if c == 'u' then 4 else 8
    let mut v := 0
    for _ in [0:n] do
      let some d := (← peek).bind hexVal | fail "bad unicode escape"
      bump
      v := v * 16 + d
    if v > 0x10FFFF || (0xD800 ≤ v && v ≤ 0xDFFF) then fail "unicode escape out of range"
    return Char.ofNat v
  | _ => fail s!"unknown escape \\{c}"

/-- Whitespace and newlines after a line-ending backslash. -/
private partial def trimWs : M Unit := do
  match ← peek with
  | some ' ' | some '\t' | some '\n' | some '\r' => bump; trimWs
  | _ => pure ()

private partial def basicString : M String := do
  -- the opening quote is consumed
  let multi ← startsWith "\"\""
  if multi then skip 2
  if multi then
    -- a newline right after the opening delimiter is trimmed
    if (← peek) == some '\n' then bump
    else if (← startsWith "\r\n") then skip 2
  let rec go (acc : Array Char) : M (Array Char) := do
    let some c ← peek | fail "unterminated string"
    if multi && (← startsWith "\"\"\"") then
      skip 3
      -- up to two quotes may end the content
      let mut acc := acc
      for _ in [0:2] do
        if (← peek) == some '"' then bump; acc := acc.push '"'
      return acc
    if !multi && c == '"' then bump; return acc
    if c == '\n' && !multi then fail "newline in a string"
    bump
    if c == '\\' then
      if multi then
        -- a line-ending backslash trims the whitespace that follows
        match ← peek with
        | some ' ' | some '\t' | some '\n' | some '\r' =>
          trimWs
          go acc
        | _ => go (acc.push (← escape))
      else go (acc.push (← escape))
    else go (acc.push c)
  return String.ofList (← go #[]).toList

private partial def literalString : M String := do
  let multi ← startsWith "''"
  if multi then skip 2
  if multi then
    if (← peek) == some '\n' then bump
    else if (← startsWith "\r\n") then skip 2
  let rec go (acc : Array Char) : M (Array Char) := do
    let some c ← peek | fail "unterminated string"
    if multi && (← startsWith "'''") then
      skip 3
      let mut acc := acc
      for _ in [0:2] do
        if (← peek) == some '\'' then bump; acc := acc.push '\''
      return acc
    if !multi && c == '\'' then bump; return acc
    if c == '\n' && !multi then fail "newline in a string"
    bump
    go (acc.push c)
  return String.ofList (← go #[]).toList

private def simpleKey : M String := do
  match ← peek with
  | some '"' => bump; basicString
  | some '\'' => bump; literalString
  | _ =>
    let mut k := #[]
    while true do
      match ← peek with
      | some c => if isBare c then bump; k := k.push c else break
      | none => break
    if k.isEmpty then fail "expected a key"
    return String.ofList k.toList

/-- A key, dotted or not. -/
private partial def key : M (List String) := do
  skipWs
  let k ← simpleKey
  skipWs
  if (← peek) == some '.' then bump; return k :: (← key) else return [k]

private def integer : M Int := do
  let neg := (← peek) == some '-'
  if (← peek) == some '-' || (← peek) == some '+' then bump
  let base ← if (← startsWith "0x") then skip 2; pure 16
    else if (← startsWith "0o") then skip 2; pure 8
    else if (← startsWith "0b") then skip 2; pure 2
    else pure 10
  let mut n : Nat := 0
  let mut digits := 0
  let mut lastUnderscore := false
  while true do
    match ← peek with
    | some '_' =>
      if digits == 0 || lastUnderscore then fail "misplaced underscore in a number"
      bump; lastUnderscore := true
    | some c =>
      match hexVal c with
      | some d =>
        if d ≥ base then break
        bump; n := n * base + d; digits := digits + 1; lastUnderscore := false
      | none => break
    | none => break
  if digits == 0 || lastUnderscore then fail "malformed integer"
  match ← peek with
  | some '.' | some 'e' | some 'E' | some ':' => fail "floats and dates are not supported"
  | some '-' => fail "dates are not supported"
  | _ => pure ()
  return if neg then -(n : Int) else n

mutual
private partial def value : M Value := do
  skipWs
  match ← peek with
  | some '"' => bump; return .str (← basicString)
  | some '\'' => bump; return .str (← literalString)
  | some '[' =>
    bump
    let mut xs := #[]
    while true do
      skipAll
      if (← peek) == some ']' then bump; break
      xs := xs.push (← value)
      skipAll
      match ← peek with
      | some ',' => bump
      | some ']' => bump; break
      | _ => fail "expected , or ] in an array"
    return .arr xs
  | some '{' =>
    bump
    let mut t : Table := #[]
    skipWs
    if (← peek) == some '}' then bump; return .table t
    while true do
      let k ← key
      unless (← peek) == some '=' do fail "expected = in an inline table"
      bump
      t ← insert t k (← value)
      skipWs
      match ← peek with
      | some ',' => bump
      | some '}' => bump; break
      | _ => fail "expected , or } in an inline table"
    return .table t
  | some 't' => if (← startsWith "true") then skip 4; return .bool true else fail "bad value"
  | some 'f' => if (← startsWith "false") then skip 5; return .bool false else fail "bad value"
  | some 'i' | some 'n' => fail "floats are not supported"
  | some c => if c.isDigit || c == '-' || c == '+' then return .int (← integer) else fail s!"bad value starting {c.quote}"
  | none => fail "expected a value"

/-- Set `path` in `t`, refusing to redefine a value. -/
private partial def insert (t : Table) (path : List String) (v : Value) : M Table := do
  match path with
  | [] => fail "empty key"
  | [k] =>
    if t.any (·.1 == k) then fail s!"duplicate key {k.quote}"
    return t.push (k, v)
  | k :: rest =>
    match t.findIdx? (·.1 == k) with
    | none => return t.push (k, .table (← insert #[] rest v))
    | some i =>
      match t[i]! with
      | (_, .table sub) => return t.set! i (k, .table (← insert sub rest v))
      | _ => fail s!"{k.quote} is not a table"
end

/-- Where the current header points: a table to extend, through tables and the last element
of arrays of tables. -/
private partial def update (t : Table) (path : List String) (f : Table → M Table) : M Table := do
  match path with
  | [] => f t
  | k :: rest =>
    match t.findIdx? (·.1 == k) with
    | none => return t.push (k, .table (← update #[] rest f))
    | some i =>
      match t[i]! with
      | (_, .table sub) => return t.set! i (k, .table (← update sub rest f))
      | (_, .arr xs) =>
        match xs.back? with
        | some (.table sub) =>
          return t.set! i (k, .arr (xs.pop.push (.table (← update sub rest f))))
        | _ => fail s!"{k.quote} is not a table"
      | _ => fail s!"{k.quote} is not a table"

/-- The whole document. -/
private partial def document : M Table := do
  let mut root : Table := #[]
  let mut cur : List String := []
  let mut defined : Array (List String) := #[]
  while true do
    skipAll
    match ← peek with
    | none => break
    | some '[' =>
      bump
      let isArr := (← peek) == some '['
      if isArr then bump
      let path ← key
      unless (← peek) == some ']' do fail "expected ] after a table header"
      bump
      if isArr then
        unless (← peek) == some ']' do fail "expected ]] after an array of tables header"
        bump
      eol
      if isArr then
        let parent := path.dropLast
        let last := path.getLast!
        root ← update root parent fun t => do
          match t.findIdx? (·.1 == last) with
          | none => return t.push (last, .arr #[.table #[]])
          | some i =>
            match t[i]! with
            | (_, .arr xs) => return t.set! i (last, .arr (xs.push (.table #[])))
            | _ => fail s!"{last.quote} is not an array of tables"
        defined := defined.filter fun d => !(path.isPrefixOf d && d != path)
      else
        if defined.contains path then fail s!"table [{".".intercalate path}] defined twice"
        defined := defined.push path
        root ← update root path pure
      cur := path
    | some _ =>
      let k ← key
      unless (← peek) == some '=' do fail "expected = after a key"
      bump
      let v ← value
      eol
      root ← update root cur fun t => insert t k v
  return root

/-- The table `text` is. -/
def parse (text : String) : Except String Table := do
  let (t, _) ← document.run ⟨text.toList.toArray, 0, 1⟩
  return t

/-! ## Reading tables -/

namespace Table

def get? (t : Table) (k : String) : Option Value := t.find? (·.1 == k) |>.map (·.2)

/-- Refuse a key outside `keys`, naming where it was. -/
def only (t : Table) (where_ : String) (keys : List String) : Except String Unit := do
  for (k, _) in t do
    unless keys.contains k do throw s!"{where_}: unknown key {k.quote}"

def str (t : Table) (k : String) (default := "") : Except String String :=
  match t.get? k with
  | none => pure default
  | some (.str s) => pure s
  | some _ => throw s!"{k}: want a string"

def bool (t : Table) (k : String) : Except String (Option Bool) :=
  match t.get? k with
  | none => pure none
  | some (.bool b) => pure (some b)
  | some _ => throw s!"{k}: want a boolean"

def strs (t : Table) (k : String) : Except String (Option (Array String)) :=
  match t.get? k with
  | none => pure none
  | some (.arr xs) => some <$> xs.mapM fun
    | .str s => pure s
    | _ => throw s!"{k}: want an array of strings"
  | some _ => throw s!"{k}: want an array of strings"

def table (t : Table) (k : String) : Except String Table :=
  match t.get? k with
  | none => pure #[]
  | some (.table s) => pure s
  | some _ => throw s!"{k}: want a table"

/-- An array of tables, `[[k]]`. -/
def tables (t : Table) (k : String) : Except String (Array Table) :=
  match t.get? k with
  | none => pure #[]
  | some (.arr xs) => xs.mapM fun
    | .table s => pure s
    | _ => throw s!"{k}: want an array of tables"
  | some _ => throw s!"{k}: want an array of tables"

end Table

/-! ## Writing -/

/-- A basic string, escaped as TOML needs. -/
def quote (s : String) : String := Id.run do
  let mut out := "\""
  for c in s.toList do
    out := out ++ match c with
      | '"' => "\\\"" | '\\' => "\\\\" | '\n' => "\\n" | '\t' => "\\t" | '\r' => "\\r"
      | c => if c.toNat < 0x20 || c.toNat == 0x7f then
          let h := Nat.toDigits 16 c.toNat
          "\\u" ++ String.ofList (List.replicate (4 - h.length) '0' ++ h)
        else c.toString
  return out ++ "\""

end Noisesh.Toml
