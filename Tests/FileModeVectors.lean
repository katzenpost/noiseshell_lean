import Lean.Data.Json
import Tests.Util

/-! # noiseshell_go's file mode vectors

`testdata/filemode_vectors.json` is Go's `filemode/testdata/vectors.json`: whole frames, with
their length prefix, as Go's `filemode.TestVectors` builds them. Each is rebuilt here from the
same values and must come out byte for byte; requests and replies also decode back. -/

open Noisesh Lean
open Noisesh.FileMode
open Cryptlib.Util.HexBytes (hexStringToByteArray byteArrayToHex)

namespace Tests.FileModeVectors

def run : IO Nat := do
  let t ← Suite.new "filemode vectors"
  let j ← IO.ofExcept (Json.parse (← IO.FS.readFile "testdata/filemode_vectors.json"))
  let arr ← IO.ofExcept j.getArr?
  let want : List (String × ByteArray) ← arr.toList.mapM fun v => do
    let name ← IO.ofExcept (v.getObjValAs? String "name")
    let h ← IO.ofExcept (v.getObjValAs? String "hex")
    pure (name, (hexStringToByteArray h).getD .empty)
  let req (id : Nat) (op : String) (p : ByteArray) : Cbor := ({ id, op, params := p } : Request).cbor
  let rep (r : Reply) : Cbor := r.cbor
  let statAttrs : Attrs :=
    { type := FileType.regular, size := some 2, mode := some 0o644,
      mtime := some { sec := 1700000000, nsec := 5 }, owner := some "d", group := some "wheel",
      nlink := some 1 }
  let dirEntry : Entry := { name := "a", attrs := { type := FileType.directory } }
  let treeEntry : Entry := { components := ["a", "b"], attrs := { type := FileType.symlink } }
  let openAccess := Access.write ||| Access.create ||| Access.truncate
  let frames : List (String × Cbor) := [
    ("hello", rep { id := 0, result := ({} : Hello).encode }),
    ("walk", req 1 "walk" (walkParams 0 ["src", "main.go"] (some 7))),
    ("openat", req 2 "openat" (openatParams 7 "out.bin" openAccess (some 0o644) (some 8))),
    ("read", req 3 "read" (readParams 8 65536 65536)),
    ("write", req 4 "write" (writeParams 8 0 (bytes "hi"))),
    ("stat_reply", rep { id := 5, result := attrsResult statAttrs }),
    ("readdir_reply", rep { id := 6, result := entriesResult #[dirEntry] true }),
    ("tree_page", rep { id := 7, result := entriesResult #[treeEntry] false }),
    ("renameat", req 8 "renameat" (twoNamesParams 0 "x.part" 0 "x")),
    ("symlinkat", req 9 "symlinkat" (symlinkatParams 0 "l" "../t")),
    ("copy_data", req 10 "copy_data" (copyDataParams 1 0 0 2 10)),
    ("error", rep { id := 11, code := Code.noSuchFile, msg := "no such file or directory" }),
    ("empty_ok", rep { id := 12 })]
  t.expect (want.length == frames.length) s!"{want.length} vectors, {frames.length} rebuilt"
  for (name, c) in frames do
    match want.lookup name, FileMode.frame c with
    | some w, .ok got => t.expect (got == w) s!"{name}: {byteArrayToHex got} is not Go's {byteArrayToHex w}"
    | none, _ => t.expect false s!"no vector {name}"
    | _, .error e => t.expect false s!"{name}: {e}"
  -- the bodies decode back
  let body (n : String) := ((want.lookup n).getD .empty).extract 4 ((want.lookup n).getD .empty).size
  match Request.decode (body "walk") with
  | .ok r => t.expect (r.id == 1 && r.op == "walk" && r.params == walkParams 0 ["src", "main.go"] (some 7)) "walk decodes"
  | .error e => t.expect false s!"walk: {e}"
  match Reply.decode (body "hello") with
  | .ok r =>
    match Hello.decode r.result with
    | .ok h => t.expect (h.version == 1 && h.ops == ops && h.attrs == attrKeys && h.maxRead == 262144) "hello decodes"
    | .error e => t.expect false s!"hello: {e}"
  | .error e => t.expect false s!"hello reply: {e}"
  match Reply.decode (body "stat_reply") with
  | .ok r =>
    let ok := match decodeFields r.result 1 with
      | .ok fs => match fs.lookup 0 with
        | some a => (Attrs.ofCbor a).toOption.map (fun a => a.mtime == some { sec := 1700000000, nsec := 5 } && a.owner == some "d") == some true
        | none => false
      | .error _ => false
    t.expect ok "stat reply attributes decode"
  | .error e => t.expect false s!"stat reply: {e}"
  match Reply.decode (body "tree_page") with
  | .ok r => t.expect (match decodeEntries r.result with
      | .ok (es, eol) => es.size == 1 && es[0]!.components == ["a", "b"] && !eol
      | .error _ => false) "tree page decodes"
  | .error e => t.expect false s!"tree page: {e}"
  match Reply.decode (body "error") with
  | .ok r => t.expect (r.code == 2 && r.msg == "no such file or directory") "error reply decodes"
  | .error e => t.expect false s!"error: {e}"
  -- a hello whose attrs are an array of small integers is accepted, as Go's decoder accepts it
  t.expect ((Hello.decode (Cbor.map #[(.uint 5, .array #[.uint 1, .uint 2])]).encode).toOption.map (·.attrs) == some [1, 2])
    "hello attrs as an array"
  t.expect (Time.ofCbor (.array #[Cbor.int (-5), .uint 1]) == .ok { sec := -5, nsec := 1 }) "a time before 1970"
  t.finish

end Tests.FileModeVectors
