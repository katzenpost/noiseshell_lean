import Tests.Util

/-! # The file mode server, over an in-memory stream

Each run feeds a whole sequence of requests (naming their handles, so they can be composed in
advance) to `FileMode.serve` over a scratch directory, then checks the replies by id. -/

open Noisesh
open Noisesh.FileMode

namespace Tests.FileModeServer

def req (id : Nat) (op : String) (params : ByteArray := .empty) : ByteArray :=
  (FileMode.frame ({ id, op, params } : Request).cbor).toOption.get!

/-- Serve `reqs` on `root` and return the hello and the replies, in order. -/
def run (opts : Options) (root : String) (reqs : List ByteArray) : IO (Hello × Array Reply) := do
  let input ← IO.mkRef (reqs.foldl (· ++ ·) ByteArray.empty)
  let out ← IO.mkRef ByteArray.empty
  let stream : Stream :=
    { recv := input.modifyGet fun b => (b, .empty), send := fun b => out.modify (· ++ b) }
  let fd ← Sys.openRoot root
  try serve opts fd stream finally FFI.close fd
  let r ← FrameReader.new { recv := out.modifyGet fun b => (b, .empty), send := fun _ => pure () }
  let mut replies := #[]
  repeat
    let some body ← r.next | break
    replies := replies.push (← IO.ofExcept ((Reply.decode body).mapError IO.userError))
  let some first := replies[0]? | throw (IO.userError "no hello")
  let hello ← IO.ofExcept ((Hello.decode first.result).mapError IO.userError)
  return (hello, replies.extract 1 replies.size)

def find (rs : Array Reply) (id : Nat) : Reply := (rs.find? (·.id == id)).getD { id, code := 999 }

def fieldsOf (r : Reply) : List (Nat × Cbor) := (decodeFields r.result 4).toOption.getD []

def runTests : IO Nat := do
  let t ← Suite.new "filemode server"
  let tmp := (← IO.getEnv "TMPDIR").getD "/tmp"
  let root := s!"{tmp}/noisesh-fm-test-{← IO.monoNanosNow}"
  IO.FS.createDirAll root
  try
    let writeAccess := Access.write ||| Access.create ||| Access.truncate
    let (hello, rs) ← run {} root [
      req 1 "mkdirat" (mkdiratParams 0 "d"),
      req 2 "walk" (walkParams 0 ["d"] (some 5)),
      req 3 "openat" (openatParams 5 "f" writeAccess (some 0o600) (some 6)),
      req 4 "write" (writeParams 6 0 (bytes "hello world")),
      req 5 "close" (handleParams 6),
      req 6 "openat" (openatParams 5 "f" Access.read none (some 7)),
      req 7 "read" (readParams 7 6 100),
      req 8 "stat" (statParams 5 "f" (wantBit 2 ||| wantBit 6)),
      req 9 "readdir" (readdirParams 5 (wantBit 1)),
      req 10 "symlinkat" (symlinkatParams 0 "esc" "/"),
      req 11 "walk" (walkParams 0 ["esc"] (some 9)),
      req 12 "stat" (statParams 0 ".." 0),
      req 13 "tree" (treeParams 0 0 0),
      req 14 "readlinkat" (nameParams 0 "esc"),
      req 15 "nope",
      req 16 "close" (handleParams 0),
      req 17 "read" (readParams 5 0 1),
      req 18 "openat" (openatParams 5 "h" writeAccess none (some 8)),
      req 19 "copy_data" (copyDataParams 7 0 0 8 0),
      req 20 "renameat" (twoNamesParams 5 "h" 5 "g"),
      req 21 "walk" (walkParams 0 ["missing"] (some 10)),
      req 22 "openat" (openatParams 5 "f" Access.read none (some 7)),
      req 23 "stat" (statParams 5 "g" (wantBit 2)),
      req 24 "read" (readParams 99 0 1),
      req 25 "write" (Cbor.map #[(.uint 9, .uint 1)]).encode,
      -- Go writes a walk of no names as names: null
      req 26 "walk" (Cbor.map #[(.uint 0, .uint 0), (.uint 1, .null), (.uint 2, .uint 11)]).encode]
    t.expect (hello.version == 1 && hello.ops == ops && hello.attrs == attrKeys && !hello.readOnly) "hello"
    t.expect (rs.all (·.code != 999) && rs.size == 26) s!"one reply per request ({rs.size})"
    for id in [1, 4, 5, 10, 20] do
      t.expect ((find rs id).code == 0 && (find rs id).result.isEmpty) s!"request {id} is an empty ok"
    t.expect ((find rs 2).result == handleResult 5 && (find rs 3).result == handleResult 6) "walk and openat take the named handles"
    t.expect ((find rs 7).result == dataResult (bytes "world") true) "read returns the tail with eof"
    let st := (fieldsOf (find rs 8)).lookup 0 |>.bind (Attrs.ofCbor · |>.toOption)
    t.expect (st.map (fun a => (a.type, a.size, a.mode, a.owner)) == some (1, some 11, some 0o600, none)) "stat gives what want asks"
    match decodeEntries (find rs 9).result with
    | .ok (es, eol) => t.expect (eol && es.map (·.name) == #["f"] && es[0]!.attrs.type == 1) "readdir lists f, end of list"
    | .error e => t.expect false s!"readdir: {e}"
    t.expect ((find rs 11).code == Code.permissionDenied || (find rs 11).code == Code.linkLoop)
      s!"a symlink out of the root is refused ({(find rs 11).code})"
    t.expect ((find rs 12).code == Code.invalidFilename) "'..' is an invalid filename"
    match decodeEntries (find rs 13).result with
    | .ok (es, eol) =>
      let names := es.map (fun e => "/".intercalate e.components) |>.qsort (· < ·)
      t.expect (eol && names == #["d", "d/f", "esc"]) s!"tree lists the subtree, parents first: {names}"
    | .error e => t.expect false s!"tree: {e}"
    t.expect ((find rs 14).result == targetResult "/") "readlinkat"
    t.expect ((find rs 15).code == Code.opUnsupported) "an unknown op is op_unsupported"
    t.expect ((find rs 16).code == Code.invalidParameter) "the root handle cannot be closed"
    t.expect ((find rs 17).code == Code.fileIsADirectory) "read on a directory handle"
    t.expect ((find rs 19).result == countResult 11) "copy_data copies to the end of the source"
    t.expect ((find rs 21).code == Code.noSuchPath) "walk of a missing name is no_such_path"
    t.expect ((find rs 22).code == Code.invalidParameter) "a handle id in use is refused"
    let g := (fieldsOf (find rs 23)).lookup 0 |>.bind (Attrs.ofCbor · |>.toOption)
    t.expect (g.bind (·.size) == some 11) "renameat moved the copy into place"
    t.expect ((find rs 24).code == Code.invalidHandle) "an unknown handle"
    t.expect ((find rs 25).code == Code.badMessage) "an unknown params key is bad_message"
    t.expect ((find rs 26).result == handleResult 11) "a walk whose names are null duplicates the directory"
    t.expect ((← IO.FS.readFile s!"{root}/d/g") == "hello world") "the bytes are on disk"
    -- read-only, and an allow list
    let (h2, rs2) ← run { readOnly := true, deny := ["tree"] } root [
      req 1 "mkdirat" (mkdiratParams 0 "e"),
      req 2 "openat" (openatParams 0 "x" Access.create none none),
      req 3 "tree" (treeParams 0 0 0),
      req 4 "walk" (walkParams 0 ["d"])]
    t.expect (h2.readOnly && !h2.ops.contains "write" && !h2.ops.contains "tree" && h2.ops.contains "read")
      "a read-only hello leaves out the writing ops and the denied ones"
    t.expect ((find rs2 1).code == Code.writeProtect && (find rs2 2).code == Code.writeProtect) "read-only refuses writes"
    t.expect ((find rs2 3).code == Code.opDenied) "a denied op is op_denied"
    t.expect ((find rs2 4).result == handleResult 1) "the server picks a handle when none is named"
  finally
    IO.FS.removeDirAll root
  t.finish

end Tests.FileModeServer
