import Tests.Util

open Noisesh

namespace Tests.Frame

def streamOf (data : ByteArray) : IO (IO.FS.Stream × IO.Ref IO.FS.Stream.Buffer) := do
  let r ← IO.mkRef ({ data } : IO.FS.Stream.Buffer)
  return (IO.FS.Stream.ofBuffer r, r)

def bodies (f : Option Frame) : Option ByteArray := f.map (·.bytes)

def run : IO Nat := do
  let t ← Suite.new "frame"
  let (s, r) ← streamOf ByteArray.empty
  writeFrame s (frame (bytes "abc"))
  t.expect ((← r.get).data == ByteArray.mk #[0, 3, 97, 98, 99]) "writeFrame layout"
  writeFrame s Frame.empty
  let big := ByteArray.mk (Array.replicate 65535 9)
  writeFrame s (frame big)
  t.expect (Frame.ofBytes? (ByteArray.mk (Array.replicate 65536 9))).isNone "frame of 65536 bytes"
  let (s, _) ← streamOf (← r.get).data
  t.expect (bodies (← readFrame s) == some (bytes "abc")) "first frame"
  t.expect (bodies (← readFrame s) == some ByteArray.empty) "empty frame"
  t.expect (bodies (← readFrame s) == some big) "largest frame"
  t.expect ((← readFrame s) == none) "end of stream"
  let (s, _) ← streamOf (ByteArray.mk #[0])
  t.throws "truncated header" (readFrame s)
  let (s, _) ← streamOf (ByteArray.mk #[0, 5, 1, 2])
  t.throws "truncated body" (readFrame s)
  let (s, _) ← streamOf (ByteArray.mk #[0, 0, 0, 1, 7])
  t.expect (bodies (← readFrame s) == some ByteArray.empty) "zero-length frame then more"
  t.expect (bodies (← readFrame s) == some (ByteArray.mk #[7])) "frame after a zero-length one"
  t.expect (Frame.decode (ByteArray.mk #[0, 2, 1]) == none) "decode a short frame"
  t.expect (Frame.decode (ByteArray.mk #[0, 1, 1, 2]) == none) "decode a frame with more after it"
  t.finish

end Tests.Frame
