import Tests.Msg
import Tests.Session
import Tests.Frame
import Tests.Secure
import Tests.Keys
import Tests.Server
import Tests.Client
import Tests.FFI
import Tests.Loopback
import Tests.Net
import Tests.Quic
import Tests.Rejects
import Tests.Axioms
import Tests.Vectors
import Tests.ChannelVectors
import Tests.Config
import Tests.Forward
import Tests.FileModeVectors
import Tests.FileModeServer

open Noisesh Uproar

def main (args : List String) : IO UInt32 := do
  let mut failed := 0
  -- with arguments, only the suites they name
  for (name, test) in [("msg", Tests.Msg.run), ("session", Tests.Session.run),
      ("frame", Tests.Frame.run), ("secure", Tests.Secure.run), ("keys", Tests.Keys.run),
      ("server", Tests.Server.run), ("client", Tests.Client.run), ("ffi", Tests.FFI.run),
      ("loopback", Tests.Loopback.run), ("net", Tests.Net.run),
      ("quic", Tests.Quic.run), ("vectors", Tests.Vectors.run), ("channels", Tests.ChannelVectors.run), ("config", Tests.Config.run), ("forward", Tests.Forward.run), ("filemode", Tests.FileModeVectors.run), ("filemode-server", Tests.FileModeServer.runTests)].filter (args.isEmpty || args.contains ·.1) do
    let n ← try test catch e => IO.println s!"  FAIL {name}: {e}"; pure 1
    (← IO.getStdout).flush
    failed := failed + n
  IO.println s!"total failures: {failed}"
  (← IO.getStdout).flush
  -- the net and quic tests leave endpoints running, which would keep the process alive
  IO.Process.exit (if failed == 0 then 0 else 1)
