import Tests.Util

/-! # Forwarding specs and params (spec section 5.2) -/

open Noisesh
open Cryptlib.Util.HexBytes (byteArrayToHex)

namespace Tests.Forward

def run : IO Nat := do
  let t ← Suite.new "forward"
  -- the spec's vector
  t.expect (byteArrayToHex (Forward.directParams "localhost" 80) == "a200696c6f63616c686f7374011850")
    "direct_tcp_params{\"localhost\", 80}"
  t.expect (Forward.parseHostPort (Forward.directParams "db.example" 5432 "10.0.0.1" 40000) == .ok ("db.example", 5432))
    "direct_tcp params round trip"
  t.expect (Forward.parseHostPort (Forward.tcpipForwardParams "" 0) == .ok ("", 0)) "tcpip_forward params"
  t.expect (Forward.parsePortReply (Forward.portReply 33333) == .ok 33333) "tcpip_forward reply"
  t.expect (Forward.parseHostPort .empty matches .error _) "empty params refused"
  -- -L and -R specs, as ssh reads them
  let spec (s : String) := (Forward.parseSpec s).toOption.map fun sp => (sp.bindAddr, sp.bindPort, sp.host, sp.port)
  t.expect (spec "8080:localhost:80" == some ("", 8080, "localhost", 80)) "port:host:hostport"
  t.expect (spec "127.0.0.1:8080:example.org:443" == some ("127.0.0.1", 8080, "example.org", 443)) "bind:port:host:hostport"
  t.expect (spec "[::1]:8080:[2001:db8::1]:22" == some ("::1", 8080, "2001:db8::1", 22)) "bracketed IPv6"
  t.expect (spec "8080/localhost/80" == some ("", 8080, "localhost", 80)) "slash separators"
  for bad in ["8080", "8080:localhost", "x:localhost:80", "8080::80", "8080:localhost:0", "70000:h:1"] do
    t.expect (spec bad).isNone s!"spec {bad.quote} refused"
  let dyn (s : String) := (Forward.parseDynamic s).toOption.map fun sp => (sp.bindAddr, sp.bindPort, sp.dynamic)
  t.expect (dyn "1080" == some ("", 1080, true)) "-D port"
  t.expect (dyn "127.0.0.1:1080" == some ("127.0.0.1", 1080, true)) "-D bind:port"
  t.expect (dyn "a:b:c").isNone "-D with three fields refused"
  -- bind addresses: empty and localhost are loopback, * every interface
  let la (b : String) := (Forward.listenAddr b 1).map toString
  t.expect (la "" == some "127.0.0.1:1" && la "localhost" == some "127.0.0.1:1") "loopback binds"
  t.expect (la "*" == some "0.0.0.0:1") "* binds every interface"
  t.finish

end Tests.Forward
