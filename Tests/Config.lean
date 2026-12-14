import Tests.Util

/-! # TOML and the client and server files -/

open Noisesh

namespace Tests.Config

def okStr (r : Except String Toml.Table) (k : String) : Option String :=
  match r with
  | .ok t => match t.get? k with
    | some (.str s) => some s
    | _ => none
  | .error _ => none

def run : IO Nat := do
  let t ← Suite.new "config"
  -- TOML values and structure
  let doc := "# a comment\n" ++
    "a = \"tab\\there \\u00e9 \\\"q\\\"\"  # trailing\n" ++
    "b = 'C:\\path'\n" ++
    "c = \"\"\"\nline one\nline two\"\"\"\n" ++
    "d = '''\nraw \\n'''\n" ++
    "n = 1_000\nh = 0xff\nneg = -7\nyes = true\n" ++
    "arr = [ \"x\", 'y',\n  \"z\", # comment\n]\n" ++
    "inline = { k = 1, s.t = \"u\" }\n" ++
    "dotted.key = 2\n" ++
    "[table]\nk = \"v\"\n" ++
    "[[item]]\nname = \"one\"\n[[item]]\nname = \"two\"\n[item.sub]\nx = 1\n"
  match Toml.parse doc with
  | .error e => t.expect false s!"toml document: {e}"
  | .ok tbl =>
    t.expect (okStr (.ok tbl) "a" == some "tab\there é \"q\"") "basic string escapes"
    t.expect (okStr (.ok tbl) "b" == some "C:\\path") "literal string"
    t.expect (okStr (.ok tbl) "c" == some "line one\nline two") "multi-line basic string"
    t.expect (okStr (.ok tbl) "d" == some "raw \\n") "multi-line literal string"
    t.expect (match tbl.get? "n", tbl.get? "h", tbl.get? "neg" with
      | some (.int 1000), some (.int 255), some (.int (-7)) => true | _, _, _ => false) "integers"
    t.expect (match tbl.get? "yes" with | some (.bool true) => true | _ => false) "boolean"
    t.expect ((tbl.strs "arr").toOption == some (some #["x", "y", "z"])) "multi-line array with a comment"
    t.expect (match (tbl.table "inline").toOption.bind (·.get? "s") with
      | some (.table _) => true | _ => false) "inline table with a dotted key"
    t.expect (match (tbl.table "dotted").toOption.bind (·.get? "key") with
      | some (.int 2) => true | _ => false) "dotted key"
    t.expect (okStr (tbl.table "table") "k" == some "v") "[table]"
    match tbl.tables "item" with
    | .ok items =>
      t.expect (items.size == 2 && okStr (.ok items[1]!) "name" == some "two") "[[array of tables]]"
      t.expect (match (items[1]!.table "sub").toOption.bind (·.get? "x") with
        | some (.int 1) => true | _ => false) "subtable of the last array element"
    | .error e => t.expect false s!"[[item]]: {e}"
  for (bad, why) in [("a = 1\na = 2\n", "duplicate key"), ("[t]\n[t]\n", "table defined twice"),
      ("x = 1.5\n", "float"), ("d = 1979-05-27\n", "date"), ("x = \"open\n", "unterminated string"),
      ("x = 1 2\n", "junk after a value"), ("= 1\n", "missing key"), ("x = \"\\q\"\n", "bad escape"),
      ("x = 1__0\n", "double underscore"), ("x = [1, 2\n", "unterminated array")] do
    t.expect (Toml.parse bad matches .error _) s!"toml refuses {why}"
  -- a protocol file as noiseshell_go's noisesh-keygen writes it
  let goFile := "[protocol]\nname = 'pq'\nkind = 'pqnoise'\nkem = 'mlkem768-x25519'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n"
  t.expect ((Config.decodeProtocol goFile >>= (·.protocolString)) == .ok "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b")
    "Go's protocol file"
  let i : Instance := { name := "c", kind := .noise, scheme := "x25519", cipher := .aesGCM, hash := .sha256 }
  t.expect ((Config.decodeProtocol (Config.encodeProtocol i) >>= (·.protocolString)) == .ok "Noise_XX_x25519_AESGCM_SHA256")
    "protocol file round trip"
  for (bad, why) in [("[protocol]\nkind = 'pqnoise'\nkem = 'x25519'\nnike = 'x25519'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n", "both kem and nike"),
      ("[protocol]\nkind = 'noise'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n", "noise without nike"),
      ("[protocol]\nkind = 'noise'\nnike = 'x25519'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\nextra = 1\n", "an unknown key"),
      ("[protocol]\nkind = 'tls'\ncipher = 'ChaChaPoly'\nhash = 'BLAKE2b'\n", "an unknown kind"),
      ("[protocol]\nkind = 'noise'\nnike = 'x25519'\ncipher = 'AESCBC'\nhash = 'BLAKE2b'\n", "an unknown cipher")] do
    t.expect (Config.decodeProtocol bad matches .error _) s!"protocol file with {why} refused"
  -- known hosts and authorized keys
  let hs := Config.addKnownHost (Config.addKnownHost #[] { address := "a:1", scheme := "x25519", key := bytes "k1" })
    { address := "a:1", scheme := "x25519", key := bytes "k2", comment := "c" }
  t.expect (hs.size == 1) "a known host is replaced, not added twice"
  match Config.decodeKnownHosts (Config.encodeKnownHosts (hs.push { address := "b:2", scheme := "MLKEM768-X25519", key := bytes "k3" })) with
  | .ok back =>
    let ok := back.size == 2 && back[0]!.key == bytes "k2" && back[0]!.comment == "c" && back[1]!.address == "b:2"
    t.expect ok "known hosts round trip"
  | .error e => t.expect false s!"known hosts: {e}"
  t.expect (Config.decodeKnownHosts "[[host]]\naddress = 'a:1'\nscheme = 'x25519'\nkey = 'not base64!'\n" matches .error _)
    "a known host key that is not base64 is refused"
  match Config.decodeAuthorized "/home/u/.noisesh/authorized.toml" "[[key]]\nfile = 'keys/laptop.pub'\n[[key]]\nfile = '/etc/k.pub'\ncomment = 'x'\n" with
  | .ok ks =>
    let ok := ks.map (·.file.toString) == #["/home/u/.noisesh/keys/laptop.pub", "/etc/k.pub"]
    t.expect ok "authorized files are relative to authorized.toml"
  | .error e => t.expect false s!"authorized: {e}"
  t.expect (Config.decodeAuthorized "/a.toml" "[[key]]\ncomment = 'x'\n" matches .error _) "an authorized key needs file"
  -- client and server configs
  match Config.decodeClient "[defaults]\nprotocol = 'pq'\n[[host]]\nname = 'local'\naddress = '127.0.0.1:7447'\nprotocol = 'pq'\n" with
  | .ok c => t.expect (c.defaultProtocol == "pq" && c.hosts.size == 1 && c.hosts[0]!.address == "127.0.0.1:7447") "client config"
  | .error e => t.expect false s!"client config: {e}"
  t.expect (Config.decodeClient "[[host]]\nname = 'x'\nport = 1\n" matches .error _) "unknown client key refused"
  match Config.decodeServer "/srv/noiseshd.toml" "host_key = '/srv/host_key'\nsandbox_allow_partial = ['transport-quic']\n[[listener]]\ntransport = 'quic'\nlisten = '127.0.0.1:7447'\nprotocol = 'pq.toml'\n" with
  | .ok s =>
    let ok := s.listeners.size == 1 && s.listeners[0]!.protocol.toString == "/srv/pq.toml" &&
      s.acceptEnv == #["GIT_PROTOCOL"] && s.sandboxAllowPartial == #["transport-quic"]
    t.expect ok "server config"
  | .error e => t.expect false s!"server config: {e}"
  t.expect (Config.decodeServer "/s.toml" "host_key = 'k'\n" matches .error _) "a server without listeners refused"
  t.expect (Config.decodeServer "/s.toml" "[[listener]]\nlisten = 'x:1'\n" matches .error _) "a listener needs protocol"
  -- host lines, as Go's noiseshd prints them
  let key := ByteArray.mk (Array.range 32 |>.map (·.toUInt8))
  let line := Config.hostLine "127.0.0.1:7447" "Noise_XX_x25519_ChaChaPoly_BLAKE2b" key
  t.expect (line.startsWith "noisesh://127.0.0.1:7447/#key=" && (line.splitOn "&proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b").length == 2)
    "host line layout"
  match Config.parseHostLine line "pq" with
  | .ok hl => t.expect (hl.address == "127.0.0.1:7447" && hl.key == key && hl.protocol.name == "pq") "host line round trip"
  | .error e => t.expect false s!"host line: {e}"
  let pemLine := s!"noisesh://h:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key={Config.formEncode (KeyFile.publicPem "x25519" key)}"
  t.expect (match Config.parseHostLine pemLine "p" with | .ok hl => hl.key == key | .error _ => false) "a PEM key in a host line"
  for bad in ["https://h:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=AA==", "noisesh://h/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=AA==",
      "noisesh://h:1/#key=AA==", "noisesh://h:1/#proto=Noise_XX_x25519_ChaChaPoly_BLAKE2b&key=%ZZ"] do
    t.expect (Config.parseHostLine bad "p" matches .error _) s!"host line {bad.quote} refused"
  t.expect (Config.formDecode (Config.formEncode "a+b/c= d") == .ok "a+b/c= d") "form encoding round trip"
  t.finish

end Tests.Config
