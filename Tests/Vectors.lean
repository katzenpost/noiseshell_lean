import Lean.Data.Json
import Tests.Util

/-! # The spec's test vectors

noiseshell_go's vector files, copied unchanged into `testdata/` (`testdata/README.md` says from
which commit), and the fixed vectors the spec and draft-irtf-cfrg-xchacha print. Run from the
repository root, where `testdata/` is. -/

open Noisesh Uproar Lean
open Cryptlib.Util.HexBytes (hexStringToByteArray byteArrayToHex)
open Cryptlib.Util.Bytes (ofVector)

namespace Tests.Vectors

def hex (s : String) : ByteArray := (hexStringToByteArray s).getD ByteArray.empty

def vec32 (b : ByteArray) : Vector UInt8 32 := Vector.ofFn fun i => b[i.val]!

def str (j : Json) (k : String) : IO String := IO.ofExcept (j.getObjValAs? String k)

def hexField (j : Json) (k : String) : IO ByteArray := do
  let s ← str j k
  let some b := hexStringToByteArray s | throw (IO.userError s!"{k} is not hex")
  return b

def readJson (path : String) : IO (Array Json) := do
  let j ← IO.ofExcept (Json.parse (← IO.FS.readFile path))
  IO.ofExcept j.getArr?

def xchacha (t : Suite) : IO Unit := do
  -- draft-irtf-cfrg-xchacha-03 section 2.2.1
  let sub := XChaCha.hchacha20 (vec32 (hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    (Vector.ofFn fun i => (hex "000000090000004a0000000031415927")[i.val]!)
  t.expect (byteArrayToHex (ofVector sub) ==
    "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc") "HChaCha20 vector"
  -- appendix A.3.1
  let key := vec32 (hex "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  let nonce : XChaCha.Nonce := Vector.ofFn fun i => (hex "404142434445464748494a4b4c4d4e4f5051525354555657")[i.val]!
  let ad := hex "50515253c0c1c2c3c4c5c6c7"
  let pt := bytes "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  let want := hex ("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" ++
    "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb" ++
    "9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e" ++
    "c0875924c1c7987947deafd8780acf49")
  let ct := XChaCha.encrypt key nonce ad pt
  t.expect (ct == want) "XChaCha20-Poly1305 vector"
  t.expect (XChaCha.decrypt key nonce ad ct == some pt) "XChaCha20-Poly1305 opens its vector"
  let bad := ct.set! 0 (ct[0]! ^^^ 1)
  t.expect (XChaCha.decrypt key nonce ad bad).isNone "a changed ciphertext does not open"
  t.expect (XChaCha.decrypt key nonce (hex "50") ct).isNone "other associated data does not open"

def base64 (t : Suite) : IO Unit := do
  for (s, b) in [("", ""), ("Zg==", "f"), ("Zm8=", "fo"), ("Zm9v", "foo"), ("Zm9vYg==", "foob"),
      ("Zm9vYmE=", "fooba"), ("Zm9vYmFy", "foobar")] do
    t.expect (Base64.encode (bytes b) == s) s!"base64 of {b.quote}"
    t.expect (Base64.decode s == some (bytes b)) s!"base64 decode {s.quote}"
  t.expect (Base64.encodeNoPad (bytes "fo") == "Zm8") "unpadded base64"
  for bad in ["Zg=", "Zh==", "Zm9", "Z===", "Zm9v!A==", "Zg==Zg=="] do
    t.expect (Base64.decode bad).isNone s!"base64 refuses {bad.quote}"
  let pem := Pem.encode "X25519 PUBLIC KEY" (ByteArray.mk (Array.replicate 100 7))
  t.expect (Pem.decode pem == .ok ("X25519 PUBLIC KEY", ByteArray.mk (Array.replicate 100 7)))
    "PEM round trip"
  t.expect ((pem.splitOn "\n").all (·.length ≤ 64)) "PEM lines of at most 64 characters"

def instances (t : Suite) : IO Unit := do
  -- noiseshell_go protocol/instance_test.go, TestString
  let cases : List (Instance × String) := [
    ({ kind := .pqnoise, scheme := "MLKEM768-X25519", cipher := .chaChaPoly, hash := .blake2b },
      "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b"),
    ({ kind := .noise, scheme := "x25519", cipher := .chaChaPoly, hash := .blake2b },
      "Noise_XX_x25519_ChaChaPoly_BLAKE2b"),
    ({ kind := .noise, scheme := "x448", cipher := .aesGCM, hash := .sha256 },
      "Noise_XX_x448_AESGCM_SHA256"),
    ({ kind := .pqnoise, scheme := "mlkem768-x25519", cipher := .chaChaPoly, hash := .sha512 },
      "Noise_pqXX_MLKEM768-X25519_ChaChaPoly_SHA512"),
    ({ kind := .pqnoise, scheme := "MLKEM1024-X448", cipher := .chaChaPoly, hash := .blake2s },
      "Noise_pqXX_MLKEM1024-X448_ChaChaPoly_BLAKE2s")]
  for (i, want) in cases do
    t.expect (i.protocolString == .ok want) s!"protocol string {want}"
    let back := (Instance.parse "p" want).bind (·.protocolString)
    t.expect (back == .ok want) s!"parse {want} back"
  -- TestParseErrors
  for bad in ["", "Noise_pqXX_MLKEM768-X25519_ChaChaPoly", "TLS_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b",
      "Noise_IK_x25519_ChaChaPoly_BLAKE2b", "Noise_pqXX_x25519_ChaChaPoly_MD5"] do
    t.expect (Instance.parse "p" bad matches .error _) s!"parse refuses {bad.quote}"
  t.expect ((({ kind := .pqnoise, scheme := "RSA", cipher := .chaChaPoly, hash := .blake2b } : Instance).validate
    matches .error _)) "unknown kem refused"
  t.expect ((({ kind := .noise, scheme := "p256", cipher := .chaChaPoly, hash := .blake2b } : Instance).validate
    matches .error _)) "unknown nike refused"

def cbor (t : Suite) : IO Unit := do
  -- spec sections 2 and 4
  let enc (c : Cbor) := byteArrayToHex c.encode
  t.expect (enc (.map #[(.uint 0, .text "d")]) == "a1006164") "hello {0: \"d\"}"
  t.expect (enc (.map #[(.uint 1, .map #[]), (.uint 0, .uint 15)]) == "a2000f01a0") "ping frame"
  t.expect (enc (.map #[(.uint 0, .text "ls")]) == "a100626c73") "exec params"
  t.expect (enc (.map #[(.uint 0, .uint 0)]) == "a10000") "exit_status params"
  t.expect (enc (.map #[(.uint 0, .uint 17), (.uint 1, .map #[(.uint 2, .uint 2), (.uint 0, .uint 9),
    (.uint 1, .uint 5)])]) == "a2001101a3000901050202") "echo_ack frame"
  for v in [Cbor.uint 23, .nint 0, Cbor.int (-1000000), .uint 24, .uint 255, .uint 256, .uint 65536, .uint (2 ^ 40), .bytes (bytes "ab"),
      .text "é", .array #[.bool true, .bool false, .null], .map #[(.text "b", .uint 1), (.text "a", .uint 2)]] do
    t.expect ((Cbor.decode v.encode).map Cbor.encode == .ok v.encode) s!"cbor round trip {enc v}"
  for bad in ["a20000", "a200000000", "9f00ff", "c000", "f93c00", "6180", "0101"] do
    t.expect (Cbor.decode (hex bad) matches .error _) s!"cbor refuses {bad}"

def handshakeVector (t : Suite) (v : Json) (ps : String) (inst : Instance) (P : Protocol) : IO Unit := do
    t.expect (P.name == ps) s!"{ps}: uproar names it the same"
    let binding ← hexField v "binding_hex"
    let prologue := Noise.prologue ps binding
    t.expect (prologue == (← hexField v "prologue_hex")) s!"{ps}: prologue"
    let iPriv ← hexField v "initiator_static_private_hex"
    let rPriv ← hexField v "responder_static_private_hex"
    let (iStatic, rStatic) ← match inst.kind with
      | .noise => IO.ofExcept do
          let some d := Schemes.nike? inst.scheme | throw "nike"
          pure (← Schemes.nikeKeyPair d iPriv, ← Schemes.nikeKeyPair d rPriv)
      | .pqnoise => IO.ofExcept do
          let some k := Schemes.kem? inst.scheme | throw "kem"
          pure (← Schemes.kemKeyPairOfSeed k iPriv, ← Schemes.kemKeyPairOfSeed k rPriv)
    t.expect (iStatic.pub == (← hexField v "initiator_static_public_hex")) s!"{ps}: initiator static public key"
    t.expect (rStatic.pub == (← hexField v "responder_static_public_hex")) s!"{ps}: responder static public key"
    -- XX entries pin the ephemeral keys; the pqXX one has no transcript (spec section 2)
    let fixedE (k : String) : IO (Option KeyPair) := do
      match v.getObjValAs? String k with
      | .ok _ => pure (some (← IO.ofExcept ((P.ephemeralFromPrivate (← hexField v k)).mapError (s!"{repr ·}"))))
      | .error _ => pure none
    let seeds (tag : UInt8) : Nat → Vector UInt8 32 := fun n =>
      Cryptlib.Primitives.Hash.Blake2b.hash256 ⟨#[tag, n.toUInt8]⟩
    let iE ← fixedE "initiator_rng_hex"
    let rE ← fixedE "responder_rng_hex"
    let iCfg : Config := { initiator := true, prologue, s := iStatic, e := iE, seeds := seeds 1 }
    let rCfg : Config := { initiator := false, prologue, s := rStatic, e := rE, seeds := seeds 2 }
    let mut i ← IO.ofExcept (Noise.start P iCfg)
    let mut r ← IO.ofExcept (Noise.start P rCfg)
    let want := match v.getObjValAs? (Array String) "messages_hex" with
      | .ok ms => some (ms.map hex)
      | .error _ => none
    let mut sent : Array ByteArray := #[]
    let mut fromInitiator := true
    let mut ok := true
    while ok && !(i.isFinished P && r.isFinished P) do
      let (w, rd) := if fromInitiator then (i, r) else (r, i)
      match HandshakeState.writeMessage P w ByteArray.empty with
      | .error e => t.expect false s!"{ps}: write message {sent.size + 1}: {repr e}"; ok := false
      | .ok (msg, w') =>
        match HandshakeState.readMessage P rd msg with
        | .error e => t.expect false s!"{ps}: read message {sent.size + 1}: {repr e}"; ok := false
        | .ok (pl, rd') =>
          t.expect (pl.size == 0) s!"{ps}: empty payload"
          sent := sent.push msg
          if fromInitiator then i := w'; r := rd' else r := w'; i := rd'
          fromInitiator := !fromInitiator
    unless ok do return
    if let some ms := want then
      t.expect (sent == ms) s!"{ps}: messages byte for byte"
      t.expect (i.handshakeHash == (← hexField v "handshake_hash_hex")) s!"{ps}: handshake hash"
    t.expect (i.handshakeHash == r.handshakeHash) s!"{ps}: both sides agree on the handshake hash"
    t.expect (i.rs == some rStatic.pub && r.rs == some iStatic.pub) s!"{ps}: each learns the other's static key"
    let (k1, k2) ← IO.ofExcept (Noise.splitKeys P i)
    let (k1', k2') ← IO.ofExcept (Noise.splitKeys P r)
    t.expect (k1 == k1' && k2 == k2') s!"{ps}: both sides split the same keys"
    if want.isSome then
      t.expect (ofVector k1 == (← hexField v "k1_hex")) s!"{ps}: k1"
      t.expect (ofVector k2 == (← hexField v "k2_hex")) s!"{ps}: k2"
      let streams ← IO.ofExcept (v.getObjValAs? (Array Json) "stream_keys")
      for s in streams do
        let id ← IO.ofExcept (s.getObjValAs? Nat "stream_id")
        t.expect (ofVector (Noise.streamKey k1 id) == (← hexField s "initiator_to_responder_hex"))
          s!"{ps}: stream {id} key, initiator to responder"
        t.expect (ofVector (Noise.streamKey k2 id) == (← hexField s "responder_to_initiator_hex"))
          s!"{ps}: stream {id} key, responder to initiator"
def handshake (t : Suite) : IO Unit := do
  for v in ← readJson "testdata/handshake.json" do
    let ps ← str v "protocol"
    let inst ← IO.ofExcept (Instance.parse "" ps)
    match Noise.protocol inst with
    | .ok P => handshakeVector t v ps inst P
    | .error e => t.expect false s!"{ps}: {e}"
  -- spec section 3's fixed-input check
  t.expect (byteArrayToHex (ofVector (Noise.streamKey (Vector.replicate 32 1) 1)) ==
    "56afb36214e6c119386e9ff08ec2afc615ed7ca2c7a63372d8674b9645ecff80") "stream key of 0x01 * 32, id 1"

def keyFile (t : Suite) : IO Unit := do
  for v in ← readJson "testdata/keyfile_vectors.json" do
    let scheme ← str v "scheme"
    let kind ← match ← str v "kind" with
      | "nike" => pure KeyFile.KeyKind.nike
      | _ => pure KeyFile.KeyKind.kem
    let priv ← hexField v "private_hex"
    let kdfJ ← IO.ofExcept (v.getObjVal? "kdf")
    let kdf : KeyFile.Kdf := { t := ← IO.ofExcept (kdfJ.getObjValAs? Nat "t"),
                               mKiB := ← IO.ofExcept (kdfJ.getObjValAs? Nat "m_kib"),
                               p := ← IO.ofExcept (kdfJ.getObjValAs? Nat "p") }
    let pass := bytes (← str v "passphrase")
    let key ← IO.ofExcept (KeyFile.Key.ofPrivate kind scheme priv (← str v "comment"))
    t.expect (KeyFile.fingerprint key.scheme key.pub == (← str v "fingerprint")) s!"{scheme}: fingerprint"
    let wantPem ← str v "pem"
    match KeyFile.encryptWith key pass kdf (← hexField v "salt_hex") (← hexField v "nonce_hex") with
    | .error e => t.expect false s!"{scheme}: encrypt: {e}"
    | .ok pem => t.expect (pem == wantPem) s!"{scheme}: key file byte for byte"
    match KeyFile.decrypt wantPem pass with
    | .error e => t.expect false s!"{scheme}: decrypt: {e}"
    | .ok k =>
      t.expect (k.priv == priv && k.pub == key.pub && k.comment == (← str v "comment"))
        s!"{scheme}: decrypts to its key"
    t.expect (KeyFile.decrypt wantPem (bytes "wrong") matches .error _) s!"{scheme}: wrong passphrase refused"
    let pubPem := KeyFile.publicPem key.scheme key.pub
    t.expect (KeyFile.parsePublicPem key.scheme pubPem == .ok key.pub) s!"{scheme}: public PEM round trip"
  -- a changed header is caught like a wrong passphrase
  let key ← IO.ofExcept (KeyFile.Key.ofPrivate .nike "X25519" (hex (String.join (List.replicate 32 "01"))) "c")
  t.expect (key.scheme == "x25519") "scheme names are made canonical"
  let kdf : KeyFile.Kdf := { t := 1, mKiB := 64, p := 1 }
  let salt := hex (String.join (List.replicate 16 "a5"))
  let nonce := hex (String.join (List.replicate 24 "5a"))
  let pem ← IO.ofExcept (KeyFile.encryptWith key ByteArray.empty kdf salt nonce)
  t.expect (KeyFile.decrypt pem ByteArray.empty matches .ok _) "an empty passphrase is a passphrase"
  let body ← IO.ofExcept (Pem.decodeLabel KeyFile.pemLabel pem)
  let .map kvs ← IO.ofExcept (Cbor.decode body) | throw (IO.userError "key file is not a map")
  let changed := kvs.map fun (k, v) => if k.encode == (Cbor.text "comment").encode then (k, .text "d") else (k, v)
  let tampered := Pem.encode KeyFile.pemLabel (Cbor.map changed).encode
  t.expect (KeyFile.decrypt tampered ByteArray.empty matches .error _) "a changed header does not open"
  t.expect (KeyFile.Kdf.check { t := 49 } matches .error _) "t above 48 refused"
  t.expect (KeyFile.Kdf.check { mKiB := 16, p := 4 } matches .error _) "m_kib below 8 * p refused"
  t.expect (KeyFile.Kdf.check { p := 65, mKiB := 1024 } matches .error _) "p above 64 refused"

/-- Whether `r` succeeded with `v`. -/
def okIs {α} [BEq α] (r : Except String α) (v : α) : Bool :=
  match r with
  | .ok x => x == v
  | .error _ => false

def framesVectors (t : Suite) : IO Unit := do
  let j ← IO.ofExcept (Json.parse (← IO.FS.readFile "testdata/frames.json"))
  let table (k : String) : IO (List (String × ByteArray)) := do
    let arr ← IO.ofExcept (j.getObjValAs? (Array Json) k)
    arr.toList.mapM fun v => do pure (← str v "name", ← hexField v "hex")
  let params := hex "a10001"
  let frames : List (String × Mux.Frame) := [
    ("open", .open 1 "session" 2097152 params), ("open_no_params", .open 70000 "file" 65536 .empty),
    ("open_ok", .openOk 1 7 2097152), ("open_err", .openErr 1 2 "no"),
    ("data", .data 1 (bytes "hello")), ("data_empty", .data 1 .empty), ("stderr", .stderr 1 (bytes "warn")),
    ("credit", .credit 1 32768), ("eof", .eof 1), ("eor", .eor 1), ("close", .close 4294967295),
    ("request", .request 1 9 "exec" params), ("reply", .reply 1 9 true .empty),
    ("reply_params", .reply 1 10 false params), ("global", .global 3 "keepalive" .empty),
    ("global_reply", .globalReply 3 false params), ("rekey", .rekey), ("ping", .ping), ("pong", .pong),
    ("echo_ack", .echoAck 1 ((1 : UInt64) <<< 40) ((1 : UInt64) <<< 33))]
  let want ← table "frames"
  t.expect (want.length == frames.length) s!"frames.json has {want.length} frames, the test {frames.length}"
  for (name, f) in frames do
    match want.lookup name with
    | none => t.expect false s!"frames.json has no {name}"
    | some b =>
      t.expect (f.encode == b) s!"frame {name} encodes as Go's"
      t.expect (okIs (Mux.Frame.decode b) f) s!"frame {name} decodes"
  let requests : List (String × Mux.Request) := [
    ("pty", .pty "xterm-256color" 80 24 640 480 [] false), ("pty_no_pixels", .pty "vt100" 80 24 0 0 [] false),
    ("pty_modes", .pty "xterm" 80 24 0 0 [(1, 3), (3, 127), (53, 1), (72, 0), (128, 38400), (129, 38400)] false),
    ("pty_echo_ack", .pty "xterm" 80 24 0 0 [] true), ("env", .env "GIT_PROTOCOL" "version=2"),
    ("shell", .shell), ("exec", .exec "rsync --server --sender . /src"), ("subsystem", .subsystem "file"),
    ("winch", .winch 132 43 0 0), ("signal", .signal "INT"), ("exit_status", .exitStatus 3),
    ("exit_signal", .exitSignal "SEGV" true "boom"), ("exit_signal_bare", .exitSignal "KILL" false "")]
  let want ← table "requests"
  t.expect (want.length == requests.length) s!"frames.json has {want.length} requests, the test {requests.length}"
  for (name, r) in requests do
    match want.lookup name with
    | none => t.expect false s!"frames.json has no request {name}"
    | some b =>
      t.expect (r.encode == b) s!"request {name} encodes as Go's"
      t.expect (okIs (Mux.Request.decode r.name b) r) s!"request {name} decodes"
  for (user, b) in ← table "hello" do
    t.expect (Mux.encodeHello user == .ok b) s!"hello {user.quote} encodes as Go's"
    t.expect (Mux.decodeHello b == .ok user) s!"hello {user.quote} decodes"
  -- decoding follows Go's: absent fields are zero, unknown ones and oversized payloads refused
  t.expect (okIs (Mux.Frame.decode (hex "a2000401a0")) (.data 0 .empty)) "absent fields are zero"
  t.expect (Mux.Frame.decode (hex "a2000701a20001050a") matches .error _) "unknown body field refused"
  t.expect (Mux.Frame.decode (hex "a2001301a0") matches .error _) "unknown kind refused"
  t.expect (Mux.Frame.decode (hex "a2000601a200011b0000000100000000") matches .error _) "credit beyond 32 bits refused"
  t.expect (Mux.Frame.decode (hex "a2000601a200010120") matches .error _) "a negative credit refused"
  t.expect (Mux.Frame.decode (Mux.Frame.data 1 (ByteArray.mk (Array.replicate 32769 0))).encode matches .error _)
    "data beyond 32768 bytes refused"
  t.expect (okIs (Mux.Request.decode "exec" .empty) (.exec "")) "empty params are the zero request"
  t.expect (Mux.decodeHello (hex "a1006164") == .ok "d") "the spec's hello vector"
  t.expect (Mux.decodeHello (hex "a10060") matches .error _) "an empty user is refused"
  let batch := #[Mux.Frame.ping, .data 3 (bytes "x"), .close 3]
  t.expect (okIs (Mux.decodeBatch (Mux.encodeBatch batch)) batch) "a record's frames round trip"
  -- records: a rekey on both sides keeps them in step, with the nonce back at 0
  let cs : Record.CipherState := { cipher := .chaChaPoly, k := Vector.replicate 32 7 }
  let (c1, s1) ← IO.ofExcept ((cs.encrypt (bytes "one")).mapError IO.userError)
  let (p1, r1) ← IO.ofExcept ((cs.decrypt c1).mapError IO.userError)
  t.expect (p1 == bytes "one" && s1.n == 1 && r1.n == 1) "a record opens under the peer's state"
  let (s2, r2) := (s1.rekey, r1.rekey)
  t.expect (s2.n == 0 && s2.k != s1.k && s2.k == r2.k) "rekey changes the key and resets the nonce"
  let (c2, _) ← IO.ofExcept ((s2.encrypt (bytes "two")).mapError IO.userError)
  t.expect ((r2.decrypt c2).map (·.1) == .ok (bytes "two")) "records open after both rekey"
  t.expect (r1.decrypt c2 matches .error _) "a record under the new key does not open under the old"

def run : IO Nat := do
  let t ← Suite.new "vectors"
  xchacha t
  base64 t
  instances t
  cbor t
  handshake t
  keyFile t
  framesVectors t
  t.finish

end Tests.Vectors
