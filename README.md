# noiseshell_lean

This README is for a contributor who wants to build the Lean 4 implementation of noisesh, follow
its port to the noisesh specification, or check it against the Go and Rust implementations.

noiseshell_lean is the Lean 4 implementation of noisesh, a remote shell whose only security layer
is a post-quantum Noise handshake. It is being ported to the wire and on-disk formats of the Go
reference implementation, [noiseshell_go](https://github.com/katzenpost/noiseshell_go), and does
not speak them yet.

## Is it for you?

Only for reading, contributing and testing. It has three of noisesh's four programs: `noisesh`,
`noiseshd` and `noisesh-keygen`; there is no `noisesh-agent`. They run exec and interactive shell
sessions, with or without a pty, returning the remote command's exit status, over QUIC (via
[lean_quic](https://github.com/katzenpost/lean_quic)) or TCP, and each side authenticates the
other by its static public key.

Their sessions use this implementation's own protocol and key formats, which predate the
specification, so `noisesh` and `noiseshd` work only with each other, not with noiseshell_go or
[noiseshell_rust](https://github.com/katzenpost/noiseshell_rust). The spec's key files,
protocol files and known hosts are here: `noisesh-keygen key`, `protocol` and `host add` write
and read them as Go's and Rust's do, but `noisesh` and `noiseshd` do not use them yet. They have
no SOCKS transport, no port forwarding, no file mode, no connection master, no agent, no
privilege separation and not the ssh flags that rsync and git use. There is no security review.
If you need a remote shell today, use [OpenSSH](https://www.openssh.com/).

## Fastest path

Requires [elan](https://github.com/leanprover/elan), a C compiler and git; on FreeBSD, read
[docs/building.md](docs/building.md) first. The first build compiles the dependencies other than
Mathlib and takes a while.

```sh
git clone https://github.com/katzenpost/noiseshell_lean
cd noiseshell_lean
lake exe cache get                # Mathlib's prebuilt files
make build
export PATH=$PWD/.lake/build/bin:$PATH

# A server and a client as your own user, with their keys in a scratch home.
export HOME=$(mktemp -d)
noisesh-keygen -C client -N ""
noisesh-keygen --host
cp ~/.noisesh/id.pub ~/.noisesh/authorized_keys
noisesh-keygen -H 127.0.0.1:2222 > ~/.noisesh/known_hosts
noiseshd --listen 127.0.0.1:2222 & sleep 1
noisesh 127.0.0.1 uname -a        # over QUIC; --tcp-listen and --tcp for TCP
```

[docs/usage.md](docs/usage.md) describes the key files, known hosts and every option.

## Map

- `Noisesh/Protocol.lean`: the Noise instance (`pqXX` over cryptlib's hedged ML-KEM-768 + X25519,
  ChaCha20-Poly1305, BLAKE2s) and its constants.
- `Noisesh/Handshake.lean`, `Noisesh/Secure.lean`: the handshake a message at a time, and sealing
  and opening session messages.
- `Noisesh/Bytes.lean`, `Noisesh/Codec.lean`, `Noisesh/Frame.lean`, `Noisesh/Msg.lean`,
  `Noisesh/Msg/Proofs.lean`: sized byte types, codecs with their round-trip laws, frames and
  session messages.
- `Noisesh/Session.lean`, `Noisesh/Server.lean`, `Noisesh/Client.lean`: which messages each side
  accepts when, and the server and client ends of a session.
- `Noisesh/Keys.lean`, `Noisesh/Passphrase.lean`: key files, Argon2id passphrases, known hosts
  and authorized keys.
- `Noisesh/Net.lean`, `Noisesh/Udp.lean`, `Noisesh/Quic.lean`, `Noisesh/QuicId.lean`: TCP, batched
  UDP sockets, QUIC over lean_quic, and the host's ML-DSA-65 QUIC identity.
- `Noisesh/FFI.lean`, `c/noisesh_ffi.c`: the C shim for processes, ptys, terminals, syslog and
  sockets.
- `Noisesh/Instance.lean`: protocol instances and their Noise protocol strings, with hpqc's scheme
  names.
- `Noisesh/Schemes.lean`, `Noisesh/Noise.lean`: the hpqc schemes run here (`x25519`,
  `MLKEM768-X25519`) and the spec's `XX` and `pqXX` handshakes over uproar, with their prologue,
  Split keys and per-stream keys.
- `Noisesh/KeyFile.lean`, `Noisesh/XChaCha.lean`, `Noisesh/Cbor.lean`, `Noisesh/Pem.lean`,
  `Noisesh/Base64.lean`: the spec's key files and fingerprints, and what they are built from:
  XChaCha20-Poly1305 over Cryptlib's ChaCha20, deterministic CBOR, PEM and base64.
- `Noisesh/Mux/Frame.lean`, `Noisesh/Mux/Request.lean`: the spec's frames, session request
  bodies and hello, encoded and decoded as Go's are.
- `Noisesh/Record.lean`: transport cipher states with the spec's rekey, length-prefixed records,
  and the handshake over a byte stream.
- `Noisesh/Mux/Chan.lean`, `Noisesh/Mux/Core.lean`, `Noisesh/Mux/Inband.lean`: the in-band
  multiplexer: a channel's lifecycle (a port of Go's `chanfsm`), the multiplexer as a pure state
  machine (ids, windows and credit, half-close, requests, echo markers), and its run over a
  connection.
- `Noisesh/Toml.lean`, `Noisesh/Config.lean`: a strict TOML reader and the spec's files: protocol
  files, `known_hosts.toml`, `authorized.toml`, `config.toml`, `noiseshd.toml` and host lines.
- `Noisesh/Cli/Key.lean`, `Noisesh/Cli/Protocol.lean`: `noisesh-keygen key`, `protocol` and
  `host add`, with noiseshell_go's subcommands and flags.
- `Main/`: `noisesh`, `noiseshd` and `noisesh-keygen`.
- `Tests/`: unit tests, the spec's vectors (`Vectors.lean`,
  `ChannelVectors.lean`), programs that must not compile
  (`Rejects.lean`), the axioms of the main results (`Axioms.lean`), the pty end-to-end driver and
  the interop peer (`InteropPeer.lean`).
- `testdata/`: noiseshell_go's test vectors, with their provenance.
- `interop/`: scripts that check this implementation against noiseshell_go and noiseshell_rust
  checkouts, and the Go programs they build there (`interop/go/`).
- `scripts/`: the end-to-end tests and the axiom check.
- `bench/`: benchmarks of the per-message work, a Lake project of its own.
- `dist/noiseshd.service`: a systemd unit.
- `docs/`: [building](docs/building.md), [usage](docs/usage.md) and the
  [laws carried in types](docs/types.md).

## Specification

The source of truth is noiseshell_go's
[docs/spec](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md) and its
design, [docs/PLAN.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/PLAN.md), whose
section 13 has all three implementations checked against shared test vectors and a live interop
matrix. This implementation follows it for protocol strings, the handshake, key files, frames,
records and the in-band multiplexer so far; `noisesh` and `noiseshd` do not use them yet.

## Status and compatibility

Pre-alpha, version 0.2.0 in `lakefile.lean`; no release has been published. Built with Lean
4.36.0 against pinned commits of [uproar](https://github.com/katzenpost/uproar) (Noise),
lean_quic (QUIC, with lean_tls for TLS 1.3) and [Cryptlib](https://github.com/katzenpost/cryptlib)
(the primitives); `lakefile.lean` names them.

- **Platforms:** Linux, FreeBSD and the other BSDs, and macOS. Not Windows. CI builds and runs
  the unit tests, the axiom check and the interop scripts on Ubuntu.
- **Spec layers done:** protocol strings (spec section 1), the `XX` and `pqXX` handshakes over
  `x25519` and `MLKEM768-X25519` with their prologue and per-stream keys (sections 2 and 3), and
  key files and fingerprints (section 7), as a library and `noisesh-keygen key`; the client and
  server files and host lines (section 9), as a library and `noisesh-keygen protocol` and `host
  add`; frames, session
  request bodies, the hello, records over a byte stream and the in-band multiplexer (sections 2
  and 4.1), as a library. Not yet: the native (QUIC) multiplexer, the send clock's batching
  (frames leave as soon as they are made), sending `rekey`, and the session, forwarding and file
  channels.
  Other hpqc schemes are named and parsed but not run.
- **Wire and files of `noisesh` and `noiseshd`:** still their own. Their handshake is `pqXX`
  with a hedged ML-KEM-768 + X25519 KEM and BLAKE2s, where the spec's is
  `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b`, with a prologue derived from that string and a
  hello payload. Session messages are a tag byte and fields, sealed in Noise messages behind a
  16-bit length, not the spec's CBOR frames and channels. A QUIC connection
  carries one stream and authenticates the server a second time with an ML-DSA-65 certificate,
  where the spec has a stream per channel and binds the handshake to the TLS exporter. Their key
  files, known hosts and authorized keys have formats of their own, not the spec's PEM and TOML.
- **Interoperates with:** noiseshell_go (commit `28e2379`) and noiseshell_rust (`c0169e0`):
  - key files, protocol files and host lines: `interop/keyfile-interop.sh` has each
    `noisesh-keygen` write keys that the other two read and re-encrypt, with the same public key
    and fingerprints in all three; write protocol files that all three show as the same protocol
    string; and `host add` a line Go's `noiseshd host-line` prints, reporting the same pin.
    noiseshell_rust at that commit keeps its files under the XDG directories, not the spec's
    `~/.noisesh`, so the script compares the files, not where each puts them;
  - the handshake and the in-band multiplexer: `interop/session-interop.sh` runs live `XX` and
    `pqXX` handshakes over TCP with each implementation in each role, each followed by the
    exchange Go's and Rust's interop peers run (3 MiB echoed through credit windows, a request
    and reply, a ping, a close). With the AES-GCM suites it runs only the handshake, with Go:
    Cryptlib's AES-GCM is too slow for that exchange within the peers' 60 s deadline;
  - not yet: sessions between `noisesh` and `noiseshd` of different implementations.
- **Test vectors:** noiseshell_go's `noise/testdata/handshake.json` (both `XX` transcripts byte
  for byte; the `pqXX` entry's static keys and prologue) and `keyfile/testdata/vectors.json`
  (both key files byte for byte), copied into `testdata/`; every frame kind, request body and the
  hello as Go's encoder writes them (`testdata/frames.json`); 17 of the 19 channel frame
  sequences of Go's `testdata/interop/channel.json` (the two that need the session server wait
  for it); the spec's fixed vectors of sections 2 to 4; draft-irtf-cfrg-xchacha's HChaCha20 and
  XChaCha20-Poly1305 vectors.
  `testdata/README.md` says what each checks.

The port goes in steps: key files, protocol strings and noiseshell_go's handshake vectors byte
for byte, then frames, the in-band multiplexer and live sessions with Go and Rust over TCP (done);
then QUIC (its TLS exporter and an unpinned server key need lean_tls changes); then `noisesh`
and `noiseshd` on the spec, with exec, pty and exit status, and the end-to-end scenarios; then
the agent, privilege separation, forwarding, file mode and predictive echo. This section changes
with each step.

## Testing

    make test          # unit tests; building them also checks Tests/Rejects.lean and Tests/Axioms.lean
    make axioms        # the proofs use only Lean's own axioms
    make pipe-test     # a file sent through noisesh to a local noiseshd arrives intact (SIZE=bytes)
    make pty-test      # an interactive session on a pseudo-terminal, and the passphrase prompt
    make signal-test   # SIGTERM handling in noisesh and noiseshd

The end-to-end tests run over QUIC; set `TRANSPORT=tcp` to run them over TCP. `noisesh-test
vectors` runs only the vector suite (any suite names select those suites).

    interop/vectors.sh ../noiseshell_go                                   # testdata/ is Go's
    interop/keyfile-interop.sh ../noiseshell_go [../noiseshell_rust]     # key, protocol files, host lines
    interop/session-interop.sh ../noiseshell_go [../noiseshell_rust]     # live sessions, needs Go

`vectors.sh` and `session-interop.sh` copy small Go programs into the checkout's `cmd/`, so point
them at a scratch checkout. CI runs them against the commits pinned in
`.github/workflows/lean_action_ci.yml`.

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour follows noiseshell_go's
specification; a change there starts in noiseshell_go.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
