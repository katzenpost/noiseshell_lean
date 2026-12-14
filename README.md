# noiseshell_lean

This README is for a contributor who wants to build the Lean 4 implementation of noisesh, follow
its port to the noisesh specification, or check it against the Go and Rust implementations.

noiseshell_lean is the Lean 4 implementation of noisesh, a remote shell whose only security layer
is a post-quantum Noise handshake. It speaks the wire and on-disk formats of the Go reference
implementation, [noiseshell_go](https://github.com/katzenpost/noiseshell_go), over TCP, and is
being ported to the rest of them.

## Is it for you?

Only for reading, contributing and testing. It has three of noisesh's four programs: `noisesh`,
`noiseshd` and `noisesh-keygen`; there is no `noisesh-agent`. They run exec and interactive
shell sessions, with or without a pty, with the remote exit status, and TCP port forwarding
(`-L`, `-R`, `-D`), and `noiseshd` serves file mode, all over TCP, using the spec's key files,
protocol files, known hosts and authorized keys. `noisesh` and `noiseshd` work with
noiseshell_go's and [noiseshell_rust](https://github.com/katzenpost/noiseshell_rust)'s, each
against the others.

There is no QUIC or SOCKS transport, no `noisesh file` client yet, no connection master, no
agent, no privilege separation, no predictive echo, and no terminal modes from the client; the
ssh flags are a subset. There is no security review. If you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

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
export NOISESH_HOME=$(mktemp -d)  # a scratch home for the files below

# Server: a host key, a protocol file and a config with one TCP listener.
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out $NOISESH_HOME/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out $NOISESH_HOME/pq.toml
cat > $NOISESH_HOME/noiseshd.toml <<EOT
host_key = "$NOISESH_HOME/host_key"
[[listener]]
transport = "tcp"
listen    = "127.0.0.1:7447"
protocol  = "pq.toml"
EOT
noiseshd --config $NOISESH_HOME/noiseshd.toml & sleep 2

# Client: an identity the server authorizes, and the server pinned.
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --no-passphrase
printf '[[key]]\nfile = "keys/id_mlkem768-x25519.pub"\n' > $NOISESH_HOME/authorized.toml
noiseshd host-line --config $NOISESH_HOME/noiseshd.toml | noisesh-keygen host add - --name pq
printf '[defaults]\nprotocol = "pq"\n' > $NOISESH_HOME/config.toml
noisesh 127.0.0.1 uname -a
```

[docs/usage.md](docs/usage.md) describes the files and every option.

## Map

- `Main/`: `noisesh`, `noiseshd` and `noisesh-keygen`.
- `Noisesh/Instance.lean`: protocol instances and their Noise protocol strings, with hpqc's scheme
  names.
- `Noisesh/Schemes.lean`, `Noisesh/Noise.lean`: the hpqc schemes run here (`x25519`,
  `MLKEM768-X25519`) and the spec's `XX` and `pqXX` handshakes over uproar, with their prologue,
  Split keys and per-stream keys.
- `Noisesh/KeyFile.lean`, `Noisesh/XChaCha.lean`, `Noisesh/Cbor.lean`, `Noisesh/Pem.lean`,
  `Noisesh/Base64.lean`: the spec's key files and fingerprints, and what they are built from:
  XChaCha20-Poly1305 over Cryptlib's ChaCha20, deterministic CBOR, PEM and base64.
- `Noisesh/Toml.lean`, `Noisesh/Config.lean`: a strict TOML reader and the spec's files: protocol
  files, `known_hosts.toml`, `authorized.toml`, `config.toml`, `noiseshd.toml` and host lines.
- `Noisesh/Mux/Frame.lean`, `Noisesh/Mux/Request.lean`: the spec's frames, session request
  bodies and hello, encoded and decoded as Go's are.
- `Noisesh/Record.lean`: transport cipher states with the spec's rekey, length-prefixed records,
  and the handshake over a byte stream.
- `Noisesh/Mux/Chan.lean`, `Noisesh/Mux/Core.lean`, `Noisesh/Mux/Inband.lean`: the in-band
  multiplexer: a channel's lifecycle (a port of Go's `chanfsm`), the multiplexer as a pure state
  machine (ids, windows and credit, half-close, requests, echo markers), and its run over a
  connection.
- `Noisesh/Conn.lean`: dialing with the host key policy, accepting with the hello, authorization
  with strict modes, and `refused`.
- `Noisesh/Sess/Server.lean`, `Noisesh/Sess/Client.lean`: the `session` channel: exec and shell,
  pty, env, signals and exit status.
- `Noisesh/Forward.lean`: TCP port forwarding: `direct_tcp`, `tcpip_forward` and
  `forwarded_tcp`, the client's `-L`, `-R` and `-D` (SOCKS5) and the server's policy.
- `Noisesh/FileMode/`: file mode (section 6): `Wire.lean`, its frames, requests, replies and
  attributes; `Server.lean`, the server of a `file` channel; `Sys.lean` and `c/noisesh_filemode.c`,
  its system calls, every name resolved beneath a directory descriptor.
- `Noisesh/Cli/`: `noisesh-keygen key`, `protocol` and `host add`, with noiseshell_go's
  subcommands and flags.
- `Noisesh/FFI.lean`, `c/noisesh_ffi.c`: the C shim for processes, ptys, terminals, syslog, file
  modes and sockets.
- The earlier protocol, which the programs no longer speak, with its tests and its
  [laws in types](docs/types.md): `Noisesh/Protocol.lean`, `Handshake.lean`, `Secure.lean`,
  `Bytes.lean`, `Codec.lean`, `Frame.lean`, `Msg.lean`, `Msg/Proofs.lean`, `Session.lean`,
  `Server.lean`, `Client.lean`, `Keys.lean`, `Udp.lean`, `Quic.lean`, `QuicId.lean`, and
  `noisesh-keygen`'s flags without a subcommand. They go once QUIC is on the spec too.
- `Tests/`: unit tests, the spec's vectors (`Vectors.lean`, `ChannelVectors.lean`), programs
  that must not compile (`Rejects.lean`), the axioms of the main results (`Axioms.lean`) and the
  interop peer (`InteropPeer.lean`).
- `testdata/`: noiseshell_go's test vectors, with their provenance.
- `interop/`: scripts that check this implementation against noiseshell_go and noiseshell_rust
  checkouts, and the Go programs they build there (`interop/go/`).
- `scripts/`: the axiom check.
- `bench/`: benchmarks of the earlier protocol's per-message work, a Lake project of its own.
- `dist/noiseshd.service`: a systemd unit.
- `docs/`: [building](docs/building.md) and [usage](docs/usage.md).

## Specification

The source of truth is noiseshell_go's
[docs/spec](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md) and its
design, [docs/PLAN.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/PLAN.md), whose
section 13 has all three implementations checked against shared test vectors and a live interop
matrix.

## Status and compatibility

Pre-alpha, version 0.2.0 in `lakefile.lean`; no release has been published. Built with Lean
4.36.0 against pinned commits of [uproar](https://github.com/katzenpost/uproar) (Noise),
[lean_quic](https://github.com/katzenpost/lean_quic) (QUIC, with lean_tls for TLS 1.3; used only
by the earlier protocol) and [Cryptlib](https://github.com/katzenpost/cryptlib) (the
primitives); `lakefile.lean` names them.

- **Platforms:** Linux, FreeBSD and the other BSDs, and macOS. Not Windows. CI builds and runs
  the unit tests, the axiom check, the end-to-end tests and the interop scripts on Ubuntu.
- **Spec done:**
  - protocol strings (section 1);
  - the `XX` and `pqXX` handshakes over `x25519` and `MLKEM768-X25519`, with their prologue, the
    hello and per-stream keys (sections 2 and 3); other hpqc schemes are named and parsed but not
    run;
  - records, frames and the in-band multiplexer (section 4.1);
  - the `session` channel: exec, shell, pty, `env`, `signal`, `winch`, exit status (section 5.1);
  - TCP port forwarding: `direct_tcp`, `forwarded_tcp`, `tcpip_forward` and
    `cancel_tcpip_forward`, with the `[forwarding]` policy (section 5.2);
  - file mode's server: every operation of section 6, with the `[file]` root, read-only mode
    and allow and deny lists; names are resolved with `O_RESOLVE_BENEATH` on FreeBSD,
    `openat2(RESOLVE_BENEATH)` on Linux and `O_NOFOLLOW` elsewhere;
  - key files and fingerprints (section 7);
  - the client and server files and host lines (section 9);
  - `noisesh` and `noiseshd` over TCP, with `StrictHostKeyChecking`, strict modes and `refused`.
- **Not yet:**
  - QUIC: Go's QUIC transport binds the handshake to a TLS exporter and has the client accept
    the server's fresh certificate unpinned; lean_tls has neither yet;
  - SOCKS, the native multiplexer, the send clock's batching (frames leave as soon as they are
    made), sending `rekey` after 1 GiB;
  - terminal modes from the `pty` request (the server's pty keeps its defaults);
  - the `noisesh file` client (Go's and Rust's are what the interop script runs against the
    server);
  - the agent, privilege separation, the connection master and predictive echo.
- **Interoperates with:** noiseshell_go (commit `28e2379`) and noiseshell_rust (`c0169e0`):
  - `noisesh` and `noiseshd` with Go's and Rust's: `interop/e2e-interop.sh` runs each of the
    three clients against each server over TCP (Go's and Rust's in one process and
    privilege-separated, and this one's): stdout, stderr and exit status, stdin, 3 MB through
    `cat`, a signal, a pty, `SendEnv`, a refused client, the host key policies, `-L`, `-R`
    and `-D` (SOCKS5) forwards carrying bytes both ways, and Go's and Rust's `noisesh file`
    (`mkdir`, `put` and `get` of 3 MB, `ls`, `stat`, `put -r` and `get -r` of a tree, `rm -r`,
    and a symlink out of the root refused) against every server.
    noiseshell_rust at its pinned commit reads an older layout of the files (under the XDG
    directories, with a `protocols` directory and inline authorized keys) than the spec's
    `~/.noisesh`, so the script gives its client and server those files, made from the same
    keys;
  - the handshake and the in-band multiplexer with Go's and Rust's: `interop/session-interop.sh`
    runs live `XX` and `pqXX` handshakes with each implementation in each role, each followed by
    the exchange Go's and Rust's interop peers run (3 MiB echoed through credit windows, a request
    and reply, a ping, a close). With the AES-GCM suites it runs only the handshake, with Go:
    Cryptlib's AES-GCM is too slow for that exchange within the peers' 60 s deadline;
  - key files, protocol files and host lines with Go's and Rust's: `interop/keyfile-interop.sh`
    has each `noisesh-keygen` write keys that the other two read and re-encrypt, protocol files
    that all three show as the same protocol string, and `host add` a line Go's `noiseshd
    host-line` prints.
- **Test vectors:** noiseshell_go's `noise/testdata/handshake.json` (both `XX` transcripts byte
  for byte; the `pqXX` entry's static keys and prologue) and `keyfile/testdata/vectors.json`
  (both key files byte for byte), copied into `testdata/`; every frame kind, request body and the
  hello as Go's encoder writes them (`testdata/frames.json`); 17 of the 19 channel frame
  sequences of Go's `testdata/interop/channel.json` (the two that run the session server are not
  replayed yet); the spec's fixed vectors of sections 2 to 4; draft-irtf-cfrg-xchacha's HChaCha20
  and XChaCha20-Poly1305 vectors. `testdata/README.md` says what each checks.

This section changes as the port goes on: the `noisesh file` client next, QUIC once lean_tls
has what it needs, then the agent, privilege separation and predictive echo.

## Testing

    make test          # unit tests; building them also checks Tests/Rejects.lean and Tests/Axioms.lean
    make axioms        # the proofs use only Lean's own axioms
    make e2e           # noisesh against noiseshd over TCP

`noisesh-test vectors` runs only the vector suite (any suite names select those suites).

    interop/vectors.sh ../noiseshell_go                                 # testdata/ is Go's
    interop/keyfile-interop.sh ../noiseshell_go [../noiseshell_rust]   # key, protocol files, host lines
    interop/session-interop.sh ../noiseshell_go [../noiseshell_rust]   # live handshakes and mux sessions
    interop/e2e-interop.sh ../noiseshell_go [../noiseshell_rust]       # every noisesh against every noiseshd

`vectors.sh` and `session-interop.sh` copy small Go programs into the checkout's `cmd/`, so point
them at a scratch checkout. CI runs them against the commits pinned in
`.github/workflows/lean_action_ci.yml`.

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour follows noiseshell_go's
specification; a change there starts in noiseshell_go.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
