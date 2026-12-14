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

They speak this implementation's own protocol and key formats, which predate the specification,
so they work only with each other, not with noiseshell_go or
[noiseshell_rust](https://github.com/katzenpost/noiseshell_rust). They have no config files, no
SOCKS transport, no port forwarding, no file mode, no connection master, no agent, no privilege
separation and not the ssh flags that rsync and git use. There is no security review. If you need
a remote shell today, use [OpenSSH](https://www.openssh.com/).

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
- `Main/`: `noisesh`, `noiseshd` and `noisesh-keygen`.
- `Tests/`: unit tests, programs that must not compile (`Rejects.lean`), the axioms of the main
  results (`Axioms.lean`) and the pty end-to-end driver.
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
matrix. This implementation does not follow it yet.

## Status and compatibility

Pre-alpha, version 0.2.0 in `lakefile.lean`; no release has been published. Built with Lean
4.36.0 against pinned commits of [uproar](https://github.com/katzenpost/uproar) (Noise),
lean_quic (QUIC, with lean_tls for TLS 1.3) and [Cryptlib](https://github.com/katzenpost/cryptlib) (the
primitives); `lakefile.lean` names them.

- **Platforms:** Linux, FreeBSD and the other BSDs, and macOS. Not Windows. CI builds and runs
  the unit tests and the axiom check on Ubuntu.
- **Wire and files:** its own, not the specification's. The handshake is `pqXX` with a hedged
  ML-KEM-768 + X25519 KEM and BLAKE2s, where the spec's is
  `Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b`, with a prologue derived from that string and a
  hello payload. Session messages are a tag byte and fields, sealed in Noise messages behind a
  16-bit length, not the spec's CBOR frames and channels. A QUIC connection
  carries one stream and authenticates the server a second time with an ML-DSA-65 certificate,
  where the spec has a stream per channel and binds the handshake to the TLS exporter. Key files,
  known hosts and authorized keys have formats of their own, not the spec's PEM and TOML.
- **Interoperates with:** itself only. Not with noiseshell_go or noiseshell_rust, in either
  direction.
- **Test vectors:** none of the spec's are checked yet.

The port goes in steps: key files, protocol strings and noiseshell_go's
handshake vectors byte for byte; then frames and channels against Go's vectors, with live
handshake and session interop against Go and Rust over tcp and quic in CI; then sessions and the
end-to-end scenarios; then the agent, privilege separation, forwarding, file mode and predictive
echo. This section changes with each step.

## Testing

    make test          # unit tests; building them also checks Tests/Rejects.lean and Tests/Axioms.lean
    make axioms        # the proofs use only Lean's own axioms
    make pipe-test     # a file sent through noisesh to a local noiseshd arrives intact (SIZE=bytes)
    make pty-test      # an interactive session on a pseudo-terminal, and the passphrase prompt
    make signal-test   # SIGTERM handling in noisesh and noiseshd

The end-to-end tests run over QUIC; set `TRANSPORT=tcp` to run them over TCP.

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour follows noiseshell_go's
specification; a change there starts in noiseshell_go.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
