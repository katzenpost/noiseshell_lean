# Using noisesh, noiseshd and noisesh-keygen

How to run this implementation's three programs as they are today. Their key files, known hosts
and wire protocol are this implementation's own, not yet those of the
[noisesh specification](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md),
so they work only with each other; see the README's
[status](../README.md#status-and-compatibility).

## Keys

Everything lives in `~/.noisesh/`:

| File                               | Who uses it | What it holds                                  |
|------------------------------------|-------------|------------------------------------------------|
| `id.private`, `id.pub`             | `noisesh`   | your private key and its public half           |
| `known_hosts`                      | `noisesh`   | the host keys of servers you have connected to |
| `host_key.private`, `host_key.pub` | `noiseshd`  | the server's private key and its public half   |
| `authorized_keys`                  | `noiseshd`  | public keys allowed to log in, one per line    |

noiseshell_go and noiseshell_rust keep their files in `~/.noisesh/` too, under other names and in
other formats. They do not read these files, and these programs do not read theirs.

Private key file names always end in `.private`, and the public half sits beside it as `.pub`.
`noisesh`, `noiseshd` and `noisesh-keygen -p` refuse a private key file with any other name.

Private key files must be readable by their owner only. `noisesh-keygen` creates them that way,
and both programs refuse to use a key file that anyone else can read.

On the client, make your key:

    noisesh-keygen -C alice@laptop

This asks for a passphrase, writes `~/.noisesh/id.private` and `~/.noisesh/id.pub`, and prints the
key's fingerprint. Use `-f path` to write somewhere else; `-f work` and `-f work.private` both mean
`work.private` and `work.pub`.

The passphrase encrypts the private key, and `noisesh` asks for it each time it connects, on the
terminal with echo off, allowing three tries. Leaving it empty stores the key unencrypted.
`-N passphrase` sets it without asking, for scripts (`-N ""` for none). To change or remove the
passphrase of an existing key:

    noisesh-keygen -p                    # ~/.noisesh/id.private, or -f path

An encrypted key file is 96 bytes: an 8-byte format header, the Argon2id parameters `m`, `t` and
`p`, a 16-byte salt, a 12-byte nonce and the 32-byte seed sealed with ChaCha20-Poly1305
(`Noisesh/Keys.lean` gives the exact layout). The cipher key is Argon2id (RFC 9106) of the
passphrase and the salt, with `m` KiB of memory, `t` passes and `p` lanes, each stored as a 32-bit
little-endian number. `noisesh-keygen` uses 64 MiB, 2 passes and 1 lane, about a second to
unlock. The header before the ciphertext is authenticated too, so a changed parameter is caught
like a wrong passphrase. An unencrypted key file is the bare 32-byte seed.

On the server, as the account people will log in to, make a host key and authorize your client:

    noisesh-keygen --host
    cat id.pub >> ~/.noisesh/authorized_keys      # the client's id.pub, copied over

`--host` writes `~/.noisesh/host_key.private` and never asks for a passphrase. Host keys are
never encrypted, so a server can start on its own after a reboot. `noiseshd` refuses an encrypted
key.

A public key line looks like `noisesh-mlkem768hx25519 <hex> [comment]`. A host's adds its QUIC
pin after the key, `quic-mldsa65=<hex>`: the SHA-256 of the SubjectPublicKeyInfo of the host's
ML-DSA-65 key, which is derived from the host key, so one file holds both. To give clients a
ready known-hosts line for this server, see [Known hosts](#known-hosts).

### noisesh-keygen

    noisesh-keygen [-f keyfile] [-C comment] [-N passphrase]   # a client key
    noisesh-keygen --host [-f keyfile] [-C comment]            # a host key
    noisesh-keygen -p [-f keyfile] [-N passphrase]             # change a client key's passphrase
    noisesh-keygen -H host:port [-f keyfile]                   # print a known-hosts line

| Option          | What it does                                                                   |
|-----------------|--------------------------------------------------------------------------------|
| `-f keyfile`    | the key file; `.private` is added if missing. Default `~/.noisesh/id.private`, or `~/.noisesh/host_key.private` with `--host` and `-H` |
| `-C comment`    | comment written after the public key                                           |
| `-N passphrase` | the new passphrase, without asking; `""` for none                              |
| `-p`            | change or remove the passphrase of an existing client key                      |
| `--host`        | make a host key: never encrypted, never asks                                   |
| `-H host:port`  | print a hashed known-hosts line for the key's `.pub`, with its QUIC pin        |

`noisesh-keygen` never overwrites an existing key file.

The spec's files, which `noisesh` and `noiseshd` do not use yet, have subcommands of their own,
with noiseshell_go's flags: `noisesh-keygen key new|pub|fingerprint|passwd`, `protocol
new|show|import` and `host add`. noiseshell_go's
[docs/setup.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/setup.md) describes
them.

## Run the server

    noiseshd --listen 0.0.0.0:2222

| Option                   | What it does                                                  | Default                   |
|--------------------------|---------------------------------------------------------------|---------------------------|
| `--listen addr:port`     | QUIC (UDP) address to listen on; repeat it for several, e.g. `--listen 127.0.0.1:2222 --listen [::1]:2222` | `0.0.0.0:2222`, unless `--tcp-listen` is given |
| `--tcp-listen addr:port` | TCP address to listen on; repeat it for several               | none                      |
| `--host-key path`        | the server's private key, ending in `.private`                | `~/.noisesh/host_key.private` |
| `--authorized-keys path` | public keys allowed to log in                                 | `~/.noisesh/authorized_keys` |
| `--syslog`               | log to syslog instead of stderr                               | off                       |

On Linux, `--listen [::]:2222` accepts both IPv4 and IPv6. Don't combine it with `0.0.0.0:2222`:
the second bind fails, and `noiseshd` then exits with an error.

`noiseshd` logs clients in as the user it runs as, starting that user's shell from `$SHELL` or
the passwd entry, in their home directory. Run one `noiseshd` per account that should accept
logins. The session's environment holds:

- `HOME`, `USER`, `LOGNAME`, `SHELL` and a basic `PATH`
- `TERM`, when the client asked for a terminal
- `NOISESH_CLIENT`, the client's address

A client must finish the handshake within 30 seconds. A QUIC connection that opens no stream
within 30 seconds of its QUIC handshake is closed.

On SIGTERM or SIGINT, `noiseshd`:

1. stops accepting connections
2. sends SIGHUP to every session's processes
3. gives them 5 seconds to exit, so clients get their exit status (over QUIC, also time for the
   clients to receive the rest of their sessions)
4. kills whatever is left
5. exits 0

### systemd

`dist/noiseshd.service` runs `noiseshd` as a system service:

    install -m 644 dist/noiseshd.service /etc/systemd/system/
    # set User= to the account to log clients in to
    systemctl daemon-reload
    systemctl enable --now noiseshd

Logs go to the journal: `journalctl -u noiseshd`.

## Use the client

    noisesh [-i key] [-t|-T] [-p port] [--tcp] host [command...]

    noisesh server.example.org                  # interactive shell
    noisesh -p 2200 server.example.org uptime   # run one command
    noisesh server.example.org 'cat > backup.tar' < backup.tar

| Option    | What it does                                                                      |
|-----------|-----------------------------------------------------------------------------------|
| `-i key`  | private key to use, ending in `.private`; default `~/.noisesh/id.private`         |
| `-t`      | ask for a terminal (PTY) on the server                                            |
| `-T`      | don't ask for a terminal                                                          |
| `-p port` | server port; default `2222`                                                       |
| `--tcp`   | connect over TCP instead of QUIC                                                  |

With neither `-t` nor `-T`, you get a terminal when stdin is a terminal and no command is given,
and plain pipes otherwise. The pipe mode keeps stdout and stderr separate and is safe for binary
data. With a terminal:

- your terminal is in raw mode for the session
- window size changes are passed to the server
- Ctrl-C reaches the remote program

`noisesh` exits with:

- the remote command's exit code
- 128 + the signal number if it was killed by a signal
- 255 if the connection failed, or the key's passphrase was wrong three times. Over QUIC, a
  server whose process dies is noticed within about 6 seconds, when its host answers `noisesh`'s
  next packet with a port unreachable that a PING then confirms; a server whose host or network
  vanishes is noticed after 30 seconds of silence.
- 143 if `noisesh` itself got SIGTERM; your terminal is restored first and the remote side is
  hung up

### Known hosts

`~/.noisesh/known_hosts` records the key of every server you trust, one per line:

    |b2|<salt>|<hash> noisesh-mlkem768hx25519 <hex> quic-mldsa65=<hex>
    server.example.org:2222 noisesh-mlkem768hx25519 <hex>

The first field names the server as `host:port`, written exactly as you type it on the command
line, with the port (`noisesh -p 2200 server` is `server:2200`). It is either:

- **hashed:** the BLAKE2s hash of `host:port`, keyed with a random 32-byte salt, both in hex.
  This is what `noisesh` and `noisesh-keygen` write, so the file doesn't reveal which servers you
  use.
- **plain:** `host:port` in plain text. `noisesh` reads these too.

Blank lines and lines starting with `#` are ignored.

Over QUIC, `noisesh` needs the server's QUIC pin before it sends anything, so it connects only to
a `host:port` whose line has one, and refuses a server that presents another key. Add the line
with `noisesh-keygen -H`, below. A line without a pin works with `--tcp` only.

Over TCP, the first time you connect to a `host:port` that isn't in the file, `noisesh` shows the
server's key fingerprint and asks whether to trust it. Answering `yes` adds a hashed line,
without a QUIC pin.

If a server's key later changes, `noisesh` refuses to connect and names the line holding the old
key. Delete that line if you expect the change.

To trust a server, get its `host_key.pub` and add a line with `noisesh-keygen -H`. This prints a
hashed known-hosts line for a public key, with the QUIC pin; it never creates a key:

    noisesh-keygen -H server.example.org:2222 -f host_key.pub >> ~/.noisesh/known_hosts

`-f` takes a `.pub` file, or a private key file, in which case it reads the `.pub` beside it.
Without `-f`, it uses `~/.noisesh/host_key.pub`. When the `.pub` has no pin, the pin is derived
from the private key beside it, so a server's admin can print the line for clients directly:

    noisesh-keygen -H server.example.org:2222
