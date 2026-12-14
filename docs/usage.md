# Using noisesh, noiseshd and noisesh-keygen

The three programs read and write the files of the noisesh specification
([spec section 9](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md#9-client-and-server-files)),
in the same places noiseshell_go does, and take noiseshell_go's flags where they implement them.
noiseshell_go's [docs/setup.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/setup.md)
covers the same files at more length. What this implementation does not do yet is listed in the
README's [status](../README.md#status-and-compatibility).

## Files

Everything lives in `$NOISESH_HOME`, by default `~/.noisesh/`:

| File                   | Used by          | What it holds                                               |
|------------------------|------------------|-------------------------------------------------------------|
| `keys/id_<scheme>`     | `noisesh`        | your identity key, and its public half beside it as `.pub` |
| `<name>.toml`          | both             | a protocol file: the `[protocol]` table of spec section 1   |
| `config.toml`          | `noisesh`        | `[defaults]` and `[[host]]` entries                         |
| `known_hosts.toml`     | `noisesh`        | the host key of each server, by `host:port`                 |
| `authorized.toml`      | `noiseshd`       | the public key files allowed to log in to this account      |

The server's own `noiseshd.toml` and host key can live anywhere; `--config` names the file.

## Keys

    noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 [--out <file>] [--comment <text>]
                           [--passphrase-file <file> | --no-passphrase] [--kdf-memory <KiB>] [--kdf-time <n>]
    noisesh-keygen key pub <keyfile>
    noisesh-keygen key fingerprint <keyfile|pubfile>
    noisesh-keygen key passwd <keyfile> [--passphrase-file <f> | --no-passphrase]
                              [--new-passphrase-file <f> | --new-no-passphrase]

`key new` writes the private key file (Argon2id and XChaCha20-Poly1305 under the passphrase) and
its `.pub`, by default `$NOISESH_HOME/keys/id_<scheme>`. Without a passphrase flag it asks on the
terminal. A host key has no passphrase (`--no-passphrase`). The schemes this implementation runs
are `MLKEM768-X25519` (`--kind kem`, for `pqXX`) and `x25519` (`--kind nike`, for `XX`).

## Protocol files

    noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 [--cipher ChaChaPoly|AESGCM]
                                [--hash BLAKE2b|BLAKE2s|SHA256|SHA512] [--name <name>] [--out <file>]
    noisesh-keygen protocol new --kind noise --nike x25519 ...
    noisesh-keygen protocol import <Noise_..._string> [--name <name>] [--out <file>]
    noisesh-keygen protocol show <file.toml>

The name defaults to `default` and the file to `$NOISESH_HOME/<name>.toml`.

## The server

    noiseshd [--config <noiseshd.toml>] [--no-privsep] [-v]
    noiseshd host-line [--config <noiseshd.toml>]

A minimal `noiseshd.toml`:

```toml
host_key = "/path/to/host_key"
[[listener]]
transport = "tcp"
listen    = "127.0.0.1:7447"
protocol  = "pq.toml"            # relative to this file
```

`accept_env` lists the variables a client may set (default `["GIT_PROTOCOL"]`). The
`[forwarding]` table sets what clients may forward:

```toml
[forwarding]
allow_local   = true    # direct_tcp: the client's -L and -D
allow_remote  = true    # tcpip_forward: the client's -R
gateway_ports = false   # remote forwards bind loopback only
```

Forwarded connections are made as the account the server runs as. The protocol
file's scheme must be the host key's. Only `tcp` listeners are implemented.

The `[file]` table confines file mode (spec section 6), which a client reaches with
`noisesh file` (noiseshell_go's or noiseshell_rust's; this implementation's client is not
written yet):

```toml
[file]
root      = "~"     # the account's home (default), "~/<dir>" under it, or an absolute path
read_only = false   # refuse every writing operation (write_protect)
allow     = []      # when set, the only operations served (the op names of section 6.3)
deny      = []      # operations refused first (op_denied)
```

Every name a client sends is one component resolved beneath a directory it already holds, with
`O_RESOLVE_BENEATH` on FreeBSD, `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` on Linux and
`O_NOFOLLOW` elsewhere, so nothing outside the root is opened. A root that cannot be opened
refuses the channel.

`noiseshd` serves the account it runs as: the hello must name that account, and the client's
key must be listed in that account's `$NOISESH_HOME/authorized.toml`, which is read with sshd's
strict modes (the file and its directory owned by the account or root and not group or world
writable):

```toml
[[key]]
file = "keys/laptop.pub"   # an hpqc public key file, relative to authorized.toml
```

A client it does not authorize gets the spec's `refused` and nothing else. Sessions run the
server's `$SHELL` (or `/bin/sh`) in the account's home, with `HOME`, `USER`, `LOGNAME`, `SHELL`,
`PATH`, `TERM` for a pty, and the accepted variables. At start it prints each listener, its host
line and the host key's fingerprint on stderr; `noiseshd host-line` prints the host lines alone.
Every role runs in the one process: there is no privilege separation yet.

`dist/noiseshd.service` is a systemd unit for it.

## The client

    noisesh [-46NqTtv] [-D [bind:]port] [-i identity] [-L [bind:]port:host:hostport] [-l user]
            [-o option] [-p port] [-R [bind:]port:host:hostport] [user@]destination [command...]

Pin the server first, from its host line:

    noiseshd host-line --config noiseshd.toml | noisesh-keygen host add - --name pq

`host add` records the host key in `known_hosts.toml` under the line's `host:port` and writes the
protocol file `<name>.toml`. Then either name the protocol for every host,

```toml
[defaults]
protocol = "pq"
```

or give the host an entry of its own and connect to `local`:

```toml
[[host]]
name     = "local"
address  = "127.0.0.1:7447"
protocol = "pq"
```

A destination with no `[[host]]` entry is `host` or `host:port`, port 7447 by default. The
identity is `-i`, the entry's `identity`, or `keys/id_<scheme>`; it is opened with the empty
passphrase first, then by asking on the terminal.

| Option | What it does |
|---|---|
| `-p port`, `-l user` | the port, and the account to log in to (default `$USER`) |
| `-i identity` | the identity key file |
| `-t`, `-tt`, `-T` | a pty when stdin is a terminal, always, never; by default only for a shell on a terminal |
| `-o StrictHostKeyChecking=…` | `ask` (default: prompts on the terminal), `accept-new`, `yes`, `no`, for an address not in `known_hosts.toml`; a known address whose key differs is refused under every policy |
| `-o SendEnv=NAME` | pass the variable `NAME` (no wildcards); the server takes it if `accept_env` lists it |
| `-L [bind:]port:host:hostport` | listen on `bind:port` here (loopback by default, `*` every interface) and forward each connection to `host:hostport` through the server |
| `-R [bind:]port:host:hostport` | ask the server to listen on `bind:port` and forward each connection back to `host:hostport` from here; port 0 lets the server pick, and `noisesh` prints the port |
| `-D [bind:]port` | a SOCKS5 proxy here (CONNECT, no authentication) whose connections go out through the server |
| `-N` | run no command: keep the connection for its forwards until it ends |
| `-4`, `-6`, `-q`, `-v`, other `-o` | accepted and ignored |

`noisesh` exits with the remote command's status, `128 +` the signal number of a command killed
by a signal, or 255 when the connection or the session failed (an unknown host, a refused
client, a server that closed without an exit status).
