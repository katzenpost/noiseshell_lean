#!/bin/sh
# Key files and protocol files move between the Lean, Go and Rust
# noisesh-keygen in every direction.
#
# Usage: interop/keyfile-interop.sh <noiseshell_go checkout> [<noiseshell_rust checkout>]
#
# For each scheme this implementation runs, a key written by one
# implementation must give the same `key pub` output and the same
# fingerprints (of the key file and of its .pub) in all of them, must be
# decrypted and re-encrypted by each other implementation's `key passwd`,
# and must still open in the writer afterwards. A protocol file written by
# one must show the same protocol string in all of them. Without a Rust
# checkout only Lean and Go take part.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=
[ $# -ge 2 ] && rust_repo=$(cd "$2" && pwd)
lean_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

(cd "$lean_repo" && lake build --log-level=error noisesh-keygen)
(cd "$go_repo" && go build -o "$work/go-keygen" ./cmd/noisesh-keygen)
impls="lean go"
if [ -n "$rust_repo" ]; then
	(cd "$rust_repo" && cargo build --quiet --bin noisesh-keygen)
	impls="lean go rust"
fi

printf 'first passphrase\n' >"$work/first"
printf 'second passphrase\n' >"$work/second"
export NOISESH_HOME="$work/home"

keygen() {
	implementation=$1
	shift
	case $implementation in
	lean) "$lean_repo/.lake/build/bin/noisesh-keygen" "$@" ;;
	go) "$work/go-keygen" "$@" ;;
	# noiseshell_rust keeps its files under the XDG directories, not $NOISESH_HOME
	rust) HOME="$work/rust-home" XDG_CONFIG_HOME="$work/rust-config" XDG_DATA_HOME="$work/rust-data" \
		"$rust_repo/target/debug/noisesh-keygen" "$@" ;;
	esac
}

# same <what> <command...>: every implementation prints the same for the command
same() {
	what=$1
	shift
	want=$(keygen go "$@")
	for i in $impls; do
		got=$(keygen "$i" "$@")
		if [ "$got" != "$want" ]; then
			printf 'FAIL %s\n  go:    %s\n  %-5s: %s\n' "$what" "$want" "$i" "$got" >&2
			exit 1
		fi
	done
}

# round_trip <writer> <kind> <scheme>
round_trip() {
	writer=$1 kind=$2 scheme=$3
	key="$work/$writer-$kind-$scheme"
	keygen "$writer" key new --kind "$kind" --scheme "$scheme" --out "$key" \
		--passphrase-file "$work/first" --comment "from $writer" \
		--kdf-memory 1024 --kdf-time 1 >/dev/null
	same "$scheme key pub, written by $writer" key pub "$key"
	same "$scheme fingerprint, written by $writer" key fingerprint "$key"
	same "$scheme public key fingerprint, written by $writer" key fingerprint "$key.pub"
	before=$(keygen go key fingerprint "$key")
	for reader in $impls; do
		[ "$reader" = "$writer" ] && continue
		# The reader opens the writer's file and re-encrypts it, then the
		# writer opens the reader's.
		keygen "$reader" key passwd "$key" --passphrase-file "$work/first" \
			--new-passphrase-file "$work/second" --kdf-memory 1024 --kdf-time 1 >/dev/null
		keygen "$writer" key passwd "$key" --passphrase-file "$work/second" \
			--new-passphrase-file "$work/first" --kdf-memory 1024 --kdf-time 1 >/dev/null
		same "$scheme fingerprint after passwd by $reader" key fingerprint "$key"
		[ "$(keygen go key fingerprint "$key")" = "$before" ] ||
			{ printf 'FAIL %s fingerprint changed\n' "$scheme" >&2; exit 1; }
		printf 'ok   %-4s key %-16s written by %-4s, re-encrypted by %s\n' "$kind" "$scheme" "$writer" "$reader"
	done
}

for writer in $impls; do
	round_trip "$writer" nike x25519
	round_trip "$writer" kem MLKEM768-X25519
done

# protocol_round_trip <writer> <name> <protocol subcommand and flags...>: every
# implementation shows the same protocol string for the file the writer wrote
protocol_round_trip() {
	writer=$1 name=$2
	shift 2
	file="$work/$writer-$name.toml"
	keygen "$writer" protocol "$@" --name "$name" --out "$file" >/dev/null
	same "protocol $*, written by $writer" protocol show "$file"
	printf 'ok   protocol file written by %-4s: %s\n' "$writer" "$(keygen go protocol show "$file")"
}

for writer in $impls; do
	protocol_round_trip "$writer" pq new --kind pqnoise --kem mlkem768-x25519
	protocol_round_trip "$writer" classic new --kind noise --nike x448 --cipher AESGCM --hash SHA512
	protocol_round_trip "$writer" imported import Noise_XX_x25519_AESGCM_SHA256
done
# A host line Go's noiseshd prints: every implementation's `host add` pins the
# same key under the same address.
(cd "$go_repo" && go build -o "$work/go-noiseshd" ./cmd/noiseshd)
keygen go key new --kind kem --scheme MLKEM768-X25519 --out "$work/host_key" --no-passphrase \
	--kdf-memory 1024 --kdf-time 1 >/dev/null
keygen go protocol new --kind pqnoise --kem MLKEM768-X25519 --name srv --out "$work/srv.toml" >/dev/null
printf 'host_key = "%s"\n[[listener]]\ntransport = "tcp"\nlisten = "127.0.0.1:7447"\nprotocol = "srv.toml"\n' \
	"$work/host_key" >"$work/noiseshd.toml"
line=$("$work/go-noiseshd" host-line --config "$work/noiseshd.toml")
# The pin, not the path of the protocol file, which differs by layout.
want=$(keygen go host add "$line" --name hl | head -1)
for i in $impls; do
	got=$(keygen "$i" host add "$line" --name hl | head -1)
	[ "$got" = "$want" ] || { printf 'FAIL host add\n  go:    %s\n  %-5s: %s\n' "$want" "$i" "$got" >&2; exit 1; }
done
printf 'ok   host add of a Go host line: %s\n' "$(keygen go host add "$line" --name hl | head -1)"
echo "keyfile, protocol file and host line interop: ok ($impls)"
