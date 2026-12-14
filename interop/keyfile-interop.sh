#!/bin/sh
# Key files move between the Lean, Go and Rust noisesh-keygen in every
# direction.
#
# Usage: interop/keyfile-interop.sh <noiseshell_go checkout> [<noiseshell_rust checkout>]
#
# For each scheme this implementation runs, a key written by one
# implementation must give the same `key pub` output and the same
# fingerprints (of the key file and of its .pub) in all of them, must be
# decrypted and re-encrypted by each other implementation's `key passwd`,
# and must still open in the writer afterwards. Without a Rust checkout
# only Lean and Go take part.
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
	rust) "$rust_repo/target/debug/noisesh-keygen" "$@" ;;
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
echo "keyfile interop: ok ($impls)"
