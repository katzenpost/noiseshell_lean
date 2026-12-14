#!/bin/sh
# Live sessions between the Lean implementation and the Go one, and the Rust
# one when given, over TCP: a handshake (XX and pqXX, each side in each
# role), then an in-band mux exchange: 3 MiB echoed through credit windows,
# a request and reply, a ping and a close (with the AES-GCM suites, the
# handshake only). Both sides must report the same handshake hash and finish
# the exchange. This covers pqXX, for which Go has no transcript vector.
#
# Usage: interop/session-interop.sh <noiseshell_go checkout> [<noiseshell_rust checkout>]
#
# interop/go/peer is copied into the Go checkout (cmd/lean-interop-peer)
# and built there; use a scratch checkout. noiseshell_rust's
# examples/interop_peer dials, so for Rust the Lean peer listens.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=
[ $# -ge 2 ] && rust_repo=$(cd "$2" && pwd)
lean_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

mkdir -p "$go_repo/cmd/lean-interop-peer"
cp "$lean_repo/interop/go/peer/main.go" "$go_repo/cmd/lean-interop-peer/"
(cd "$go_repo" && go build -o "$work/go-peer" ./cmd/lean-interop-peer)
(cd "$lean_repo" && lake build --log-level=error noisesh-interop-peer noisesh-keygen)
lean_peer="$lean_repo/.lake/build/bin/noisesh-interop-peer"
keygen="$lean_repo/.lake/build/bin/noisesh-keygen"
if [ -n "$rust_repo" ]; then
	(cd "$rust_repo" && cargo build --quiet --example interop_peer)
	rust_peer="$rust_repo/target/debug/examples/interop_peer"
fi
export NOISESH_HOME="$work/home"

key() {
	"$keygen" key new --kind "$1" --scheme "$2" --out "$3" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
}

# same_hash <protocol> <other name> <other output> <lean output>
same_hash() {
	other_hash=$(sed -n 's/^handshake //p' "$3")
	lean_hash=$(sed -n 's/^handshake //p' "$4")
	if [ -z "$other_hash" ] || [ "$other_hash" != "$lean_hash" ]; then
		printf 'FAIL %s: handshake hashes differ\n  %-5s %s\n  lean: %s\n' "$1" "$2:" "$other_hash" "$lean_hash" >&2
		exit 1
	fi
	grep -q '^session ok' "$3"
	grep -q '^session ok' "$4"
}

# with_go <handshake|session> <protocol string> <kind> <scheme> <go role> <lean role>
with_go() {
	mode=$1 protocol=$2 kind=$3 scheme=$4 go_role=$5 lean_role=$6
	key "$kind" "$scheme" "$work/go-$go_role-$protocol"
	key "$kind" "$scheme" "$work/lean-go-$lean_role-$protocol"
	# The previous peer's "listening" line must not be read as this one's.
	rm -f "$work/go.out"
	"$work/go-peer" "$mode" "$go_role" "$protocol" "$work/go-$go_role-$protocol" >"$work/go.out" &
	go_pid=$!
	while ! grep -q '^listening' "$work/go.out" 2>/dev/null; do sleep 0.1; done
	address=$(sed -n 's/^listening //p' "$work/go.out")
	"$lean_peer" "$address" "$mode" "$lean_role" "$protocol" "$work/lean-go-$lean_role-$protocol" >"$work/lean.out"
	wait "$go_pid"
	same_hash "$protocol" go "$work/go.out" "$work/lean.out"
	grep -q '^hello interop$' "$work/go.out" "$work/lean.out"
	printf 'ok   %-9s %-46s go   %-9s lean %s\n' "$mode" "$protocol" "$go_role" "$lean_role"
}

# with_rust <protocol string> <kind> <scheme> <rust role> <lean role>
with_rust() {
	protocol=$1 kind=$2 scheme=$3 rust_role=$4 lean_role=$5
	key "$kind" "$scheme" "$work/rust-$rust_role-$protocol"
	key "$kind" "$scheme" "$work/lean-rust-$lean_role-$protocol"
	rm -f "$work/lean.out"
	"$lean_peer" listen session "$lean_role" "$protocol" "$work/lean-rust-$lean_role-$protocol" >"$work/lean.out" &
	lean_pid=$!
	while ! grep -q '^listening' "$work/lean.out" 2>/dev/null; do sleep 0.1; done
	address=$(sed -n 's/^listening //p' "$work/lean.out")
	"$rust_peer" "$address" "$rust_role" "$protocol" "$work/rust-$rust_role-$protocol" >"$work/rust.out"
	wait "$lean_pid"
	same_hash "$protocol" rust "$work/rust.out" "$work/lean.out"
	printf 'ok   %-9s %-46s rust %-9s lean %s\n' session "$protocol" "$rust_role" "$lean_role"
}

# The AES-GCM suites run the handshake only: Cryptlib's AES-GCM is too slow
# for the peers' 3 MiB exchange within their 60 s deadline.
for line in \
	"Noise_pqXX_MLKEM768-X25519_AESGCM_SHA512 kem MLKEM768-X25519" \
	"Noise_XX_x25519_AESGCM_SHA256 nike x25519"; do
	set -- $line
	with_go handshake "$1" "$2" "$3" initiator responder
	with_go handshake "$1" "$2" "$3" responder initiator
done
for line in \
	"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b kem MLKEM768-X25519" \
	"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_SHA512 kem MLKEM768-X25519" \
	"Noise_XX_x25519_ChaChaPoly_BLAKE2b nike x25519" \
	"Noise_XX_x25519_ChaChaPoly_SHA256 nike x25519"; do
	set -- $line
	with_go session "$1" "$2" "$3" initiator responder
	with_go session "$1" "$2" "$3" responder initiator
	if [ -n "$rust_repo" ]; then
		with_rust "$1" "$2" "$3" initiator responder
		with_rust "$1" "$2" "$3" responder initiator
	fi
done
printf 'handshake and mux session interop: all passed\n'
