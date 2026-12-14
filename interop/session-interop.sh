#!/bin/sh
# Live handshakes between the Lean and the Go implementation over TCP: XX and
# pqXX, each implementation in each role. Both sides must report the same
# handshake hash, and the responder must read the initiator's hello. This
# covers pqXX, for which Go has no transcript vector.
#
# Usage: interop/session-interop.sh <noiseshell_go checkout>
#
# interop/go/peer is copied into the checkout (cmd/lean-interop-peer) and
# built there; use a scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
lean_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

mkdir -p "$go_repo/cmd/lean-interop-peer"
cp "$lean_repo/interop/go/peer/main.go" "$go_repo/cmd/lean-interop-peer/"
(cd "$go_repo" && go build -o "$work/go-peer" ./cmd/lean-interop-peer)
(cd "$lean_repo" && lake build --log-level=error noisesh-interop-peer noisesh-keygen)
lean_peer="$lean_repo/.lake/build/bin/noisesh-interop-peer"
keygen="$lean_repo/.lake/build/bin/noisesh-keygen"
export NOISESH_HOME="$work/home"

# session <protocol string> <kind> <scheme> <go role> <lean role>
session() {
	protocol=$1 kind=$2 scheme=$3 go_role=$4 lean_role=$5
	"$keygen" key new --kind "$kind" --scheme "$scheme" --out "$work/go-$go_role-$protocol" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
	"$keygen" key new --kind "$kind" --scheme "$scheme" --out "$work/lean-$lean_role-$protocol" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null

	# The previous peer's "listening" line must not be read as this one's.
	rm -f "$work/go.out"
	"$work/go-peer" handshake "$go_role" "$protocol" "$work/go-$go_role-$protocol" >"$work/go.out" &
	go_pid=$!
	while ! grep -q '^listening' "$work/go.out" 2>/dev/null; do sleep 0.1; done
	address=$(sed -n 's/^listening //p' "$work/go.out")
	"$lean_peer" "$address" handshake "$lean_role" "$protocol" "$work/lean-$lean_role-$protocol" >"$work/lean.out"
	wait "$go_pid"

	go_hash=$(sed -n 's/^handshake //p' "$work/go.out")
	lean_hash=$(sed -n 's/^handshake //p' "$work/lean.out")
	if [ -z "$go_hash" ] || [ "$go_hash" != "$lean_hash" ]; then
		printf 'FAIL %s: handshake hashes differ\n  go:   %s\n  lean: %s\n' "$protocol" "$go_hash" "$lean_hash" >&2
		exit 1
	fi
	grep -q '^hello interop$' "$work/go.out" "$work/lean.out"
	grep -q '^session ok' "$work/go.out"
	grep -q '^session ok' "$work/lean.out"
	printf 'ok   %-48s go %-9s lean %s\n' "$protocol" "$go_role" "$lean_role"
}

for line in \
	"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b kem MLKEM768-X25519" \
	"Noise_pqXX_MLKEM768-X25519_AESGCM_SHA512 kem MLKEM768-X25519" \
	"Noise_XX_x25519_ChaChaPoly_BLAKE2b nike x25519" \
	"Noise_XX_x25519_AESGCM_SHA256 nike x25519"; do
	set -- $line
	session "$1" "$2" "$3" initiator responder
	session "$1" "$2" "$3" responder initiator
done
printf 'handshake interop: all passed\n'
