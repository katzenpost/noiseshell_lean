#!/bin/sh
# The vector files in testdata/ are noiseshell_go's, unchanged.
#
# Usage: interop/vectors.sh <noiseshell_go checkout>
#
# Compares each copy with its source in the checkout (testdata/README.md
# says which commit they come from); `make test` then checks this
# implementation against them.
set -eu

go_repo=$(cd "$1" && pwd)
lean_repo=$(cd "$(dirname "$0")/.." && pwd)
status=0
check() {
	if cmp -s "$go_repo/$1" "$lean_repo/testdata/$2"; then
		printf 'ok   testdata/%s is %s\n' "$2" "$1"
	else
		printf 'FAIL testdata/%s differs from %s\n' "$2" "$1" >&2
		status=1
	fi
}
check noise/testdata/handshake.json handshake.json
check keyfile/testdata/vectors.json keyfile_vectors.json
exit $status
