#!/usr/bin/env bash
# Run an interactive noisesh session on a PTY against noiseshd; see Tests/PtyE2E.lean. TRANSPORT is quic
# or tcp.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$PWD/.lake/build/bin
port=${PORT:-22227}

work=$(mktemp -d)
srv=
trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null; rm -rf "$work"' EXIT
export HOME=$work/home
export SHELL=/bin/sh
mkdir -p "$HOME"
source scripts/transport.sh

"$bin/noisesh-keygen" -C client -N "" >/dev/null
"$bin/noisesh-keygen" --host >/dev/null
cp "$HOME/.noisesh/id.pub" "$HOME/.noisesh/authorized_keys"
"$bin/noisesh-keygen" -f "$HOME/.noisesh/enc" -C encrypted -N hunter2 >/dev/null
cat "$HOME/.noisesh/enc.pub" >> "$HOME/.noisesh/authorized_keys"
"$bin/noisesh-keygen" -H "127.0.0.1:$port" > "$HOME/.noisesh/known_hosts"

"$bin/noiseshd" $listen "127.0.0.1:$port" 2>"$work/server.log" &
srv=$!
wait_listening "$work/server.log" 1

if ! "$bin/noisesh-pty-test" "$noisesh" "$port"; then
  echo "server log:"; cat "$work/server.log"; exit 1
fi
