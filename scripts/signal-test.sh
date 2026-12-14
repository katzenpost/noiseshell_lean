#!/usr/bin/env bash
# SIGTERM to noiseshd hangs up its sessions and exits cleanly; SIGTERM to noisesh ends its session and
# the remote command gets SIGHUP. PORT sets the local port, TRANSPORT quic or tcp.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$PWD/.lake/build/bin
port=${PORT:-22228}

work=$(mktemp -d)
srv=
trap '[ -n "$srv" ] && kill -9 "$srv" 2>/dev/null; rm -rf "$work"' EXIT
export HOME=$work/home
export SHELL=/bin/sh
mkdir -p "$HOME"
source scripts/transport.sh
failures=0
starts=0
check() { if eval "$2"; then echo "  ok    $1"; else echo "  FAIL  $1"; failures=$((failures + 1)); fi; }
wait_for() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.1; done; return 1; }

"$bin/noisesh-keygen" -C client -N "" >/dev/null
"$bin/noisesh-keygen" --host >/dev/null
cp "$HOME/.noisesh/id.pub" "$HOME/.noisesh/authorized_keys"
"$bin/noisesh-keygen" -H "127.0.0.1:$port" > "$HOME/.noisesh/known_hosts"

start_server() {
  "$bin/noiseshd" $listen "127.0.0.1:$port" 2>>"$work/server.log" &
  srv=$!
  starts=$((starts + 1))
  wait_listening "$work/server.log" $starts
}

# noiseshd: the session ends with the remote command's SIGHUP, and the server exits 0
start_server
"$noisesh" -p "$port" 127.0.0.1 "echo \$\$ > $work/remote1; exec sleep 60" & client=$!
wait_for "[ -s $work/remote1 ]"
kill -TERM "$srv"
set +e; wait "$client"; code=$?; wait "$srv"; srvcode=$?; set -e
srv=
check "noisesh reports the remote SIGHUP after noiseshd gets SIGTERM (exit $code)" "[ $code = 129 ]"
check "noiseshd exits 0 on SIGTERM (exit $srvcode)" "[ $srvcode = 0 ]"
check "noiseshd logs its shutdown" "grep -q 'shutting down' $work/server.log"

# noisesh: exits 143, and the server hangs up the remote command
start_server
"$noisesh" -p "$port" 127.0.0.1 "echo \$\$ > $work/remote2; exec sleep 60" & client=$!
wait_for "[ -s $work/remote2 ]"
kill -TERM "$client"
set +e; wait "$client"; code=$?; set -e
check "noisesh exits 143 on SIGTERM (exit $code)" "[ $code = 143 ]"
check "the remote command is hung up" "wait_for '! kill -0 $(cat "$work/remote2") 2>/dev/null'"
check "noiseshd keeps serving" "[ \"\$(\"$noisesh\" -p $port 127.0.0.1 'echo STILL')\" = STILL ]"
kill -TERM "$srv"; wait "$srv" || true; srv=

echo "signal test (${TRANSPORT:-quic}): $failures failures"
[ "$failures" = 0 ] || { echo "server log:"; cat "$work/server.log"; exit 1; }
