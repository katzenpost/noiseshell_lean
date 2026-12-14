#!/bin/sh
# End to end across the implementations over TCP: each noisesh against each
# noiseshd, all running as this user from one $NOISESH_HOME in the spec's
# layout (spec section 9).
#
# Usage: interop/e2e-interop.sh <noiseshell_go checkout | none> [<noiseshell_rust checkout>]
#
# With `none`, only this implementation's client and server take part (`make e2e`).
# Servers: Go's and Rust's noiseshd in one process (--no-privsep) and
# privilege-separated, and this implementation's. Clients: each noisesh.
# noiseshell_rust at its pinned commit reads an older layout of the files
# (XDG directories, a protocols directory, inline authorized keys), so its
# client and server get those files, made from the same keys.
# For every pair: a command's stdout, stderr and exit status; stdin; 3 MB
# through cat; a command killed by a signal; a pty (-tt); a variable passed
# with -o SendEnv; a client whose key is not authorized (refused, exit 255);
# an unknown host under StrictHostKeyChecking=yes (refused before dialing)
# and under accept-new (recorded).
set -eu

go_repo=
servers="lean"
clients="lean"
if [ "$1" != none ]; then
	go_repo=$(cd "$1" && pwd)
	servers="go go-privsep lean"
	clients="go lean"
fi
rust_repo=
if [ $# -ge 2 ]; then
	rust_repo=$(cd "$2" && pwd)
	servers="$servers rust rust-privsep"
	clients="$clients rust"
fi
lean_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
srv_pid=
trap '[ -n "$srv_pid" ] && kill "$srv_pid" 2>/dev/null; rm -r -- "$work"' EXIT

(cd "$lean_repo" && lake build --log-level=error noisesh noiseshd noisesh-keygen)
if [ -n "$go_repo" ]; then
	for b in noisesh noiseshd; do (cd "$go_repo" && go build -o "$work/go-$b" "./cmd/$b"); done
fi
if [ -n "$rust_repo" ]; then
	(cd "$rust_repo" && cargo build --quiet --bin noisesh --bin noiseshd)
fi
lean_bin="$lean_repo/.lake/build/bin"
keygen="$lean_bin/noisesh-keygen"
export NOISESH_HOME="$work/home"
mkdir -p "$NOISESH_HOME"
port=${PORT:-17449}

# The server: a host key, a protocol file and noiseshd.toml.
"$keygen" key new --kind kem --scheme MLKEM768-X25519 --out "$work/host_key" --no-passphrase \
	--kdf-memory 1024 --kdf-time 1 >/dev/null
"$keygen" protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out "$work/pq.toml" >/dev/null
printf 'host_key = "%s"\nsandbox = "best-effort"\n[[listener]]\ntransport = "tcp"\nlisten = "127.0.0.1:%s"\nprotocol = "pq.toml"\n' \
	"$work/host_key" "$port" >"$work/noiseshd.toml"
# The client: an identity the server authorizes, one it does not, the host pinned.
"$keygen" key new --kind kem --scheme MLKEM768-X25519 --no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
"$keygen" key new --kind kem --scheme MLKEM768-X25519 --out "$work/stranger" --no-passphrase \
	--kdf-memory 1024 --kdf-time 1 >/dev/null
printf '[[key]]\nfile = "keys/id_mlkem768-x25519.pub"\n' >"$NOISESH_HOME/authorized.toml"
"$lean_bin/noiseshd" host-line --config "$work/noiseshd.toml" | "$keygen" host add - --name pq >/dev/null
cp "$NOISESH_HOME/known_hosts.toml" "$work/known_hosts.pinned"
printf '[defaults]\nprotocol = "pq"\n[[host]]\nname = "local"\naddress = "127.0.0.1:%s"\ntransport = "tcp"\nprotocol = "pq"\n' \
	"$port" >"$NOISESH_HOME/config.toml"
head -c 3000000 /dev/urandom >"$work/big"

# noiseshell_rust's layout: the same keys, host and protocol under its XDG directories.
rust_env="XDG_CONFIG_HOME=$work/rust-config XDG_DATA_HOME=$work/rust-data XDG_RUNTIME_DIR=$work/rust-run HOME=$work/rust-home"
rust_cfg="$work/rust-config/noisesh"
if [ -n "$rust_repo" ]; then
	mkdir -p "$rust_cfg/protocols" "$work/rust-data/noisesh/keys" "$work/rust-run" "$work/rust-home" "$work/rust-protocols"
	chmod 700 "$work/rust-run"
	cp "$NOISESH_HOME"/keys/id_mlkem768-x25519* "$work/rust-data/noisesh/keys/"
	cp "$work/pq.toml" "$rust_cfg/protocols/pq.toml"
	cp "$work/pq.toml" "$work/rust-protocols/pq.toml"
	cp "$NOISESH_HOME/config.toml" "$rust_cfg/config.toml"
	key=$(grep -v -- '-----' "$NOISESH_HOME/keys/id_mlkem768-x25519.pub" | tr -d '\n')
	printf '[[key]]\nscheme = "MLKEM768-X25519"\nkey = "%s"\n' "$key" >"$rust_cfg/authorized.toml"
	printf 'host_key = "%s"\nprotocols = "%s"\nsandbox = "best-effort"\n[[listener]]\ntransport = "tcp"\nlisten = "127.0.0.1:%s"\nprotocol = "pq"\n' \
		"$work/host_key" "$work/rust-protocols" "$port" >"$work/rust-noiseshd.toml"
fi

failures=0
check() {
	if eval "$2"; then
		printf '  ok    %s\n' "$1"
	else
		printf '  FAIL  %s\n' "$1"
		failures=$((failures + 1))
	fi
}

start_server() {
	rm -f "$work/srv.log"
	case $1 in
	go) "$work/go-noiseshd" --config "$work/noiseshd.toml" --no-privsep 2>"$work/srv.log" & ;;
	go-privsep) "$work/go-noiseshd" --config "$work/noiseshd.toml" 2>"$work/srv.log" & ;;
	lean) "$lean_bin/noiseshd" --config "$work/noiseshd.toml" 2>"$work/srv.log" & ;;
	rust) env $rust_env "$rust_repo/target/debug/noiseshd" --config "$work/rust-noiseshd.toml" --no-privsep \
		>"$work/srv.log" 2>&1 & ;;
	rust-privsep) env $rust_env "$rust_repo/target/debug/noiseshd" --config "$work/rust-noiseshd.toml" \
		>"$work/srv.log" 2>&1 & ;;
	esac
	srv_pid=$!
	for _ in $(seq 300); do
		grep -q '^host key:' "$work/srv.log" 2>/dev/null && return 0
		grep -q 'noisesh://' "$work/srv.log" 2>/dev/null && return 0
		kill -0 "$srv_pid" 2>/dev/null || break
		sleep 0.1
	done
	cat "$work/srv.log" >&2
	return 1
}

stop_server() {
	kill "$srv_pid" 2>/dev/null || true
	wait "$srv_pid" 2>/dev/null || true
	srv_pid=
}

# scenarios <client> <server>
scenarios() {
	case $1 in
	go) c="$work/go-noisesh -o ControlMaster=no" ;;
	lean) c="$lean_bin/noisesh" ;;
	rust) c="env $rust_env $rust_repo/target/debug/noisesh -o ControlMaster=no" ;;
	esac
	kh="$NOISESH_HOME/known_hosts.toml"
	[ "$1" = rust ] && kh="$rust_cfg/known_hosts.toml"
	printf '%s noisesh, %s noiseshd:\n' "$1" "$2"
	cp "$work/known_hosts.pinned" "$kh"
	set +e
	out=$($c -oStrictHostKeyChecking=yes local 'echo hello; echo oops >&2; exit 3' 2>"$work/err" </dev/null)
	code=$?
	set -e
	check "stdout, stderr and exit status 3" "[ \"$out\" = hello ] && grep -q oops '$work/err' && [ $code = 3 ]"
	check "stdin reaches the command" "[ \"\$(echo piped | $c local cat)\" = piped ]"
	$c local "cat > '$work/got'" <"$work/big"
	check "3 MB through cat arrive intact" "cmp -s '$work/big' '$work/got'"
	set +e
	$c local 'kill -TERM $$' </dev/null
	code=$?
	set -e
	check "a command killed by SIGTERM exits 143" "[ $code = 143 ]"
	check "-tt gives the command a pty" "$c -tt local 'tty >/dev/null && echo PTY' </dev/null | tr -d '\r' | grep -q '^PTY$'"
	check "-o SendEnv=GIT_PROTOCOL passes the variable" \
		"[ \"\$(GIT_PROTOCOL=version=2 $c -o SendEnv=GIT_PROTOCOL local 'echo \$GIT_PROTOCOL' </dev/null)\" = version=2 ]"
	set +e
	$c -i "$work/stranger" local true </dev/null 2>"$work/err"
	code=$?
	set -e
	check "an unauthorized key is refused (exit $code)" "[ $code = 255 ] && grep -qi 'refused' '$work/err'"
	rm "$kh"
	set +e
	$c -oStrictHostKeyChecking=yes local true </dev/null 2>"$work/err"
	code=$?
	set -e
	check "an unknown host is refused under StrictHostKeyChecking=yes (exit $code)" "[ $code = 255 ]"
	$c -oStrictHostKeyChecking=accept-new local true </dev/null 2>/dev/null
	check "accept-new records the host key, which then pins it" \
		"grep -q '127.0.0.1:$port' '$kh' && $c -oStrictHostKeyChecking=yes local true </dev/null"
}

for server in $servers; do
	if ! start_server "$server"; then
		printf 'FAIL %s noiseshd did not start\n' "$server"
		failures=$((failures + 1))
		continue
	fi
	for client in $clients; do
		scenarios "$client" "$server"
	done
	stop_server
done
if [ "$failures" -ne 0 ]; then
	printf 'e2e interop: %d failures\n' "$failures"
	exit 1
fi
printf 'e2e interop: all passed\n'
