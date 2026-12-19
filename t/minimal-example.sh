#!/bin/sh
# usage: minimal-example.sh [server client-sync client-async]
# (the defaults are where `make check` builds them)
d=./examples/minimal
set -- "${1:-$d/minimal-server}" "${2:-$d/minimal-client-sync}" "${3:-$d/minimal-client-async}"
port=$((20000 + $$ % 20000))
out=$(mktemp)
"$1" $port & server=$!
client=
trap 'kill $server $client 2>/dev/null; rm -f "$out"' EXIT
sleep 1
[ "$("$2" $port)" = hello ] || { echo "FAIL: sync client"; exit 1; }
"$3" $port >"$out" & client=$!
sleep 3
[ "$(grep -c '^hello$' "$out")" -ge 2 ] || { echo "FAIL: async client"; cat "$out"; exit 1; }
echo ok
