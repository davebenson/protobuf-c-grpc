#!/bin/sh
# usage: smoke-test.sh path/to/metrics-server
# Asks for the ops pages over HTTP/1.1 and HTTP/2, with curl.
port=$((20000 + $$ % 20000))
url=http://127.0.0.1:$port
"$1" $port &
server=$!
trap 'kill $server 2>/dev/null' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

curl -s --retry 20 --retry-delay 1 --retry-connrefused -o /dev/null $url/healthz || fail "no server"
for version in --http1.1 --http2-prior-knowledge; do
	got=$(curl -s $version -w ' %{http_code}' "$url/healthz?x=1")
	[ "$got" = "ok
 200" ] || fail "$version healthz: $got"
	curl -s $version $url/metrics | grep -q '^# TYPE grpc_server_' || fail "$version metrics"
	got=$(curl -s $version -I -o /dev/null -w '%{http_code} %{size_download}' $url/healthz)
	[ "${got%% *}" = 200 ] || fail "$version HEAD: $got"
	got=$(curl -s $version -o /dev/null -w '%{http_code}' $url/nothing)
	[ "$got" = 405 ] || fail "$version unknown page: $got"
done
# a unary call still works, and a GET that says it is gRPC gets no page
got=$(curl -s -H 'Content-Type: application/json' -d '{"text":"world"}' $url/demo.Echo/Say)
[ "$got" = '{"text":"world"}' ] || fail "call: $got"
got=$(curl -s --http2-prior-knowledge -H 'Content-Type: application/grpc' $url/healthz)
[ "$got" != ok ] || fail "a GET that says it is gRPC got a page"
echo ok
