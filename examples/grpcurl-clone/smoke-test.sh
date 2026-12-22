#!/bin/sh
# Run libuv-server and call it with grpcurl-clone, on both client APIs: list and
# describe by reflection, the three kinds of call (unary, server streaming,
# client streaming), errors and their exit codes, request data from standard
# input, and, if there is an openssl tool, TLS. If docker is there, a
# bidirectional stream against etcd.
#
# usage: smoke-test.sh [path/to/libuv-server path/to/grpcurl-clone]
# (defaults are relative to the current directory, as in `make check`)
server=${1:-./examples/libuv-server}
clone=${2:-./examples/grpcurl-clone/grpcurl-clone}
dir=$(mktemp -d)
spid=
etcd=
trap 'kill $spid 2>/dev/null; wait $spid 2>/dev/null; [ -f "$dir/late.pid" ] && kill "$(cat "$dir/late.pid")" 2>/dev/null; [ -n "$etcd" ] && docker rm -f "$etcd" >/dev/null 2>&1; rm -rf "$dir"' EXIT

fail() { echo "grpcurl-clone smoke-test: FAILED: $*" >&2; [ -f "$dir/out" ] && cat "$dir/out" >&2; exit 1; }

# check LABEL WANT-EXIT PATTERN COMMAND...: output has PATTERN, exit status as wanted
check() {
	label=$1; want=$2; pattern=$3; shift 3
	"$@" >"$dir/out" 2>&1
	rc=$?
	[ $rc -eq "$want" ] || fail "$label: exit status $rc, wanted $want"
	grep -qF -- "$pattern" "$dir/out" || fail "$label: no [$pattern] in the output"
}

# lines LABEL N COMMAND...: the output has N lines
lines() {
	label=$1; n=$2; shift 2
	"$@" >"$dir/out" 2>&1 || fail "$label: failed"
	[ "$(wc -l <"$dir/out" | tr -d ' ')" -eq "$n" ] || fail "$label: wanted $n lines"
}

start_server() {	# start_server PORT-OR-unix:PATH [CERT KEY]
	"$server" "$@" 2>"$dir/server.log" &
	spid=$!
	case $1 in unix:*) probe="-unix ${1#unix:}";; *) probe="localhost:$1";; esac
	i=0
	until "$clone" -plaintext $probe list >/dev/null 2>&1 ||
	      "$clone" -cacert "$dir/cert.pem" $probe list >/dev/null 2>&1; do
		i=$((i + 1))
		[ $i -le 30 ] && kill -0 $spid 2>/dev/null || fail "the server did not start: $(cat "$dir/server.log")"
		sleep 0.2
	done
}

base=$((20000 + $$ % 12000))

here=$(dirname "$0")
proto=$here/../greeter.proto

# ---- descriptors from files: -proto and -protoset ----
lines "list of a .proto file" 1 "$clone" -proto "$proto" list
check "list of a service of a file" 0 "example.Greeter.SayHelloMany" "$clone" -proto "$proto" list example.Greeter
check "describe, from a file" 0 "rpc SayHelloMany ( .example.HelloRequest ) returns ( stream .example.HelloReply );" "$clone" -proto "$proto" describe example.Greeter
check "describe a message, from a file" 0 "int32 count = 2;" "$clone" -proto "$proto" describe example.HelloRequest
check "message template, from a file" 0 '"count": 0' "$clone" -proto "$proto" -msg-template describe example.HelloRequest
check "describe all, from a file" 0 "example.Greeter is a service" "$clone" -proto "$proto" describe
check "no such symbol in a file" 1 "Symbol not found" "$clone" -proto "$proto" describe nope.Missing
check "a bad .proto file" 2 "cannot read" "$clone" -proto "$here/nonexistent.proto" list
mkdir -p "$dir/imp/sub"
printf 'syntax = "proto3";\npackage imp;\nmessage Inner { int32 n = 1; }\n' > "$dir/imp/sub/inner.proto"
printf 'syntax = "proto3";\npackage imp;\nimport "sub/inner.proto";\nmessage Outer { Inner inner = 1; }\nservice S { rpc Get (Outer) returns (Inner); }\n' > "$dir/imp/outer.proto"
check "imports are followed" 0 "Inner inner = 1;" "$clone" -proto outer.proto -import-path "$dir/imp" describe imp.Outer
check "the imported message too" 0 "int32 n = 1;" "$clone" -proto "$dir/imp/outer.proto" -import-path "$dir/imp" describe imp.Inner
check "an import that is not there" 2 "sub/inner.proto" "$clone" -proto imp/outer.proto -import-path "$dir" list
check "-import-path finds a file" 0 "example.Greeter" "$clone" -proto greeter.proto -import-path "$here/.." list
if command -v protoc >/dev/null 2>&1 &&
   protoc -I"$here/.." --descriptor_set_out="$dir/greeter.desc" "$proto" >/dev/null 2>&1; then
	check "list of a descriptor set" 0 "example.Greeter" "$clone" -protoset "$dir/greeter.desc" list
	check "describe, from a descriptor set" 0 "string name = 1;" "$clone" -protoset "$dir/greeter.desc" describe example.HelloRequest
	have_protoset=1
fi

# ---- without a server: what is compiled in ----
check "offline list" 0 "example.Greeter" "$clone" list
lines "offline list of a service" 3 "$clone" list example.Greeter
check "offline describe" 0 "rpc SayHello ( .example.HelloRequest ) returns ( .example.HelloReply );" "$clone" describe example.Greeter
check "offline describe of a message" 0 "string name = 1;" "$clone" describe example.HelloRequest
check "message template" 0 '"count": 0' "$clone" -msg-template describe example.HelloRequest
check "unknown symbol" 1 "Symbol not found" "$clone" describe nope.Missing
check "unknown flag" 2 "unknown flag" "$clone" -nonsense list
check "bad -api" 2 "sync or async" "$clone" -api both list
check "-expand-headers is a gap" 2 "not supported" "$clone" -expand-headers list

# the service config library is built with protobuf-c 1.5.3 or newer only
case $("$clone" -service-config '{}' list 2>&1) in
*"needs a build"*) have_config= ;;
*) have_config=1 ;;
esac

# ---- cleartext, on each API ----
start_server $base
p=localhost:$base
for api in async sync; do
	c="$clone -plaintext -api $api"
	check "$api: list" 0 "grpc.reflection.v1.ServerReflection" $c $p list
	lines "$api: list of a service" 3 $c $p list example.Greeter
	check "$api: describe a service" 0 "rpc Collect ( stream .example.HelloRequest ) returns ( .example.HelloReply );" $c $p describe example.Greeter
	check "$api: describe a message" 0 "int32 count = 2;" $c $p describe example.HelloRequest
	check "$api: describe nothing" 1 "Symbol not found" $c $p describe nope.Missing
	check "$api: unary" 0 '"message": "Hello, world!"' $c -d '{"name":"world"}' $p example.Greeter/SayHello
	# a failure with a google.rpc.Status (libuv-server has one when protobuf-c has the features)
	check "$api: status details" 67 '"@type": "type.googleapis.com/google.rpc.BadRequest"' $c -d '{"name":"details"}' $p example.Greeter/SayHello
	grep -qF '"description": "\"details\" asks for this"' "$dir/out" || fail "$api: no field violation"
	grep -qF '"@type": "type.googleapis.com/example.HelloRequest"' "$dir/out" || fail "$api: no detail of the server's own type"
	grep -qF '3)	Error parsing detail message: google.protobuf.SourceCodeInfo' "$dir/out" || fail "$api: the unknown detail is not said"
	check "$api: server streaming" 0 '"message": "Hello #2, bob!"' $c -d '{"name":"bob","count":2}' $p example.Greeter/SayHelloMany
	check "$api: client streaming" 0 '"message": "Hello, a, b!"' $c -d '{"name":"a"} {"name":"b"}' $p example.Greeter/Collect
	check "$api: an empty request" 0 '"message": "Hello, !"' $c $p example.Greeter/SayHello
	check "$api: emit-defaults" 0 '"message": "Hello, !"' $c -emit-defaults -d '{}' $p example.Greeter/SayHello
	check "$api: a header" 0 "Hello, hdr!" $c -H 'X-Token: abc' -d '{"name":"hdr"}' $p example.Greeter/SayHello
	check "$api: with a deadline" 0 "Hello, t!" $c -max-time 5 -d '{"name":"t"}' $p example.Greeter/SayHello
	check "$api: -timeout is -max-time" 0 "Hello, t!" $c -timeout 5 -d '{"name":"t"}' $p example.Greeter/SayHello
	check "$api: -deadline is -max-time" 0 "Hello, t!" $c -deadline 5 -d '{"name":"t"}' $p example.Greeter/SayHello
	# retries: "details" fails with INVALID_ARGUMENT each time; -v says how many attempts there were
	check "$api: retries a listed status" 67 "Attempt 3 ended: INVALID_ARGUMENT" $c -v -retry-attempts 3 -retry-codes INVALID_ARGUMENT -retry-initial-backoff 0.02 -d '{"name":"details"}' $p example.Greeter/SayHello
	$c -v -retry-attempts 3 -retry-codes UNAVAILABLE -d '{"name":"details"}' $p example.Greeter/SayHello >"$dir/out" 2>&1
	grep -qF "Attempt 1 ended: INVALID_ARGUMENT" "$dir/out" && ! grep -qF "Attempt 2" "$dir/out" || fail "$api: a status that is not listed was tried again"
	check "$api: retry codes by number" 67 "Attempt 2 ended: INVALID_ARGUMENT" $c -v -retry-attempts 2 -retry-codes 3 -retry-initial-backoff 0.02 -d '{"name":"details"}' $p example.Greeter/SayHello
	if [ -n "$have_config" ]; then
		cfg='{"methodConfig":[{"name":[{"service":"example.Greeter"}],"timeout":"5s","maxRequestMessageBytes":100000,"retryPolicy":{"maxAttempts":3,"initialBackoff":"0.02s","maxBackoff":"0.1s","backoffMultiplier":2,"retryableStatusCodes":["INVALID_ARGUMENT"]}}]}'
		printf '%s\n' "$cfg" >"$dir/sc.json"
		check "$api: service config retries" 67 "Attempt 3 ended: INVALID_ARGUMENT" $c -v -service-config "$cfg" -d '{"name":"details"}' $p example.Greeter/SayHello
		check "$api: service config from a file" 67 "Attempt 3 ended: INVALID_ARGUMENT" $c -v -service-config "$dir/sc.json" -d '{"name":"details"}' $p example.Greeter/SayHello
		check "$api: service config, what is not acted on" 67 "methodConfig.maxRequestMessageBytes is not acted on" $c -v -service-config "$cfg" -d '{"name":"details"}' $p example.Greeter/SayHello
		$c -v -service-config "$cfg" -retry-attempts 1 -d '{"name":"details"}' $p example.Greeter/SayHello >"$dir/out" 2>&1
		grep -qF "Attempt 1 ended" "$dir/out" && ! grep -qF "Attempt 2" "$dir/out" || fail "$api: -retry-attempts 1 did not turn the config's retries off"
		check "$api: service config, a call that works" 0 "Hello, cfg!" $c -service-config "$dir/sc.json" -d '{"name":"cfg"}' $p example.Greeter/SayHello
		check "$api: service config, a typo" 2 'unknown field "timout"' $c -service-config '{"methodConfig":[{"name":[{}],"timout":"1s"}]}' $p list
		check "$api: service config, no file" 2 "cannot read" $c -service-config "$dir/nope.json" $p list
		check "$api: service config, a bad policy" 2 "maxAttempts must be at least 2" $c -service-config '{"methodConfig":[{"name":[{}],"retryPolicy":{"maxAttempts":1}}]}' $p list
		check "$api: service config does not change reflection" 0 "grpc.reflection.v1.ServerReflection" $c -service-config "$cfg" $p list
	fi
	check "$api: hedging, all at once" 0 "Hello, hedge!" $c -hedge-attempts 3 -d '{"name":"hedge"}' $p example.Greeter/SayHello
	check "$api: hedging with a delay" 0 "Hello, hedge!" $c -hedge-attempts 2 -hedge-delay 0.2 -d '{"name":"hedge"}' $p example.Greeter/SayHello
	check "$api: transparent retry" 0 "Hello, tr!" $c -retry-transparent -d '{"name":"tr"}' $p example.Greeter/SayHello
	check "$api: retry and hedging are two ways" 2 "use one" $c -retry-attempts 2 -hedge-attempts 2 -d '{}' $p example.Greeter/SayHello
	check "$api: an unknown retry code" 2 "is not a status" $c -retry-attempts 2 -retry-codes NOPE -d '{}' $p example.Greeter/SayHello
	check "$api: retries do not change reflection" 0 "grpc.reflection.v1.ServerReflection" $c -retry-attempts 3 $p list
	check "$api: unknown fields" 2 'unknown field "nme"' $c -d '{"nme":1}' $p example.Greeter/SayHello
	check "$api: allowed unknown fields" 0 "Hello" $c -allow-unknown-fields -d '{"nme":1}' $p example.Greeter/SayHello
	check "$api: unknown method" 1 "no method" $c $p example.Greeter/Nope
	# the descriptors from the server's reflection, not the compiled-in ones
	check "$api: by reflection, unary" 0 "Hello, dyn!" $c -use-reflection -d '{"name":"dyn"}' $p example.Greeter/SayHello
	check "$api: by reflection, server streaming" 0 '"message": "Hello #2, dyn!"' $c -use-reflection -d '{"name":"dyn","count":2}' $p example.Greeter/SayHelloMany
	check "$api: by reflection, client streaming" 0 '"message": "Hello, a, b!"' $c -use-reflection -d '{"name":"a"} {"name":"b"}' $p example.Greeter/Collect
	check "$api: by reflection, no such method" 1 "server has no method" $c -use-reflection $p example.Greeter/Nope
	# the descriptors of a .proto file (or a descriptor set) instead of the compiled-in ones
	check "$api: by a .proto file" 0 "Hello, file!" $c -proto "$proto" -d '{"name":"file"}' $p example.Greeter/SayHello
	check "$api: by a .proto file, server streaming" 0 '"message": "Hello #2, file!"' $c -proto "$proto" -d '{"name":"file","count":2}' $p example.Greeter/SayHelloMany
	check "$api: by a .proto file, client streaming" 0 '"message": "Hello, a, b!"' $c -proto "$proto" -d '{"name":"a"} {"name":"b"}' $p example.Greeter/Collect
	check "$api: by a .proto file, no such method" 1 "server has no method" $c -proto "$proto" $p example.Greeter/Nope
	test -z "$have_protoset" || check "$api: by a descriptor set" 0 "Hello, set!" $c -protoset "$dir/greeter.desc" -d '{"name":"set"}' $p example.Greeter/SayHello
	# compressed requests; the server answers in gzip to a client that reads it
	long=$(printf 'z%.0s' $(seq 1 3000))
	check "$api: compressed" 0 "Hello, z" $c -use-compression -d "{\"name\":\"$long\"}" $p example.Greeter/SayHello
	for algo in gzip deflate zstd snappy; do
		case $($clone -compression $algo list 2>&1) in
		*"no such algorithm"*) continue ;;	# not built in
		esac
		check "$api: compressed with $algo" 0 "Hello, z" $c -compression $algo -d "{\"name\":\"$long\"}" $p example.Greeter/SayHello
	done
	check "$api: an unknown algorithm" 2 "no such algorithm" $c -compression nope -d '{}' $p example.Greeter/SayHello
	check "$api: compression none" 0 "Hello, z" $c -compression none -d "{\"name\":\"$long\"}" $p example.Greeter/SayHello
	# request headers go with the call, and -v shows the response's
	check "$api: -v shows the response headers" 0 "content-type: application/grpc" $c -v -d '{"name":"hv"}' $p example.Greeter/SayHello
	check "$api: -v names them" 0 "Response headers received:" $c -v -d '{"name":"hv"}' $p example.Greeter/SayHello
	# what the server set: a header before the reply, a trailer after it
	check "$api: the server's header" 0 "x-greeter: libuv-server" $c -v -d '{"name":"hv"}' $p example.Greeter/SayHello
	check "$api: the server's trailer" 0 "x-greeted: hv" $c -v -d '{"name":"hv"}' $p example.Greeter/SayHello
	check "$api: -H is sent" 0 "Hello, hh!" $c -H 'X-Trace: abc' -rpc-header 'x-b: 1' -d '{"name":"hh"}' $p example.Greeter/SayHello
	check "$api: a bad -H fails the call" 67 "INVALID_ARGUMENT" $c -H 'bad name: x' -d '{"name":"hh"}' $p example.Greeter/SayHello
	check "$api: text format" 0 'message: "Hello, txt!"' $c -format text -d 'name: "txt"' $p example.Greeter/SayHello
	# several requests to a method with one request: a call for each, in order
	lines "$api: two requests, two calls" 6 $c -d '{"name":"a"} {"name":"b"}' $p example.Greeter/SayHello
	check "$api: the calls are in order" 0 '"message": "Hello, b!"' $c -d '{"name":"a"}' -d '{"name":"b"}' $p example.Greeter/SayHello
	lines "$api: -repeat" 9 $c -repeat 3 -d '{"name":"r"}' $p example.Greeter/SayHello
	lines "$api: -parallel" 15 $c -parallel 5 -repeat 5 -d '{"name":"p"}' $p example.Greeter/SayHello
	lines "$api: -parallel, more calls than at once" 18 $c -parallel 2 -repeat 6 -d '{"name":"q"}' $p example.Greeter/SayHello
	# one invocation, several methods, each with its own data
	$c $p example.Greeter/SayHello -d '{"name":"m1"}' example.Greeter/SayHelloMany -d '{"name":"m2","count":2}' example.Greeter/Collect -d '{"name":"x"} {"name":"y"}' >"$dir/out" 2>&1 || fail "$api: several methods"
	grep -qF 'Hello, m1!' "$dir/out" && grep -qF 'Hello #2, m2!' "$dir/out" && grep -qF 'Hello, x, y!' "$dir/out" || fail "$api: several methods: a reply is missing"
	# a failure in a batch: the others go on, it is named, and the exit status is the first failure's
	$c -d '{"name":"ok1"}' -d '{"name":"details"}' -d '{"name":"ok2"}' $p example.Greeter/SayHello >"$dir/out" 2>&1
	[ $? -eq 67 ] || fail "$api: a failing call in a batch: exit status"
	grep -qF 'Hello, ok1!' "$dir/out" && grep -qF 'Hello, ok2!' "$dir/out" && grep -qF 'Call: 2 (example.Greeter/SayHello)' "$dir/out" || fail "$api: a failing call in a batch"
	check "$api: -parallel and a failure" 67 'Call: 2 (' $c -parallel 3 -d '{"name":"ok1"}' -d '{"name":"details"}' -d '{"name":"ok2"}' $p example.Greeter/SayHello
	# standard input: JSON values, a call for each (a method with one request), or the stream (the other)
	printf '{"name":"s1"}\n{"name":"s2"}\n' | $c -d @ $p example.Greeter/SayHello >"$dir/out" 2>&1 || fail "$api: -d @, calls"
	grep -qF 'Hello, s1!' "$dir/out" && grep -qF 'Hello, s2!' "$dir/out" || fail "$api: -d @, calls: a reply is missing"
	(printf '{"name":"a"}\n'; sleep 0.3; printf '{"name":"b"}\n') | $c -d @ $p example.Greeter/Collect >"$dir/out" 2>&1 || fail "$api: -d @, a stream"
	grep -qF 'Hello, a, b!' "$dir/out" || fail "$api: -d @, a stream: no reply"
	check "$api: bad data on standard input" 67 "bad request data" sh -c "printf '{\"name\": ' | $c -d @ $p example.Greeter/Collect"
	check "$api: standard input twice" 2 "can be read once" $c $p example.Greeter/SayHello -d @ example.Greeter/SayHello -d @
	check "$api: -repeat that is not a number" 2 "-repeat is a number" $c -repeat 0 -d '{}' $p example.Greeter/SayHello
	check "$api: -parallel that is not a number" 2 "-parallel is a number" $c -parallel 999 -d '{}' $p example.Greeter/SayHello
	check "$api: a flag after the method" 2 "flags go before the address" $c $p example.Greeter/SayHello -v
	echo '{"name":"stdin"}' | $c -d @ $p example.Greeter/SayHello >"$dir/out" 2>&1 || fail "$api: -d @"
	grep -qF "Hello, stdin!" "$dir/out" || fail "$api: -d @ gave no reply"
	# nobody listens: UNAVAILABLE is 14, and the exit status 64 + 14
	check "$api: refused" 78 "Connection refused" $c -d '{}' localhost:1 example.Greeter/SayHello
done
# the server header (the library's clients cannot see response headers: gap 2): curl can
if command -v curl >/dev/null 2>&1; then
	curl -s --http2-prior-knowledge -D "$dir/hdrs" -o /dev/null -H 'content-type: application/grpc' \
		-H 'te: trailers' --data-binary '' "http://localhost:$base/example.Greeter/SayHello"
	grep -qi '^server: libuv-server' "$dir/hdrs" || { cat "$dir/hdrs" >&2; fail "no server header"; }
fi
$clone -plaintext -user-agent myapp/1 -d '{"name":"ua"}' $p example.Greeter/SayHello >/dev/null 2>&1 || fail "-user-agent"
# wait for ready: the server is not up when the call is made, and is a second later
for api in async sync; do
	c="$clone -plaintext -api $api"
	wport=$((base + 40))
	check "$api: no server, no wait" 78 "Connection refused" $c -d '{"name":"w"}' 127.0.0.1:$wport example.Greeter/SayHello
	check "$api: wait for ready, the deadline" 68 "while waiting for a connection" $c -wait-for-ready -max-time 1 -d '{"name":"w"}' 127.0.0.1:$wport example.Greeter/SayHello
	( sleep 1; "$server" $wport >/dev/null 2>&1 & echo $! >"$dir/late.pid" ) &
	helper=$!
	check "$api: wait for ready, the server comes up" 0 "Hello, late!" $c -wait-for-ready -max-time 15 -d '{"name":"late"}' 127.0.0.1:$wport example.Greeter/SayHello
	wait $helper 2>/dev/null
	kill "$(cat "$dir/late.pid")" 2>/dev/null
	sleep 0.3
done
# the balancer and throttling are the asynchronous client's only: the synchronous one has neither
check "throttling" 0 "Hello, thr!" $clone -plaintext -retry-throttle 10,0.5 -d '{"name":"thr"}' $p example.Greeter/SayHello
check "balancing: pick_first, a name" 0 "Hello, pf!" $clone -plaintext -lb pick_first -d '{"name":"pf"}' 127.0.0.1:$base example.Greeter/SayHello
check "balancing: round_robin, a list" 0 "Hello, rr!" $clone -plaintext -lb round_robin -d '{"name":"rr"}' 127.0.0.1:$base,127.0.0.1:$base example.Greeter/SayHello
if [ -n "$have_config" ]; then
	check "service config: the balancing policy" 0 "Hello, lbc!" $clone -plaintext -service-config '{"loadBalancingConfig":[{"round_robin":{}}],"retryThrottling":{"maxTokens":10,"tokenRatio":0.5}}' -d '{"name":"lbc"}' 127.0.0.1:$base,127.0.0.1:$base example.Greeter/SayHello
fi
check "balancing: sync has none" 2 "need -api async" $clone -plaintext -api sync -lb round_robin -d '{}' $p example.Greeter/SayHello
check "throttling: sync has none" 2 "need -api async" $clone -plaintext -api sync -retry-throttle 10,0.5 -d '{}' $p example.Greeter/SayHello
check "balancing: a bad policy" 2 "pick_first or round_robin" $clone -plaintext -lb nope -d '{}' $p example.Greeter/SayHello
check "throttling: a bad budget" 2 "MAX,RATIO" $clone -plaintext -retry-throttle 0,1 -d '{}' $p example.Greeter/SayHello
echo "grpcurl-clone smoke-test: cleartext ok"
kill $spid; wait $spid 2>/dev/null; spid=

# ---- a unix-domain socket ----
sock=$dir/s.sock
start_server "unix:$sock"
for api in async sync; do
	c="$clone -plaintext -unix -api $api"
	check "$api: unix, list" 0 "example.Greeter" $c "$sock" list
	check "$api: unix, call" 0 "Hello, sock!" $c -d '{"name":"sock"}' "$sock" example.Greeter/SayHello
	check "$api: unix, missing socket" 78 "No such file" $c -d '{}' "$dir/nope.sock" example.Greeter/SayHello
done
echo "grpcurl-clone smoke-test: unix-domain socket ok"
kill $spid; wait $spid 2>/dev/null; spid=

# ---- TLS ----
if command -v openssl >/dev/null 2>&1 &&
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout "$dir/key.pem" -out "$dir/cert.pem" -days 1 -subj /CN=localhost \
	-addext subjectAltName=DNS:localhost >/dev/null 2>&1 &&
   "$clone" -version >/dev/null && ! "$server" 0 /nonexistent /nonexistent 2>&1 | grep -q "without OpenSSL"; then
	start_server $((base + 1)) "$dir/cert.pem" "$dir/key.pem"
	t=localhost:$((base + 1))
	for api in async sync; do
		c="$clone -api $api"
		check "$api: TLS, verified" 0 "Hello, tls!" $c -cacert "$dir/cert.pem" -d '{"name":"tls"}' $t example.Greeter/SayHello
		check "$api: TLS, not verified" 0 "Hello, tls!" $c -insecure -d '{"name":"tls"}' $t example.Greeter/SayHello
		check "$api: TLS, reflection" 0 "example.Greeter" $c -cacert "$dir/cert.pem" $t list
		# the certificate is not trusted: the error says why
		check "$api: TLS, untrusted" 78 "certificate" $c -d '{}' $t example.Greeter/SayHello
		# a header may go in the clear only with -plaintext; over TLS it is fine
		check "$api: TLS, with a header" 0 "Hello, h!" $c -cacert "$dir/cert.pem" -H 'authorization: Bearer x' -d '{"name":"h"}' $t example.Greeter/SayHello
	done
	echo "grpcurl-clone smoke-test: TLS ok"
	kill $spid; wait $spid 2>/dev/null; spid=
else
	echo "grpcurl-clone smoke-test: TLS skipped (no openssl tool, or built without OpenSSL)"
fi

# ---- a bidirectional stream, against etcd ----
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 &&
   { docker image inspect "${ETCD_IMAGE:-quay.io/coreos/etcd:v3.5.17}" >/dev/null 2>&1 ||
     docker pull -q "${ETCD_IMAGE:-quay.io/coreos/etcd:v3.5.17}" >/dev/null 2>&1; }; then
	etcd=grpcurl-clone-etcd-$$
	docker run -d --rm --name "$etcd" -p 127.0.0.1::2379 "${ETCD_IMAGE:-quay.io/coreos/etcd:v3.5.17}" etcd \
		--listen-client-urls http://0.0.0.0:2379 --advertise-client-urls http://127.0.0.1:2379 >/dev/null ||
		fail "cannot start etcd"
	eport=$(docker port "$etcd" 2379/tcp | head -1 | sed 's/.*://')
	i=0
	until "$clone" -plaintext -d '{"key":"cHJvYmU="}' "localhost:$eport" etcdserverpb.KV/Range >/dev/null 2>&1; do
		i=$((i + 1)); [ $i -le 60 ] || fail "etcd did not come up"; sleep 0.5
	done
	for api in async sync; do
		c="$clone -plaintext -api $api"
		# unary, with a bytes field in base64 ("a" is YQ==)
		check "$api: etcd put" 0 '"header"' $c -d '{"key":"YQ==","value":"MQ=="}' "localhost:$eport" etcdserverpb.KV/Put
		check "$api: etcd get" 0 '"value": "MQ=="' $c -d '{"key":"YQ=="}' "localhost:$eport" etcdserverpb.KV/Range
		# bidirectional: the watch is created, and nothing ends it but the deadline
		check "$api: etcd watch" 68 '"created": true' $c -max-time 2 \
			-d '{"create_request":{"key":"dw=="}}' "localhost:$eport" etcdserverpb.Watch/Watch
		# the request stream is fed from standard input as it arrives: the watch is made while it is
		# still open, and sees a put that another call makes before it ends
		( printf '{"create_request":{"key":"bGl2ZQ=="}}\n'; sleep 3 ) |
			$c -d @ -max-time 6 "localhost:$eport" etcdserverpb.Watch/Watch >"$dir/watch" 2>&1 &
		wpid=$!
		sleep 1
		$c -d '{"key":"bGl2ZQ==","value":"MQ=="}' "localhost:$eport" etcdserverpb.KV/Put >/dev/null 2>&1 || fail "$api: etcd put for the watch"
		wait $wpid
		grep -qF '"created": true' "$dir/watch" && grep -qF '"events"' "$dir/watch" && grep -qF '"value": "MQ=="' "$dir/watch" || { cat "$dir/watch" >&2; fail "$api: the watch did not see the put while standard input was open"; }
	done
	echo "grpcurl-clone smoke-test: etcd ok"
else
	echo "grpcurl-clone smoke-test: etcd skipped (no docker)"
fi
echo "grpcurl-clone smoke-test: ok"
