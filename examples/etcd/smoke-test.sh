#!/bin/sh
# Run etcd in containers and exercise etcd-client against them:
#
#   1. plain etcd: unary calls (put, get, delete), a prefix range, a watch (a
#      bidirectional stream) that sees later writes, and a lease kept alive;
#   2. etcd with mutual TLS (a throwaway CA made here): the server's certificate
#      is verified, a client without a certificate is turned away;
#   3. etcd with TLS and its own authentication: users, roles and permissions,
#      and the token a login gives, sent with every call as call credentials.
#
# usage: smoke-test.sh [path/to/etcd-client]      (default ./examples/etcd/etcd-client)
# environment: ETCD_IMAGE (default quay.io/coreos/etcd:v3.5.17)
#
# Exits 77 ("skipped", as automake and ctest are told) if there is no docker,
# or no openssl tool for the certificates, or the image cannot be had, so that
# a machine without them still passes. The TLS parts are skipped, with a
# note, if etcd-client was built without OpenSSL.
client=${1:-./examples/etcd/etcd-client}
image=${ETCD_IMAGE:-quay.io/coreos/etcd:v3.5.17}
dir=$(mktemp -d)
names=
wpid=

cleanup() {
	[ -n "$wpid" ] && kill $wpid 2>/dev/null
	for n in $names; do docker rm -f "$n" >/dev/null 2>&1; done
	rm -rf "$dir"
}
trap cleanup EXIT

skip() { echo "etcd smoke-test: skipped: $*" >&2; exit 77; }
fail() {
	echo "etcd smoke-test: FAILED: $*" >&2
	for f in "$dir"/*.out "$dir"/*.err; do [ -f "$f" ] && { echo "--- $f" >&2; cat "$f" >&2; }; done
	for n in $names; do echo "--- docker logs $n" >&2; docker logs "$n" 2>&1 | tail -15 >&2; done
	exit 1
}

command -v docker >/dev/null 2>&1 || skip "no docker"
docker info >/dev/null 2>&1 || skip "the docker daemon is not running"
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null 2>&1 ||
	skip "cannot pull $image"

expect() {	# expect LABEL WANT GOT
	[ "$2" = "$3" ] || fail "$1: wanted [$2], got [$3]"
}

# expect_fail LABEL PATTERN COMMAND...: it fails, and says PATTERN on stderr
expect_fail() {
	label=$1; pattern=$2; shift 2
	if "$@" >"$dir/ef.out" 2>"$dir/ef.err"; then
		fail "$label: it should have failed"
	fi
	grep -q "$pattern" "$dir/ef.err" || { cp "$dir/ef.err" "$dir/ef-$label.err"; fail "$label: no [$pattern] in its error"; }
}

# start_etcd NAME SCHEME ETCD-FLAGS...: sets $port. For https, the
# certificates of $dir/certs are copied into the container.
start_etcd() {
	name=grpc-etcd-$1-$$; scheme=$2; shift 2
	names="$names $name"
	docker create --name "$name" -p 127.0.0.1::2379 "$image" etcd \
		--listen-client-urls "$scheme://0.0.0.0:2379" \
		--advertise-client-urls "$scheme://127.0.0.1:2379" "$@" >/dev/null ||
		skip "cannot create a container of $image"
	[ "$scheme" = https ] && docker cp "$dir/certs" "$name:/certs"
	docker start "$name" >/dev/null || skip "cannot start $image"
	port=$(docker port "$name" 2379/tcp | head -1 | sed 's/.*://')
	[ -n "$port" ] || fail "no port"
}

wait_ready() {	# wait_ready COMMAND...: until the client gets an answer
	i=0
	until "$@" put probe 1 >/dev/null 2>&1; do
		i=$((i + 1))
		[ $i -le 60 ] || fail "etcd did not come up"
		sleep 0.5
	done
}

# ======== 1. plain ========
start_etcd plain http
c="$client -p $port"
wait_ready $c

expect "put" "OK" "$($c put greeting hello)"
expect "get" "greeting=hello" "$($c get greeting)"
expect "get of a missing key" "" "$($c get nothing-here)"
$c put app/a 1 >/dev/null; $c put app/b 2 >/dev/null; $c put other/x 3 >/dev/null
expect "get --prefix" "app/a=1
app/b=2" "$($c get app/ --prefix)"
expect "del --prefix" "deleted 2" "$($c del app/ --prefix)"
expect "del" "deleted 1" "$($c del other/x)"
expect "get after del" "" "$($c get app/ --prefix)"

# a watch: a bidirectional stream, which sees what is written meanwhile
$c watch w/ --prefix 3 >"$dir/watch.out" 2>"$dir/watch.err" &
wpid=$!
i=0
until grep -q '^created$' "$dir/watch.out" 2>/dev/null; do
	i=$((i + 1))
	[ $i -le 40 ] || fail "the watch was not created"
	sleep 0.25
done
$c put w/one 1 >/dev/null
$c put w/two 2 >/dev/null
$c del w/one >/dev/null
wait $wpid || fail "watch exited with an error"
wpid=
expect "watch" "created
PUT w/one=1
PUT w/two=2
DELETE w/one" "$(cat "$dir/watch.out")"

# a lease, kept alive on a bidirectional stream, and a key tied to it
lease=$($c lease-grant 30 | awk '{print $2}')
[ -n "$lease" ] || fail "no lease"
expect "put with a lease" "OK" "$($c put leased value "$lease")"
$c keepalive "$lease" 2 >"$dir/keepalive.out" || fail "keepalive"
expect "keepalive answers" "2" "$(grep -c '^ttl ' "$dir/keepalive.out")"
expect "the leased key" "leased=value" "$($c get leased)"
# a lease that does not exist: etcd answers with a TTL of 0 (or an error)
if $c keepalive 1 1 >"$dir/bad.out" 2>"$dir/bad.err"; then
	grep -q '^ttl 0$' "$dir/bad.out" || fail "keepalive of a missing lease should say ttl 0"
fi
echo "etcd smoke-test: plain etcd ok"

# nothing listens there: the error says the connection was refused, and where
expect_fail "refused" "Connection refused" $client -p 1 -t 3000 get x
expect_fail "refused, with details" "I/O (poll)" $client -p 1 -t 3000 get x
echo "etcd smoke-test: refused connection ok"

# ======== TLS ========
if ! "$client" 2>&1 </dev/null | grep -q -e --ca; then
	echo "etcd smoke-test: ok (without TLS: etcd-client does not know --ca)"
	exit 0
fi
command -v openssl >/dev/null 2>&1 || skip "no openssl tool for the certificates (plain etcd was fine)"

# a CA, a server certificate (for 127.0.0.1) and a client certificate; and
# another CA that signed nothing
mkdir "$dir/certs"
(
	cd "$dir/certs" || exit 1
	openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca
	openssl req -x509 -newkey rsa:2048 -nodes -keyout other-ca.key -out other-ca.pem -days 2 -subj /CN=other-ca
	printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' >server.ext
	printf 'extendedKeyUsage=clientAuth\n' >client.ext
	for who in server client; do
		openssl req -newkey rsa:2048 -nodes -keyout $who.key -out $who.csr -subj /CN=$who
		openssl x509 -req -in $who.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
			-out $who.pem -days 2 -extfile $who.ext
	done
	chmod 644 *.key
) >"$dir/openssl.out" 2>&1 || fail "openssl could not make the certificates"
certs=$dir/certs
tls="--ca $certs/ca.pem"
mtls="$tls --cert $certs/client.pem --key $certs/client.key"

# ======== 2. mutual TLS ========
start_etcd mtls https --cert-file /certs/server.pem --key-file /certs/server.key \
	--trusted-ca-file /certs/ca.pem --client-cert-auth
m="$client -p $port -t 5000"
wait_ready $client -p $port -t 3000 $mtls

expect "mTLS put" "OK" "$($m $mtls put tls-key tls-value)"
expect "mTLS get" "tls-key=tls-value" "$($m $mtls get tls-key)"
# the same, on the streams
$client -p $port $mtls watch tls/ --prefix 1 >"$dir/tlswatch.out" 2>"$dir/tlswatch.err" &
wpid=$!
i=0
until grep -q '^created$' "$dir/tlswatch.out" 2>/dev/null; do
	i=$((i + 1))
	[ $i -le 40 ] || fail "the watch over TLS was not created"
	sleep 0.25
done
$m $mtls put tls/k v >/dev/null
wait $wpid || fail "the watch over TLS exited with an error"
wpid=
expect "watch over mTLS" "created
PUT tls/k=v" "$(cat "$dir/tlswatch.out")"
expect_fail "no TLS at all" "UNAVAILABLE" $m get tls-key
expect_fail "no client certificate" "certificate required" $m $tls get tls-key
expect_fail "the wrong CA" "unable to get local issuer certificate" $m --ca "$certs/other-ca.pem" --cert "$certs/client.pem" \
	--key "$certs/client.key" get tls-key
echo "etcd smoke-test: mutual TLS ok"

# ======== 3. TLS and etcd's own authentication ========
start_etcd auth https --cert-file /certs/server.pem --key-file /certs/server.key
a="$client -p $port -t 5000 $tls"
wait_ready $client -p $port -t 3000 $tls

# set up users while it is still open: root, and alice who may use secret/
$a put open/k open-value >/dev/null
expect "user-add root" "OK" "$($a user-add root rootpw)"
expect "role-add root" "OK" "$($a role-add root)"
expect "grant root" "OK" "$($a user-grant-role root root)"
$a user-add alice alicepw >/dev/null
$a role-add secret-rw >/dev/null
expect "role-grant-permission" "OK" "$($a role-grant-permission secret-rw readwrite secret/ --prefix)"
$a user-grant-role alice secret-rw >/dev/null
expect "auth-enable" "OK" "$($a auth-enable)"

# now every call needs a login
expect_fail "no login" "name is empty" $a get open/k
expect_fail "a wrong password" "authentication failed" env ETCD_PASSWORD=wrong $a -u alice get open/k
expect_fail "a login without TLS" "credentials are only sent" env ETCD_PASSWORD=x $client -p $port -u alice get open/k
expect "root reads" "open/k=open-value" "$(ETCD_PASSWORD=rootpw $a -u root get open/k)"
expect "alice writes where she may" "OK" "$(ETCD_PASSWORD=alicepw $a -u alice put secret/x 1)"
expect "alice reads it" "secret/x=1" "$(ETCD_PASSWORD=alicepw $a -u alice get secret/x)"
expect_fail "alice outside her prefix" "permission denied" env ETCD_PASSWORD=alicepw $a -u alice put open/y 2
expect_fail "alice reads outside it" "permission denied" env ETCD_PASSWORD=alicepw $a -u alice get open/k
expect "root writes anywhere" "OK" "$(ETCD_PASSWORD=rootpw $a -u root put open/y 2)"
echo "etcd smoke-test: TLS with etcd auth ok"

echo "etcd smoke-test: ok"
