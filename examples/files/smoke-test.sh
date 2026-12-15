#!/bin/sh
# Run the file store's server, in both its modes, and pass files through it
# with every client.
# usage: smoke-test.sh [server client-async client-sync]
# (defaults are relative to the current directory, as in `make check`)
server=${1:-./examples/files/files-server}
async=${2:-./examples/files/files-client-async}
sync=${3:-./examples/files/files-client-sync}
dir=$(mktemp -d)
spid=
trap 'kill $spid 2>/dev/null; wait $spid 2>/dev/null; rm -rf "$dir"' EXIT

fail() {
	echo "files smoke-test: $mode: $*" >&2
	cat "$dir/out" "$dir/server.log" >&2
	exit 1
}

# 5000 records, as the library writes them in JSON
awk 'BEGIN { for (i = 1; i <= 5000; i++)
	printf "{\"id\":\"%d\",\"firstName\":\"Ann%d\",\"lastName\":\"Lee\",\"city\":\"Troy\",\"phone\":\"555-%04d\"}\n", i, i % 97, i }' \
	>"$dir/in.json"
printf '{"id":"1"}\n{"id":oops}\n' >"$dir/bad.json"

# (below the ports Linux gives outgoing connections, 32768 up)
port=$((20000 + $$ % 12000))

for mode in "" -t; do
	rm -rf "$dir/store"
	mkdir "$dir/store"
	: >"$dir/out"
	# shellcheck disable=SC2086
	"$server" $mode $port "$dir/store" 2>"$dir/server.log" &
	spid=$!
	ok=
	for i in 1 2 3 4 5 6 7 8 9 10; do
		"$sync" $port list >"$dir/out" 2>&1 && { ok=1; break; }
		kill -0 $spid 2>/dev/null || break
		sleep 0.3
	done
	[ -n "$ok" ] || fail "no server"

	# async: two uploads at once, then downloads in other formats
	"$async" $port put "$dir/in.json" a.pb put "$dir/in.json" b.tfrecord \
		>"$dir/out" 2>&1 || fail "async put"
	"$async" $port get a.pb "$dir/1.json" get b.tfrecord "$dir/2.json" list \
		>"$dir/out" 2>&1 || fail "async get"
	cmp -s "$dir/in.json" "$dir/1.json" || fail "async get a.pb differs"
	cmp -s "$dir/in.json" "$dir/2.json" || fail "async get b differs"
	grep -qx a.pb "$dir/out" && grep -qx b.tfrecord "$dir/out" ||
		fail "list"

	# sync: one thread, and several
	for how in "" "-j 4"; do
		rm -f "$dir"/[3-6].json "$dir/store/c.json" "$dir/store/d.pb"
		# shellcheck disable=SC2086
		"$sync" $how $port put "$dir/in.json" c.json \
			put "$dir/1.json" d.pb >"$dir/out" 2>&1 ||
			fail "sync $how put"
		# shellcheck disable=SC2086
		"$sync" $how $port get c.json "$dir/3.json" \
			get d.pb "$dir/4.json" get a.pb "$dir/5.json" \
			get b.tfrecord "$dir/6.json" >"$dir/out" 2>&1 ||
			fail "sync $how get"
		for n in 3 4 5 6; do
			cmp -s "$dir/in.json" "$dir/$n.json" ||
				fail "sync $how: $n.json differs"
		done
	done

	# what goes wrong is said, and leaves nothing behind
	for client in "$async" "$sync"; do
		# shellcheck disable=SC2086
		$client $port get none.pb "$dir/no.json" >"$dir/out" 2>&1 &&
			fail "$client: a missing file"
		grep -q NOT_FOUND "$dir/out" || fail "$client: not NOT_FOUND"
		# shellcheck disable=SC2086
		$client $port put "$dir/bad.json" e.pb >"$dir/out" 2>&1 &&
			fail "$client: a damaged upload"
		grep -q DATA_LOSS "$dir/out" || fail "$client: not DATA_LOSS"
		# shellcheck disable=SC2086
		$client $port put "$dir/in.json" ../f.pb >"$dir/out" 2>&1 &&
			fail "$client: a bad name"
		grep -q INVALID_ARGUMENT "$dir/out" ||
			fail "$client: not INVALID_ARGUMENT"
		[ ! -e "$dir/no.json" ] || fail "$client: left a download"
	done
	sleep 0.3
	[ "$(ls "$dir/store" | tr '\n' ' ')" = "a.pb b.tfrecord c.json d.pb " ] ||
		fail "the store holds: $(ls "$dir/store")"

	kill $spid 2>/dev/null; wait $spid 2>/dev/null; spid=
	echo "files smoke-test: server ${mode:-on one thread} ok"
done
