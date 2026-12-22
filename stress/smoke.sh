#!/bin/sh
# Run each given stress binary (default: the ones built in ./stress) for every
# method with a few clients, and fail if any run does. If the binaries have
# the gRPC C++ implementation, also run the C server against C++ clients and
# the other way around (and, once, C++ against C++); likewise for the Rust
# and Go implementations (stress/rust, stress/go) if they have been built:
# $STRESS_RUST, or rust/target/release/stress-rust next to this script, and
# $STRESS_GO, or go/stress-go.
# usage: smoke.sh [stress-binary ...]
if [ $# -eq 0 ]; then
	for b in ./stress/stress-uv ./stress/stress-poll \
	    ./stress/stress-dispatch ./stress/stress-dispatch-embed \
	    ./stress/stress-glib; do
		[ -x "$b" ] && set -- "$@" "$b"
	done
fi
[ $# -gt 0 ] || { echo "smoke.sh: no stress binaries" >&2; exit 77; }
# below the range Linux takes the ports of outgoing connections from (32768 up):
# one of those would make a server fail to listen
port=${STRESS_PORT:-23161}
here=$(dirname "$0")
book=$here/addresses.tsv
rust=${STRESS_RUST:-$here/rust/target/release/stress-rust}
[ -x "$rust" ] || rust=
go=${STRESS_GO:-$here/go/stress-go}
[ -x "$go" ] || go=
status=0
first=yes
for bin in "$@"; do
	combos="c:c"
	# exit status 2 means "built without gRPC C++"
	"$bin" -S cpp -r 1 -P "$port" >/dev/null 2>&1
	if [ $? -ne 2 ]; then
		combos="$combos cpp:c c:cpp"
		[ $first = yes ] && combos="$combos cpp:cpp"
		port=$((port + 1))
		have_cpp=yes
	else
		have_cpp=no
	fi
	for lang in rust go; do
		eval "[ -n \"\$$lang\" ]" || continue
		combos="$combos c:$lang $lang:c"
		if [ $first = yes ]; then
			combos="$combos $lang:$lang"
			[ $have_cpp = yes ] && combos="$combos cpp:$lang $lang:cpp"
		fi
	done
	first=no
	for combo in $combos; do
		s=${combo%:*}
		c=${combo#*:}
		[ "$s" = rust ] && s=exec:$rust
		[ "$c" = rust ] && c=exec:$rust
		[ "$s" = go ] && s=exec:$go
		[ "$c" = go ] && c=exec:$go
		for method in noop spin delay echo lookup collect mixed; do
			"$bin" -n 3 -p 8 -r 300 -d 1 -m "$method" -f "$book" \
				-S "$s" -C "$c" -P "$port" -t 60 || status=1
			port=$((port + 1))	# no clash with sockets left in TIME_WAIT
		done
	done
done
exit $status
