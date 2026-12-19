#!/bin/sh
# The runs of docs/BENCHMARKS.md, in the image of stress/compare (which
# run-docker.sh builds):
#
#   docker run --rm --network host --ulimit nofile=8192:8192 grpc-compare stress/bench.sh
#
# CALLS (per client, default 250000) and RUNS (default 3) make it shorter.
set -e
b=/tmp/bench
w=/tmp/work
calls=${CALLS:-250000}
runs=${RUNS:-3}
# every implementation, built (and checked against the C one) as for the
# comparisons
stress/compare/compare.py --check --work $w --out /tmp/unused.md >&2
cmake -S . -B $b -DCMAKE_BUILD_TYPE=Release >/tmp/cmake.log
cmake --build $b -j"$(nproc)" --target stress-epoll >/tmp/build.log

# the driver has C and C++ built in; the others are programs
impl() {
	case $1 in
	c | cpp) echo "$1" ;;
	*) echo "exec:$w/bin/stress-$1" ;;
	esac
}
pairs="c:c c:cpp cpp:c cpp:cpp"
for other in rust go java python node dotnet; do
	pairs="$pairs c:$other $other:c $other:$other"
done
# server:client
for pair in $pairs; do
	# Python takes some ten times as long over each call
	n=$calls
	case $pair in *python*) n=$((calls / 10)) ;; esac
	run=1
	while [ $run -le "$runs" ]; do
		echo "== server=${pair%:*} client=${pair#*:} run=$run calls=$((4 * n))"
		$b/stress-epoll -n 4 -p 32 -r $n -m lookup -f stress/addresses.tsv \
			-g 100000000 -t 1800 \
			-S "$(impl "${pair%:*}")" -C "$(impl "${pair#*:}")" ||
			echo "== FAILED"
		run=$((run + 1))
	done
done
