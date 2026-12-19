#!/bin/sh
# Run compare.py in Docker on Linux, here or on another machine over ssh:
#
#   stress/compare/run-docker.sh [--host SSH_NAME] [compare.py options]
#
# The report is written to COMPARISONS.md. The sources of the
# dependencies are taken from checkouts beside this one, or from
# PROTOBUF_C_DIR and NGHTTP2V2_DIR.
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
host=
if [ "$1" = --host ]; then host=$2; shift 2; fi

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
# the files git knows or would add, submodules included
copy() {
	mkdir -p "$ctx/src/$2"
	(cd "$1" && { git ls-files --recurse-submodules
		      git ls-files -o --exclude-standard; } | grep -v "^Testing/" |
		while IFS= read -r f; do if [ -f "$f" ]; then printf '%s\n' "$f"; fi; done |
		tar cf - -T -) | tar xf - -C "$ctx/src/$2"
}
copy "${NGHTTP2V2_DIR:-$root/../nghttp2-v2}" nghttp2-v2
copy "${PROTOBUF_C_DIR:-$root/../protobuf-c}" protobuf-c
copy "$root" protobuf-c-grpc
cp "$here/Dockerfile" "$ctx/"

# (io_uring needs the default seccomp filter off)
run="docker run --rm --network host --security-opt seccomp=unconfined --ulimit nofile=8192:8192"
cmd="stress/compare/compare.py --work /tmp/work --out /out/COMPARISONS.md $*"
if [ -z "$host" ]; then
	docker build -t grpc-compare "$ctx"
	$run -v "$root:/out" grpc-compare $cmd
else
	remote=grpc-compare
	ssh "$host" "rm -rf $remote && mkdir -p $remote/out"
	COPYFILE_DISABLE=1 tar cf - -C "$ctx" . | ssh "$host" "tar xmf - -C $remote"
	ssh "$host" "docker build -q -t grpc-compare $remote"
	ssh "$host" "$run -v \$HOME/$remote/out:/out grpc-compare $cmd"
	case " $* " in *" --check "*) exit 0;; esac
	ssh "$host" "cat $remote/out/COMPARISONS.md" > "$root/docs/COMPARISONS.md"
fi
echo "wrote $root/docs/COMPARISONS.md"
