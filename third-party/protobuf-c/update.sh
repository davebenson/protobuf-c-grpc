#!/bin/sh
# Copy protobuf-c's tests of generated code and unpacking here, unchanged: see README.md.
# usage: update.sh /path/to/protobuf-c   (a built checkout)
set -e
src=${1:?usage: update.sh /path/to/protobuf-c}
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$src/t/test-full.proto" ] || { echo "$src is not protobuf-c" >&2; exit 1; }

# the C++ library's own packing of every field type, which test-generated-code2.c compares with
inc=t/generated-code2/test-full-cxx-output.inc
if [ ! -f "$src/$inc" ] || [ "$src/t/generated-code2/cxx-generate-packed-data.cc" -nt "$src/$inc" ] || [ "$src/t/test-full.proto" -nt "$src/$inc" ]; then
	make -C "$src" "$inc"
fi

files="
t/test.proto t/test-full.proto t/test-optimized.proto t/test-proto3.proto
t/generated-code/test-generated-code.c
t/generated-code2/test-generated-code2.c t/generated-code2/common-test-arrays.h t/generated-code2/test-full-cxx-output.inc
t/issue375/issue375.c t/issue375/issue375.proto
t/issue440/issue440.c t/issue440/issue440.proto
t/issue804/issue804.c t/issue804/issue804.proto
LICENSE
"
for f in $files; do
	mkdir -p "$here/$(dirname "$f")"
	cp "$src/$f" "$here/$f"
done
git -C "$src" log -1 --format=%H > "$here/UPSTREAM_COMMIT"
if [ -n "$(git -C "$src" status --porcelain --untracked-files=no)" ]; then
	echo "note: $src has uncommitted changes: UPSTREAM_COMMIT is not exactly what was copied" >&2
fi
echo "copied from $(cat "$here/UPSTREAM_COMMIT")"
