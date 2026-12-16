#!/bin/sh
# Build the conformance executor and run protovalidate's harness against it.
#
#   conformance/run.sh PROTOVALIDATE-CHECKOUT WORKDIR
#
# Needs: a checkout of https://github.com/bufbuild/protovalidate, Go (to build the harness),
# protoc, protoc-gen-c 1.5.3, a C compiler, and pkg-config with libprotobuf-c.
# Environment (defaults in brackets): PROTOC [protoc], PROTOC_GEN_C [protoc-gen-c],
# PLUGIN [protoc-gen-c-validate], PROTOC_INCLUDE [protoc's own, for google/protobuf/*.proto],
# CC [cc], HARNESS [built with go from the checkout].
# Exits 1 if a failure has no known cause (conformance/classify.py), else 0.
set -e
pv=$1 work=$2
[ -d "$pv/proto" ] && [ -n "$work" ] || { sed -n 2,12p "$0"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
top=$(dirname "$here")
PROTOC=${PROTOC:-protoc}
PROTOC_GEN_C=${PROTOC_GEN_C:-$(command -v protoc-gen-c)}
PLUGIN=${PLUGIN:-$(command -v protoc-gen-c-validate)}
CC=${CC:-cc}
mkdir -p "$work"
work=$(cd "$work" && pwd)
out=$work/gen src=$work/proto
rm -rf "$out" "$src"; mkdir -p "$out"
cp -R "$pv/proto/protovalidate-testing" "$src"

# the harness
if [ -z "$HARNESS" ]; then
	(cd "$pv/tools" && go build -o "$work/protovalidate-conformance" ./protovalidate-conformance)
	HARNESS=$work/protovalidate-conformance
fi

# the case protos, without the messages that protobuf-c cannot make (groups, delimited encoding)
python3 "$here/strip-unsupported.py" "$src/buf/validate/conformance/cases" > "$work/stripped.txt"
files=$(cd "$src" && find buf/validate/conformance/cases buf/validate/conformance/harness -name '*.proto' | sort)
incl=
[ -n "$PROTOC_INCLUDE" ] && incl="-I $PROTOC_INCLUDE"
common="-I $src -I $top/validate $incl --plugin=protoc-gen-c=$PROTOC_GEN_C --plugin=protoc-gen-c-validate=$PLUGIN"
for g in any wrappers duration timestamp field_mask; do
	(cd "$src" && $PROTOC $common --c_out="$out" google/protobuf/$g.proto) 2>/dev/null ||
		(cd "$src" && $PROTOC -I "$(dirname "$(dirname "$(command -v $PROTOC)")")/include" $common --c_out="$out" google/protobuf/$g.proto)
done
# the files: each knows of the validators of all the others (parameter validated=)
ok=$(echo $files | tr ' ' ';')
for f in $files; do
	(cd "$src" && $PROTOC $common --c_out="$out" \
		--c-validate_out="skip_cel,skip_unsupported,broken_as_errors,validated=$ok:$out" "$f") 2>>"$work/gen.log"
done

# the executor: the cases' code, a table of their descriptors and validators, the runtime
sh "$here/gen-table.sh" "$out" > "$work/table.c"
srcs=$(find "$out" -name '*.pb-c.c' | sort)
# an rpath for the directories of -L, so that the harness can start the executor without DYLD_* / LD_LIBRARY_PATH
pbclibs=$(pkg-config --libs libprotobuf-c)
for l in $pbclibs; do case $l in -L*) pbclibs="$pbclibs -Wl,-rpath,${l#-L}";; esac; done
$CC -O1 -w -I"$here" -I"$out" -I"$top/validate" -I"$top" -I"$top/protobuf-c-grpc" $(pkg-config --cflags libprotobuf-c) \
	"$here/executor.c" "$work/table.c" $srcs "$top/validate/buf/validate/validate.pb-c.c" \
	"$top/protobuf-c-grpc/google/protobuf/descriptor.pb-c.c" "$top/protobuf-c-validate/protobuf-c-validate.c" \
	$pbclibs -lm -o "$work/executor"

python3 "$here/classify.py" "$HARNESS" "$work/executor"
