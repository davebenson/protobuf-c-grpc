#!/bin/sh
# What protoc-gen-c-validate says of rules that it cannot honour: it fails (so that
# nothing is silently not checked), with a reason, unless it is told to skip them.
# usage: plugin-errors.sh PROTOC PROTOC-GEN-C PROTOC-GEN-C-VALIDATE SOURCE-DIR
protoc=$1 pbc=$2 plugin=$3 src=$4
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pcv.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0

run() {	# parameter proto
	"$protoc" --plugin=protoc-gen-c="$pbc" --plugin=protoc-gen-c-validate="$plugin" \
		-I"$src/t/validate" -I"$src/validate" --c_out="$tmp" \
		--c-validate_out="$1:$tmp" "$2" 2>"$tmp/err"
}

expect_fail() {	# parameter proto text
	if run "$1" "$2"; then echo "FAIL: $2 [$1] was accepted"; fail=1
	elif ! grep -q "$3" "$tmp/err"; then echo "FAIL: $2 [$1]: no '$3' in:"; cat "$tmp/err"; fail=1
	fi
}

expect_ok() {	# parameter proto
	if ! run "$1" "$2"; then echo "FAIL: $2 [$1]:"; cat "$tmp/err"; fail=1; fi
}

expect_fail "" bad-unsupported.proto "not supported yet"
expect_ok "skip_unsupported" bad-unsupported.proto
grep -q "ignored" "$tmp/err" || { echo "FAIL: no warning for the skipped rule"; fail=1; }
expect_fail "" bad-cel.proto "CEL rules"
expect_ok "skip_cel" bad-cel.proto
expect_fail "" bad-mismatch.proto "not a string"
expect_fail "frobnicate" rules.proto "unknown parameter"
[ -f "$tmp/bad-cel.validate.pb-c.c" ] || { echo "FAIL: nothing generated with skip_cel"; fail=1; }
[ $fail = 0 ] && echo "validate: plugin errors ok"
exit $fail
