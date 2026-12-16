#!/bin/sh
# usage: gen-table.sh GENERATED-DIR > table.c
# The table of the descriptors and the validators of all that protoc made in the directory.
dir=$1
echo '#include <stddef.h>'
echo '#include <protobuf-c-validate/protobuf-c-validate.h>'
descs=$(cd "$dir" && grep -h '^extern const ProtobufCMessageDescriptor ' $(find . -name '*.pb-c.h' | sort) | sed 's/.* \([A-Za-z0-9_]*\);.*/\1/')
tables=$(cd "$dir" && grep -h '^extern const ProtobufCValidatorEntry ' $(find . -name '*.validate.pb-c.h' | sort) | sed 's/.* \([A-Za-z0-9_]*\)__validators\[\].*/\1/')
for d in $descs; do echo "extern const ProtobufCMessageDescriptor $d;"; done
for t in $tables; do echo "extern const ProtobufCValidatorEntry ${t}__validators[]; extern const size_t ${t}__n_validators;"; done
echo 'const ProtobufCMessageDescriptor *const all_descriptors[] = {'
for d in $descs; do echo "	&$d,"; done
echo '	NULL };'
echo 'const struct ValidatorTable { const ProtobufCValidatorEntry *entries; const size_t *n; } all_validator_tables[] = {'
for t in $tables; do echo "	{ ${t}__validators, &${t}__n_validators },"; done
echo '	{ NULL, NULL } };'
