# protovalidate conformance

protovalidate's [conformance harness](https://github.com/bufbuild/protovalidate/tree/main/tools/protovalidate-conformance)
sends an executor test cases (messages and what validating them should say) and compares
what comes back, down to the numbers and types in the paths of the field and of the rule.
This directory is the executor for `protoc-gen-c-validate`.

```sh
git clone https://github.com/bufbuild/protovalidate
conformance/run.sh protovalidate /tmp/conformance      # needs Go, protoc, protoc-gen-c 1.5.3
# or, with CMake:  cmake -DPROTOVALIDATE_DIR=$PWD/protovalidate ... && ctest -R conformance
```

`run.sh` builds the harness, generates C and validators (`skip_cel,skip_unsupported,broken_as_errors`)
for all the case protos, builds `executor.c` with them (`gen-table.sh` makes the table of their
descriptors and validators; the executor is not generic: it finds a case's type in that table, unpacks
it, and calls the generated validator), runs the harness, and sorts the failures by cause
(`classify.py`). It fails if a failure has no known cause.

## State

2173 of 2888 pass. The failures are all of something not done:

| failures | cause |
|---:|---|
| 438 | CEL: `custom_rules`, `predefined_rules` (rules written as CEL extensions) and the CEL library (`is_email`, ...) |
| 133 | string / bytes formats: `email`, `hostname`, `ip`, `uri`, `uuid`, `ulid`, `host_and_port`, ... |
| 68 | rules of `Any`, `Duration`, `Timestamp`, `FieldMask` |
| 39 | protobuf-c cannot represent groups or delimited encoding: `strip-unsupported.py` removes those messages from the case protos |
| 27 | messages with CEL rules |
| 10 | `string.pattern` (needs a regex library) |

The numeric types (all twelve), `bool`, `bytes`, `enum`, `repeated`, `map`, `oneof`, `required`,
`ignore`, `ignore_empty`, nested messages, wrappers and the editions-presence cases pass, apart
from the causes above. Counts include valid cases of unsupported rules, which pass because
nothing is checked.

What it found in the generator: the `rule` path of a violation (`int32.gt` for `gt_lt`,
`map.keys...`, `repeated.items...`), which fields count as set (a proto2 string with a default),
`required` on a zero value hiding the field's other rules, `ignore` on items, keys and values, fields of a
message-level `oneof` ignored when zero, wrappers, and rules across files.
