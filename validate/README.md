# protoc-gen-c-validate

A protoc plugin that turns the rules of [protovalidate](https://github.com/bufbuild/protovalidate)
(`buf.validate`) into C. For each message type of a `.proto` file that has rules (or
has a message in it that does) it writes

```c
int foo__bar__validate(const Foo__Bar *message, ProtobufCValidation *v);
```

into `foo.validate.pb-c.[ch]`, next to protoc-gen-c's `foo.pb-c.[ch]`, plus a table,
`foo__validators[]` / `foo__n_validators`, to find a message type's validator by its
descriptor (`protobuf_c_validator_find`). The checks are plain C compiled in: no
interpreter, no allocation unless something is violated.

The runtime half (`ProtobufCValidation`, the violations, field paths, helpers) is
`<protobuf-c-validate/protobuf-c-validate.h>`, the library `libprotobuf-c-validate` (it needs only
protobuf-c; `libprotobuf-c-grpc-validate` plugs the generated validators into a gRPC server).

## Use

```proto
import "buf/validate/validate.proto";

message Person {
  string name = 1 [(buf.validate.field).string = {min_len: 2, max_len: 10}];
  int32  age  = 2 [(buf.validate.field).int32 = {gte: 0, lte: 150}];
  repeated string tags = 3 [(buf.validate.field).repeated = {max_items: 3, unique: true}];
}
```

```sh
protoc --c_out=. --c-validate_out=. -I. -I<share>/protobuf-c-grpc/proto person.proto
```

```c
ProtobufCValidation *v = protobuf_c_validation_new(0);   /* or PROTOBUF_C_VALIDATION_FAIL_FAST */
if (foo__person__validate(&person, v) != 0)
        puts(protobuf_c_validation_to_string(v));         /* "age: must be ... (int32.gte_lte)" */
```

A violation has the path of the field (`addresses[1].zip`, `limits["b"]`, also in parts:
`path[]`), the rule id (`string.min_len`, `int32.gt_lt`, `required`, ... as in
protovalidate), the path of the rule in the field's rules (`rule_path`: `int32.gt`,
`repeated.items.string.min_len`, `map.keys.string.min_len`) and a message. Map-key
violations are marked `for_key`. Rules of the wrapper types (`google.protobuf.Int32Value`...)
apply to their `value`.

## In a gRPC server or client

`libprotobuf-c-grpc-validate` makes a *validator factory* (protobuf-c-grpc-validator.h) from the
generated tables. A server (or client) asks it, as each service is added, for a check of each method's
messages; the library itself knows nothing of protovalidate.

```c
ProtobufCValidatorTable tables[] = { { person__validators, &person__n_validators } };
ProtobufCGrpcValidateOptions vo = PROTOBUF_C_GRPC_VALIDATE_OPTIONS_INIT;
vo.tables = tables;  vo.n_tables = 1;
ProtobufCGrpcValidatorFactory *f = protobuf_c_grpc_validate_factory_new(&vo);
ProtobufCGrpcValidatorFactory *factories[] = { f };
so.validator_factories = factories;  so.n_validator_factories = 1;   /* ProtobufCGrpcServerOptions */
```

A request that breaks a rule is answered `INVALID_ARGUMENT`, with `field: message (rule_id)` of the
first few violations, after authentication and before the handler. By default only a server's requests
are checked; `vo.where` adds a server's responses (a failure is `INTERNAL`: the handler's bug), and a
client's requests (the call fails at once, nothing is sent) and responses. For a client, give the factory
in `ProtobufCGrpcClientOptions::validator_factories`. A refused message is also a `message_error` event.

Plugin parameters (`--c-validate_out=skip_cel,...:dir`, comma separated):

| parameter | meaning |
|---|---|
| `skip_cel` | ignore `cel` / `cel_expression` rules (otherwise they are an error) |
| `skip_unsupported` | ignore other unsupported rules, with a warning (otherwise an error) |
| `validated=a.proto;b.proto` | files whose validators come from another run, to descend into their messages |
| `broken_as_errors` | a message whose rules are wrong gets a validator that reports `!rules` (an error of the schema), instead of stopping the run; for the conformance executor |

A rule that cannot be honoured is an error by default, so that nothing is silently
unchecked.

## What is supported (phase 1)

* presence as protoc-gen-c lays it out: proto2, proto3 (`optional` too), editions 2023
  (`field_presence`), oneofs; `required`, `ignore` (`IF_ZERO_VALUE`, `ALWAYS`)
* all integer types, `float`, `double` (`const`, `lt/lte/gt/gte` incl. reversed
  "exclusive" ranges, `in`, `not_in`, `finite`; NaN fails ranges)
* `bool.const`; `enum` (`const`, `defined_only`, `in`, `not_in`)
* `string` (`const`, `len`, `min_len`, `max_len`, `*_bytes`, `prefix`, `suffix`,
  `contains`, `not_contains`, `in`, `not_in`) and `bytes` (the same, without chars)
* `repeated` (`min_items`, `max_items`, `unique`, `items`), `map` (`min_pairs`,
  `max_pairs`, `keys`, `values`)
* nested messages are validated (with the path), `(buf.validate.oneof).required`,
  `(buf.validate.message).oneof`

Not yet: CEL (`cel`, `cel_expression`; out of scope), string formats (`email`, `uri`,
`ip`, `uuid`, ...), `pattern`, `Any`/`Duration`/`Timestamp`/`FieldMask` rules, the
`c_package` file option.

## Conformance

`conformance/` runs protovalidate's own test suite (2888 cases) against the generated
code: see [conformance/README.md](../conformance/README.md).

Needs protobuf-c 1.5.3 (the plugin and `validate.proto` use features/proto3 optional).
