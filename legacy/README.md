# Generated code for protobuf-c older than 1.5.3

The `.pb-c.c` files here are the ones that the library's own .proto files make
with protoc-gen-c 1.5.2, for building with a protobuf-c before 1.5.3 (see
`protobuf-c-grpc-features.h`): code from newer plugins refers to
`ProtobufCFeatures`, which those versions do not have. The headers are the same
for both, so they are shared (the ones next to the .proto files). Only the
`#include` of the header differs from what the plugin wrote.

| file | made from |
| --- | --- |
| `descriptor.pb-c.c` | `google/protobuf/descriptor.proto` of protoc |
| `grpc-reflection.pb-c.c` | `reflection/grpc-reflection.proto` |
| `service-account-key.pb-c.c` | `gcp/service-account-key.proto` |
| `token-response.pb-c.c` | `oauth/token-response.proto` |

(Not here: the OTLP protos of `otlp/`, which use proto3 `optional`, that the
1.5.2 plugin cannot make code for. `libprotobuf-c-grpc-otlp` is built only with
protobuf-c 1.5.3 or newer.)

Made with `protoc --plugin=protoc-gen-c=<1.5.2 plugin> --c_out=<dir> ...`; the
build uses them instead of the files next to the headers, when the protobuf-c it
finds is older than 1.5.3. Regenerate them (with a 1.5.2 plugin) when a .proto
changes, as the others.
