# Generated code that is not our own .proto files

`protobuf-c-grpc/google/protobuf/descriptor.pb-c.[ch]`, `duration.pb-c.[ch]`, `struct.pb-c.[ch]` and
`wrappers.pb-c.[ch]` (the last two are of `libprotobuf-c-grpc-service-config` only, with
`service-config/service_config.pb-c.[ch]`, made from `service-config/service_config.proto`), and
`protobuf-c-grpc/google/rpc/error_details.pb-c.[ch]`, are made with protoc and protoc-gen-c
1.5.3 from `descriptor.proto` and `duration.proto` of protoc's own include directory and
from `google/rpc/error_details.proto` (googleapis, Apache 2.0, kept here too):

    protoc --plugin=protoc-gen-c=protoc-gen-c -I protobuf-c-grpc -I <protoc>/include \
        --c_out=protobuf-c-grpc protobuf-c-grpc/google/rpc/error_details.proto \
        <protoc>/include/google/protobuf/duration.proto

One change is made by hand: `error_details.pb-c.h` includes
`<protobuf-c-grpc/google/protobuf/duration.pb-c.h>` where the plugin wrote
`"google/protobuf/duration.pb-c.h"`, so that the installed header finds it. They are built
only with protobuf-c 1.5.3 or newer (`protobuf-c-grpc-status.h` needs the registry).

The service config schema is made the same way, with `struct.proto` and `wrappers.proto`
beside it, and the same change by hand to `service-config/service_config.pb-c.h` (its
includes of `duration`, `struct` and `wrappers` are in `<protobuf-c-grpc/google/protobuf/...>`):

    protoc --plugin=protoc-gen-c=protoc-gen-c -I service-config -I <protoc>/include \
        --c_out=<dir> service-config/service_config.proto \
        <protoc>/include/google/protobuf/struct.proto <protoc>/include/google/protobuf/wrappers.proto

(and the `struct` and `wrappers` code goes to `protobuf-c-grpc/google/protobuf/`, the other to `service-config/`.)
