# Generated code that is not our own .proto files

`protobuf-c-grpc/google/protobuf/descriptor.pb-c.[ch]` and `duration.pb-c.[ch]`, and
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
