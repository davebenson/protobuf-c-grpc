/*
 * The zstd compression plugin: "zstd" for the `compressors` and
 * `send_compression` options (see protobuf-c-grpc-compress.h). Link
 * protobuf-c-grpc-zstd. Not every gRPC implementation reads zstd (grpc-java
 * and grpc-go need an extra package).
 */
#ifndef PROTOBUF_C_GRPC_ZSTD_H_
#define PROTOBUF_C_GRPC_ZSTD_H_

#include "protobuf-c-grpc-compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/** "zstd" (a zstd frame per message). Static, shareable across threads. */
extern const ProtobufCGrpcCompressor protobuf_c_grpc_zstd;

#ifdef __cplusplus
}
#endif

#endif
