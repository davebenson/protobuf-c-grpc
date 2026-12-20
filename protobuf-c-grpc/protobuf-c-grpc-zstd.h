/**
 * @file
 * The zstd compression plugin: "zstd" for the `compressors` option (see
 * protobuf-c-grpc-compress.h). Link protobuf-c-grpc-zstd. Not every gRPC implementation
 * reads zstd (grpc-java and grpc-go need an extra package).
 */
#ifndef PROTOBUF_C_GRPC_ZSTD_H_
#define PROTOBUF_C_GRPC_ZSTD_H_

#include "protobuf-c-grpc-compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A compressor ("zstd": a zstd frame per message) at zstd's `level`: 1 to 22 (3 is zstd's
 * default, 0 is that too), and below 0 for the faster "negative" levels (down to what
 * ZSTD_minCLevel() says). NULL if out of memory or the level is out of range. It belongs
 * to the server or client that it is given to.
 */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zstd_new(int level);

/** "zstd" at the default level. Static: nothing to free, shareable across clients, servers and threads. */
extern ProtobufCGrpcCompressor protobuf_c_grpc_zstd;

#ifdef __cplusplus
}
#endif

#endif
