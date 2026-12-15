/*
 * The zlib compression plugin: "gzip" (the usual gRPC algorithm) and
 * "deflate" (zlib format) for ProtobufCGrpcClientOptions::compressors and
 * ProtobufCGrpcServerOptions::compressors. Link protobuf-c-grpc-zlib.
 */
#ifndef PROTOBUF_C_GRPC_ZLIB_H_
#define PROTOBUF_C_GRPC_ZLIB_H_

#include "protobuf-c-grpc-compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/** "gzip". Static: nothing to free, usable by any number of clients, servers
 *  and threads. */
extern const ProtobufCGrpcCompressor protobuf_c_grpc_zlib_gzip;

/** "deflate": the zlib format (RFC 1950), as gRPC means by that name. */
extern const ProtobufCGrpcCompressor protobuf_c_grpc_zlib_deflate;

#ifdef __cplusplus
}
#endif

#endif
