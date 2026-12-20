/**
 * @file
 * The snappy compression plugin: "snappy" for the `compressors` option (see protobuf-c-grpc-compress.h). Link
 * protobuf-c-grpc-snappy.
 *
 * Each message is one snappy block (the raw format, not the framing format
 * with stream identifiers), which is what gRPC implementations that have a
 * "snappy" encoding (grpc-java with a plugin, grpc-core's registry) use.
 * Fast and light, with a lower ratio than gzip or zstd.
 */
#ifndef PROTOBUF_C_GRPC_SNAPPY_H_
#define PROTOBUF_C_GRPC_SNAPPY_H_

#include "protobuf-c-grpc-compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A compressor ("snappy": it has no level to set) that belongs to the server or client that
 *  it is given to. */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_snappy_new(void);
/** protobuf_c_grpc_compressor_snappy_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_snappy_try_new(ProtobufCError *error);

/** "snappy". Static: nothing to free, shareable across clients, servers and threads. */
extern ProtobufCGrpcCompressor protobuf_c_grpc_snappy;

#ifdef __cplusplus
}
#endif

#endif
