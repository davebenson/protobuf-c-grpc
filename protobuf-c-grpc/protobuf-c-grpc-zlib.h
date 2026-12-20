/**
 * @file
 * The zlib compression plugin: "gzip" (the usual gRPC algorithm) and "deflate" (zlib
 * format) for ProtobufCGrpcClientOptions::compressors and
 * ProtobufCGrpcServerOptions::compressors. Link protobuf-c-grpc-zlib.
 *
 * A compressor made here belongs to the server or client that it is given to (see
 * protobuf-c-grpc-compress.h). If you do not need a level of your own, the static
 * ones are there to give to any number of servers and clients.
 */
#ifndef PROTOBUF_C_GRPC_ZLIB_H_
#define PROTOBUF_C_GRPC_ZLIB_H_

#include "protobuf-c-grpc-compress.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Which of the two formats zlib writes. */
typedef enum {
	PROTOBUF_C_GRPC_ZLIB_GZIP,	/**< "gzip": RFC 1952, the usual one for gRPC */
	PROTOBUF_C_GRPC_ZLIB_DEFLATE	/**< "deflate": the zlib format (RFC 1950), as gRPC means by that name */
} ProtobufCGrpcZlibFormat;

/**
 * What a zlib compressor is made with; see the note about options structs in
 * protobuf-c-grpc.h. Zero is a default for every member but `struct_size`.
 */
typedef struct ProtobufCGrpcZlibOptions {
	/** sizeof(ProtobufCGrpcZlibOptions). */
	size_t struct_size;
	/** GZIP (the default) or DEFLATE. */
	ProtobufCGrpcZlibFormat format;
	/**
	 * zlib's level, 0 (none) to 9 (best, slowest): -1, and 0 as a default, is
	 * zlib's own (6). Use `level_set` to ask for 0 (stored: no compression at all).
	 */
	int level;
	/** Whether `level` is to be taken as it is, 0 included. */
	int level_set;
	/** The size of the window that compression remembers, as a power of two: 9 to 15.
	 *  0: 15, the most (a smaller one saves memory per compression and compresses less).
	 *  What is received can be of any size zlib allows. */
	int window_bits;
	/** zlib's memLevel, 1 to 9: how much memory compression uses for its tables
	 *  (0: 8, zlib's default). */
	int mem_level;
	/** zlib's strategy (Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY, ...): 0 is the
	 *  default one. */
	int strategy;
} ProtobufCGrpcZlibOptions;

#define PROTOBUF_C_GRPC_ZLIB_OPTIONS_INIT { sizeof(ProtobufCGrpcZlibOptions) }

/** A compressor. Stops the program if the options are not usable (a window or a
 * level that zlib does not have). `options` is not kept. */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_new(const ProtobufCGrpcZlibOptions *options);
/** protobuf_c_grpc_compressor_zlib_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_try_new(
	const ProtobufCGrpcZlibOptions *options, ProtobufCError *error);

/** "gzip" or "deflate" at `level` (-1: zlib's default; 0 to 9), the other settings as they are by
 *  default. */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_gzip_new(int level);
/** protobuf_c_grpc_compressor_zlib_gzip_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_gzip_try_new(
	int level, ProtobufCError *error);
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_deflate_new(int level);
/** protobuf_c_grpc_compressor_zlib_deflate_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcCompressor *protobuf_c_grpc_compressor_zlib_deflate_try_new(
	int level, ProtobufCError *error);

/** "gzip" at the default level. Static: nothing to free, and usable by any number of
 *  clients, servers and threads. */
extern ProtobufCGrpcCompressor protobuf_c_grpc_zlib_gzip;

/** "deflate" at the default level. Static, as the above. */
extern ProtobufCGrpcCompressor protobuf_c_grpc_zlib_deflate;

#ifdef __cplusplus
}
#endif

#endif
