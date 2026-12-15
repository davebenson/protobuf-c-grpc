/*
 * Message compression: the plugin interface.
 *
 * gRPC compresses messages one at a time. A client names the algorithm of its
 * requests in `grpc-encoding` and the algorithms it can read in
 * `grpc-accept-encoding`; a server does the same for its responses. A message
 * that is compressed has its first framing byte set. The same plugin does both
 * directions, and serves clients and servers alike: give the same
 * ProtobufCGrpcCompressor to a ProtobufCGrpcClientOptions or
 * ProtobufCGrpcServerOptions.
 *
 * What a plugin does is only to compress and decompress a buffer: the library
 * does the headers, the framing, the limits and the choice of what to send.
 * protobuf-c-grpc-zlib.h has "gzip" and "deflate".
 *
 * The order of the compressors an end is given is their priority, best first:
 * the one it would like to send in, among those the other end accepts. Each
 * end tells the other what it accepts (`grpc-accept-encoding`), and sends
 * compressed only in what the other has said it accepts, or, if told to
 * (PROTOBUF_C_GRPC_COMPRESSION_FORCE), a client at its first request.
 *
 * Without any compressor, the library sends no `grpc-accept-encoding`, and
 * answers a compressed message with UNIMPLEMENTED, as before.
 */
#ifndef PROTOBUF_C_GRPC_COMPRESS_H_
#define PROTOBUF_C_GRPC_COMPRESS_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What decompress() returns, other than 0 (success). */
#define PROTOBUF_C_GRPC_COMPRESS_ERROR		(-1)	/* corrupt data, or no memory */
#define PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE	(-2)	/* more than max_out_len */

/**
 * One algorithm. Instances are not copied: they must live as long as what they
 * were given to (static ones are the usual). The functions may be called from
 * several threads at once (the library calls them without a lock), so they
 * must not share mutable state through `data` unless they protect it.
 */
typedef struct ProtobufCGrpcCompressor {
	/** The name that goes in `grpc-encoding`: "gzip", "deflate", "zstd", ...
	 *  Lower case, no commas or spaces; not "identity" (that is no
	 *  compression and is always understood). */
	const char *name;
	/** Passed to the functions below. */
	void *data;
	/**
	 * Compress `in` (`in_len` may be 0). On success return 0 and set `*out`
	 * to a buffer from malloc() that the library frees, and `*out_len`.
	 * Otherwise return PROTOBUF_C_GRPC_COMPRESS_ERROR: the library then
	 * sends the message as it is.
	 */
	int (*compress)(void *data, const uint8_t *in, size_t in_len,
			uint8_t **out, size_t *out_len);
	/**
	 * Decompress `in`. On success return 0 and set `*out` (malloc()ed, freed
	 * by the library) and `*out_len`. The result must not be longer than
	 * `max_out_len`: stop as soon as it would be, and return
	 * PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE. (A few bytes can expand to
	 * gigabytes: this is the guard against that.) Corrupt input is
	 * PROTOBUF_C_GRPC_COMPRESS_ERROR.
	 */
	int (*decompress)(void *data, const uint8_t *in, size_t in_len,
			  size_t max_out_len, uint8_t **out, size_t *out_len);
} ProtobufCGrpcCompressor;

/**
 * Whether, and when, to send compressed. In the options of a client, a sync
 * client, a server and a connection it is the default for their calls; in a
 * caller (`compression`), or set for a handler's call
 * (protobuf_c_grpc_server_call_set_compression()), it is for that call alone.
 * Messages shorter than `compression_min_size`, and those that compression
 * would not make smaller, are sent as they are in every mode but NONE (which
 * sends all as they are). Every mode reads any encoding it has a compressor for.
 *
 * A peer need not say what it accepts (`grpc-accept-encoding` is optional, and
 * a peer may name only some of what it reads), so the modes differ in what they
 * make of it:
 */
typedef enum {
	/** In a caller or for a call: what the options of its client or server
	 *  say. In options: AUTO. (Zero, so the default of every struct.) */
	PROTOBUF_C_GRPC_COMPRESSION_DEFAULT = 0,
	/**
	 * Compress only in what the other end has said it accepts: the first of
	 * `compressors` (best first) that it lists. A server knows from the
	 * request. A client knows once it has had a response on its connection
	 * that lists some: until then, and with a peer that never says, its
	 * requests go as they are.
	 */
	PROTOBUF_C_GRPC_COMPRESSION_AUTO,
	/**
	 * As AUTO, but a client that does not know what the server accepts yet
	 * sends in the first of `compressors` anyway. A server that does not read
	 * it answers UNIMPLEMENTED and lists what it does read, which the later
	 * calls then use (the call itself is not retried). For a server: as AUTO.
	 */
	PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST,
	/**
	 * Always send in the first of `compressors`, whatever the other end has
	 * said, for peers that agree to an algorithm and do not list it. A peer
	 * that does not read it fails the call (UNIMPLEMENTED, for a server).
	 * A server still sends as it is to a client that listed what it accepts
	 * and left the first out, as gRPC requires.
	 */
	PROTOBUF_C_GRPC_COMPRESSION_FORCE,
	/**
	 * Send as they are, still accepting compressed messages: for what is
	 * compressed already (images, archives), or what must not be (a secret
	 * next to data that someone else chooses: compression leaks it). As an
	 * option it is the default for every call, which a caller can override
	 * with another mode.
	 */
	PROTOBUF_C_GRPC_COMPRESSION_NONE
} ProtobufCGrpcCompressionMode;

#ifdef __cplusplus
}
#endif

#endif
