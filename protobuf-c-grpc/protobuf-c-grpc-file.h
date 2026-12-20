/**
 * @file
 * protobuf-c-grpc-file: files of messages, read through a ProtobufCPullStream
 * and written through a ProtobufCPushStream. Part of the core library.
 */
#ifndef PROTOBUF_C_GRPC_FILE_H
#define PROTOBUF_C_GRPC_FILE_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	/**
	 * Each message after its length as a varint: as Java's
	 * writeDelimitedTo() and C++'s delimited_message_util.h do (the
	 * default). A file cut off between two messages cannot be told from a
	 * whole one.
	 */
	PROTOBUF_C_GRPC_FILE_DELIMITED,
	/**
	 * TensorFlow's TFRecord: each message with its length and CRC-32C
	 * checksums of both, so that damage is found. (Nor can this tell a
	 * file cut off between two records.)
	 */
	PROTOBUF_C_GRPC_FILE_TFRECORD,
	/** One message to a line, in the JSON mapping of protobuf. The
	 *  descriptors need their field names. */
	PROTOBUF_C_GRPC_FILE_JSON_LINES
} ProtobufCGrpcFileFormat;

typedef struct ProtobufCGrpcFileOptions {
	/** sizeof(ProtobufCGrpcFileOptions). */
	size_t struct_size;
	ProtobufCGrpcFileFormat format;
	/** The largest message read or written, in bytes of the file; 0 means
	 *  4 MiB. */
	size_t max_record_size;
} ProtobufCGrpcFileOptions;

#define PROTOBUF_C_GRPC_FILE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcFileOptions) }

/**
 * Read the messages of a file. The stream never says BLOCKED. Anything wrong
 * is PROTOBUF_C_PULL_ERROR, never an early END: NOT_FOUND or
 * PERMISSION_DENIED if the file cannot be opened, DATA_LOSS for a file that
 * is cut off, damaged or does not parse. The error's text does not name the
 * file, so that a server may pass it to its client.
 *
 * `options` may be NULL. NULL is returned only if there is no memory, or the
 * arguments are unusable.
 */
ProtobufCPullStream *protobuf_c_grpc_file_reader(
	const char *path, const ProtobufCMessageDescriptor *descriptor,
	const ProtobufCGrpcFileOptions *options);

/** How writing a file came out: `error` is NULL if the file is in place. */
typedef void (*ProtobufCGrpcFileDoneFunc)(const ProtobufCError *error,
					 void *data);

/**
 * Be the consumer of `stream` (an upload handler's requests, say, or the
 * responses of a download) by writing its messages to a file.
 *
 * They go to a temporary file beside `path`, which is renamed to `path`,
 * replacing any file there, only when the stream is finished with end() and
 * all of it was written. Otherwise the temporary file is removed, and `path`
 * is left as it was. `done` (which may be NULL) is called once, from the
 * stream's end() or error(), and must not use the stream.
 *
 * A failure to write is remembered until then; if the stream's producer has
 * set cancel(), it is also called at once. A stream that is never finished
 * leaves the temporary file behind. Writing blocks the thread that writes to
 * the stream.
 *
 * Returns 0, or -1, leaving `stream` as it was, if there is no memory or the
 * arguments are unusable.
 */
int protobuf_c_grpc_file_writer(ProtobufCPushStream *stream, const char *path,
				 const ProtobufCGrpcFileOptions *options,
				 ProtobufCGrpcFileDoneFunc done, void *data);

#ifdef __cplusplus
}
#endif

#endif
