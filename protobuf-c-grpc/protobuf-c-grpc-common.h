/**
 * @file
 * What servers and clients share: how a call ended, stream writes, and the
 * headers that both are built on.
 *
 * protobuf-c-grpc-server.h and protobuf-c-grpc-client.h include this one.
 */
#ifndef PROTOBUF_C_GRPC_COMMON_H
#define PROTOBUF_C_GRPC_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <protobuf-c/protobuf-c.h>

/** A client's retry policy; see protobuf-c-grpc-retry.h. */
typedef struct ProtobufCGrpcRetryPolicy ProtobufCGrpcRetryPolicy;

/**
 * Whether a call waits for a connection (gRPC's "wait for ready"): a call that finds none, or whose
 * request was queued on a connection that then failed before the request was sent, is held, and made
 * when a connection is ready, until its deadline (for ever, if it has none), instead of failing UNAVAILABLE
 * at once. It ends DEADLINE_EXCEEDED if its deadline passes first. For a call with one request (the
 * calls that can be retried), on a client (not a connection). It is not an attempt: it counts for no
 * retry policy. Set where a call is made (a caller), for a method or for a service
 * (ProtobufCGrpcClientAddServiceOptions); the first of those that is not DEFAULT counts, else no.
 */
typedef enum {
	PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT = 0,
	PROTOBUF_C_GRPC_WAIT_FOR_READY_YES,
	PROTOBUF_C_GRPC_WAIT_FOR_READY_NO
} ProtobufCGrpcWaitForReady;

#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-streams.h>

#include "protobuf-c-grpc-io.h"
#include "protobuf-c-grpc-stats.h"
#include "protobuf-c-grpc-events.h"
#include "protobuf-c-grpc-auth.h"
#include "protobuf-c-grpc-compress.h"
#include "protobuf-c-grpc-validator.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * How a call ended, as callbacks are told; the codes are gRPC's
 * (ProtobufCErrorCode). The library fills these in, and may add members at the
 * end: `struct_size` says how many it knows of.
 */
/**
 * What a client knows of whether a server's application can have seen the
 * request of a call that failed: if not, the call is safe to repeat, whatever
 * the method does (it is what a "transparent retry" relies on).
 */
typedef enum {
	/** A server may have processed the request (the usual case, and what a
	 *  call that succeeded reports). */
	PROTOBUF_C_GRPC_PROCESSED = 0,
	/** The request never left the client: there was no connection, or the
	 *  stream could not be opened. */
	PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT = 1,
	/** The server refused the stream (RST_STREAM with REFUSED_STREAM), or
	 *  sent a GOAWAY that names an earlier stream than the call's: it did
	 *  not process the request. */
	PROTOBUF_C_GRPC_UNPROCESSED_REFUSED = 2
} ProtobufCGrpcUnprocessed;

typedef struct ProtobufCGrpcCallStatus {
	size_t struct_size;
	ProtobufCErrorCode code;
	const char *message;		/* may be NULL */
	/** The error the call ended with, with its details (see
	 *  protobuf_c_error_get_detail()), or NULL if it has none: only a
	 *  struct_size that covers this member says there is one. Valid only
	 *  during the callback. */
	const ProtobufCError *error;
	/** Of a client's call: whether no server can have processed it. Only a
	 *  struct_size that covers this member says that it is set. */
	ProtobufCGrpcUnprocessed unprocessed;
} ProtobufCGrpcCallStatus;

/** Upper-case name of a status code, e.g. "NOT_FOUND". */
const char *protobuf_c_grpc_status_name(ProtobufCErrorCode status);

/**
 * Called when a call finishes, on the client and the server alike.
 * `status` is only valid during the callback. `method` is NULL on the server when the request
 * named no known method (or was not gRPC).
 */
typedef void (*ProtobufCGrpcCallDoneFunc)(const ProtobufCSvcMethodDescriptor *method,
					 const ProtobufCGrpcCallStatus *status,
					 void *user_data);

/*
 * About all the options structs in this library: set `struct_size` to
 * sizeof the struct (the *_INIT macros do this) and leave every other field
 * you do not use zeroed. The library reads only as many bytes as
 * `struct_size` says, so a program built against an older version of a
 * struct keeps working when fields are added at its end. A struct with
 * `struct_size` 0 is rejected.
 */

/* ------------------------------------------------------------------ */
/* Per-call settings and status */

/** The final status of one call; `status` is only valid during it. */
typedef void (*ProtobufCGrpcStatusFunc)(const ProtobufCGrpcCallStatus *status,
				       void *data);

/**
 * Does the header of that name hold binary data? By gRPC's convention (not
 * HTTP/2's, which has no such thing) a name that ends in "-bin" does, as the
 * base64 of it (which senders write without the `=` padding, and receivers
 * accept either way).
 */
int protobuf_c_grpc_header_is_binary(const char *name);

/**
 * What can be said of one message of a stream that is written with
 * protobuf_c_grpc_stream_write(). The call's compression (mode and algorithm) is
 * set once, for all its messages, in its headers: these only change what is
 * done with a message of a call that has an algorithm; in a call that has none
 * they do nothing.
 */
typedef enum {
	PROTOBUF_C_GRPC_WRITE_DEFAULT = 0,
	/** Send this message as it is, though the call compresses the others
	 *  (gRPC requires that a message can be sent so). */
	PROTOBUF_C_GRPC_WRITE_NO_COMPRESS = 1,
	/** Compress this message, though it is shorter than
	 *  `compression_min_size`, or would not get smaller. */
	PROTOBUF_C_GRPC_WRITE_COMPRESS = 2
} ProtobufCGrpcWriteFlags;

/**
 * As protobuf_c_push_stream_message(), with `flags` (ProtobufCGrpcWriteFlags) for
 * the message: for the stream of requests of a client call, and the stream of
 * responses of a handler's call (also from another thread of a thread_safe client
 * or server). On any other stream the flags are ignored. Returns what
 * protobuf_c_push_stream_message() does. (A sync client's stream of requests is
 * read by the library, from a pull stream: no flags for its messages yet.)
 */
int protobuf_c_grpc_stream_write(ProtobufCPushStream *stream,
				  const ProtobufCMessage *msg, unsigned flags);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_COMMON_H */
