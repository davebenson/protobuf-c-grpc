/**
 * @file
 * Copyright (c) 2008-2025, Dave Benson and the protobuf-c authors.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *     * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 *     * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef PROTOBUF_C_GRPC_ERROR_H
#define PROTOBUF_C_GRPC_ERROR_H

#include <protobuf-c/protobuf-c.h>

PROTOBUF_C__BEGIN_DECLS

/**
 * \file
 * Errors of calls and streams: a code, a message, and details keyed by who
 * added them. The functions are in protobuf-c.h.
 */

/** Error codes: the same numbers as gRPC's status codes. */
typedef enum {
	PROTOBUF_C_ERROR_OK = 0,	/**< no error */
	PROTOBUF_C_ERROR_CANCELLED = 1,
	PROTOBUF_C_ERROR_UNKNOWN = 2,
	PROTOBUF_C_ERROR_INVALID_ARGUMENT = 3,
	PROTOBUF_C_ERROR_DEADLINE_EXCEEDED = 4,
	PROTOBUF_C_ERROR_NOT_FOUND = 5,
	PROTOBUF_C_ERROR_ALREADY_EXISTS = 6,
	PROTOBUF_C_ERROR_PERMISSION_DENIED = 7,
	PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED = 8,
	PROTOBUF_C_ERROR_FAILED_PRECONDITION = 9,
	PROTOBUF_C_ERROR_ABORTED = 10,
	PROTOBUF_C_ERROR_OUT_OF_RANGE = 11,
	PROTOBUF_C_ERROR_UNIMPLEMENTED = 12,
	PROTOBUF_C_ERROR_INTERNAL = 13,
	PROTOBUF_C_ERROR_UNAVAILABLE = 14,
	PROTOBUF_C_ERROR_DATA_LOSS = 15,
	PROTOBUF_C_ERROR_UNAUTHENTICATED = 16
} ProtobufCErrorCode;

struct ProtobufCBuffer;

/**
 * Names a kind of detail of an error, and knows what to do with its data. A
 * key is told apart by its address, and is usually a `static const` object.
 */
typedef struct ProtobufCErrorDetailKey ProtobufCErrorDetailKey;
struct ProtobufCErrorDetailKey {
	const char *name;		/**< for debugging */
	/** Release the data of a detail. `key` is this key, so that one function
	 * can serve several. May be NULL. */
	void (*destroy)(const ProtobufCErrorDetailKey *key, void *data);
	/** Append a description of the data to `out`, for debugging. `key` is
	 * this key, so that one function can serve several. May be NULL. */
	void (*to_string)(const ProtobufCErrorDetailKey *key, const void *data,
			  struct ProtobufCBuffer *out);
	unsigned flags;			/**< none defined: 0 */
	void *reserved;			/**< NULL */
	/**
	 * Optional: a copy of the data of a detail, to be released with `destroy` (NULL if there is no
	 * memory). A detail whose key has none is not copied by protobuf_c_error_copy_details(), as
	 * its data may not outlive the call (the details that the library makes of connection failures
	 * are of that kind). (Added after the members above: leave it NULL.)
	 */
	void *(*copy)(const ProtobufCErrorDetailKey *key, const void *data);
};

/** One detail of an error. See protobuf_c_error_add_detail(). */
typedef struct ProtobufCErrorDetail ProtobufCErrorDetail;
struct ProtobufCErrorDetail {
	const ProtobufCErrorDetailKey *key;
	void *data;
	ProtobufCErrorDetail *next;
	unsigned flags;			/**< none defined: 0 */
	void *reserved;			/**< NULL */
};

/** Bits of the `flags` of a ProtobufCError. */
typedef enum {
	/** `message` was allocated with malloc(), and belongs to the error. */
	PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED = (1 << 0)
} ProtobufCErrorFlag;

/**
 * Why something failed.
 *
 * An error that is yours (you initialized it, or were given it to keep) is
 * released with protobuf_c_error_clear(). One that is passed to you as
 * `const` is only valid during the call, and is not yours to clear. Do not
 * keep a copy made with `=`: it would share the message and details.
 */
struct ProtobufCError {
	ProtobufCErrorCode code;
	const char *message;		/**< may be NULL */
	ProtobufCErrorDetail *details;	/**< newest first */
	unsigned flags;			/**< ::ProtobufCErrorFlag */
	void *reserved;			/**< NULL */
};
typedef struct ProtobufCError ProtobufCError;

/** An error that holds nothing. */
#define PROTOBUF_C_ERROR_INIT \
	{ PROTOBUF_C_ERROR_OK, NULL, NULL, 0, NULL }

/** An error with a code and a message that it does not own. */
#define PROTOBUF_C_ERROR_MAKE(code, message) \
	{ (code), (message), NULL, 0, NULL }

/** Make `error` hold nothing, as PROTOBUF_C_ERROR_INIT does. Whatever was in it
 * is not released. */
PROTOBUF_C__API
void
protobuf_c_error_init(ProtobufCError *error);

/** Release the details of `error` and its message, if it owns it, and make it
 * hold nothing. */
PROTOBUF_C__API
void
protobuf_c_error_clear(ProtobufCError *error);

/**
 * Add a detail to `error`, which takes `data`: it is given to `key->destroy()`
 * when the error is cleared, or at once if there is no memory for the detail.
 */
PROTOBUF_C__API
void
protobuf_c_error_add_detail(ProtobufCError *error,
			    const ProtobufCErrorDetailKey *key, void *data);

/**
 * Add to `dst` a copy of each detail of `src` whose key can copy it (`copy`), after those
 * that `dst` has, in the order `src` has them; `src` is not changed. For a caller that is given
 * an error that is valid only during a call and wants to keep what it says. Returns 0, or -1 if
 * memory ran out (what was copied stays: `dst` is cleared as usual). The details that cannot be
 * copied are left out.
 */
PROTOBUF_C__API
int
protobuf_c_error_copy_details(ProtobufCError *dst, const ProtobufCError *src);

/** The data of the newest detail of `error` with `key`, or NULL. */
PROTOBUF_C__API
void *
protobuf_c_error_get_detail(const ProtobufCError *error,
			    const ProtobufCErrorDetailKey *key);

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_GRPC_ERROR_H */
