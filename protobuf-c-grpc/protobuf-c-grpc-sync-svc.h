/*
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

#ifndef PROTOBUF_C_GRPC_SYNC_SVC_H
#define PROTOBUF_C_GRPC_SYNC_SVC_H

/**
 * @file
 * Sync services: ProtobufCSyncSvc, whose methods wait for the answer.
 *
 * A call with one response returns it; one with many gives a
 * ProtobufCPullStream. A caller uses the generated helpers, which call
 * protobuf_c_sync_svc_invoke().
 */

#include <protobuf-c-grpc/protobuf-c-grpc-svc-descriptor.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>
#include <protobuf-c-grpc/protobuf-c-grpc-streams.h>

PROTOBUF_C__BEGIN_DECLS

typedef struct ProtobufCSyncSvc ProtobufCSyncSvc;

/**
 * The outcome of a synchronous call with one response. A successful call has
 * `error.code` PROTOBUF_C_ERROR_OK and a `response`; a failed one has an
 * error and no response. The error is the result's own: release both with
 * protobuf_c_sync_call_result_clear().
 */
typedef struct {
	ProtobufCError error;
	ProtobufCMessage *response;
} ProtobufCSyncCallResult;

/**
 * The arguments of ProtobufCSyncSvc::invoke(). Which are used depends on
 * the kind of method, as its descriptor says; the others are NULL:
 *
 *     kind              input  requests  result  responses
 *     unary             yes    -         yes     -
 *     server streaming  yes    -         -       yes
 *     client streaming  -      yes       yes     -
 *     bidirectional     -      yes       -       yes
 *
 * `result` and `responses` point to where the outcome is stored.
 * invoke() waits for what it can: a result is complete when it returns, and
 * a stream of responses is waited on by whoever reads it.
 *
 * The struct is the caller's, valid only during invoke(). Members may be added
 * at the end: read one only if `struct_size` covers it.
 */
typedef struct {
	size_t struct_size;		/**< sizeof(ProtobufCSyncInvokeData) */
	unsigned method_index;
	const ProtobufCMessage *input;
	ProtobufCPullStream *requests;	/**< the callee closes it */
	ProtobufCSyncCallResult *result;
	ProtobufCPullStream **responses;
} ProtobufCSyncInvokeData;

/**
 * An instance of a service whose methods wait: the same methods as a
 * ProtobufCAsyncSvc, for a caller that has nothing to do until the answer
 * comes. A method with one response returns it (or an error), and one with
 * many gives a ProtobufCPullStream to read them from. A service of either
 * sort may be built on the other; that is up to whoever provides the service.
 *
 * A method that fails fills in the error it is given. What it adds to it with
 * protobuf_c_error_add_detail() reaches the caller, as does a message it
 * marks PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED; any other message is copied, and need
 * not outlive the call. The caller of a helper releases the error it gets with
 * protobuf_c_error_clear().
 *
 * A caller uses the generated helpers (named for the method, ending in
 * "__sync"), which check the service and the kind of method and call
 * protobuf_c_sync_svc_invoke().
 */
struct ProtobufCSyncSvc {
	/** Service descriptor. */
	const ProtobufCSvcDescriptor *descriptor;
	/**
	 * Call a method; see ProtobufCSyncInvokeData for what is passed, and
	 * protobuf_c_sync_svc_invoke() for what the caller may rely on.
	 *
	 * A stream of requests is closed exactly once by whoever has it, the
	 * callee. A stream of responses must be closed by the caller.
	 */
	void (*invoke)(ProtobufCSyncSvc *service,
		       const ProtobufCSyncInvokeData *data);
	/**
	 * Release a response of this service's, which was valid until now (the
	 * message is known to have a valid descriptor). Services of the same
	 * sort will usually share their implementation: the generated code sets
	 * protobuf_c_sync_svc_default_free_message().
	 */
	void (*free_message)(ProtobufCSyncSvc *service,
			     ProtobufCMessage *message);
	/** Function to destroy the service. */
	void (*destroy)(ProtobufCSyncSvc *service);
};

/**
 * Call a method of a synchronous service: what the generated helpers do.
 * `expected` is the descriptor of the service that the caller means to call.
 * If `service` is not of that service, or `data` does not suit the method (an
 * index out of range, an argument of the wrong kind or type), the service is not
 * called: the result is INVALID_ARGUMENT, or for a method with a stream of
 * responses a stream that fails with it, and a stream of requests is closed.
 * So after this, `data->result` is filled in, or `*data->responses` is a
 * stream (NULL only if there is no memory).
 */
PROTOBUF_C__API
void
protobuf_c_sync_svc_invoke(ProtobufCSyncSvc *service,
			       const ProtobufCSvcDescriptor *expected,
			       const ProtobufCSyncInvokeData *data);

/** As protobuf_c_service_generated_init(), for a ProtobufCSyncSvc. */
PROTOBUF_C__API
void
protobuf_c_sync_svc_generated_init(
	ProtobufCSyncSvc *service,
	const ProtobufCSvcDescriptor *descriptor,
	void (*destroy)(ProtobufCSyncSvc *));

/**
 * The `invoke` of generated synchronous services: it calls the method of the
 * service's own struct, which has one function per method after the
 * ProtobufCSyncSvc, with the signatures the generated code gives them.
 */
PROTOBUF_C__API
void
protobuf_c_sync_svc_invoke_internal(ProtobufCSyncSvc *service,
				    const ProtobufCSyncInvokeData *data);

/**
 * For the generated helpers of a method with one response: return the response
 * of `result` (NULL if it failed), moving the error to `*error_out`, which may
 * be NULL if the caller does not want it (it is cleared). An error is released
 * with protobuf_c_error_clear(), a response with
 * protobuf_c_sync_svc_free_message().
 */
PROTOBUF_C__API
ProtobufCMessage *
protobuf_c_sync_call_result_take(ProtobufCSyncCallResult *result,
				 ProtobufCError *error_out);

/** Release the error and the response of `result` (as
 *  protobuf_c_sync_svc_free_message()), leaving it OK and empty. */
PROTOBUF_C__API
void
protobuf_c_sync_call_result_clear(ProtobufCSyncSvc *service,
				  ProtobufCSyncCallResult *result);

/**
 * Release a response of `service`. The message must be one of its responses.
 * NULL is ignored; otherwise the message's descriptor is checked before
 * `service->free_message` is called.
 */
PROTOBUF_C__API
void
protobuf_c_sync_svc_free_message(ProtobufCSyncSvc *service,
				     void *message);

/** The `free_message` of a service whose responses are what
 *  protobuf_c_message_free_unpacked() frees with the default allocator. */
PROTOBUF_C__API
void
protobuf_c_sync_svc_default_free_message(ProtobufCSyncSvc *service,
					     ProtobufCMessage *message);

/** Free a synchronous service. */
PROTOBUF_C__API
void
protobuf_c_sync_svc_destroy(ProtobufCSyncSvc *service);

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_GRPC_SYNC_SVC_H */
