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

#ifndef PROTOBUF_C_GRPC_ASYNC_SVC_H
#define PROTOBUF_C_GRPC_ASYNC_SVC_H

/**
 * @file
 * Async services: ProtobufCAsyncSvc, whose methods take callbacks and may have
 * streams.
 *
 * A call with one response ends in a ProtobufCAsyncSvcClosure; the others end
 * in the end() or error() of a stream.
 */

#include <protobuf-c-grpc/protobuf-c-grpc-svc-descriptor.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>
#include <protobuf-c-grpc/protobuf-c-grpc-streams.h>

PROTOBUF_C__BEGIN_DECLS

typedef struct ProtobufCAsyncSvc ProtobufCAsyncSvc;

/**
 * The outcome of a call of a ProtobufCAsyncSvc with one response: exactly one of
 * `response` and `error` is non-NULL. Called exactly once.
 */
typedef void (*ProtobufCAsyncSvcClosure)(const ProtobufCMessage *response,
				    const ProtobufCError *error,
				    void *closure_data);
typedef void (*ProtobufCAsyncSvcDestroy)(ProtobufCAsyncSvc *);

/**
 * The arguments of ProtobufCAsyncSvc::invoke(). Which are used depends on the
 * kind of method, as its descriptor says; the others are NULL:
 *
 *     kind              input  requests  responses  closure
 *     unary             yes    -         -          yes
 *     server streaming  yes    -         yes        -
 *     client streaming  -      yes       -          yes
 *     bidirectional     -      yes       yes        -
 *
 * The caller allocates the streams, and fills in the producer's part of
 * `requests` and the consumer's part of `responses`.
 *
 * The struct is the caller's, valid only during invoke(). Members may be added
 * at the end: read one only if `struct_size` covers it.
 */
typedef struct {
	size_t struct_size;		/**< sizeof(ProtobufCAsyncInvokeData) */
	unsigned method_index;
	const ProtobufCMessage *input;
	ProtobufCPushStream *requests;
	ProtobufCPushStream *responses;
	ProtobufCAsyncSvcClosure closure;
	void *closure_data;
} ProtobufCAsyncInvokeData;

/**
 * An instance of a service whose methods take callbacks (and may have streams).
 * Unlike ProtobufCService, which is as it was in protobuf-c 1.x, only this type
 * and ProtobufCSyncSvc can call or implement a streaming method.
 */
struct ProtobufCAsyncSvc {
	/** Service descriptor. */
	const ProtobufCSvcDescriptor *descriptor;
	/**
	 * Call a method; see ProtobufCAsyncInvokeData for what is passed.
	 *
	 * The outcome always arrives exactly once: through `closure`, or by the
	 * end() or error() of `responses`, possibly before invoke() returns.
	 *
	 * When invoke() returns, the consumer's part of `requests` is filled in.
	 * The caller must then finish that stream, even if the outcome has
	 * already arrived; an error on it cancels the call.
	 */
	void (*invoke)(ProtobufCAsyncSvc *service,
		       const ProtobufCAsyncInvokeData *data);
	/** Function to destroy the service. */
	void (*destroy)(ProtobufCAsyncSvc *service);
};

/** As protobuf_c_service_generated_init(), for a ProtobufCAsyncSvc. */
PROTOBUF_C__API
void
protobuf_c_async_svc_generated_init(
	ProtobufCAsyncSvc *service,
	const ProtobufCSvcDescriptor *descriptor,
	ProtobufCAsyncSvcDestroy destroy);

/**
 * The `invoke` of generated services: it calls the method of the service's
 * own struct, which has one function per method after the ProtobufCAsyncSvc, with
 * the signatures the generated code gives them.
 */
PROTOBUF_C__API
void
protobuf_c_async_svc_invoke_internal(ProtobufCAsyncSvc *service,
			       const ProtobufCAsyncInvokeData *data);

/** Free a service made with protobuf_c_async_svc_generated_init(). */
PROTOBUF_C__API
void
protobuf_c_async_svc_destroy(ProtobufCAsyncSvc *service);

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_GRPC_ASYNC_SVC_H */
