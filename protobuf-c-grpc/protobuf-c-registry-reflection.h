/*
 * Copyright (c) 2026, The protobuf-c authors.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *
 *     * Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * @file
 * Filling a registry from a gRPC server's reflection service, to call a
 * server for which there is no generated code. This is a library of its own,
 * protobuf-c-registry-reflection, which needs protobuf-c-grpc.
 *
 * Usage, with a ProtobufCGrpcClient (there is a form for a
 * ProtobufCGrpcConn too); use a registry per server:
 *
 *   static void
 *   fetched(const ProtobufCRegistryReflectionResult *result, void *data)
 *   {
 *       if (!result->ok) ...result->message...
 *       const ProtobufCSvcDescriptor *d =
 *           protobuf_c_registry_find_service(registry, "pkg.Greeter");
 *       (a service that the registry made has methods to call by the
 *       descriptor, but streaming ones need a ProtobufCSvcDescriptor)
 *       ...
 *   }
 *   protobuf_c_registry_reflection_fetch(registry, client, 0, fetched, data);
 *
 * The messages of a fetched type are laid out by the registry: reach their
 * members through the descriptor, or read and write them as JSON.
 */
#ifndef PROTOBUF_C_REGISTRY_REFLECTION_H
#define PROTOBUF_C_REGISTRY_REFLECTION_H

#include <protobuf-c-grpc/protobuf-c-grpc-client.h>

#include <protobuf-c-grpc/protobuf-c-registry.h>

PROTOBUF_C__BEGIN_DECLS

/** Valid during the callback. */
typedef struct ProtobufCRegistryReflectionResult {
	/** Were all the services of the server added? */
	protobuf_c_boolean ok;
	/** If they could not be added to the registry, why; else
	 *  ::PROTOBUF_C_REGISTRY_OK (the failure is in talking to the server,
	 *  see the connection's on_call_done for the gRPC status). */
	ProtobufCRegistryErrorCode code;
	/** What went wrong ("" if nothing). */
	const char *message;
	/** The services that the server lists, as the registry has them
	 *  (its reflection service among them). */
	size_t n_services;
	const ProtobufCSvcDescriptor *const *services;
} ProtobufCRegistryReflectionResult;

typedef void (*ProtobufCRegistryReflectionFunc)(
	const ProtobufCRegistryReflectionResult *result, void *data);

/**
 * Ask the server for its services and the files that define them, and add
 * them to `registry` (see protobuf_c_registry_add_file_descriptor_set(),
 * whose rules apply: all or nothing). grpc.reflection.v1 is tried first,
 * then v1alpha. `done` is called exactly once, possibly before this returns;
 * until then `registry` must live. `timeout_ms` bounds the whole call (0:
 * the client's default). Call on the loop thread.
 */
PROTOBUF_C__API
void
protobuf_c_registry_reflection_fetch(ProtobufCRegistry *registry,
				     ProtobufCGrpcClient *client,
				     uint64_t timeout_ms,
				     ProtobufCRegistryReflectionFunc done,
				     void *data);

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_REGISTRY_REFLECTION_H */
