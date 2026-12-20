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

#ifndef PROTOBUF_C_GRPC_SVC_DESCRIPTOR_H
#define PROTOBUF_C_GRPC_SVC_DESCRIPTOR_H

/**
 * @file
 * Service descriptors: what a service that can stream is, and its methods.
 *
 * As ProtobufCServiceDescriptor (protobuf-c.h, as it was in protobuf-c 1.x) is
 * of a service that cannot stream: the same members, with methods that say
 * whether they stream. protoc-gen-c-svc generates one next to the
 * ProtobufCServiceDescriptor, as `<service>__svc_descriptor`.
 */

#include <protobuf-c/protobuf-c.h>

PROTOBUF_C__BEGIN_DECLS

typedef struct ProtobufCSvcDescriptor ProtobufCSvcDescriptor;
typedef struct ProtobufCSvcMethodDescriptor ProtobufCSvcMethodDescriptor;

/** Bits of the `flags` of a ProtobufCSvcMethodDescriptor. */
typedef enum {
	/** The client sends a stream of requests. */
	PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING = (1 << 0),
	/** The server sends a stream of responses. */
	PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING = (1 << 1)
} ProtobufCMethodFlags;

/** A method of a service that can stream: as a ProtobufCMethodDescriptor, with flags. */
struct ProtobufCSvcMethodDescriptor {
	/** Method name. */
	const char				*name;
	/** Input message descriptor. */
	const ProtobufCMessageDescriptor	*input;
	/** Output message descriptor. */
	const ProtobufCMessageDescriptor	*output;
	/** Bits of ::ProtobufCMethodFlags. */
	unsigned				flags;
	/** Reserved for future use. */
	unsigned				reserved_flags;
	/** Reserved for future use. */
	void					*reserved1;
	/** Reserved for future use. */
	void					*reserved2;
};

/** Magic value of a ProtobufCSvcDescriptor. */
#define PROTOBUF_C__SVC_DESCRIPTOR_MAGIC	0x2a4a8c1d

struct ProtobufCSvcDescriptor {
	/** PROTOBUF_C__SVC_DESCRIPTOR_MAGIC */
	uint32_t				magic;

	/** Service name. */
	const char				*name;
	/** Short version of service name. */
	const char				*short_name;
	/** C identifier for the service name. */
	const char				*c_name;
	/** Package name. */
	const char				*package;
	/** Number of elements in `methods`. */
	unsigned				n_methods;
	/** Method descriptors, in the order defined in the .proto file. */
	const ProtobufCSvcMethodDescriptor	*methods;
	/** Sort index of methods. */
	const unsigned				*method_indices_by_name;

	/** Reserved for future use. */
	void					*reserved1;
	/** Reserved for future use. */
	void					*reserved2;
	/** Reserved for future use. */
	void					*reserved3;
};

/**
 * The services of the .proto files of a protoc run, as a list: what
 * protoc-gen-c-svc makes with its generator option `manifest-tag=TAG`
 * (`protoc --c-svc_out=manifest-tag=acme:dir a.proto b.proto`), in the files
 * `TAG-svc-manifest.pb-c.c` and `.h`, as
 * @code
 * extern const ProtobufCSvcManifest TAG__svc_manifest;
 * @endcode
 * It is the companion of protobuf-c's
 * ProtobufCManifest (made by protoc-gen-c with the same option), which lists
 * the messages and enums: together they are everything that the files define,
 * the services with the streaming of their methods. The structure only grows
 * at the end: read a member only if `struct_size` covers it.
 */
typedef struct ProtobufCSvcManifest {
	/** sizeof(ProtobufCSvcManifest) in the code that made it. */
	size_t					struct_size;
	size_t					n_services;
	const ProtobufCSvcDescriptor *const	*services;
} ProtobufCSvcManifest;

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_GRPC_SVC_DESCRIPTOR_H */
