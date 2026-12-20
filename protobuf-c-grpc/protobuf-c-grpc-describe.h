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

#ifndef PROTOBUF_C_GRPC_DESCRIBE_H
#define PROTOBUF_C_GRPC_DESCRIBE_H

/**
 * \file
 * Descriptors to the messages of descriptor.proto, for the reflection service
 * (and for anyone who wants to send a descriptor to a peer).
 */

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>
#include <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>

PROTOBUF_C__BEGIN_DECLS

/**
 * \defgroup describing Making descriptor.proto messages from descriptors
 *
 * The other way round: a descriptor, generated or made by a registry, is
 * described by the messages of descriptor.proto (see
 * <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>), which can be packed, to be sent to a
 * peer or written with a descriptor set, and read again by
 * a registry (such as protobuf-c's, if you have one).
 *
 * A runtime descriptor keeps less than the .proto file said, so what is made
 * is an approximation that agrees on the wire and in JSON:
 *
 *  - file names and imports are made up;
 *  - oneofs are named "oneof_<first field>";
 *  - the syntax of a type is deduced (proto2 or proto3; never editions);
 *  - custom options, comments, reserved ranges, extensions and the extension
 *    ranges are lost, and so is the declaration order of fields and values.
 *
 * Descriptors without names (optimize_for = CODE_SIZE) cannot be described:
 * the functions return NULL.
 *
 * Each function returns one result, allocated with `allocator` (NULL for
 * malloc), which is freed as a whole by protobuf_c_descriptor_proto_free().
 * NULL is returned if memory runs out or a descriptor has no name. Nothing in
 * a result may be freed separately; the result does not refer to the
 * descriptors it was made from.
 *
 * @{
 */

/**
 * One message type. The entry types of its map fields are its nested types;
 * other nested types are not included, since a runtime descriptor does not
 * list them (use protobuf_c_file_descriptor_set_new() for those). Whether the
 * message is proto3 is deduced from it alone.
 */
PROTOBUF_C__API
struct Google__Protobuf__DescriptorProto *
protobuf_c_descriptor_proto_new(const ProtobufCMessageDescriptor *message,
				ProtobufCAllocator *allocator);

PROTOBUF_C__API
struct Google__Protobuf__EnumDescriptorProto *
protobuf_c_enum_descriptor_proto_new(const ProtobufCEnumDescriptor *enum_descriptor,
				     ProtobufCAllocator *allocator);

PROTOBUF_C__API
struct Google__Protobuf__ServiceDescriptorProto *
protobuf_c_service_descriptor_proto_new(const ProtobufCSvcDescriptor *service,
					ProtobufCAllocator *allocator);

/** What to describe; everything these refer to is described too. */
typedef struct ProtobufCDescriptorList {
	size_t n_messages;
	const ProtobufCMessageDescriptor *const *messages;
	size_t n_enums;
	const ProtobufCEnumDescriptor *const *enums;
	size_t n_services;
	const ProtobufCSvcDescriptor *const *services;
} ProtobufCDescriptorList;

/**
 * A set of files that together define everything in `list` and what it refers
 * to, each after the files it imports. There is a file for each package and
 * syntax; where that would make imports circular, the types of the packages
 * involved get files of their own (types that refer to each other sharing
 * one). A type that is nested in a message that was not reached is put in an
 * empty message of that name.
 */
PROTOBUF_C__API
struct Google__Protobuf__FileDescriptorSet *
protobuf_c_file_descriptor_set_new(const ProtobufCDescriptorList *list,
				   ProtobufCAllocator *allocator);

/** Free a result of one of the functions above. NULL is allowed. */
PROTOBUF_C__API
void
protobuf_c_descriptor_proto_free(void *result);

/** @} */

PROTOBUF_C__END_DECLS

#endif /* PROTOBUF_C_GRPC_DESCRIBE_H */
