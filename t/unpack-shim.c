/*
 * protobuf_c_message_unpack() as protobuf_c_message_unpack_with_options() with no options but the allocator.
 *
 * The tests that are copied from protobuf-c (third-party/protobuf-c/) and the code that protoc-gen-c generated for
 * them are compiled with -Dprotobuf_c_message_unpack=pbc_unpack_shim, so that every unpacking they do goes through
 * the function that is under test here: nothing in the copies is changed. If protobuf-c's own unpack becomes a call
 * of unpack_with_options, the copies need no shim: delete this file and the -D, and keep the tests (see
 * third-party/protobuf-c/README.md).
 */
#include <protobuf-c-grpc/protobuf-c-message-unpack.h>

ProtobufCMessage *
pbc_unpack_shim(const ProtobufCMessageDescriptor *descriptor, ProtobufCAllocator *allocator,
		size_t len, const uint8_t *data)
{
	ProtobufCUnpackOptions options = PROTOBUF_C_UNPACK_OPTIONS_INIT;

	options.allocator = allocator;
	return protobuf_c_message_unpack_with_options(descriptor, allocator != NULL ? &options : NULL,
						      len, data, NULL);
}
