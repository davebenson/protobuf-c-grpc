/*
 * protobuf_c_grpc_message_copy(): a copy packs as the original does and shares nothing with it, and
 * protobuf_c_message_free_unpacked() of one aborts. Every field of protobuf-c's test messages is filled, from
 * the descriptors.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "t/test-full.pb-c.h"

#define check(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
#define MEMBER(type, m, offset) (*(type *) ((uint8_t *) (m) + (offset)))

static ProtobufCMessage *fill(const ProtobufCMessageDescriptor *desc, int depth);

static void
fill_value(const ProtobufCFieldDescriptor *f, void *at, int depth)
{
	switch (f->type) {
	case PROTOBUF_C_TYPE_STRING:
		*(char **) at = strdup("a string");
		break;
	case PROTOBUF_C_TYPE_BYTES:
		((ProtobufCBinaryData *) at)->len = 3;
		((ProtobufCBinaryData *) at)->data = (uint8_t *) strdup("abc");
		break;
	case PROTOBUF_C_TYPE_MESSAGE:
		if (depth > 0)
			*(ProtobufCMessage **) at = fill(f->descriptor, depth - 1);
		break;
	case PROTOBUF_C_TYPE_ENUM:
		*(int *) at = ((const ProtobufCEnumDescriptor *) f->descriptor)->values[0].value;
		break;
	case PROTOBUF_C_TYPE_BOOL:
		*(protobuf_c_boolean *) at = 1;
		break;
	default:
		*(uint8_t *) at = 7;	/* any number will do */
	}
}

static ProtobufCMessage *
fill(const ProtobufCMessageDescriptor *desc, int depth)
{
	ProtobufCMessage *m = malloc(desc->sizeof_message);
	unsigned i;
	size_t j;

	if (desc->message_init != NULL) {
		protobuf_c_message_init(desc, m);
	} else {		/* a file without init helpers */
		memset(m, 0, desc->sizeof_message);
		m->descriptor = desc;
	}
	for (i = 0; i < desc->n_fields; i++) {
		const ProtobufCFieldDescriptor *f = desc->fields + i;
		void *at = (uint8_t *) m + f->offset;

		if (f->type == PROTOBUF_C_TYPE_MESSAGE && depth == 0)
			continue;
		if (f->flags & PROTOBUF_C_FIELD_FLAG_ONEOF) {
			if (MEMBER(uint32_t, m, f->quantifier_offset) != 0)
				continue;	/* one member of each */
			MEMBER(uint32_t, m, f->quantifier_offset) = f->id;
		} else if (f->label == PROTOBUF_C_LABEL_OPTIONAL && f->quantifier_offset != 0) {
			MEMBER(protobuf_c_boolean, m, f->quantifier_offset) = 1;
		}
		if (f->label == PROTOBUF_C_LABEL_REPEATED) {
			size_t size = f->type == PROTOBUF_C_TYPE_STRING || f->type == PROTOBUF_C_TYPE_MESSAGE ? sizeof(void *)
				: f->type == PROTOBUF_C_TYPE_BYTES ? sizeof(ProtobufCBinaryData) : 8;
			/* elements of 4 bytes are spaced by their own size */
			uint8_t *array = calloc(3, size);

			if (size == 8)
				size = f->type == PROTOBUF_C_TYPE_DOUBLE || f->type == PROTOBUF_C_TYPE_INT64 ||
				       f->type == PROTOBUF_C_TYPE_UINT64 || f->type == PROTOBUF_C_TYPE_SINT64 ||
				       f->type == PROTOBUF_C_TYPE_FIXED64 || f->type == PROTOBUF_C_TYPE_SFIXED64 ||
				       f->type == PROTOBUF_C_TYPE_STRING || f->type == PROTOBUF_C_TYPE_MESSAGE ? 8 : 4;
			for (j = 0; j < 3; j++)
				fill_value(f, array + j * size, depth);
			MEMBER(size_t, m, f->quantifier_offset) = 3;
			*(void **) at = array;
		} else {
			fill_value(f, at, depth);
		}
	}
	m->n_unknown_fields = 1;
	m->unknown_fields = malloc(sizeof *m->unknown_fields);
	m->unknown_fields[0].tag = 100000;
	m->unknown_fields[0].wire_type = PROTOBUF_C_WIRE_TYPE_LENGTH_PREFIXED;
	m->unknown_fields[0].len = 4;
	m->unknown_fields[0].data = (uint8_t *) strdup("\003xyz");
	return m;
}

/* protobuf_c_message_free_unpacked() of a copy must stop the program, not corrupt the heap */
static void
aborts_free_unpacked(const ProtobufCMessage *message)
{
	ProtobufCMessage *copy = protobuf_c_grpc_message_copy(message, NULL);
	int status;
	pid_t child;

	check(copy != NULL);
	fflush(stdout);
	child = fork();
	check(child >= 0);
	if (child == 0) {
		struct rlimit none = { 0, 0 };

		setrlimit(RLIMIT_CORE, &none);
		close(2);	/* the allocator's complaint is expected */
		protobuf_c_message_free_unpacked(copy, NULL);
		_exit(0);
	}
	check(waitpid(child, &status, 0) == child);
	check(!(WIFEXITED(status) && WEXITSTATUS(status) == 0));
	protobuf_c_grpc_message_copy_free(copy, NULL);
}

static void
test(const ProtobufCMessageDescriptor *desc)
{
	ProtobufCMessage *original = fill(desc, 2), *copy;
	size_t len = protobuf_c_message_get_packed_size(original);
	uint8_t *a = malloc(len), *b = malloc(len);

	copy = protobuf_c_grpc_message_copy(original, NULL);
	check(copy != NULL && protobuf_c_message_get_packed_size(copy) == len);
	protobuf_c_message_pack(original, a);
	protobuf_c_message_free_unpacked(original, NULL);	/* the copy shares nothing with it */
	protobuf_c_message_pack(copy, b);
	check(memcmp(a, b, len) == 0);
	aborts_free_unpacked(copy);
	protobuf_c_grpc_message_copy_free(copy, NULL);
	free(a);
	free(b);
	printf("copy: %s ok (%zu bytes)\n", desc->name, len);
}

int
main(void)
{
	test(&foo__test_mess__descriptor);
	test(&foo__test_mess_packed__descriptor);
	test(&foo__test_mess_optional__descriptor);
	test(&foo__test_mess_oneof__descriptor);
	test(&foo__default_optional_values__descriptor);
	test(&foo__test_mess_sub_mess__descriptor);
	/* a message that owns nothing: the first free() is of the message itself */
	{
		Foo__DefaultOptionalValues d = FOO__DEFAULT_OPTIONAL_VALUES__INIT;
		ProtobufCMessage *copy = protobuf_c_grpc_message_copy(&d.base, NULL);

		check(copy != NULL && ((Foo__DefaultOptionalValues *) copy)->v_string == d.v_string);
		aborts_free_unpacked(copy);
		protobuf_c_grpc_message_copy_free(copy, NULL);
	}
	return 0;
}
