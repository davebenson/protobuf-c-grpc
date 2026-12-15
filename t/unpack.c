/*
 * protobuf_c_message_unpack_with_options(): the nesting limit, the policy for
 * unknown fields, mismatched wire types, the reasons given for a failure, and
 * running out of memory. (Ported from protobuf-c's t/generated-code2.)
 */
#include "t/test-assert.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c-grpc/protobuf-c-message-unpack.h>
#include "unpack.pb-c.h"

#define DESC unpacktest__recursive__descriptor

/* `n` messages inside each other, the innermost empty */
static uint8_t *
nest_messages(size_t n, size_t *len_out)
{
	size_t cap = n * 6 + 8, at = cap, i;
	uint8_t *buf = malloc(cap);

	for (i = 1; i < n; i++) {
		uint8_t head[8];
		size_t v = cap - at, k = 0;

		head[k++] = 0x0a;			/* child */
		do {
			head[k++] = (v & 0x7f) | (v > 0x7f ? 0x80 : 0);
			v >>= 7;
		} while (v != 0);
		at -= k;
		memcpy(buf + at, head, k);
	}
	*len_out = cap - at;
	memmove(buf, buf + at, cap - at);
	return buf;
}

static ProtobufCMessage *
unpack_nested(size_t n, unsigned max_depth, ProtobufCError *error)
{
	ProtobufCUnpackOptions options = PROTOBUF_C_UNPACK_OPTIONS_INIT;
	size_t len;
	uint8_t *data = nest_messages(n, &len);
	ProtobufCMessage *rv;

	options.max_depth = max_depth;
	rv = protobuf_c_message_unpack_with_options(&DESC, &options, len, data, error);
	free(data);
	return rv;
}

static void
test_unpack_depth(void)
{
	static const struct { size_t n; unsigned max_depth; int ok; } cases[] = {
		{ 101, 0, 1 }, { 102, 0, 0 },	/* 100 below the first */
		{ 2, 1, 1 }, { 3, 1, 0 },
		{ 1000, 1000, 1 },
		{ 200000, 0, 0 },		/* would overflow the stack */
	};
	ProtobufCError error;
	size_t i;
	ProtobufCMessage *m;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		m = unpack_nested(cases[i].n, cases[i].max_depth, &error);
		test_assert((m != NULL) == cases[i].ok);
		test_assert(error.code == (cases[i].ok ? PROTOBUF_C_ERROR_OK
						       : PROTOBUF_C_ERROR_OUT_OF_RANGE));
		protobuf_c_message_free_unpacked(m, NULL);
		protobuf_c_error_clear(&error);
	}
	/* NULL options and NULL error are the defaults */
	{
		size_t len;
		uint8_t *data = nest_messages(101, &len);

		m = protobuf_c_message_unpack_with_options(&DESC, NULL, len, data, NULL);
		test_assert(m != NULL);
		protobuf_c_message_free_unpacked(m, NULL);
		free(data);
		data = nest_messages(102, &len);
		test_assert(protobuf_c_message_unpack_with_options(&DESC, NULL, len, data, NULL) == NULL);
		free(data);
	}
}

static Unpacktest__Recursive *
unpack_recursive(int mismatched, ProtobufCUnknownFieldsPolicy policy, size_t len,
		 const void *data, ProtobufCError *error)
{
	ProtobufCUnpackOptions options = PROTOBUF_C_UNPACK_OPTIONS_INIT;

	options.mismatched_as_unknown = mismatched;
	options.unknown_fields_policy = policy;
	return (Unpacktest__Recursive *) protobuf_c_message_unpack_with_options(
		&DESC, &options, len, data, error);
}

static void
test_unpack_options(void)
{
	/* n as fixed32, and kids as a varint */
	static const uint8_t wrong[] = { 0x1d, 1, 0, 0, 0, 0x10, 7 };
	/* f unpacked, then packed: both are right */
	static const uint8_t fixed[] = { 0x25, 1, 0, 0, 0, 0x22, 4, 2, 0, 0, 0 };
	static const uint8_t unknown[] = { 0x78, 5, 0x18, 9 };
	static const uint8_t cut[] = { 0x18, 0x80 };
	static const uint8_t cut_unknown[] = { 0x7a, 9, 'x' };
	static const uint8_t required_wrong[] = { 0xd5, 0x02, 1, 0, 0, 0 };
	ProtobufCUnpackOptions options = PROTOBUF_C_UNPACK_OPTIONS_INIT;
	Unpacktest__Recursive *m;
	ProtobufCError error;
	uint8_t out[16];

	test_assert(unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_KEEP, sizeof wrong, wrong, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && error.message != NULL);
	protobuf_c_error_clear(&error);

	/* a mismatched field is unknown, and so kept, and packed again as it was */
	m = unpack_recursive(1, PROTOBUF_C_UNKNOWN_FIELDS_KEEP, sizeof wrong, wrong, &error);
	test_assert(m != NULL && error.code == PROTOBUF_C_ERROR_OK);
	test_assert(!m->has_n && m->n_kids == 0 && m->base.n_unknown_fields == 2);
	test_assert(protobuf_c_message_pack(&m->base, out) == sizeof wrong);
	test_assert(memcmp(out, wrong, sizeof wrong) == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);

	m = unpack_recursive(1, PROTOBUF_C_UNKNOWN_FIELDS_DISCARD, sizeof wrong, wrong, NULL);
	test_assert(m != NULL && !m->has_n && m->base.n_unknown_fields == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);

	m = unpack_recursive(1, PROTOBUF_C_UNKNOWN_FIELDS_KEEP, sizeof fixed, fixed, NULL);
	test_assert(m != NULL && m->n_f == 2 && m->f[0] == 1 && m->f[1] == 2);
	test_assert(m->base.n_unknown_fields == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);

	m = unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_KEEP, sizeof unknown, unknown, NULL);
	test_assert(m != NULL && m->base.n_unknown_fields == 1 && m->n == 9);
	protobuf_c_message_free_unpacked(&m->base, NULL);
	m = unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_DISCARD, sizeof unknown, unknown, NULL);
	test_assert(m != NULL && m->base.n_unknown_fields == 0 && m->n == 9);
	protobuf_c_message_free_unpacked(&m->base, NULL);

	test_assert(unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_FAIL, sizeof unknown, unknown, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(strcmp(error.message, "unknown field") == 0);
	/* a mismatched field is unknown, and so an error too */
	test_assert(unpack_recursive(1, PROTOBUF_C_UNKNOWN_FIELDS_FAIL, sizeof wrong, wrong, &error) == NULL);
	test_assert(strcmp(error.message, "unknown field") == 0);
	/* what is known is no problem */
	m = unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_FAIL, sizeof fixed, fixed, NULL);
	test_assert(m != NULL && m->n_f == 2 && m->base.n_unknown_fields == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);
	test_assert(unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_KEEP, sizeof cut, cut, &error) == NULL);
	test_assert(strcmp(error.message, "unterminated varint") == 0);
	test_assert(unpack_recursive(0, PROTOBUF_C_UNKNOWN_FIELDS_DISCARD, sizeof cut_unknown, cut_unknown, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);

	/* a required field that is unknown is a missing one */
	test_assert(protobuf_c_message_unpack_with_options(
			    &unpacktest__required_int32__descriptor, NULL, 0, NULL, &error) == NULL);
	test_assert(strcmp(error.message, "missing required field") == 0);
	options.mismatched_as_unknown = 1;
	test_assert(protobuf_c_message_unpack_with_options(
			    &unpacktest__required_int32__descriptor, &options,
			    sizeof required_wrong, required_wrong, &error) == NULL);
	test_assert(strcmp(error.message, "missing required field") == 0);
}

static void *
no_memory_alloc(void *allocator_data, size_t size)
{
	int *left = allocator_data;

	if (*left == 0)
		return NULL;
	--*left;
	return malloc(size);
}

static void
no_memory_free(void *allocator_data, void *data)
{
	(void) allocator_data;
	free(data);
}

/* every allocation fails in turn: no crash, and always the right reason */
static void
test_unpack_no_memory(void)
{
	/* child { n: 1 }, an unknown field */
	static const uint8_t data[] = { 0x0a, 2, 0x18, 1, 0x78, 5 };
	int allowed;

	for (allowed = 0; ; allowed++) {
		int left = allowed;
		ProtobufCAllocator allocator = { no_memory_alloc, no_memory_free, &left };
		ProtobufCUnpackOptions options = PROTOBUF_C_UNPACK_OPTIONS_INIT;
		ProtobufCError error;
		ProtobufCMessage *m;

		options.allocator = &allocator;
		m = protobuf_c_message_unpack_with_options(&DESC, &options, sizeof data, data, &error);
		if (m != NULL) {
			test_assert(allowed > 0 && error.code == PROTOBUF_C_ERROR_OK);
			protobuf_c_message_free_unpacked(m, &allocator);
			return;
		}
		test_assert(error.code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	}
}

int
main(void)
{
	test_unpack_depth();
	test_unpack_options();
	test_unpack_no_memory();
	puts("unpack: ok");
	return 0;
}
