/*
 * protobuf_c_message_unpack_with_options(): the nesting limit, the policy for
 * unknown fields, mismatched wire types, the reasons given for a failure, and
 * running out of memory. (Ported from protobuf-c's t/generated-code2.)
 */
#include "t/test-assert.h"
#include <stdint.h>
#include <stdio.h>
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

/* ---- the defaults of every type, and what a field that is there does to them ---- */

static void
test_defaults(void)
{
	static const uint8_t some[] = { 0x08, 0x07 };	/* i32 = 7 */
	Unpacktest__Defaults *m;

	m = (Unpacktest__Defaults *) protobuf_c_message_unpack_with_options(
		&unpacktest__defaults__descriptor, NULL, 0, NULL, NULL);
	test_assert(m != NULL);
	test_assert(!m->has_i32 && m->i32 == -5 && m->s32 == -6 && m->sf32 == -7 && m->u32 == 8 && m->f32 == 9);
	test_assert(m->fl == 1.5f && m->color == UNPACKTEST__COLOR__BLUE && m->i64 == -10 && m->s64 == -11);
	test_assert(m->sf64 == -12 && m->u64 == 13 && m->f64 == 14 && m->d == 2.5 && m->flag);
	test_assert(m->bin.len == 2 && memcmp(m->bin.data, "ab", 2) == 0);
	test_assert(strcmp(m->text, "dflt") == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);

	/* a field that is there replaces its default, and the others keep theirs */
	m = (Unpacktest__Defaults *) protobuf_c_message_unpack_with_options(
		&unpacktest__defaults__descriptor, NULL, sizeof some, some, NULL);
	test_assert(m != NULL && m->has_i32 && m->i32 == 7 && strcmp(m->text, "dflt") == 0);
	test_assert(m->s32 == -6 && m->base.n_unknown_fields == 0);
	protobuf_c_message_free_unpacked(&m->base, NULL);
}

/* ---- packed fields ---- */

static ProtobufCMessage *
unpack_bytes(const ProtobufCMessageDescriptor *d, const ProtobufCUnpackOptions *o, const uint8_t *data, size_t len,
	     ProtobufCError *error)
{
	return protobuf_c_message_unpack_with_options(d, o, len, data, error);
}

static void
test_packed_ok(void)
{
	/* i32: 1, 300, -1; sint32: 1, -1; color: BLUE; flag: true, false, true; fixed32: 1, 2; fixed64: 1; double: 1.0 */
	static const uint8_t data[] = {
		0x0a, 0x0d, 0x01, 0xac, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
		0x12, 0x02, 0x02, 0x01,
		0x22, 0x01, 0x02,
		0x42, 0x03, 0x01, 0x00, 0x01,
		0x4a, 0x08, 1, 0, 0, 0, 2, 0, 0, 0,
		0x62, 0x08, 1, 0, 0, 0, 0, 0, 0, 0,
		0x72, 0x08, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f
	};
	Unpacktest__Packed *m = (Unpacktest__Packed *) unpack_bytes(&unpacktest__packed__descriptor, NULL, data,
								    sizeof data, NULL);

	test_assert(m != NULL);
	test_assert(m->n_i32 == 3 && m->i32[0] == 1 && m->i32[1] == 300 && m->i32[2] == -1);
	test_assert(m->n_s32 == 2 && m->s32[0] == 1 && m->s32[1] == -1);
	test_assert(m->n_color == 1 && m->color[0] == UNPACKTEST__COLOR__BLUE);
	test_assert(m->n_flag == 3 && m->flag[0] && !m->flag[1] && m->flag[2]);
	test_assert(m->n_f32 == 2 && m->f32[0] == 1 && m->f32[1] == 2);
	test_assert(m->n_f64 == 1 && m->f64[0] == 1);
	test_assert(m->n_d == 1 && m->d[0] == 1.0);
	protobuf_c_message_free_unpacked(&m->base, NULL);
}

/* ---- input that is not a message: every kind of it is an error, and nothing is left behind ---- */

static void
test_malformed(void)
{
	static const struct {
		const char *what;
		const ProtobufCMessageDescriptor *d;
		size_t len;
		uint8_t data[16];
	} bad[] = {
#define P &unpacktest__packed__descriptor
		{ "unterminated packed int32", P, 3, { 0x0a, 0x01, 0x80 } },
		{ "unterminated packed sint32", P, 3, { 0x12, 0x01, 0x80 } },
		{ "unterminated packed uint32", P, 3, { 0x1a, 0x01, 0x80 } },
		{ "unterminated packed enum", P, 3, { 0x22, 0x01, 0x80 } },
		{ "unterminated packed int64", P, 3, { 0x2a, 0x01, 0x80 } },
		{ "unterminated packed sint64", P, 3, { 0x32, 0x01, 0x80 } },
		{ "unterminated packed uint64", P, 3, { 0x3a, 0x01, 0x80 } },
		{ "packed fixed32 of 3 bytes", P, 5, { 0x4a, 0x03, 1, 2, 3 } },
		{ "packed sfixed32 of 5 bytes", P, 7, { 0x52, 0x05, 1, 2, 3, 4, 5 } },
		{ "packed float of 2 bytes", P, 4, { 0x5a, 0x02, 1, 2 } },
		{ "packed fixed64 of 4 bytes", P, 6, { 0x62, 0x04, 1, 2, 3, 4 } },
		{ "packed sfixed64 of 9 bytes", P, 11, { 0x6a, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9 } },
		{ "packed double of 7 bytes", P, 9, { 0x72, 0x07, 1, 2, 3, 4, 5, 6, 7 } },
		{ "a varint of 11 bytes", P, 13, { 0x0a, 0x0b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 } },
		{ "a 64-bit field cut short", P, 4, { 0x61, 1, 2, 3 } },
		{ "a 32-bit field cut short", P, 3, { 0x4d, 1, 2 } },
		{ "a length that runs past the end", P, 3, { 0x0a, 0x05, 1 } },
		{ "a length that is cut", P, 2, { 0x0a, 0x80 } },
		{ "a tag that is cut", P, 1, { 0x80 } },
		{ "wire type 6", P, 2, { 0x0e, 0x00 } },
		{ "wire type 7", P, 2, { 0x0f, 0x00 } },
#define D &unpacktest__defaults__descriptor
		{ "int32 given as 32-bit", D, 5, { 0x0d, 1, 0, 0, 0 } },
		{ "sint32 given as 32-bit", D, 5, { 0x15, 1, 0, 0, 0 } },
		{ "sfixed32 given as a varint", D, 2, { 0x18, 1 } },
		{ "uint32 given as 32-bit", D, 5, { 0x25, 1, 0, 0, 0 } },
		{ "fixed32 given as a varint", D, 2, { 0x28, 1 } },
		{ "float given as a varint", D, 2, { 0x30, 1 } },
		{ "an enum given as 32-bit", D, 5, { 0x3d, 1, 0, 0, 0 } },
		{ "int64 given as 32-bit", D, 5, { 0x45, 1, 0, 0, 0 } },
		{ "sint64 given as 32-bit", D, 5, { 0x4d, 1, 0, 0, 0 } },
		{ "sfixed64 given as a varint", D, 2, { 0x50, 1 } },
		{ "uint64 given as 64-bit", D, 9, { 0x59, 1, 0, 0, 0, 0, 0, 0, 0 } },
		{ "fixed64 given as a varint", D, 2, { 0x60, 1 } },
		{ "a double given as a varint", D, 2, { 0x68, 1 } },
		{ "bytes given as a varint", D, 2, { 0x78, 1 } },
		{ "a string given as a varint", D, 3, { 0x80, 0x01, 1 } },
#undef D
		{ "a recursive message that is cut", &unpacktest__recursive__descriptor, 3, { 0x0a, 0x05, 0x18 } },
#undef P
	};
	size_t i;

	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		ProtobufCError error;
		ProtobufCMessage *m = unpack_bytes(bad[i].d, NULL, bad[i].data, bad[i].len, &error);

		if (m != NULL) {
			fprintf(stderr, "malformed input unpacked: %s\n", bad[i].what);
			test_assert(0);
		}
		test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && error.message != NULL);
		protobuf_c_error_clear(&error);
		/* with no `error`, it is the same failure */
		test_assert(unpack_bytes(bad[i].d, NULL, bad[i].data, bad[i].len, NULL) == NULL);
	}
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
	test_defaults();
	test_packed_ok();
	test_malformed();
	puts("unpack: ok");
	return 0;
}
