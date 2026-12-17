/*
 * google.rpc.Status as a struct (protobuf-c-grpc-status.h): from and to binary protobuf
 * and base64, details as messages, what is refused, and as a detail of an error.
 */
#define _GNU_SOURCE
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "greeter.pb-c.h"

#define BYTES(...) ((const uint8_t[]) { __VA_ARGS__ })

static const char *
refused(const uint8_t *data, size_t len)
{
	const char *why = NULL;

	test_assert(protobuf_c_grpc_status_unpack(data, len, &why) == NULL);
	test_assert(why != NULL);
	return why;
}

static void
test_wire(void)
{
	/* code 5, message "gone", one detail: Any { type_url "t/x.Y", value 01 02 } */
	static const uint8_t wire[] = {
		0x08, 0x05,
		0x12, 0x04, 'g', 'o', 'n', 'e',
		0x1a, 0x0b, 0x0a, 0x05, 't', '/', 'x', '.', 'Y', 0x12, 0x02, 0x01, 0x02
	};
	const char *why = NULL;
	ProtobufCGrpcStatus *s = protobuf_c_grpc_status_unpack(wire, sizeof wire, &why);
	uint8_t *packed;
	size_t n;

	test_assert(s != NULL && s->struct_size == sizeof *s);
	test_assert(s->code == 5 && strcmp(s->message, "gone") == 0 && s->n_details == 1);
	test_assert(strcmp(s->details[0].type_url, "t/x.Y") == 0);
	test_assert(s->details[0].value_len == 2 && s->details[0].value[0] == 1 && s->details[0].value[1] == 2);
	/* and back: the same bytes (fields in order, none that has its default) */
	packed = protobuf_c_grpc_status_pack(s, &n);
	test_assert(packed != NULL && n == sizeof wire && memcmp(packed, wire, n) == 0);
	free(packed);
	protobuf_c_grpc_status_free(s);

	/* nothing at all is code 0 and no message */
	s = protobuf_c_grpc_status_unpack(wire, 0, NULL);
	test_assert(s != NULL && s->code == 0 && strcmp(s->message, "") == 0 && s->n_details == 0);
	packed = protobuf_c_grpc_status_pack(s, &n);
	test_assert(packed != NULL && n == 0);
	free(packed);
	protobuf_c_grpc_status_free(s);

	/* a negative code takes ten bytes, and reads back */
	s = protobuf_c_grpc_status_new(-3, "neg");
	test_assert(s != NULL);
	packed = protobuf_c_grpc_status_pack(s, &n);
	test_assert(packed != NULL && n == 1 + 10 + 2 + 3);
	protobuf_c_grpc_status_free(s);
	s = protobuf_c_grpc_status_unpack(packed, n, NULL);
	test_assert(s != NULL && s->code == -3 && strcmp(s->message, "neg") == 0);
	free(packed);
	protobuf_c_grpc_status_free(s);

	/* unknown fields are skipped (a varint, a fixed64, a string, a fixed32); the last of a
	 * scalar wins; a known field of the wrong wire type is unknown; details accumulate */
	{
		static const uint8_t odd[] = {
			0x28, 0x01,				/* field 5: varint */
			0x31, 1, 2, 3, 4, 5, 6, 7, 8,		/* field 6: fixed64 */
			0x3a, 0x02, 'h', 'i',			/* field 7: bytes */
			0x45, 1, 2, 3, 4,			/* field 8: fixed32 */
			0x08, 0x01, 0x08, 0x07,			/* code, twice */
			0x12, 0x01, 'a', 0x12, 0x01, 'b',	/* message, twice */
			0x10, 0x09,				/* field 2 as a varint: unknown */
			0x1a, 0x00, 0x1a, 0x02, 0x12, 0x00	/* two details, both empty-ish */
		};

		s = protobuf_c_grpc_status_unpack(odd, sizeof odd, &why);
		test_assert(s != NULL);
		test_assert(s->code == 7 && strcmp(s->message, "b") == 0 && s->n_details == 2);
		test_assert(strcmp(s->details[0].type_url, "") == 0 && s->details[0].value == NULL);
		protobuf_c_grpc_status_free(s);
	}

	/* what is refused */
	test_assert(strstr(refused(BYTES(0x08), 1), "cut short") != NULL);			/* no value */
	test_assert(strstr(refused(BYTES(0x12, 0x05, 'a'), 3), "cut short") != NULL);		/* too long */
	test_assert(strstr(refused(BYTES(0x08, 0x80), 2), "cut short") != NULL);		/* a varint that goes on */
	test_assert(strstr(refused(BYTES(0x00, 0x00), 2), "field number 0") != NULL);
	test_assert(strstr(refused(BYTES(0x0b), 1), "group") != NULL);				/* start of a group */
	test_assert(strstr(refused(BYTES(0x0f), 1), "wire type") != NULL);			/* wire type 7 */
	test_assert(strstr(refused(BYTES(0x12, 0x02, 0xc3, 0x28), 4), "UTF-8") != NULL);		/* bad UTF-8 */
	test_assert(strstr(refused(BYTES(0x12, 0x02, 0xc0, 0x80), 4), "UTF-8") != NULL);		/* overlong */
	test_assert(strstr(refused(BYTES(0x12, 0x03, 0xed, 0xa0, 0x80), 5), "UTF-8") != NULL);	/* a surrogate */
	test_assert(strstr(refused(BYTES(0x12, 0x01, 0xe2), 3), "UTF-8") != NULL);		/* cut short */
	test_assert(strstr(refused(BYTES(0x1a, 0x03, 0x0a, 0x02, 0xff), 5), "cut short") != NULL);	/* an Any that is */
	test_assert(strstr(refused(BYTES(0x1a, 0x04, 0x0a, 0x02, 0xff, 0xfe), 6), "UTF-8") != NULL);
	s = protobuf_c_grpc_status_unpack(BYTES(0x12, 0x04, 0xf0, 0x9f, 0x98, 0x80), 6, NULL);	/* U+1F600 is fine */
	test_assert(s != NULL && strlen(s->message) == 4);
	protobuf_c_grpc_status_free(s);
	/* more details than there is room for */
	{
		uint8_t many[2 * 1025];
		size_t i;

		for (i = 0; i < 1025; i++) {
			many[2 * i] = 0x1a;
			many[2 * i + 1] = 0x00;
		}
		test_assert(strstr(refused(many, 2 * 1025), "too many") != NULL);
		s = protobuf_c_grpc_status_unpack(many, 2 * 1024, NULL);
		test_assert(s != NULL && s->n_details == 1024);
		protobuf_c_grpc_status_free(s);
	}
	puts("status: wire ok");
}

static void
test_base64(void)
{
	/* 08 05 12 04 "gone": 8 bytes, so "CAUSBGdvbmU" without padding, "CAUSBGdvbmU=" with */
	static const uint8_t wire[] = { 0x08, 0x05, 0x12, 0x04, 'g', 'o', 'n', 'e' };
	const char *why = NULL;
	char *text;
	ProtobufCGrpcStatus *s;
	ProtobufCGrpcStatus *t;
	uint8_t *bytes;
	size_t n, i;

	s = protobuf_c_grpc_status_unpack(wire, sizeof wire, NULL);
	test_assert(s != NULL);
	text = protobuf_c_grpc_status_pack_base64(s);
	test_assert(text != NULL && strcmp(text, "CAUSBGdvbmU") == 0);
	t = protobuf_c_grpc_status_unpack_base64(text, strlen(text), &why);
	test_assert(t != NULL && t->code == 5 && strcmp(t->message, "gone") == 0);
	protobuf_c_grpc_status_free(t);
	t = protobuf_c_grpc_status_unpack_base64("CAUSBGdvbmU=", 12, &why);	/* padded: as well */
	test_assert(t != NULL && t->code == 5);
	protobuf_c_grpc_status_free(t);
	free(text);
	protobuf_c_grpc_status_free(s);
	/* what is not base64 */
	test_assert(protobuf_c_grpc_status_unpack_base64("CAUS BGdvbmU", 12, &why) == NULL);
	test_assert(strstr(why, "base64") != NULL);
	test_assert(protobuf_c_grpc_status_unpack_base64("CAUSBGdvbmU==", 13, &why) == NULL);	/* too much padding */
	test_assert(protobuf_c_grpc_status_unpack_base64("C", 1, &why) == NULL);		/* 6 bits are no byte */
	test_assert(protobuf_c_grpc_status_unpack_base64("CAU-", 4, &why) == NULL);		/* the URL alphabet */
	test_assert(protobuf_c_grpc_status_unpack_base64("=", 1, &why) == NULL);
	/* valid base64 of a malformed status: the status's words */
	test_assert(protobuf_c_grpc_status_unpack_base64("CA", 2, &why) == NULL && strstr(why, "cut short") != NULL);
	/* the helpers, for every length */
	for (n = 0; n < 12; n++) {
		uint8_t src[12], *back;
		size_t back_len = 99;

		for (i = 0; i < n; i++)
			src[i] = (uint8_t) (i * 37 + 200);
		text = protobuf_c_grpc_bin_header_encode(src, n);
		test_assert(text != NULL && strlen(text) == (n * 4 + 2) / 3);
		back = protobuf_c_grpc_bin_header_decode(text, strlen(text), &back_len);
		test_assert(back != NULL && back_len == n && (n == 0 || memcmp(back, src, n) == 0));
		free(back);
		free(text);
	}
	bytes = protobuf_c_grpc_bin_header_decode("/+8=", 4, &n);
	test_assert(bytes != NULL && n == 2 && bytes[0] == 0xff && bytes[1] == 0xef);
	free(bytes);
	puts("status: base64 ok");
}

static void
test_details(void)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT, *back;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	ProtobufCGrpcStatus *s = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad name");
	ProtobufCGrpcStatus *t;
	char *text;
	const char *why;

	test_assert(s != NULL);
	req.name = "ann";
	req.count = 3;
	reply.message = "hello";
	test_assert(protobuf_c_grpc_status_add_message_detail(s, &req.base) == 0);
	test_assert(protobuf_c_grpc_status_add_message_detail(s, &reply.base) == 0);
	test_assert(protobuf_c_grpc_status_add_detail(s, "type.googleapis.com/other.Thing", BYTES(1, 2, 3), 3) == 0);
	test_assert(s->n_details == 3);
	test_assert(strcmp(s->details[0].type_url, "type.googleapis.com/example.HelloRequest") == 0);
	/* through the header text and back */
	text = protobuf_c_grpc_status_pack_base64(s);
	test_assert(text != NULL);
	t = protobuf_c_grpc_status_unpack_base64(text, strlen(text), &why);
	free(text);
	test_assert(t != NULL && t->code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && t->n_details == 3);
	back = (Example__HelloRequest *) protobuf_c_grpc_status_get_detail(t, 0, &example__hello_request__descriptor);
	test_assert(back != NULL && strcmp(back->name, "ann") == 0 && back->count == 3);
	protobuf_c_message_free_unpacked(&back->base, NULL);
	/* a detail of another type is not that type; nor is one that is not there */
	test_assert(protobuf_c_grpc_status_get_detail(t, 1, &example__hello_request__descriptor) == NULL);
	test_assert(protobuf_c_grpc_status_get_detail(t, 2, &example__hello_request__descriptor) == NULL);
	test_assert(protobuf_c_grpc_status_get_detail(t, 3, &example__hello_request__descriptor) == NULL);
	/* a detail with an empty message is that message with its defaults */
	{
		Example__HelloReply *r;
		Example__HelloRequest empty = EXAMPLE__HELLO_REQUEST__INIT;

		test_assert(protobuf_c_grpc_status_add_message_detail(t, &empty.base) == 0);
		back = (Example__HelloRequest *) protobuf_c_grpc_status_get_detail(t, 3, &example__hello_request__descriptor);
		test_assert(back != NULL && back->count == 0);
		protobuf_c_message_free_unpacked(&back->base, NULL);
		r = (Example__HelloReply *) protobuf_c_grpc_status_get_detail(t, 1, &example__hello_reply__descriptor);
		test_assert(r != NULL && strcmp(r->message, "hello") == 0);
		protobuf_c_message_free_unpacked(&r->base, NULL);
	}
	protobuf_c_grpc_status_free(t);

	/* as a detail of an error, which frees it and can print it */
	{
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad name");
		ProtobufCBufferSimple b = PROTOBUF_C_BUFFER_SIMPLE_INIT(((uint8_t[200]) { 0 }));
		const ProtobufCErrorDetail *d;

		protobuf_c_error_add_detail(&e, &protobuf_c_grpc_status_key, s);
		test_assert(protobuf_c_error_get_detail(&e, &protobuf_c_grpc_status_key) == s);
		d = e.details;
		test_assert(d != NULL && d->key->to_string != NULL);
		d->key->to_string(d->key, d->data, &b.base);
		test_assert(b.len > 0 && memmem(b.data, b.len, "INVALID_ARGUMENT: bad name", 26) != NULL);
		test_assert(memmem(b.data, b.len, "other.Thing", 11) != NULL);
		PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&b);
		protobuf_c_error_clear(&e);		/* frees s */
	}
	puts("status: details ok");
}

int
main(void)
{
	test_wire();
	test_base64();
	test_details();
	return 0;
}
