/*
 * google.rpc.Status as a struct (protobuf-c-grpc-status.h): from and to binary protobuf
 * and base64, details as messages of the types of a registry (the types that it does not
 * know are left out), what is refused, and as a detail of an error.
 */
#define _GNU_SOURCE
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "protobuf-c-grpc/google/rpc/error_details.pb-c.h"

#define BYTES(...) ((const uint8_t[]) { __VA_ARGS__ })

static const char *
refused(size_t len, const uint8_t *data)
{
	const char *why = NULL;

	test_assert(protobuf_c_grpc_status_unpack(len, data, NULL, &why) == NULL);
	test_assert(why != NULL);
	return why;
}

static void
test_wire(void)
{
	/* a status with an ErrorInfo and a BadRequest, through the wire and back */
	{
		Google__Rpc__ErrorInfo info = GOOGLE__RPC__ERROR_INFO__INIT;
		Google__Rpc__BadRequest__FieldViolation fv = GOOGLE__RPC__BAD_REQUEST__FIELD_VIOLATION__INIT;
		Google__Rpc__BadRequest__FieldViolation *fvs[1] = { &fv };
		Google__Rpc__BadRequest br = GOOGLE__RPC__BAD_REQUEST__INIT;
		ProtobufCGrpcStatus *s = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad");
		ProtobufCGrpcStatus *t;
		const char *why = NULL;
		uint8_t *packed;
		size_t n;
		const Google__Rpc__ErrorInfo *got;
		const Google__Rpc__BadRequest *gotbr;

		info.reason = "STOCKOUT";
		info.domain = "example.com";
		fv.field = "name";
		fv.description = "too short";
		br.n_field_violations = 1;
		br.field_violations = fvs;
		test_assert(s != NULL);
		test_assert(protobuf_c_grpc_status_add_detail(s, &info.base) == 0);
		test_assert(protobuf_c_grpc_status_add_detail(s, &br.base) == 0);
		test_assert(s->n_details == 2 && s->details[0] != &info.base);		/* copies */
		packed = protobuf_c_grpc_status_pack(s, &n);
		test_assert(packed != NULL);
		/* read with the standard registry (the default) */
		t = protobuf_c_grpc_status_unpack(n, packed, NULL, &why);
		test_assert(t != NULL && t->code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		test_assert(strcmp(t->message, "bad") == 0 && t->n_details == 2);
		got = protobuf_c_grpc_status_find_detail_error_info(t);
		test_assert(got != NULL && strcmp(got->reason, "STOCKOUT") == 0 && strcmp(got->domain, "example.com") == 0);
		gotbr = protobuf_c_grpc_status_find_detail_bad_request(t);
		test_assert(gotbr != NULL && gotbr->n_field_violations == 1);
		test_assert(strcmp(gotbr->field_violations[0]->field, "name") == 0);
		test_assert(protobuf_c_grpc_status_find_detail_help(t) == NULL);
		test_assert(protobuf_c_grpc_status_find_detail_bad_request(NULL) == NULL);
		/* and packed again, the same bytes */
		{
			size_t n2;
			uint8_t *again = protobuf_c_grpc_status_pack(t, &n2);

			test_assert(again != NULL && n2 == n && memcmp(again, packed, n) == 0);
			free(again);
		}
		protobuf_c_grpc_status_free(t);
		/* a registry that has only BadRequest: the ErrorInfo is not there */
		{
			ProtobufCRegistry *only = protobuf_c_registry_new(NULL);

			test_assert(only != NULL);
			test_assert(protobuf_c_registry_add_message_deep(only, &google__rpc__bad_request__descriptor));
			t = protobuf_c_grpc_status_unpack(n, packed, only, &why);
			test_assert(t != NULL && t->n_details == 1);
			test_assert(protobuf_c_grpc_status_find_detail(t, &google__rpc__bad_request__descriptor) != NULL);
			test_assert(protobuf_c_grpc_status_find_detail(t, &google__rpc__error_info__descriptor) == NULL);
			/* but it is said to be there, by a copy too */
			test_assert(t->n_left_out == 1 && strcmp(t->left_out[0], "google.rpc.ErrorInfo") == 0);
			{
				ProtobufCGrpcStatus *u = protobuf_c_grpc_status_copy(t);

				test_assert(u != NULL && u->n_left_out == 1 && u->left_out[0] != t->left_out[0]);
				test_assert(strcmp(u->left_out[0], "google.rpc.ErrorInfo") == 0);
				protobuf_c_grpc_status_free(u);
			}
			protobuf_c_grpc_status_free(t);
			protobuf_c_registry_free(only);
		}
		/* a registry of our own, made from the standard one */
		{
			ProtobufCRegistry *mine = protobuf_c_grpc_status_registry_new();

			test_assert(mine != NULL);
			t = protobuf_c_grpc_status_unpack(n, packed, mine, &why);
			test_assert(t != NULL && t->n_details == 2);
			protobuf_c_grpc_status_free(t);
			protobuf_c_registry_free(mine);
		}
		free(packed);
		protobuf_c_grpc_status_free(s);
	}
	/* a RetryInfo has a Duration, which the standard registry has too */
	{
		Google__Protobuf__Duration d = GOOGLE__PROTOBUF__DURATION__INIT;
		Google__Rpc__RetryInfo ri = GOOGLE__RPC__RETRY_INFO__INIT;
		ProtobufCGrpcStatus *s = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_UNAVAILABLE, "later"), *t;
		const Google__Rpc__RetryInfo *got;
		char *text;

		d.seconds = 3;
		d.nanos = 500000000;
		ri.retry_delay = &d;
		test_assert(s != NULL && protobuf_c_grpc_status_add_detail(s, &ri.base) == 0);
		text = protobuf_c_grpc_status_pack_base64(s);
		test_assert(text != NULL);
		t = protobuf_c_grpc_status_unpack_base64(strlen(text), text, NULL, NULL);
		test_assert(t != NULL);
		got = protobuf_c_grpc_status_find_detail_retry_info(t);
		test_assert(got != NULL && got->retry_delay != NULL && got->retry_delay->seconds == 3 &&
			    got->retry_delay->nanos == 500000000);
		free(text);
		protobuf_c_grpc_status_free(t);
		protobuf_c_grpc_status_free(s);
	}
	/* details of types nobody knows, one with no type, and a known type whose bytes are not that
	 * message: all left out, and the status stands */
	{
		uint8_t w[160];
		size_t n = 0;
		ProtobufCGrpcStatus *s;
		static const char help_url[] = "type.googleapis.com/google.rpc.Help";

		w[n++] = 0x08; w[n++] = 0x05;				/* code 5 */
		w[n++] = 0x12; w[n++] = 0x04; memcpy(w + n, "gone", 4); n += 4;
		w[n++] = 0x1a; w[n++] = 0x0d;				/* an Any of a type that is not known */
		w[n++] = 0x0a; w[n++] = 0x05; memcpy(w + n, "t/x.Y", 5); n += 5;
		w[n++] = 0x12; w[n++] = 0x04; w[n++] = 1; w[n++] = 2; w[n++] = 3; w[n++] = 4;
		w[n++] = 0x1a; w[n++] = 0x00;				/* an Any of nothing */
		w[n++] = 0x1a; w[n++] = (uint8_t) (2 + (sizeof help_url - 1) + 2 + 3);	/* a Help that is cut short */
		w[n++] = 0x0a; w[n++] = (uint8_t) (sizeof help_url - 1);
		memcpy(w + n, help_url, sizeof help_url - 1); n += sizeof help_url - 1;
		w[n++] = 0x12; w[n++] = 0x03; w[n++] = 0x0a; w[n++] = 0x7f; w[n++] = 'x';
		s = protobuf_c_grpc_status_unpack(n, w, NULL, NULL);
		test_assert(s != NULL && s->code == 5 && strcmp(s->message, "gone") == 0 && s->n_details == 0);
		protobuf_c_grpc_status_free(s);
		/* what is wrong with the Any itself is wrong with the status: this one is cut short */
		test_assert(strstr(refused(n - 2, w), "cut short") != NULL);
	}

	/* nothing at all is code 0 and no message; a negative code takes ten bytes and reads back */
	{
		ProtobufCGrpcStatus *s = protobuf_c_grpc_status_unpack(0, BYTES(0), NULL, NULL), *t;
		uint8_t *packed;
		size_t n;

		test_assert(s != NULL && s->code == 0 && strcmp(s->message, "") == 0 && s->n_details == 0);
		packed = protobuf_c_grpc_status_pack(s, &n);
		test_assert(packed != NULL && n == 0);
		free(packed);
		protobuf_c_grpc_status_free(s);
		s = protobuf_c_grpc_status_new(-3, "neg");
		packed = protobuf_c_grpc_status_pack(s, &n);
		test_assert(packed != NULL && n == 1 + 10 + 2 + 3);
		protobuf_c_grpc_status_free(s);
		t = protobuf_c_grpc_status_unpack(n, packed, NULL, NULL);
		test_assert(t != NULL && t->code == -3 && strcmp(t->message, "neg") == 0);
		free(packed);
		protobuf_c_grpc_status_free(t);
	}
	/* unknown fields are skipped; the last of a scalar wins; a known field of the wrong wire type
	 * is unknown */
	{
		static const uint8_t odd[] = {
			0x28, 0x01,				/* field 5: varint */
			0x31, 1, 2, 3, 4, 5, 6, 7, 8,		/* field 6: fixed64 */
			0x3a, 0x02, 'h', 'i',			/* field 7: bytes */
			0x45, 1, 2, 3, 4,			/* field 8: fixed32 */
			0x08, 0x01, 0x08, 0x07,			/* code, twice */
			0x12, 0x01, 'a', 0x12, 0x01, 'b',	/* message, twice */
			0x10, 0x09,				/* field 2 as a varint: unknown */
		};
		ProtobufCGrpcStatus *s = protobuf_c_grpc_status_unpack(sizeof odd, odd, NULL, NULL);

		test_assert(s != NULL && s->code == 7 && strcmp(s->message, "b") == 0 && s->n_details == 0);
		protobuf_c_grpc_status_free(s);
	}

	/* what is refused */
	test_assert(strstr(refused(1, BYTES(0x08)), "cut short") != NULL);			/* no value */
	test_assert(strstr(refused(3, BYTES(0x12, 0x05, 'a')), "cut short") != NULL);		/* too long */
	test_assert(strstr(refused(2, BYTES(0x08, 0x80)), "cut short") != NULL);		/* a varint that goes on */
	test_assert(strstr(refused(2, BYTES(0x00, 0x00)), "field number 0") != NULL);
	test_assert(strstr(refused(1, BYTES(0x0b)), "group") != NULL);				/* start of a group */
	test_assert(strstr(refused(1, BYTES(0x0f)), "wire type") != NULL);			/* wire type 7 */
	test_assert(strstr(refused(4, BYTES(0x12, 0x02, 0xc3, 0x28)), "UTF-8") != NULL);		/* bad UTF-8 */
	test_assert(strstr(refused(4, BYTES(0x12, 0x02, 0xc0, 0x80)), "UTF-8") != NULL);		/* overlong */
	test_assert(strstr(refused(5, BYTES(0x12, 0x03, 0xed, 0xa0, 0x80)), "UTF-8") != NULL);	/* a surrogate */
	test_assert(strstr(refused(3, BYTES(0x12, 0x01, 0xe2)), "UTF-8") != NULL);		/* cut short */
	test_assert(strstr(refused(5, BYTES(0x1a, 0x03, 0x0a, 0x02, 0xff)), "cut short") != NULL);	/* an Any that is */
	test_assert(strstr(refused(6, BYTES(0x1a, 0x04, 0x0a, 0x02, 0xff, 0xfe)), "UTF-8") != NULL);
	{
		ProtobufCGrpcStatus *s = protobuf_c_grpc_status_unpack(6, BYTES(0x12, 0x04, 0xf0, 0x9f, 0x98, 0x80),
								      NULL, NULL);	/* U+1F600 is fine */
		test_assert(s != NULL && strlen(s->message) == 4);
		protobuf_c_grpc_status_free(s);
	}
	/* more details than there is room for (even ones that are left out count) */
	{
		uint8_t many[2 * 1025];
		size_t i;

		for (i = 0; i < 1025; i++) {
			many[2 * i] = 0x1a;
			many[2 * i + 1] = 0x00;
		}
		test_assert(strstr(refused(2 * 1025, many), "too many") != NULL);
		test_assert(protobuf_c_grpc_status_unpack(2 * 1024, many, NULL, NULL) != NULL);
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

	s = protobuf_c_grpc_status_unpack(sizeof wire, wire, NULL, NULL);
	test_assert(s != NULL);
	text = protobuf_c_grpc_status_pack_base64(s);
	test_assert(text != NULL && strcmp(text, "CAUSBGdvbmU") == 0);
	t = protobuf_c_grpc_status_unpack_base64(strlen(text), text, NULL, &why);
	test_assert(t != NULL && t->code == 5 && strcmp(t->message, "gone") == 0);
	protobuf_c_grpc_status_free(t);
	t = protobuf_c_grpc_status_unpack_base64(12, "CAUSBGdvbmU=", NULL, &why);	/* padded: as well */
	test_assert(t != NULL && t->code == 5);
	protobuf_c_grpc_status_free(t);
	free(text);
	protobuf_c_grpc_status_free(s);
	/* what is not base64 */
	test_assert(protobuf_c_grpc_status_unpack_base64(12, "CAUS BGdvbmU", NULL, &why) == NULL);
	test_assert(strstr(why, "base64") != NULL);
	test_assert(protobuf_c_grpc_status_unpack_base64(13, "CAUSBGdvbmU==", NULL, &why) == NULL);	/* too much padding */
	test_assert(protobuf_c_grpc_status_unpack_base64(1, "C", NULL, &why) == NULL);		/* 6 bits are no byte */
	test_assert(protobuf_c_grpc_status_unpack_base64(4, "CAU-", NULL, &why) == NULL);		/* the URL alphabet */
	test_assert(protobuf_c_grpc_status_unpack_base64(1, "=", NULL, &why) == NULL);
	/* valid base64 of a malformed status: the status's words */
	test_assert(protobuf_c_grpc_status_unpack_base64(2, "CA", NULL, &why) == NULL && strstr(why, "cut short") != NULL);
	/* the helpers, for every length */
	for (n = 0; n < 12; n++) {
		uint8_t src[12], *back;
		size_t back_len = 99;

		for (i = 0; i < n; i++)
			src[i] = (uint8_t) (i * 37 + 200);
		text = protobuf_c_grpc_bin_header_encode(n, src);
		test_assert(text != NULL && strlen(text) == (n * 4 + 2) / 3);
		back = protobuf_c_grpc_bin_header_decode(strlen(text), text, &back_len);
		test_assert(back != NULL && back_len == n && (n == 0 || memcmp(back, src, n) == 0));
		free(back);
		free(text);
	}
	bytes = protobuf_c_grpc_bin_header_decode(4, "/+8=", &n);
	test_assert(bytes != NULL && n == 2 && bytes[0] == 0xff && bytes[1] == 0xef);
	free(bytes);
	puts("status: base64 ok");
}

static void
test_as_error_detail(void)
{
	Google__Rpc__LocalizedMessage lm = GOOGLE__RPC__LOCALIZED_MESSAGE__INIT;
	ProtobufCGrpcStatus *s = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_NOT_FOUND, "no such thing");
	ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "no such thing");
	uint8_t pad[200];
	ProtobufCBufferSimple b = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);
	const ProtobufCErrorDetail *d;

	lm.locale = "en-US";
	lm.message = "nothing here";
	test_assert(s != NULL && protobuf_c_grpc_status_add_detail(s, &lm.base) == 0);
	protobuf_c_error_add_detail(&e, &protobuf_c_grpc_status_key, s);
	test_assert(protobuf_c_error_get_detail(&e, &protobuf_c_grpc_status_key) == s);
	d = e.details;
	test_assert(d != NULL && d->key->to_string != NULL);
	d->key->to_string(d->key, d->data, &b.base);
	test_assert(b.len > 0 && memmem(b.data, b.len, "NOT_FOUND: no such thing", 24) != NULL);
	test_assert(memmem(b.data, b.len, "google.rpc.LocalizedMessage", 27) != NULL);
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&b);
	/* a copy of an error's details: the status can be copied (and is independent of the original),
	 * a detail that has no way to be copied is left out, and the order is kept */
	{
		static const ProtobufCErrorDetailKey nocopy = { "nocopy", NULL, NULL, 0, NULL, NULL };
		ProtobufCError copy;
		const ProtobufCGrpcStatus *cs;

		protobuf_c_error_add_detail(&e, &nocopy, (void *) "data");
		protobuf_c_error_init(&copy);
		test_assert(protobuf_c_error_copy_details(&copy, &e) == 0);
		test_assert(protobuf_c_error_get_detail(&copy, &nocopy) == NULL);
		cs = protobuf_c_error_get_detail(&copy, &protobuf_c_grpc_status_key);
		test_assert(cs != NULL && cs != s && cs->code == PROTOBUF_C_ERROR_NOT_FOUND);
		test_assert(cs->n_details == 1 && cs->details[0] != s->details[0]);
		test_assert(protobuf_c_grpc_status_find_detail_localized_message(cs) != NULL);
		protobuf_c_error_clear(&e);		/* frees s */
		cs = protobuf_c_error_get_detail(&copy, &protobuf_c_grpc_status_key);
		test_assert(cs != NULL && strcmp(cs->message, "no such thing") == 0);	/* still good */
		protobuf_c_error_clear(&copy);
	}
	puts("status: error detail ok");
}

int
main(void)
{
	test_wire();
	test_base64();
	test_as_error_detail();
	return 0;
}
