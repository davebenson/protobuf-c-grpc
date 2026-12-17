/* google.rpc.Status as a struct, from and to binary protobuf and base64. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc.h"
#include "protobuf-c-grpc-status.h"

#define MAX_DETAILS 1024
#define TYPE_URL_PREFIX "type.googleapis.com/"

static char *
dup_n(const char *s, size_t n)
{
	char *p = malloc(n + 1);

	if (p != NULL) {
		if (n > 0)
			memcpy(p, s, n);
		p[n] = 0;
	}
	return p;
}

/* ---- the struct ---- */

ProtobufCGrpcStatus *
protobuf_c_grpc_status_new(int32_t code, const char *message)
{
	ProtobufCGrpcStatus *s = calloc(1, sizeof *s);

	if (s == NULL)
		return NULL;
	s->struct_size = sizeof *s;
	s->code = code;
	s->message = dup_n(message != NULL ? message : "", message != NULL ? strlen(message) : 0);
	if (s->message == NULL) {
		free(s);
		return NULL;
	}
	return s;
}

void
protobuf_c_grpc_status_free(ProtobufCGrpcStatus *status)
{
	size_t i;

	if (status == NULL)
		return;
	for (i = 0; i < status->n_details; i++) {
		free(status->details[i].type_url);
		free(status->details[i].value);
	}
	free(status->details);
	free(status->message);
	free(status);
}

/* A detail whose parts are the caller's to give: they are taken, or freed if it fails. */
static int
add_detail_owned(ProtobufCGrpcStatus *s, char *type_url, uint8_t *value, size_t value_len)
{
	ProtobufCGrpcStatusDetail *d = realloc(s->details, (s->n_details + 1) * sizeof *d);

	if (d == NULL) {
		free(type_url);
		free(value);
		return -1;
	}
	s->details = d;
	d[s->n_details].type_url = type_url;
	d[s->n_details].value = value;
	d[s->n_details].value_len = value_len;
	s->n_details++;
	return 0;
}

int
protobuf_c_grpc_status_add_detail(ProtobufCGrpcStatus *status, const char *type_url,
				  const uint8_t *value, size_t value_len)
{
	char *u = dup_n(type_url != NULL ? type_url : "", type_url != NULL ? strlen(type_url) : 0);
	uint8_t *v = NULL;

	if (u == NULL)
		return -1;
	if (value_len > 0) {
		v = malloc(value_len);
		if (v == NULL) {
			free(u);
			return -1;
		}
		memcpy(v, value, value_len);
	}
	return add_detail_owned(status, u, v, value_len);
}

int
protobuf_c_grpc_status_add_message_detail(ProtobufCGrpcStatus *status, const ProtobufCMessage *message)
{
	size_t n, name_len;
	uint8_t *buf = NULL;
	char *url;

	if (message == NULL || message->descriptor == NULL || message->descriptor->name == NULL)
		return -1;
	n = protobuf_c_message_get_packed_size(message);
	if (n > 0) {
		buf = malloc(n);
		if (buf == NULL)
			return -1;
		if (protobuf_c_message_pack(message, buf) != n) {
			free(buf);
			return -1;
		}
	}
	name_len = strlen(message->descriptor->name);
	url = malloc(sizeof TYPE_URL_PREFIX + name_len);
	if (url == NULL) {
		free(buf);
		return -1;
	}
	memcpy(url, TYPE_URL_PREFIX, sizeof TYPE_URL_PREFIX - 1);
	memcpy(url + sizeof TYPE_URL_PREFIX - 1, message->descriptor->name, name_len + 1);
	return add_detail_owned(status, url, buf, n);
}

ProtobufCMessage *
protobuf_c_grpc_status_get_detail(const ProtobufCGrpcStatus *status, size_t index,
				  const ProtobufCMessageDescriptor *descriptor)
{
	const ProtobufCGrpcStatusDetail *d;
	const char *name;
	static const uint8_t none[1] = { 0 };

	if (status == NULL || index >= status->n_details || descriptor == NULL || descriptor->name == NULL)
		return NULL;
	d = &status->details[index];
	name = strrchr(d->type_url, '/');
	name = name != NULL ? name + 1 : d->type_url;
	if (strcmp(name, descriptor->name) != 0)
		return NULL;
	return protobuf_c_message_unpack(descriptor, NULL, d->value_len,
					 d->value != NULL ? d->value : none);
}

/* ---- reading the wire ---- */

typedef struct {
	const uint8_t *p, *end;
} Reader;

static int
read_varint(Reader *r, uint64_t *v)
{
	unsigned shift = 0;

	*v = 0;
	while (r->p < r->end && shift < 70) {
		uint8_t b = *r->p++;

		if (shift < 64)
			*v |= (uint64_t) (b & 0x7f) << shift;
		if (!(b & 0x80))
			return 0;
		shift += 7;
	}
	return -1;
}

/* A length-delimited field's bytes: -1 if they are not all there. */
static int
read_bytes(Reader *r, const uint8_t **data, size_t *len)
{
	uint64_t n;

	if (read_varint(r, &n) != 0 || n > (uint64_t) (r->end - r->p))
		return -1;
	*data = r->p;
	*len = (size_t) n;
	r->p += n;
	return 0;
}

/* 0, or -1 with `*error` (a group, or what is cut short). */
static int
skip_field(Reader *r, unsigned wire_type, const char **error)
{
	uint64_t v;
	const uint8_t *d;
	size_t n;

	switch (wire_type) {
	case 0:
		if (read_varint(r, &v) != 0)
			break;
		return 0;
	case 1:
		if (r->end - r->p < 8)
			break;
		r->p += 8;
		return 0;
	case 2:
		if (read_bytes(r, &d, &n) != 0)
			break;
		return 0;
	case 5:
		if (r->end - r->p < 4)
			break;
		r->p += 4;
		return 0;
	case 3:
	case 4:
		*error = "a group in the status";
		return -1;
	default:
		*error = "an unknown wire type in the status";
		return -1;
	}
	*error = "the status is cut short";
	return -1;
}

static int
utf8_valid(const uint8_t *s, size_t n)
{
	size_t i = 0;

	while (i < n) {
		uint8_t c = s[i];
		unsigned more;
		uint8_t lo = 0x80, hi = 0xbf;

		if (c < 0x80) {
			i++;
			continue;
		}
		if (c >= 0xc2 && c <= 0xdf) {
			more = 1;
		} else if (c >= 0xe0 && c <= 0xef) {
			more = 2;
			if (c == 0xe0)
				lo = 0xa0;
			else if (c == 0xed)
				hi = 0x9f;			/* not a surrogate */
		} else if (c >= 0xf0 && c <= 0xf4) {
			more = 3;
			if (c == 0xf0)
				lo = 0x90;
			else if (c == 0xf4)
				hi = 0x8f;			/* not beyond U+10FFFF */
		} else {
			return 0;
		}
		if (i + more >= n)
			return 0;
		if (s[i + 1] < lo || s[i + 1] > hi)
			return 0;
		for (unsigned k = 2; k <= more; k++)
			if ((s[i + k] & 0xc0) != 0x80)
				return 0;
		i += more + 1;
	}
	return 1;
}

/* One google.protobuf.Any: its type_url and value, as new copies; 0 or -1 with `*error`. */
static int
parse_any(const uint8_t *data, size_t len, char **type_url, uint8_t **value, size_t *value_len,
	  const char **error)
{
	Reader r = { data, data + len };
	char *url = NULL;
	uint8_t *val = NULL;
	size_t vlen = 0;

	while (r.p < r.end) {
		uint64_t key;
		const uint8_t *d;
		size_t n;
		unsigned field, wt;

		if (read_varint(&r, &key) != 0) {
			*error = "the status is cut short";
			goto fail;
		}
		field = (unsigned) (key >> 3);
		wt = (unsigned) (key & 7);
		if (field == 0) {
			*error = "field number 0 in the status";
			goto fail;
		}
		if ((field == 1 || field == 2) && wt == 2) {
			if (read_bytes(&r, &d, &n) != 0) {
				*error = "the status is cut short";
				goto fail;
			}
			if (field == 1) {
				char *u;

				if (!utf8_valid(d, n)) {
					*error = "a type_url that is not UTF-8";
					goto fail;
				}
				u = dup_n((const char *) d, n);
				if (u == NULL) {
					*error = "out of memory";
					goto fail;
				}
				free(url);
				url = u;
			} else {
				uint8_t *v = NULL;

				if (n > 0) {
					v = malloc(n);
					if (v == NULL) {
						*error = "out of memory";
						goto fail;
					}
					memcpy(v, d, n);
				}
				free(val);
				val = v;
				vlen = n;
			}
		} else if (skip_field(&r, wt, error) != 0) {
			goto fail;
		}
	}
	if (url == NULL) {
		url = dup_n("", 0);
		if (url == NULL) {
			*error = "out of memory";
			goto fail;
		}
	}
	*type_url = url;
	*value = val;
	*value_len = vlen;
	return 0;
fail:
	free(url);
	free(val);
	return -1;
}

ProtobufCGrpcStatus *
protobuf_c_grpc_status_unpack(const uint8_t *data, size_t len, const char **error)
{
	Reader r = { data, data + len };
	ProtobufCGrpcStatus *s;
	const char *why = "malformed status";

	if (error == NULL)
		error = &why;
	s = protobuf_c_grpc_status_new(0, "");
	if (s == NULL) {
		*error = "out of memory";
		return NULL;
	}
	while (r.p < r.end) {
		uint64_t key, v;
		const uint8_t *d;
		size_t n;
		unsigned field, wt;

		if (read_varint(&r, &key) != 0) {
			*error = "the status is cut short";
			goto fail;
		}
		field = (unsigned) (key >> 3);
		wt = (unsigned) (key & 7);
		if (field == 0) {
			*error = "field number 0 in the status";
			goto fail;
		}
		if (field == 1 && wt == 0) {
			if (read_varint(&r, &v) != 0) {
				*error = "the status is cut short";
				goto fail;
			}
			s->code = (int32_t) (uint32_t) v;	/* as protobuf reads an int32 */
		} else if ((field == 2 || field == 3) && wt == 2) {
			if (read_bytes(&r, &d, &n) != 0) {
				*error = "the status is cut short";
				goto fail;
			}
			if (field == 2) {
				char *m;

				if (!utf8_valid(d, n)) {
					*error = "a message that is not UTF-8";
					goto fail;
				}
				m = dup_n((const char *) d, n);
				if (m == NULL) {
					*error = "out of memory";
					goto fail;
				}
				free(s->message);
				s->message = m;
			} else {
				char *url;
				uint8_t *val;
				size_t vlen;

				if (s->n_details >= MAX_DETAILS) {
					*error = "too many details in the status";
					goto fail;
				}
				if (parse_any(d, n, &url, &val, &vlen, error) != 0)
					goto fail;
				if (add_detail_owned(s, url, val, vlen) != 0) {
					*error = "out of memory";
					goto fail;
				}
			}
		} else if (skip_field(&r, wt, error) != 0) {
			goto fail;
		}
	}
	return s;
fail:
	protobuf_c_grpc_status_free(s);
	return NULL;
}

/* ---- writing the wire ---- */

static size_t
varint_size(uint64_t v)
{
	size_t n = 1;

	while (v >= 0x80) {
		v >>= 7;
		n++;
	}
	return n;
}

static uint8_t *
put_varint(uint8_t *p, uint64_t v)
{
	while (v >= 0x80) {
		*p++ = (uint8_t) (v | 0x80);
		v >>= 7;
	}
	*p++ = (uint8_t) v;
	return p;
}

static size_t
any_size(const ProtobufCGrpcStatusDetail *d)
{
	size_t n = 0, u = strlen(d->type_url);

	if (u > 0)
		n += 1 + varint_size(u) + u;
	if (d->value_len > 0)
		n += 1 + varint_size(d->value_len) + d->value_len;
	return n;
}

uint8_t *
protobuf_c_grpc_status_pack(const ProtobufCGrpcStatus *s, size_t *len)
{
	size_t n = 0, i, m = strlen(s->message);
	uint8_t *buf, *p;

	if (s->code != 0)
		n += 1 + varint_size((uint64_t) (int64_t) s->code);
	if (m > 0)
		n += 1 + varint_size(m) + m;
	for (i = 0; i < s->n_details; i++) {
		size_t a = any_size(&s->details[i]);

		n += 1 + varint_size(a) + a;
	}
	buf = malloc(n ? n : 1);
	if (buf == NULL)
		return NULL;
	p = buf;
	if (s->code != 0) {
		*p++ = 0x08;
		p = put_varint(p, (uint64_t) (int64_t) s->code);	/* a negative one takes 10 bytes */
	}
	if (m > 0) {
		*p++ = 0x12;
		p = put_varint(p, m);
		memcpy(p, s->message, m);
		p += m;
	}
	for (i = 0; i < s->n_details; i++) {
		const ProtobufCGrpcStatusDetail *d = &s->details[i];
		size_t u = strlen(d->type_url);

		*p++ = 0x1a;
		p = put_varint(p, any_size(d));
		if (u > 0) {
			*p++ = 0x0a;
			p = put_varint(p, u);
			memcpy(p, d->type_url, u);
			p += u;
		}
		if (d->value_len > 0) {
			*p++ = 0x12;
			p = put_varint(p, d->value_len);
			memcpy(p, d->value, d->value_len);
			p += d->value_len;
		}
	}
	*len = n;
	return buf;
}

/* ---- base64 (-bin headers) ---- */

static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *
protobuf_c_grpc_bin_header_encode(const uint8_t *data, size_t len)
{
	size_t i, o = 0;
	char *out = malloc((len / 3 + 1) * 4 + 1);

	if (out == NULL)
		return NULL;
	for (i = 0; i + 2 < len; i += 3) {
		uint32_t v = ((uint32_t) data[i] << 16) | ((uint32_t) data[i + 1] << 8) | data[i + 2];

		out[o++] = b64_chars[v >> 18];
		out[o++] = b64_chars[(v >> 12) & 63];
		out[o++] = b64_chars[(v >> 6) & 63];
		out[o++] = b64_chars[v & 63];
	}
	if (len - i == 1) {
		uint32_t v = (uint32_t) data[i] << 16;

		out[o++] = b64_chars[v >> 18];
		out[o++] = b64_chars[(v >> 12) & 63];
	} else if (len - i == 2) {
		uint32_t v = ((uint32_t) data[i] << 16) | ((uint32_t) data[i + 1] << 8);

		out[o++] = b64_chars[v >> 18];
		out[o++] = b64_chars[(v >> 12) & 63];
		out[o++] = b64_chars[(v >> 6) & 63];
	}
	out[o] = 0;
	return out;
}

static int
b64_value(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

uint8_t *
protobuf_c_grpc_bin_header_decode(const char *text, size_t len, size_t *out_len)
{
	size_t i, o = 0, pad = 0;
	uint32_t acc = 0;
	unsigned bits = 0;
	uint8_t *out;

	/* padding, if there is any, is at the end and makes the length a multiple of 4 */
	while (len > 0 && text[len - 1] == '=' && pad < 3) {
		len--;
		pad++;
	}
	if (pad > 0 && ((len + pad) % 4 != 0 || pad > 2))
		return NULL;
	if (len % 4 == 1)
		return NULL;
	out = malloc(len / 4 * 3 + 3);
	if (out == NULL)
		return NULL;
	for (i = 0; i < len; i++) {
		int v = b64_value((unsigned char) text[i]);

		if (v < 0) {
			free(out);
			return NULL;
		}
		acc = (acc << 6) | (uint32_t) v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (uint8_t) (acc >> bits);
			acc &= (1u << bits) - 1;
		}
	}
	*out_len = o;
	return out;
}

ProtobufCGrpcStatus *
protobuf_c_grpc_status_unpack_base64(const char *text, size_t len, const char **error)
{
	size_t n = 0;
	uint8_t *bytes = protobuf_c_grpc_bin_header_decode(text, len, &n);
	ProtobufCGrpcStatus *s;
	const char *why;

	if (error == NULL)
		error = &why;
	if (bytes == NULL) {
		*error = "the status is not base64";
		return NULL;
	}
	s = protobuf_c_grpc_status_unpack(bytes, n, error);
	free(bytes);
	return s;
}

char *
protobuf_c_grpc_status_pack_base64(const ProtobufCGrpcStatus *status)
{
	size_t n = 0;
	uint8_t *bytes = protobuf_c_grpc_status_pack(status, &n);
	char *text;

	if (bytes == NULL)
		return NULL;
	text = protobuf_c_grpc_bin_header_encode(bytes, n);
	free(bytes);
	return text;
}

/* ---- as a detail of an error ---- */

static void
status_key_destroy(const ProtobufCErrorDetailKey *key, void *data)
{
	(void) key;
	protobuf_c_grpc_status_free(data);
}

static void
status_key_to_string(const ProtobufCErrorDetailKey *key, const void *data, struct ProtobufCBuffer *out)
{
	const ProtobufCGrpcStatus *s = data;
	char text[64];
	size_t i;

	(void) key;
	out->append(out, strlen(protobuf_c_grpc_status_name((ProtobufCErrorCode) s->code)),
		    (const uint8_t *) protobuf_c_grpc_status_name((ProtobufCErrorCode) s->code));
	out->append(out, 2, (const uint8_t *) ": ");
	out->append(out, strlen(s->message), (const uint8_t *) s->message);
	for (i = 0; i < s->n_details; i++) {
		int k = snprintf(text, sizeof text, " [%zu bytes of ", s->details[i].value_len);

		out->append(out, (size_t) k, (const uint8_t *) text);
		out->append(out, strlen(s->details[i].type_url), (const uint8_t *) s->details[i].type_url);
		out->append(out, 1, (const uint8_t *) "]");
	}
}

const ProtobufCErrorDetailKey protobuf_c_grpc_status_key = {
	"google.rpc.Status", status_key_destroy, status_key_to_string, 0, NULL
};
