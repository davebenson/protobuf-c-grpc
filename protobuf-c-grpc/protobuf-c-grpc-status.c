/* google.rpc.Status as a struct, from and to binary protobuf and base64. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc.h"
#include "protobuf-c-grpc-status.h"
#include "google/rpc/error_details.pb-c.h"

#define MAX_DETAILS 1024
#define TYPE_URL_PREFIX "type.googleapis.com/"

static char *
dup_n(size_t n, const char *s)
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
	s->message = dup_n(message != NULL ? strlen(message) : 0, message != NULL ? message : "");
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
	for (i = 0; i < status->n_details; i++)
		protobuf_c_message_free_unpacked(status->details[i], NULL);
	free(status->details);
	for (i = 0; i < status->n_left_out; i++)
		free(status->left_out[i]);
	free(status->left_out);
	free(status->message);
	free(status);
}

static int
add_left_out(ProtobufCGrpcStatus *s, const char *type_name)
{
	char **names = realloc(s->left_out, (s->n_left_out + 1) * sizeof *names);

	if (names == NULL)
		return -1;
	s->left_out = names;
	names[s->n_left_out] = strdup(type_name);
	if (names[s->n_left_out] == NULL)
		return -1;
	s->n_left_out++;
	return 0;
}

ProtobufCGrpcStatus *
protobuf_c_grpc_status_copy(const ProtobufCGrpcStatus *status)
{
	ProtobufCGrpcStatus *c;
	size_t i;

	if (status == NULL)
		return NULL;
	c = protobuf_c_grpc_status_new(status->code, status->message);
	if (c == NULL)
		return NULL;
	for (i = 0; i < status->n_details; i++)
		if (protobuf_c_grpc_status_add_detail(c, status->details[i]) != 0) {
			protobuf_c_grpc_status_free(c);
			return NULL;
		}
	for (i = 0; i < status->n_left_out; i++)
		if (add_left_out(c, status->left_out[i]) != 0) {
			protobuf_c_grpc_status_free(c);
			return NULL;
		}
	return c;
}

/* The message is the status's from now on (or freed if it cannot be kept). */
static int
add_detail_owned(ProtobufCGrpcStatus *s, ProtobufCMessage *m)
{
	ProtobufCMessage **d = realloc(s->details, (s->n_details + 1) * sizeof *d);

	if (d == NULL) {
		protobuf_c_message_free_unpacked(m, NULL);
		return -1;
	}
	s->details = d;
	d[s->n_details++] = m;
	return 0;
}

static const uint8_t no_bytes[1] = { 0 };

int
protobuf_c_grpc_status_add_detail(ProtobufCGrpcStatus *status, const ProtobufCMessage *message)
{
	size_t n;
	uint8_t *buf = NULL;
	ProtobufCMessage *copy;

	if (message == NULL || message->descriptor == NULL || message->descriptor->name == NULL)
		return -1;
	/* a copy is the message, serialized and read again */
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
	copy = protobuf_c_message_unpack(message->descriptor, NULL, n, buf != NULL ? buf : no_bytes);
	free(buf);
	if (copy == NULL)
		return -1;
	return add_detail_owned(status, copy);
}

const ProtobufCMessage *
protobuf_c_grpc_status_find_detail(const ProtobufCGrpcStatus *status,
				   const ProtobufCMessageDescriptor *descriptor)
{
	size_t i;

	if (status == NULL || descriptor == NULL || descriptor->name == NULL)
		return NULL;
	for (i = 0; i < status->n_details; i++)
		if (strcmp(status->details[i]->descriptor->name, descriptor->name) == 0)
			return status->details[i];
	return NULL;
}

/* ---- the standard registry ---- */

static const ProtobufCMessageDescriptor *const standard_types[] = {
	&google__rpc__error_info__descriptor,
	&google__rpc__retry_info__descriptor,
	&google__rpc__debug_info__descriptor,
	&google__rpc__quota_failure__descriptor,
	&google__rpc__precondition_failure__descriptor,
	&google__rpc__bad_request__descriptor,
	&google__rpc__request_info__descriptor,
	&google__rpc__resource_info__descriptor,
	&google__rpc__help__descriptor,
	&google__rpc__localized_message__descriptor,
};

ProtobufCRegistry *
protobuf_c_grpc_status_registry_try_new(ProtobufCError *error)
{
	ProtobufCRegistry *r = protobuf_c_registry_new(NULL);
	size_t i;

	if (r == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	for (i = 0; i < sizeof standard_types / sizeof standard_types[0]; i++)
		if (!protobuf_c_registry_add_message_deep(r, standard_types[i])) {
			protobuf_c_registry_free(r);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
				"cannot add the standard error details");
			return NULL;
		}
	return r;
}

ProtobufCRegistry *
protobuf_c_grpc_status_registry_new(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCRegistry *made =
		protobuf_c_grpc_status_registry_try_new(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("status_registry_new", &error);
	return made;
}

static pthread_once_t standard_once = PTHREAD_ONCE_INIT;
static ProtobufCRegistry *standard_registry;

static void
standard_make(void)
{
	standard_registry = protobuf_c_grpc_status_registry_try_new(NULL);
}

ProtobufCRegistry *
protobuf_c_grpc_status_standard_registry(void)
{
	pthread_once(&standard_once, standard_make);
	return standard_registry;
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
read_bytes(Reader *r, size_t *len, const uint8_t **data)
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
		if (read_bytes(r, &n, &d) != 0)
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
utf8_valid(size_t n, const uint8_t *s)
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
parse_any(size_t len, const uint8_t *data, char **type_url, size_t *value_len, uint8_t **value,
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
			if (read_bytes(&r, &n, &d) != 0) {
				*error = "the status is cut short";
				goto fail;
			}
			if (field == 1) {
				char *u;

				if (!utf8_valid(n, d)) {
					*error = "a type_url that is not UTF-8";
					goto fail;
				}
				u = dup_n(n, (const char *) d);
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
		url = dup_n(0, "");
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
protobuf_c_grpc_status_unpack(size_t len, const uint8_t *data, const ProtobufCRegistry *registry,
			      const char **error)
{
	Reader r = { data, data + len };
	ProtobufCGrpcStatus *s;
	const char *why = "malformed status";
	size_t n_seen = 0;

	if (error == NULL)
		error = &why;
	if (registry == NULL)
		registry = protobuf_c_grpc_status_standard_registry();
	if (registry == NULL) {
		*error = "out of memory";
		return NULL;
	}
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
			if (read_bytes(&r, &n, &d) != 0) {
				*error = "the status is cut short";
				goto fail;
			}
			if (field == 2) {
				char *m;

				if (!utf8_valid(n, d)) {
					*error = "a message that is not UTF-8";
					goto fail;
				}
				m = dup_n(n, (const char *) d);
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
				const ProtobufCMessageDescriptor *desc;
				const char *name;
				ProtobufCMessage *m;

				if (++n_seen > MAX_DETAILS) {
					*error = "too many details in the status";
					goto fail;
				}
				if (parse_any(n, d, &url, &vlen, &val, error) != 0)
					goto fail;
				/* a detail of a type that we do not know, or that is not that type, is not there */
				name = strrchr(url, '/');
				name = name != NULL ? name + 1 : url;
				desc = protobuf_c_registry_find_message(registry, name);
				m = desc != NULL ? protobuf_c_message_unpack(desc, NULL, vlen,
									    val != NULL ? val : no_bytes) : NULL;
				free(val);
				if (m == NULL && add_left_out(s, name) != 0) {
					free(url);
					*error = "out of memory";
					goto fail;
				}
				free(url);
				if (m != NULL && add_detail_owned(s, m) != 0) {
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

/* The size of an Any that has a type URL and a value of these lengths. */
static size_t
any_size(size_t url_len, size_t value_len)
{
	size_t n = 0;

	if (url_len > 0)
		n += 1 + varint_size(url_len) + url_len;
	if (value_len > 0)
		n += 1 + varint_size(value_len) + value_len;
	return n;
}

uint8_t *
protobuf_c_grpc_status_pack(const ProtobufCGrpcStatus *s, size_t *len)
{
	size_t n = 0, i, m = strlen(s->message), prefix = sizeof TYPE_URL_PREFIX - 1;
	size_t *vsize = NULL;
	uint8_t *buf, *p;

	if (s->n_details > 0) {
		vsize = malloc(s->n_details * sizeof *vsize);
		if (vsize == NULL)
			return NULL;
	}
	if (s->code != 0)
		n += 1 + varint_size((uint64_t) (int64_t) s->code);
	if (m > 0)
		n += 1 + varint_size(m) + m;
	for (i = 0; i < s->n_details; i++) {
		size_t u = prefix + strlen(s->details[i]->descriptor->name), a;

		vsize[i] = protobuf_c_message_get_packed_size(s->details[i]);
		a = any_size(u, vsize[i]);
		n += 1 + varint_size(a) + a;
	}
	buf = malloc(n ? n : 1);
	if (buf == NULL) {
		free(vsize);
		return NULL;
	}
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
		const char *name = s->details[i]->descriptor->name;
		size_t nl = strlen(name), u = prefix + nl;

		*p++ = 0x1a;
		p = put_varint(p, any_size(u, vsize[i]));
		*p++ = 0x0a;
		p = put_varint(p, u);
		memcpy(p, TYPE_URL_PREFIX, prefix);
		memcpy(p + prefix, name, nl);
		p += u;
		if (vsize[i] > 0) {
			*p++ = 0x12;
			p = put_varint(p, vsize[i]);
			p += protobuf_c_message_pack(s->details[i], p);
		}
	}
	free(vsize);
	*len = n;
	return buf;
}

/* ---- base64 (-bin headers) ---- */

static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *
protobuf_c_grpc_bin_header_encode(size_t len, const uint8_t *data)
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
protobuf_c_grpc_bin_header_decode(size_t len, const char *text, size_t *out_len)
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
protobuf_c_grpc_status_unpack_base64(size_t len, const char *text, const ProtobufCRegistry *registry,
				     const char **error)
{
	size_t n = 0;
	uint8_t *bytes = protobuf_c_grpc_bin_header_decode(len, text, &n);
	ProtobufCGrpcStatus *s;
	const char *why;

	if (error == NULL)
		error = &why;
	if (bytes == NULL) {
		*error = "the status is not base64";
		return NULL;
	}
	s = protobuf_c_grpc_status_unpack(n, bytes, registry, error);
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
	text = protobuf_c_grpc_bin_header_encode(n, bytes);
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
	size_t i;

	(void) key;
	out->append(out, strlen(protobuf_c_grpc_status_name((ProtobufCErrorCode) s->code)),
		    (const uint8_t *) protobuf_c_grpc_status_name((ProtobufCErrorCode) s->code));
	out->append(out, 2, (const uint8_t *) ": ");
	out->append(out, strlen(s->message), (const uint8_t *) s->message);
	for (i = 0; i < s->n_details; i++) {
		const char *name = s->details[i]->descriptor->name;

		out->append(out, 2, (const uint8_t *) " [");
		out->append(out, strlen(name), (const uint8_t *) name);
		out->append(out, 1, (const uint8_t *) "]");
	}
}

static void *
status_key_copy(const ProtobufCErrorDetailKey *key, const void *data)
{
	(void) key;
	return protobuf_c_grpc_status_copy(data);
}

const ProtobufCErrorDetailKey protobuf_c_grpc_status_key = {
	"google.rpc.Status", status_key_destroy, status_key_to_string, 0, NULL, status_key_copy
};
