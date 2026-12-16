/*
 * The report of a validation, the path of the field being checked, and the
 * small functions that the code of protoc-gen-c-validate calls.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-validate.h"

typedef enum { SEG_NAME, SEG_INDEX, SEG_KEY_STRING, SEG_KEY_INT, SEG_KEY_UINT, SEG_KEY_BOOL } SegKind;

typedef struct {
	SegKind kind;
	union {
		const char *s;
		size_t index;
		int64_t i;
		uint64_t u;
	} u;
} Segment;

struct ProtobufCValidation {
	unsigned flags;
	ProtobufCViolation *violations;
	size_t n, cap;
	Segment *path;
	size_t depth, path_cap;
	int for_key;
	int oom;
};

ProtobufCValidation *
protobuf_c_validation_new(unsigned flags)
{
	ProtobufCValidation *v = calloc(1, sizeof(*v));

	if (v != NULL)
		v->flags = flags;
	return v;
}

static void
free_violation(ProtobufCViolation *x)
{
	size_t k;

	for (k = 0; k < x->n_path; k++)
		if (x->path[k].kind == PROTOBUF_C_PATH_NAME || x->path[k].kind == PROTOBUF_C_PATH_KEY_STRING)
			free((char *) x->path[k].name);
	free(x->path);
	free(x->field_path);
	free(x->rule_id);
	free(x->rule_path);
	free(x->message);
}

void
protobuf_c_validation_clear(ProtobufCValidation *v)
{
	size_t i;

	for (i = 0; i < v->n; i++) {
		free_violation(&v->violations[i]);
	}
	v->n = 0;
	v->depth = 0;
	v->for_key = 0;
	v->oom = 0;
}

void
protobuf_c_validation_free(ProtobufCValidation *v)
{
	if (v == NULL)
		return;
	protobuf_c_validation_clear(v);
	free(v->violations);
	free(v->path);
	free(v);
}

size_t
protobuf_c_validation_n_violations(const ProtobufCValidation *v)
{
	return v->n;
}

const ProtobufCViolation *
protobuf_c_validation_violation(const ProtobufCValidation *v, size_t i)
{
	return i < v->n ? &v->violations[i] : NULL;
}

int
protobuf_c_validation_out_of_memory(const ProtobufCValidation *v)
{
	return v->oom;
}

int
protobuf_c_validation_stopped(const ProtobufCValidation *v)
{
	return (v->flags & PROTOBUF_C_VALIDATION_FAIL_FAST) != 0 && v->n > 0;
}

ProtobufCValidateFn
protobuf_c_validator_find(const ProtobufCValidatorEntry *table, size_t n,
			  const ProtobufCMessageDescriptor *descriptor)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (table[i].descriptor == descriptor)
			return table[i].validate;
	return NULL;
}

/* ---- the path ---- */

static void
push(ProtobufCValidation *v, SegKind kind, const Segment *seg)
{
	if (v->depth == v->path_cap) {
		size_t cap = v->path_cap ? v->path_cap * 2 : 16;
		Segment *p = realloc(v->path, cap * sizeof(*p));

		if (p == NULL) {
			v->oom = 1;
			v->depth++;		/* keep depth right: pop() will match */
			return;
		}
		v->path = p;
		v->path_cap = cap;
	}
	v->path[v->depth] = *seg;
	v->path[v->depth].kind = kind;
	v->depth++;
}

void
protobuf_c_validation_push_name(ProtobufCValidation *v, const char *name)
{
	Segment s;

	s.u.s = name;
	push(v, SEG_NAME, &s);
}

void
protobuf_c_validation_push_index(ProtobufCValidation *v, size_t index)
{
	Segment s;

	s.u.index = index;
	push(v, SEG_INDEX, &s);
}

void
protobuf_c_validation_push_key_string(ProtobufCValidation *v, const char *key)
{
	Segment s;

	s.u.s = key != NULL ? key : "";
	push(v, SEG_KEY_STRING, &s);
}

void
protobuf_c_validation_push_key_int(ProtobufCValidation *v, int64_t key)
{
	Segment s;

	s.u.i = key;
	push(v, SEG_KEY_INT, &s);
}

void
protobuf_c_validation_push_key_uint(ProtobufCValidation *v, uint64_t key)
{
	Segment s;

	s.u.u = key;
	push(v, SEG_KEY_UINT, &s);
}

void
protobuf_c_validation_push_key_bool(ProtobufCValidation *v, int key)
{
	Segment s;

	s.u.i = key != 0;
	push(v, SEG_KEY_BOOL, &s);
}

void
protobuf_c_validation_pop(ProtobufCValidation *v)
{
	if (v->depth > 0)
		v->depth--;
}

void
protobuf_c_validation_set_for_key(ProtobufCValidation *v, int for_key)
{
	v->for_key = for_key;
}

/* The path as text; NULL if memory is short. */
static char *
path_string(const ProtobufCValidation *v)
{
	size_t i, cap = 1, n = 0;
	char *out;

	if (v->depth > v->path_cap)	/* a push failed: no path to give */
		return strdup("");
	for (i = 0; i < v->depth; i++) {
		const Segment *s = &v->path[i];

		cap += s->kind == SEG_NAME ? strlen(s->u.s) + 1
			: s->kind == SEG_KEY_STRING ? 2 * strlen(s->u.s) + 4 : 40;
	}
	out = malloc(cap);
	if (out == NULL)
		return NULL;
	for (i = 0; i < v->depth; i++) {
		const Segment *s = &v->path[i];

		switch (s->kind) {
		case SEG_NAME:
			n += (size_t) snprintf(out + n, cap - n, "%s%s", n > 0 ? "." : "", s->u.s);
			break;
		case SEG_INDEX:
			n += (size_t) snprintf(out + n, cap - n, "[%zu]", s->u.index);
			break;
		case SEG_KEY_INT:
			n += (size_t) snprintf(out + n, cap - n, "[%lld]", (long long) s->u.i);
			break;
		case SEG_KEY_UINT:
			n += (size_t) snprintf(out + n, cap - n, "[%llu]", (unsigned long long) s->u.u);
			break;
		case SEG_KEY_BOOL:
			n += (size_t) snprintf(out + n, cap - n, "%s", s->u.i ? "[true]" : "[false]");
			break;
		case SEG_KEY_STRING: {
			const char *c;

			out[n++] = '[';
			out[n++] = '"';
			for (c = s->u.s; *c != 0; c++) {
				if (*c == '"' || *c == '\\')
					out[n++] = '\\';
				out[n++] = *c;
			}
			out[n++] = '"';
			out[n++] = ']';
			break;
		}
		}
	}
	out[n] = 0;
	return out;
}

/* ---- violations ---- */

/* the path in parts, with copies of the strings (the keys are gone when validation is over) */
static int
copy_path(const ProtobufCValidation *v, ProtobufCViolation *x)
{
	size_t i;

	x->path = NULL;
	x->n_path = 0;
	if (v->depth > v->path_cap)
		return 1;
	x->path = calloc(v->depth ? v->depth : 1, sizeof(*x->path));
	if (x->path == NULL)
		return 0;
	for (i = 0; i < v->depth; i++) {
		const Segment *s = &v->path[i];
		ProtobufCPathElement *e = &x->path[i];

		x->n_path = i + 1;
		switch (s->kind) {
		case SEG_NAME:
			e->kind = PROTOBUF_C_PATH_NAME;
			e->name = strdup(s->u.s);
			if (e->name == NULL)
				return 0;
			break;
		case SEG_KEY_STRING:
			e->kind = PROTOBUF_C_PATH_KEY_STRING;
			e->name = strdup(s->u.s);
			if (e->name == NULL)
				return 0;
			break;
		case SEG_INDEX:
			e->kind = PROTOBUF_C_PATH_INDEX;
			e->index = s->u.index;
			break;
		case SEG_KEY_INT:
			e->kind = PROTOBUF_C_PATH_KEY_INT;
			e->key_int = s->u.i;
			break;
		case SEG_KEY_UINT:
			e->kind = PROTOBUF_C_PATH_KEY_UINT;
			e->index = s->u.u;
			break;
		case SEG_KEY_BOOL:
			e->kind = PROTOBUF_C_PATH_KEY_BOOL;
			e->key_int = s->u.i;
			break;
		}
	}
	return 1;
}

void
protobuf_c_validation_add(ProtobufCValidation *v, const char *rule_id, const char *rule_path,
			  const char *message)
{
	ProtobufCViolation *x;

	if (v->n == v->cap) {
		size_t cap = v->cap ? v->cap * 2 : 8;
		ProtobufCViolation *p = realloc(v->violations, cap * sizeof(*p));

		if (p == NULL) {
			v->oom = 1;
			return;
		}
		v->violations = p;
		v->cap = cap;
	}
	x = &v->violations[v->n];
	memset(x, 0, sizeof(*x));
	x->field_path = path_string(v);
	x->rule_id = strdup(rule_id);
	x->rule_path = strdup(rule_path);
	x->message = strdup(message);
	x->for_key = v->for_key;
	if (x->field_path == NULL || x->rule_id == NULL || x->rule_path == NULL || x->message == NULL ||
	    !copy_path(v, x)) {
		free_violation(x);
		v->oom = 1;
		return;
	}
	v->n++;
}

void
protobuf_c_validation_addf(ProtobufCValidation *v, const char *rule_id, const char *rule_path,
			   const char *fmt, ...)
{
	char small[256], *big = NULL;
	va_list ap, ap2;
	int n;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	n = vsnprintf(small, sizeof small, fmt, ap);
	va_end(ap);
	if (n >= 0 && (size_t) n < sizeof small) {
		protobuf_c_validation_add(v, rule_id, rule_path, small);
	} else if (n >= 0 && (big = malloc((size_t) n + 1)) != NULL) {
		vsnprintf(big, (size_t) n + 1, fmt, ap2);
		protobuf_c_validation_add(v, rule_id, rule_path, big);
		free(big);
	} else {
		v->oom = 1;
	}
	va_end(ap2);
}

char *
protobuf_c_validation_to_string(const ProtobufCValidation *v)
{
	size_t i, cap = 1, n = 0;
	char *out;

	for (i = 0; i < v->n; i++)
		cap += strlen(v->violations[i].field_path) + strlen(v->violations[i].message) +
		       strlen(v->violations[i].rule_id) + 16;
	out = malloc(cap);
	if (out == NULL)
		return NULL;
	for (i = 0; i < v->n; i++) {
		const ProtobufCViolation *x = &v->violations[i];

		n += (size_t) snprintf(out + n, cap - n, "%s%s%s%s (%s)\n", x->field_path,
				       x->field_path[0] ? ": " : "", x->for_key ? "key " : "",
				       x->message, x->rule_id);
	}
	out[n] = 0;
	return out;
}

/* ---- values ---- */

size_t
protobuf_c_validate_utf8_length(const char *s)
{
	size_t n = 0;

	for (; *s != 0; s++)
		if (((unsigned char) *s & 0xc0) != 0x80)
			n++;
	return n;
}

int
protobuf_c_validate_bytes_has_prefix(const ProtobufCBinaryData *d, const void *prefix, size_t n)
{
	return d->len >= n && (n == 0 || memcmp(d->data, prefix, n) == 0);
}

int
protobuf_c_validate_bytes_has_suffix(const ProtobufCBinaryData *d, const void *suffix, size_t n)
{
	return d->len >= n && (n == 0 || memcmp(d->data + d->len - n, suffix, n) == 0);
}

int
protobuf_c_validate_bytes_contains(const ProtobufCBinaryData *d, const void *needle, size_t n)
{
	size_t i;

	if (n == 0)
		return 1;
	for (i = 0; i + n <= d->len; i++)
		if (d->data[i] == ((const uint8_t *) needle)[0] && memcmp(d->data + i, needle, n) == 0)
			return 1;
	return 0;
}

int
protobuf_c_validate_bytes_equal(const ProtobufCBinaryData *d, const void *p, size_t n)
{
	return d->len == n && (n == 0 || memcmp(d->data, p, n) == 0);
}

#define UNIQUE_SCALAR(name, T, lt) \
static int cmp_##name(const void *a, const void *b) \
{ \
	T x = *(const T *) a, y = *(const T *) b; \
	return lt(x, y) ? -1 : lt(y, x) ? 1 : 0; \
} \
int protobuf_c_validate_unique_##name(const T *a, size_t n) \
{ \
	T *c; \
	size_t i; \
	int unique = 1; \
	if (n < 2) \
		return 1; \
	c = malloc(n * sizeof(T)); \
	if (c == NULL) \
		return 1;	/* cannot tell: not a violation */ \
	memcpy(c, a, n * sizeof(T)); \
	qsort(c, n, sizeof(T), cmp_##name); \
	for (i = 1; i < n; i++) \
		if (c[i] == c[i - 1]) { \
			unique = 0; \
			break; \
		} \
	free(c); \
	return unique; \
}

#define INT_LT(x, y) ((x) < (y))
/* NaN sorts last and is never equal to anything, so a NaN is never a duplicate */
#define FLOAT_LT(x, y) ((x) < (y) || ((y) != (y) && (x) == (x)))

UNIQUE_SCALAR(i32, int32_t, INT_LT)
UNIQUE_SCALAR(u32, uint32_t, INT_LT)
UNIQUE_SCALAR(i64, int64_t, INT_LT)
UNIQUE_SCALAR(u64, uint64_t, INT_LT)
UNIQUE_SCALAR(f32, float, FLOAT_LT)
UNIQUE_SCALAR(f64, double, FLOAT_LT)

int
protobuf_c_validate_unique_bool(const protobuf_c_boolean *a, size_t n)
{
	if (n > 2)
		return 0;
	return n < 2 || (a[0] != 0) != (a[1] != 0);
}

static int
cmp_string(const void *a, const void *b)
{
	return strcmp(*(const char *const *) a, *(const char *const *) b);
}

int
protobuf_c_validate_unique_string(char *const *a, size_t n)
{
	const char **c;
	size_t i;
	int unique = 1;

	if (n < 2)
		return 1;
	c = malloc(n * sizeof(*c));
	if (c == NULL)
		return 1;
	for (i = 0; i < n; i++)
		c[i] = a[i] != NULL ? a[i] : "";
	qsort(c, n, sizeof(*c), cmp_string);
	for (i = 1; i < n; i++)
		if (strcmp(c[i], c[i - 1]) == 0) {
			unique = 0;
			break;
		}
	free(c);
	return unique;
}

static int
cmp_bytes(const void *a, const void *b)
{
	const ProtobufCBinaryData *x = a, *y = b;
	int r;

	if (x->len != y->len)
		return x->len < y->len ? -1 : 1;
	r = x->len == 0 ? 0 : memcmp(x->data, y->data, x->len);
	return r;
}

int
protobuf_c_validate_unique_bytes(const ProtobufCBinaryData *a, size_t n)
{
	ProtobufCBinaryData *c;
	size_t i;
	int unique = 1;

	if (n < 2)
		return 1;
	c = malloc(n * sizeof(*c));
	if (c == NULL)
		return 1;
	memcpy(c, a, n * sizeof(*c));
	qsort(c, n, sizeof(*c), cmp_bytes);
	for (i = 1; i < n; i++)
		if (cmp_bytes(&c[i], &c[i - 1]) == 0) {
			unique = 0;
			break;
		}
	free(c);
	return unique;
}

int
protobuf_c_validate_is_default(const ProtobufCMessageDescriptor *d, unsigned id, const void *value)
{
	unsigned i;

	for (i = 0; i < d->n_fields; i++)
		if (d->fields[i].id == id)
			return d->fields[i].default_value == value;
	return 0;
}
