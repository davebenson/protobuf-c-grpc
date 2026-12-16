/*
 * protoc-gen-c-validate: for the messages of .proto files that have the rules of
 * protovalidate (buf.validate), a function that checks a message of protobuf-c
 * against them:
 *
 *     int foo__bar__validate(const Foo__Bar *message, ProtobufCValidation *v);
 *
 * in `foo.validate.pb-c.[ch]`, next to the `foo.pb-c.[ch]` of protoc-gen-c, and a
 * table of them for each file (`<file>__validators`). See validate/README.md.
 *
 * The plugin is written in C, on the C code of protobuf-c for plugin.proto,
 * descriptor.proto and buf/validate/validate.proto. It builds, for each message,
 * what is to be checked (the rules of the options, in terms of the C struct that
 * protoc-gen-c makes: names, presence, oneofs, maps) and writes C that checks it.
 */
#include <ctype.h>
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "google/protobuf/compiler/plugin.pb-c.h"
#include "google/protobuf/descriptor.pb-c.h"
#include "buf/validate/validate.pb-c.h"

typedef Google__Protobuf__FileDescriptorProto FileDesc;
typedef Google__Protobuf__DescriptorProto MsgDesc;
typedef Google__Protobuf__FieldDescriptorProto FieldDesc;
typedef Google__Protobuf__EnumDescriptorProto EnumDesc;
typedef Buf__Validate__FieldRules FieldRules;

/* FieldDescriptorProto.Type */
enum {
	T_DOUBLE = 1, T_FLOAT = 2, T_INT64 = 3, T_UINT64 = 4, T_INT32 = 5, T_FIXED64 = 6,
	T_FIXED32 = 7, T_BOOL = 8, T_STRING = 9, T_GROUP = 10, T_MESSAGE = 11, T_BYTES = 12,
	T_UINT32 = 13, T_ENUM = 14, T_SFIXED32 = 15, T_SFIXED64 = 16, T_SINT32 = 17, T_SINT64 = 18
};

/* ------------------------------------------------------------------ */
/* utilities */

static void *
xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);

	if (p == NULL) {
		fputs("protoc-gen-c-validate: out of memory\n", stderr);
		exit(1);
	}
	return p;
}

static char *
xstrdup(const char *s)
{
	char *p = xmalloc(strlen(s) + 1);

	strcpy(p, s);
	return p;
}

typedef struct {
	char *p;
	size_t n, cap;
} Str;

static void
str_put(Str *s, const char *t, size_t len)
{
	if (s->n + len + 1 > s->cap) {
		s->cap = (s->n + len + 1) * 2;
		s->p = realloc(s->p, s->cap);
		if (s->p == NULL) {
			fputs("protoc-gen-c-validate: out of memory\n", stderr);
			exit(1);
		}
	}
	memcpy(s->p + s->n, t, len);
	s->n += len;
	s->p[s->n] = 0;
}

static void
str_puts(Str *s, const char *t)
{
	str_put(s, t, strlen(t));
}

static void
str_vprintf(Str *s, const char *fmt, va_list ap)
{
	va_list ap2;
	int n;
	char *tmp;

	va_copy(ap2, ap);
	n = vsnprintf(NULL, 0, fmt, ap2);
	va_end(ap2);
	tmp = xmalloc((size_t) n + 1);
	vsnprintf(tmp, (size_t) n + 1, fmt, ap);
	str_put(s, tmp, (size_t) n);
	free(tmp);
}

static void
str_printf(Str *s, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	str_vprintf(s, fmt, ap);
	va_end(ap);
}

/* a line, indented by `n` levels */
static void
P(Str *s, int n, const char *fmt, ...)
{
	va_list ap;
	int i;

	for (i = 0; i < n; i++)
		str_put(s, "\t", 1);
	va_start(ap, fmt);
	str_vprintf(s, fmt, ap);
	va_end(ap);
	str_put(s, "\n", 1);
}

/* the C text of a string literal for `s` */
static char *
c_literal(const char *s, size_t len)
{
	Str o = { 0 };
	size_t i;

	str_put(&o, "\"", 1);
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char) s[i];

		if (c == '"' || c == '\\') {
			str_put(&o, "\\", 1);
			str_put(&o, (const char *) &c, 1);
		} else if (c == '\n') {
			str_puts(&o, "\\n");
		} else if (c == '\t') {
			str_puts(&o, "\\t");
		} else if (c == '?') {
			str_puts(&o, "\\?");	/* no trigraphs */
		} else if (c < 0x20 || c >= 0x7f) {
			str_printf(&o, "\\%03o", c);
		} else {
			str_put(&o, (const char *) &c, 1);
		}
	}
	str_put(&o, "\"", 1);
	return o.p;
}

static void
warn(const char *fmt, ...)
{
	va_list ap;

	fputs("protoc-gen-c-validate: warning: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

/* An error that is the .proto's: protoc is told in the response, and the plugin
 * exits with 0, as protoc's plugin protocol says. */
/* set while the code of one message is made, if broken rules are to be reported by the
 * message's validator (broken_as_errors), instead of ending the run */
static jmp_buf *recover_to;
static char *recover_msg;

static void
die(const char *fmt, ...)
{
	Google__Protobuf__Compiler__CodeGeneratorResponse rsp =
		GOOGLE__PROTOBUF__COMPILER__CODE_GENERATOR_RESPONSE__INIT;
	Str msg = { 0 };
	va_list ap;
	size_t len;
	uint8_t *buf;

	va_start(ap, fmt);
	str_vprintf(&msg, fmt, ap);
	va_end(ap);
	if (recover_to != NULL) {
		recover_msg = msg.p;
		longjmp(*recover_to, 1);
	}
	rsp.error = msg.p;
	len = google__protobuf__compiler__code_generator_response__get_packed_size(&rsp);
	buf = xmalloc(len);
	google__protobuf__compiler__code_generator_response__pack(&rsp, buf);
	fwrite(buf, 1, len, stdout);
	fflush(stdout);
	exit(0);
}

/* ------------------------------------------------------------------ */
/* names, as protoc-gen-c makes them (protoc-gen-c/c_helpers.cc) */

static char *
to_camel(const char *name)
{
	Str o = { 0 };
	int next_upper = 1;

	for (; *name != 0; name++) {
		if (*name == '_') {
			next_upper = 1;
		} else if (next_upper) {
			char c = (char) toupper((unsigned char) *name);

			str_put(&o, &c, 1);
			next_upper = 0;
		} else {
			str_put(&o, name, 1);
		}
	}
	return o.n ? o.p : xstrdup("");
}

static char *
camel_to_lower(const char *name)
{
	Str o = { 0 };
	int was_upper = 1;

	for (; *name != 0; name++) {
		int is_upper = isupper((unsigned char) *name) != 0;
		char c;

		if (is_upper) {
			if (!was_upper)
				str_put(&o, "_", 1);
			c = (char) tolower((unsigned char) *name);
			str_put(&o, &c, 1);
		} else {
			str_put(&o, name, 1);
		}
		was_upper = is_upper;
	}
	return o.n ? o.p : xstrdup("");
}

static char *
to_lower(const char *name)
{
	char *r = xstrdup(name), *p;

	for (p = r; *p != 0; p++)
		*p = (char) tolower((unsigned char) *p);
	return r;
}

static const char *const keywords[] = {
	"and", "and_eq", "asm", "auto", "bitand", "bitor", "bool", "break", "case",
	"catch", "char", "class", "compl", "const", "const_cast", "continue",
	"default", "delete", "do", "double", "dynamic_cast", "else", "enum",
	"explicit", "extern", "false", "float", "for", "friend", "goto", "if",
	"inline", "int", "long", "mutable", "namespace", "new", "not", "not_eq",
	"operator", "or", "or_eq", "private", "protected", "public", "register",
	"reinterpret_cast", "return", "short", "signed", "sizeof", "static",
	"static_cast", "struct", "switch", "template", "this", "throw", "true", "try",
	"typedef", "typeid", "typename", "union", "unsigned", "using", "virtual",
	"void", "volatile", "wchar_t", "while", "xor", "xor_eq"
};

/* the member of a field in the struct: its name in lower case, `_` after a keyword */
static char *
field_cname(const char *name)
{
	char *l = to_lower(name);
	size_t i;

	for (i = 0; i < sizeof keywords / sizeof keywords[0]; i++)
		if (strcmp(l, keywords[i]) == 0) {
			char *r = xmalloc(strlen(l) + 2);

			sprintf(r, "%s_", l);
			return r;
		}
	return l;
}

/* "pkg.Outer.Inner" -> pieces mapped by `fn`, joined by "__" */
static char *
full_name_map(const char *full_name, char *(*fn)(const char *))
{
	Str o = { 0 };
	const char *p = full_name;

	while (*p != 0) {
		const char *dot = strchr(p, '.');
		size_t len = dot != NULL ? (size_t) (dot - p) : strlen(p);
		char *piece, *m;

		if (len > 0) {
			piece = xmalloc(len + 1);
			memcpy(piece, p, len);
			piece[len] = 0;
			m = fn(piece);
			if (o.n > 0)
				str_puts(&o, "__");
			str_puts(&o, m);
			free(piece);
			free(m);
		}
		p += len;
		if (*p == '.')
			p++;
	}
	return o.n ? o.p : xstrdup("");
}

static char *
full_name_to_c(const char *n)
{
	return full_name_map(n, to_camel);
}

static char *
full_name_to_lower(const char *n)
{
	return full_name_map(n, camel_to_lower);
}

static char *
strip_proto(const char *filename)
{
	size_t n = strlen(filename);
	char *r = xstrdup(filename);

	if (n > 6 && strcmp(filename + n - 6, ".proto") == 0)
		r[n - 6] = 0;
	return r;
}

/* protoc-gen-c's FilenameIdentifier: non-alphanumerics as `_` and two hex digits */
static char *
filename_identifier(const char *filename)
{
	Str o = { 0 };

	for (; *filename != 0; filename++) {
		if (isalnum((unsigned char) *filename))
			str_put(&o, filename, 1);
		else
			str_printf(&o, "_%x", (unsigned char) *filename);
	}
	return o.p;
}

/* ------------------------------------------------------------------ */
/* the types of all the files */

typedef struct Msg {
	char *full_name;		/* "pkg.Outer.Inner" */
	MsgDesc *d;
	FileDesc *file;
	struct Msg *parent;
	int is_map_entry;
	int generated;			/* its file is one of those to generate */
	int validatable;		/* has (or will have) a validator function */
	int needs;			/* checks something (itself or what is in it) */
	char *c_name, *lower;		/* Pkg__Outer__Inner, pkg__outer__inner */
} Msg;

typedef struct {
	char *full_name;
	EnumDesc *d;
	FileDesc *file;
} Enum;

static Msg **msgs;
static size_t n_msgs, cap_msgs;
static Enum *enums;
static size_t n_enums, cap_enums;

static char *param_validated;		/* files that have validators from another run */
static int skip_cel, skip_unsupported, broken_as_errors;

static int
in_list(const char *list, const char *name)
{
	size_t n = strlen(name);
	const char *p = list;

	while (list != NULL && *p != 0) {
		const char *end = strchr(p, ';');
		size_t len = end != NULL ? (size_t) (end - p) : strlen(p);

		if (len == n && memcmp(p, name, n) == 0)
			return 1;
		p += len;
		if (*p == ';')
			p++;
	}
	return 0;
}

static void
collect_enum(FileDesc *file, const char *prefix, EnumDesc *d)
{
	Str n = { 0 };

	if (n_enums == cap_enums) {
		cap_enums = cap_enums ? cap_enums * 2 : 64;
		enums = realloc(enums, cap_enums * sizeof *enums);
	}
	str_printf(&n, "%s%s%s", prefix, prefix[0] ? "." : "", d->name);
	enums[n_enums].full_name = n.p;
	enums[n_enums].d = d;
	enums[n_enums].file = file;
	n_enums++;
}

static void
collect_msg(FileDesc *file, Msg *parent, const char *prefix, MsgDesc *d)
{
	Msg *m = xmalloc(sizeof *m);
	Str n = { 0 };
	size_t i;

	memset(m, 0, sizeof *m);
	str_printf(&n, "%s%s%s", prefix, prefix[0] ? "." : "", d->name);
	m->full_name = n.p;
	m->d = d;
	m->file = file;
	m->parent = parent;
	m->is_map_entry = d->options != NULL && d->options->has_map_entry && d->options->map_entry;
	m->c_name = full_name_to_c(m->full_name);
	m->lower = full_name_to_lower(m->full_name);
	if (n_msgs == cap_msgs) {
		cap_msgs = cap_msgs ? cap_msgs * 2 : 64;
		msgs = realloc(msgs, cap_msgs * sizeof *msgs);
	}
	msgs[n_msgs++] = m;
	for (i = 0; i < d->n_nested_type; i++)
		collect_msg(file, m, m->full_name, d->nested_type[i]);
	for (i = 0; i < d->n_enum_type; i++)
		collect_enum(file, m->full_name, d->enum_type[i]);
}

static void
collect_file(FileDesc *f)
{
	const char *pkg = f->package != NULL ? f->package : "";
	size_t i;

	for (i = 0; i < f->n_message_type; i++)
		collect_msg(f, NULL, pkg, f->message_type[i]);
	for (i = 0; i < f->n_enum_type; i++)
		collect_enum(f, pkg, f->enum_type[i]);
}

/* type names in a FieldDescriptorProto start with a dot */
static Msg *
find_msg(const char *type_name)
{
	size_t i;

	if (type_name != NULL && type_name[0] == '.')
		type_name++;
	for (i = 0; i < n_msgs; i++)
		if (strcmp(msgs[i]->full_name, type_name) == 0)
			return msgs[i];
	return NULL;
}

static Enum *
find_enum(const char *type_name)
{
	size_t i;

	if (type_name != NULL && type_name[0] == '.')
		type_name++;
	for (i = 0; i < n_enums; i++)
		if (strcmp(enums[i].full_name, type_name) == 0)
			return &enums[i];
	return NULL;
}

/* ------------------------------------------------------------------ */
/* the options of buf.validate, in the unknown fields of the descriptors' options */

static const ProtobufCMessageUnknownField *
find_unknown(const ProtobufCMessage *m, uint32_t tag)
{
	const ProtobufCMessageUnknownField *found = NULL;
	size_t i;

	for (i = 0; m != NULL && i < m->n_unknown_fields; i++)
		if (m->unknown_fields[i].tag == tag &&
		    m->unknown_fields[i].wire_type == PROTOBUF_C_WIRE_TYPE_LENGTH_PREFIXED)
			found = &m->unknown_fields[i];
	return found;
}

/* protobuf-c keeps the bytes of an unknown length-prefixed field with their length prefix */
static void
unknown_payload(const ProtobufCMessageUnknownField *u, const uint8_t **data, size_t *len)
{
	size_t i = 0;

	while (i < u->len && (u->data[i++] & 0x80))
		;
	*data = u->data + i;
	*len = u->len - i;
}

static FieldRules *
field_rules_of(const FieldDesc *f)
{
	const ProtobufCMessageUnknownField *u =
		f->options != NULL ? find_unknown(&f->options->base, 1159) : NULL;
	const uint8_t *data;
	size_t len;

	if (u == NULL)
		return NULL;
	unknown_payload(u, &data, &len);
	return buf__validate__field_rules__unpack(NULL, len, data);
}

static Buf__Validate__MessageRules *
message_rules_of(const MsgDesc *d)
{
	const ProtobufCMessageUnknownField *u =
		d->options != NULL ? find_unknown(&d->options->base, 1159) : NULL;
	const uint8_t *data;
	size_t len;

	if (u == NULL)
		return NULL;
	unknown_payload(u, &data, &len);
	return buf__validate__message_rules__unpack(NULL, len, data);
}

static Buf__Validate__OneofRules *
oneof_rules_of(const Google__Protobuf__OneofDescriptorProto *o)
{
	const ProtobufCMessageUnknownField *u =
		o->options != NULL ? find_unknown(&o->options->base, 1159) : NULL;
	const uint8_t *data;
	size_t len;

	if (u == NULL)
		return NULL;
	unknown_payload(u, &data, &len);
	return buf__validate__oneof_rules__unpack(NULL, len, data);
}

/* does the file say `option (pb_c_file).c_package`? (field 6 of option 1019) */
static int
file_has_c_package(const FileDesc *f)
{
	const ProtobufCMessageUnknownField *u =
		f->options != NULL ? find_unknown(&f->options->base, 1019) : NULL;
	size_t i = 0;

	if (u != NULL) {
		while (i < u->len && (u->data[i++] & 0x80))
			;
	}
	while (u != NULL && i < u->len) {
		uint64_t key = 0;
		int shift = 0;

		do {
			key |= (uint64_t) (u->data[i] & 0x7f) << shift;
			shift += 7;
		} while ((u->data[i++] & 0x80) && i < u->len);
		if ((key >> 3) == 6)
			return 1;
		if ((key & 7) == 0) {
			while (i < u->len && (u->data[i++] & 0x80))
				;
		} else if ((key & 7) == 2) {
			uint64_t len = 0;

			shift = 0;
			do {
				len |= (uint64_t) (u->data[i] & 0x7f) << shift;
				shift += 7;
			} while ((u->data[i++] & 0x80) && i < u->len);
			i += (size_t) len;
		} else if ((key & 7) == 1) {
			i += 8;
		} else if ((key & 7) == 5) {
			i += 4;
		} else {
			break;
		}
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* fields, as the C struct has them */

typedef enum {
	P_REPEATED,	/* n_name, name[] */
	P_MAP,		/* the same, of entries */
	P_ONEOF,	/* in a oneof (a proto3 optional too): name_case == number */
	P_HAS,		/* has_name */
	P_PTR,		/* name != NULL */
	P_IMPLICIT,	/* always there: zero is not set */
	P_ALWAYS	/* required: always there */
} Pres;

typedef struct Field {
	FieldDesc *f;
	Msg *msg;
	char *cname;		/* member of the struct */
	Pres pres;
	int type;
	Msg *type_msg;		/* message and map entry types */
	Enum *type_enum;
	char *case_member;	/* P_ONEOF: "choice_case" */
	const char *oneof_name;
	int number;
	FieldRules *rules;	/* NULL if none */
	/* map fields: the entry's key and value fields */
	struct Field *key, *value;
} Field;

static const char *
file_syntax(const FileDesc *f)
{
	return f->syntax != NULL && f->syntax[0] ? f->syntax : "proto2";
}

/* FeatureSet.FieldPresence: 1 explicit, 2 implicit, 3 legacy required; the
 * feature of the innermost place that sets it, else the edition's default */
static int
feature_field_presence(const Msg *m, const FieldDesc *f)
{
	const Msg *p;

	if (f->options != NULL && f->options->features != NULL &&
	    f->options->features->has_field_presence &&
	    f->options->features->field_presence != 0)
		return (int) f->options->features->field_presence;
	for (p = m; p != NULL; p = p->parent)
		if (p->d->options != NULL && p->d->options->features != NULL &&
		    p->d->options->features->has_field_presence &&
		    p->d->options->features->field_presence != 0)
			return (int) p->d->options->features->field_presence;
	if (m->file->options != NULL && m->file->options->features != NULL &&
	    m->file->options->features->has_field_presence &&
	    m->file->options->features->field_presence != 0)
		return (int) m->file->options->features->field_presence;
	return 1;
}

static void
classify(Msg *m, FieldDesc *f, Field *out)
{
	const char *syntax = file_syntax(m->file);
	int label = f->has_label ? (int) f->label : 1;

	memset(out, 0, sizeof *out);
	out->f = f;
	out->msg = m;
	out->cname = field_cname(f->name);
	out->type = (int) f->type;
	out->number = f->number;
	out->rules = field_rules_of(f);
	if (f->type == T_MESSAGE || f->type == T_GROUP)
		out->type_msg = find_msg(f->type_name);
	if (f->type == T_ENUM)
		out->type_enum = find_enum(f->type_name);
	if (label == 3) {
		out->pres = out->type_msg != NULL && out->type_msg->is_map_entry ? P_MAP : P_REPEATED;
		return;
	}
	if (f->has_oneof_index) {
		Google__Protobuf__OneofDescriptorProto *o = m->d->oneof_decl[f->oneof_index];
		char *l = camel_to_lower(o->name);

		out->pres = P_ONEOF;
		out->oneof_name = o->name;
		out->case_member = xmalloc(strlen(l) + 6);
		sprintf(out->case_member, "%s_case", l);
		return;
	}
	if (f->type == T_MESSAGE || f->type == T_GROUP) {
		out->pres = P_PTR;
		return;
	}
	if (strcmp(syntax, "proto3") == 0) {
		out->pres = P_IMPLICIT;
		return;
	}
	if (strcmp(syntax, "proto2") == 0) {
		if (label == 2)
			out->pres = P_ALWAYS;
		else
			out->pres = f->type == T_STRING ? P_PTR : P_HAS;
		return;
	}
	/* editions */
	switch (feature_field_presence(m, f)) {
	case 2:
		out->pres = P_IMPLICIT;
		break;
	case 3:
		out->pres = P_ALWAYS;
		break;
	default:
		out->pres = f->type == T_STRING ? P_PTR : P_HAS;
		break;
	}
}

/* ------------------------------------------------------------------ */
/* rules: what is supported, and the numbers */

static void
unsupported(const Field *fld, const char *what)
{
	if (skip_unsupported) {
		warn("%s.%s: %s is not supported yet: ignored", fld->msg->full_name, fld->f->name, what);
		return;
	}
	die("%s.%s: the rule %s is not supported yet by protoc-gen-c-validate "
	    "(the parameter skip_unsupported ignores such rules)", fld->msg->full_name,
	    fld->f->name, what);
}

static void
cel_unsupported(const char *where)
{
	if (skip_cel) {
		warn("%s: CEL rules are not supported: ignored", where);
		return;
	}
	die("%s: CEL rules (cel, cel_expression) are not supported by protoc-gen-c-validate "
	    "(the parameter skip_cel ignores them)", where);
}

/* ---- numbers ---- */

typedef enum { NK_I32, NK_I64, NK_U32, NK_U64, NK_F32, NK_F64 } NumKind;

typedef union {
	int64_t i;
	uint64_t u;
	double d;
} Num;

typedef struct {
	const char *name;		/* "int32" */
	NumKind nk;
	int has_const;
	Num c;
	int has_lt, has_lte, has_gt, has_gte;
	Num lt, lte, gt, gte;
	size_t n_in, n_not_in;
	Num *in, *not_in;
	int has_finite, finite;
} NumRules;

#define NUM_SET_i(n, v) ((n).i = (int64_t) (v))
#define NUM_SET_u(n, v) ((n).u = (uint64_t) (v))
#define NUM_SET_d(n, v) ((n).d = (double) (v))

#define LOAD_NUM(STRUCT, UPPER, NAME, NK, M, ACC, HAS_FINITE) do { \
	const Buf__Validate__##STRUCT *x = r->ACC; \
	size_t k; \
	nr->name = NAME; nr->nk = NK; \
	nr->has_const = x->has_const_; NUM_SET_##M(nr->c, x->const_); \
	if (x->less_than_case == BUF__VALIDATE__##UPPER##__LESS_THAN_LT) { nr->has_lt = 1; NUM_SET_##M(nr->lt, x->lt); } \
	if (x->less_than_case == BUF__VALIDATE__##UPPER##__LESS_THAN_LTE) { nr->has_lte = 1; NUM_SET_##M(nr->lte, x->lte); } \
	if (x->greater_than_case == BUF__VALIDATE__##UPPER##__GREATER_THAN_GT) { nr->has_gt = 1; NUM_SET_##M(nr->gt, x->gt); } \
	if (x->greater_than_case == BUF__VALIDATE__##UPPER##__GREATER_THAN_GTE) { nr->has_gte = 1; NUM_SET_##M(nr->gte, x->gte); } \
	nr->n_in = x->n_in; nr->in = xmalloc(x->n_in * sizeof(Num)); \
	for (k = 0; k < x->n_in; k++) NUM_SET_##M(nr->in[k], x->in[k]); \
	nr->n_not_in = x->n_not_in; nr->not_in = xmalloc(x->n_not_in * sizeof(Num)); \
	for (k = 0; k < x->n_not_in; k++) NUM_SET_##M(nr->not_in[k], x->not_in[k]); \
	HAS_FINITE \
} while (0)

#define FINITE_YES nr->has_finite = x->has_finite; nr->finite = x->finite;
#define FINITE_NO

/* the rules of a numeric type of FieldRules, or 0 if `r` is of another kind */
static int
load_num(const FieldRules *r, NumRules *nr)
{
	memset(nr, 0, sizeof *nr);
	switch (r->type_case) {
	case BUF__VALIDATE__FIELD_RULES__TYPE_INT32:
		LOAD_NUM(Int32Rules, INT32_RULES, "int32", NK_I32, i, int32, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_SINT32:
		LOAD_NUM(SInt32Rules, SINT32_RULES, "sint32", NK_I32, i, sint32, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_SFIXED32:
		LOAD_NUM(SFixed32Rules, SFIXED32_RULES, "sfixed32", NK_I32, i, sfixed32, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_INT64:
		LOAD_NUM(Int64Rules, INT64_RULES, "int64", NK_I64, i, int64, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_SINT64:
		LOAD_NUM(SInt64Rules, SINT64_RULES, "sint64", NK_I64, i, sint64, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_SFIXED64:
		LOAD_NUM(SFixed64Rules, SFIXED64_RULES, "sfixed64", NK_I64, i, sfixed64, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_UINT32:
		LOAD_NUM(UInt32Rules, UINT32_RULES, "uint32", NK_U32, u, uint32, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_FIXED32:
		LOAD_NUM(Fixed32Rules, FIXED32_RULES, "fixed32", NK_U32, u, fixed32, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_UINT64:
		LOAD_NUM(UInt64Rules, UINT64_RULES, "uint64", NK_U64, u, uint64, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_FIXED64:
		LOAD_NUM(Fixed64Rules, FIXED64_RULES, "fixed64", NK_U64, u, fixed64, FINITE_NO); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_FLOAT:
		LOAD_NUM(FloatRules, FLOAT_RULES, "float", NK_F32, d, float_, FINITE_YES); return 1;
	case BUF__VALIDATE__FIELD_RULES__TYPE_DOUBLE:
		LOAD_NUM(DoubleRules, DOUBLE_RULES, "double", NK_F64, d, double_, FINITE_YES); return 1;
	default:
		return 0;
	}
}

static int
nk_is_float(NumKind k)
{
	return k == NK_F32 || k == NK_F64;
}

static const char *
nk_ctype(NumKind k)
{
	switch (k) {
	case NK_I32: return "int32_t";
	case NK_I64: return "int64_t";
	case NK_U32: return "uint32_t";
	case NK_U64: return "uint64_t";
	case NK_F32: return "float";
	default: return "double";
	}
}

/* a C constant for a number */
static char *
num_literal(NumKind k, Num n)
{
	Str o = { 0 };

	switch (k) {
	case NK_I32:
		if (n.i == INT32_MIN)
			str_puts(&o, "INT32_MIN");
		else
			str_printf(&o, "%lld", (long long) n.i);
		break;
	case NK_I64:
		if (n.i == INT64_MIN)
			str_puts(&o, "INT64_MIN");
		else
			str_printf(&o, "INT64_C(%lld)", (long long) n.i);
		break;
	case NK_U32:
		str_printf(&o, "%lluu", (unsigned long long) n.u);
		break;
	case NK_U64:
		str_printf(&o, "UINT64_C(%llu)", (unsigned long long) n.u);
		break;
	default:
		if (isnan(n.d))
			str_puts(&o, "NAN");
		else if (isinf(n.d))
			str_puts(&o, n.d < 0 ? "-INFINITY" : "INFINITY");
		else
			str_printf(&o, "%a", n.d);
		break;
	}
	return o.p;
}

/* the same, for a message to a person */
static char *
num_text(NumKind k, Num n)
{
	Str o = { 0 };

	switch (k) {
	case NK_I32: case NK_I64:
		str_printf(&o, "%lld", (long long) n.i);
		break;
	case NK_U32: case NK_U64:
		str_printf(&o, "%llu", (unsigned long long) n.u);
		break;
	default:
		str_printf(&o, "%g", n.d);
		break;
	}
	return o.p;
}

static int
num_ge(NumKind k, Num a, Num b)
{
	switch (k) {
	case NK_I32: case NK_I64: return a.i >= b.i;
	case NK_U32: case NK_U64: return a.u >= b.u;
	default: return a.d >= b.d;
	}
}

/* ------------------------------------------------------------------ */
/* the code of a check */

/* the rules that a value has are those of the field, or of its items, keys, or values:
 * the part of the path of the rule that comes before the rules of the value's type */
static const char *rule_prefix = "";

/* The rule of the path `rule` in FieldRules. The id of a range names both of its bounds
 * (`int32.gt_lt`, `int32.gte_lte_exclusive`): the path is that of the lower bound. */
static char *
rule_path_of(const char *rule_id)
{
	Str o = { 0 };
	const char *dot = strchr(rule_id, '.'), *us;

	str_puts(&o, rule_prefix);
	us = dot != NULL ? strchr(dot, '_') : NULL;
	if (us != NULL && (strncmp(dot + 1, "gt", 2) == 0) &&
	    (strstr(us, "_lt") == us || strstr(us, "_lte") == us)) {
		str_put(&o, rule_id, (size_t) (us - rule_id));
	} else {
		str_puts(&o, rule_id);
	}
	return o.p;
}

/* a violation, and out if it is over */
static void
emit_fail(Str *o, int n, const char *rule_id, const char *message)
{
	char *lit = c_literal(message, strlen(message));
	char *rp = rule_path_of(rule_id);

	P(o, n, "protobuf_c_validation_add(v, \"%s\", \"%s\", %s);", rule_id, rp, lit);
	free(rp);
	P(o, n, "if (protobuf_c_validation_stopped(v)) return -1;");
	free(lit);
}

typedef struct {
	int type;			/* the field's type (T_*) */
	const char *expr;		/* the value, as a C expression */
	Msg *msg;			/* of a message */
	Enum *en;			/* of an enum */
} Value;

/* "[1, 2, 3]" for the values of an `in` rule */
static char *
list_text(NumKind k, const Num *a, size_t n)
{
	Str o = { 0 };
	size_t i;

	str_put(&o, "[", 1);
	for (i = 0; i < n; i++) {
		char *t = num_text(k, a[i]);

		str_printf(&o, "%s%s", i ? ", " : "", t);
		free(t);
	}
	str_put(&o, "]", 1);
	return o.p;
}

/* `x == a || x == b ...` */
static char *
num_in_expr(NumKind k, const Num *a, size_t n)
{
	Str o = { 0 };
	size_t i;

	for (i = 0; i < n; i++) {
		char *lit = num_literal(k, a[i]);

		str_printf(&o, "%sx == %s", i ? " || " : "", lit);
		free(lit);
	}
	return o.p;
}

static void
emit_num_rules(Str *o, int ind, const Value *val, const NumRules *nr, const char *id_prefix)
{
	int f = nk_is_float(nr->nk);
	char id[80];
	const char *nan = f ? "isnan(x) || " : "";

	/* the value is in `x`, its own type */
	(void) val;
	if (nr->has_const) {
		char *lit = num_literal(nr->nk, nr->c), *t = num_text(nr->nk, nr->c), msg[160];

		P(o, ind, "if (x != %s) {", lit);
		snprintf(msg, sizeof msg, "must equal %s", t);
		snprintf(id, sizeof id, "%s.const", id_prefix);
		emit_fail(o, ind + 1, id, msg);
		P(o, ind, "}");
		free(lit);
		free(t);
	}
	if (nr->has_lt || nr->has_lte || nr->has_gt || nr->has_gte) {
		int has_up = nr->has_lt || nr->has_lte, has_lo = nr->has_gt || nr->has_gte;
		Num up = nr->has_lt ? nr->lt : nr->lte, lo = nr->has_gt ? nr->gt : nr->gte;
		char *ul = has_up ? num_literal(nr->nk, up) : NULL, *ll = has_lo ? num_literal(nr->nk, lo) : NULL;
		char *ut = has_up ? num_text(nr->nk, up) : NULL, *lt_ = has_lo ? num_text(nr->nk, lo) : NULL;
		char above[200] = "", below[200] = "", msg[400], rid[40];

		/* beyond the upper bound / beyond the lower bound */
		if (has_up)
			snprintf(above, sizeof above, "x %s %s", nr->has_lt ? ">=" : ">", ul);
		if (has_lo)
			snprintf(below, sizeof below, "x %s %s", nr->has_gt ? "<=" : "<", ll);
		if (has_up && has_lo) {
			/* a lower bound over the upper one: the range is reversed, and the value must be outside */
			int exclusive = !num_ge(nr->nk, up, lo);

			snprintf(rid, sizeof rid, "%s_%s%s", nr->has_gt ? "gt" : "gte",
				 nr->has_lt ? "lt" : "lte", exclusive ? "_exclusive" : "");
			snprintf(msg, sizeof msg, "must be %s %s %s %s %s",
				 nr->has_gt ? "greater than" : "greater than or equal to", lt_,
				 exclusive ? "or" : "and",
				 nr->has_lt ? "less than" : "less than or equal to", ut);
			snprintf(id, sizeof id, "%s.%s", id_prefix, rid);
			P(o, ind, "if (%s(%s) %s (%s)) {", nan, below, exclusive ? "&&" : "||", above);
			if (exclusive && f)
				; /* NaN is handled by the leading test, which lets it fail */
		} else if (has_up) {
			snprintf(msg, sizeof msg, "must be %s %s", nr->has_lt ? "less than" : "less than or equal to", ut);
			snprintf(id, sizeof id, "%s.%s", id_prefix, nr->has_lt ? "lt" : "lte");
			P(o, ind, "if (%s%s) {", nan, above);
		} else {
			snprintf(msg, sizeof msg, "must be %s %s",
				 nr->has_gt ? "greater than" : "greater than or equal to", lt_);
			snprintf(id, sizeof id, "%s.%s", id_prefix, nr->has_gt ? "gt" : "gte");
			P(o, ind, "if (%s%s) {", nan, below);
		}
		emit_fail(o, ind + 1, id, msg);
		P(o, ind, "}");
	}
	if (nr->n_in > 0) {
		char *e = num_in_expr(nr->nk, nr->in, nr->n_in), *l = list_text(nr->nk, nr->in, nr->n_in), *msg;

		msg = xmalloc(strlen(l) + 32);
		sprintf(msg, "must be in list %s", l);
		snprintf(id, sizeof id, "%s.in", id_prefix);
		P(o, ind, "if (!(%s)) {", e);
		emit_fail(o, ind + 1, id, msg);
		P(o, ind, "}");
		free(e); free(l); free(msg);
	}
	if (nr->n_not_in > 0) {
		char *e = num_in_expr(nr->nk, nr->not_in, nr->n_not_in), *l = list_text(nr->nk, nr->not_in, nr->n_not_in), *msg;

		msg = xmalloc(strlen(l) + 32);
		sprintf(msg, "must not be in list %s", l);
		snprintf(id, sizeof id, "%s.not_in", id_prefix);
		P(o, ind, "if (%s) {", e);
		emit_fail(o, ind + 1, id, msg);
		P(o, ind, "}");
		free(e); free(l); free(msg);
	}
	if (f && nr->has_finite && nr->finite) {
		snprintf(id, sizeof id, "%s.finite", id_prefix);
		P(o, ind, "if (isnan(x) || isinf(x)) {");
		emit_fail(o, ind + 1, id, "must be finite");
		P(o, ind, "}");
	}
}

/* a list of strings, for the text of a violation: ["a", "b"] */
static char *
strings_text(char *const *a, size_t n)
{
	Str o = { 0 };
	size_t i;

	str_put(&o, "[", 1);
	for (i = 0; i < n; i++)
		str_printf(&o, "%s\"%s\"", i ? ", " : "", a[i]);
	str_put(&o, "]", 1);
	return o.p;
}

static void
emit_string_rules(Str *o, int ind, const Field *fld, const Value *val,
		  const Buf__Validate__StringRules *r)
{
	char *lit, msg[600];
	size_t i;

	if (r->well_known_case != BUF__VALIDATE__STRING_RULES__WELL_KNOWN__NOT_SET)
		unsupported(fld, "string well-known formats (email, uri, ip, uuid, ...)");
	if (r->pattern != NULL)
		unsupported(fld, "string.pattern");
	P(o, ind, "{");
	P(o, ind + 1, "const char *s = %s != NULL ? %s : \"\";", val->expr, val->expr);
	if (r->has_len || r->has_min_len || r->has_max_len)
		P(o, ind + 1, "size_t chars = protobuf_c_validate_utf8_length(s);");
	if (r->has_len_bytes || r->has_min_bytes || r->has_max_bytes)
		P(o, ind + 1, "size_t nbytes = strlen(s);");
	if (r->const_ != NULL) {
		lit = c_literal(r->const_, strlen(r->const_));
		P(o, ind + 1, "if (strcmp(s, %s) != 0) {", lit);
		snprintf(msg, sizeof msg, "must equal `%s`", r->const_);
		emit_fail(o, ind + 2, "string.const", msg);
		P(o, ind + 1, "}");
		free(lit);
	}
	if (r->has_len) {
		P(o, ind + 1, "if (chars != UINT64_C(%llu)) {", (unsigned long long) r->len);
		snprintf(msg, sizeof msg, "must be %llu characters", (unsigned long long) r->len);
		emit_fail(o, ind + 2, "string.len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_min_len) {
		P(o, ind + 1, "if (chars < UINT64_C(%llu)) {", (unsigned long long) r->min_len);
		snprintf(msg, sizeof msg, "must be at least %llu characters", (unsigned long long) r->min_len);
		emit_fail(o, ind + 2, "string.min_len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_max_len) {
		P(o, ind + 1, "if (chars > UINT64_C(%llu)) {", (unsigned long long) r->max_len);
		snprintf(msg, sizeof msg, "must be at most %llu characters", (unsigned long long) r->max_len);
		emit_fail(o, ind + 2, "string.max_len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_len_bytes) {
		P(o, ind + 1, "if (nbytes != UINT64_C(%llu)) {", (unsigned long long) r->len_bytes);
		snprintf(msg, sizeof msg, "must be %llu bytes", (unsigned long long) r->len_bytes);
		emit_fail(o, ind + 2, "string.len_bytes", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_min_bytes) {
		P(o, ind + 1, "if (nbytes < UINT64_C(%llu)) {", (unsigned long long) r->min_bytes);
		snprintf(msg, sizeof msg, "must be at least %llu bytes", (unsigned long long) r->min_bytes);
		emit_fail(o, ind + 2, "string.min_bytes", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_max_bytes) {
		P(o, ind + 1, "if (nbytes > UINT64_C(%llu)) {", (unsigned long long) r->max_bytes);
		snprintf(msg, sizeof msg, "must be at most %llu bytes", (unsigned long long) r->max_bytes);
		emit_fail(o, ind + 2, "string.max_bytes", msg);
		P(o, ind + 1, "}");
	}
	if (r->prefix != NULL) {
		lit = c_literal(r->prefix, strlen(r->prefix));
		P(o, ind + 1, "if (strncmp(s, %s, %zu) != 0) {", lit, strlen(r->prefix));
		snprintf(msg, sizeof msg, "does not have prefix `%s`", r->prefix);
		emit_fail(o, ind + 2, "string.prefix", msg);
		P(o, ind + 1, "}");
		free(lit);
	}
	if (r->suffix != NULL) {
		lit = c_literal(r->suffix, strlen(r->suffix));
		P(o, ind + 1, "if (strlen(s) < %zu || strcmp(s + strlen(s) - %zu, %s) != 0) {",
		  strlen(r->suffix), strlen(r->suffix), lit);
		snprintf(msg, sizeof msg, "does not have suffix `%s`", r->suffix);
		emit_fail(o, ind + 2, "string.suffix", msg);
		P(o, ind + 1, "}");
		free(lit);
	}
	if (r->contains != NULL) {
		lit = c_literal(r->contains, strlen(r->contains));
		P(o, ind + 1, "if (strstr(s, %s) == NULL) {", lit);
		snprintf(msg, sizeof msg, "does not contain substring `%s`", r->contains);
		emit_fail(o, ind + 2, "string.contains", msg);
		P(o, ind + 1, "}");
		free(lit);
	}
	if (r->not_contains != NULL) {
		lit = c_literal(r->not_contains, strlen(r->not_contains));
		P(o, ind + 1, "if (strstr(s, %s) != NULL) {", lit);
		snprintf(msg, sizeof msg, "contains substring `%s`", r->not_contains);
		emit_fail(o, ind + 2, "string.not_contains", msg);
		P(o, ind + 1, "}");
		free(lit);
	}
	if (r->n_in > 0) {
		Str e = { 0 };
		char *l = strings_text(r->in, r->n_in), *m;

		for (i = 0; i < r->n_in; i++) {
			lit = c_literal(r->in[i], strlen(r->in[i]));
			str_printf(&e, "%sstrcmp(s, %s) == 0", i ? " || " : "", lit);
			free(lit);
		}
		P(o, ind + 1, "if (!(%s)) {", e.p);
		m = xmalloc(strlen(l) + 32);
		sprintf(m, "must be in list %s", l);
		emit_fail(o, ind + 2, "string.in", m);
		P(o, ind + 1, "}");
		free(l); free(m); free(e.p);
	}
	if (r->n_not_in > 0) {
		Str e = { 0 };
		char *l = strings_text(r->not_in, r->n_not_in), *m;

		for (i = 0; i < r->n_not_in; i++) {
			lit = c_literal(r->not_in[i], strlen(r->not_in[i]));
			str_printf(&e, "%sstrcmp(s, %s) == 0", i ? " || " : "", lit);
			free(lit);
		}
		P(o, ind + 1, "if (%s) {", e.p);
		m = xmalloc(strlen(l) + 32);
		sprintf(m, "must not be in list %s", l);
		emit_fail(o, ind + 2, "string.not_in", m);
		P(o, ind + 1, "}");
		free(l); free(m); free(e.p);
	}
	P(o, ind, "}");
}

/* `bytes_equal(&b, "..", n)` for one of the values */
static char *
bytes_literal(const ProtobufCBinaryData *d)
{
	return c_literal((const char *) d->data, d->len);
}

static char *
hex_text(const ProtobufCBinaryData *d)
{
	Str o = { 0 };
	size_t i;

	for (i = 0; i < d->len; i++)
		str_printf(&o, "%02x", d->data[i]);
	return o.n ? o.p : xstrdup("");
}

static void
emit_bytes_rules(Str *o, int ind, const Field *fld, const Value *val,
		 const Buf__Validate__BytesRules *r)
{
	char *lit, *hex, msg[600];
	size_t i;

	if (r->well_known_case != BUF__VALIDATE__BYTES_RULES__WELL_KNOWN__NOT_SET)
		unsupported(fld, "bytes well-known formats (ip, ipv4, ipv6, uuid)");
	if (r->pattern != NULL)
		unsupported(fld, "bytes.pattern");
	P(o, ind, "{");
	P(o, ind + 1, "ProtobufCBinaryData b = %s;", val->expr);
	if (r->has_const_) {
		lit = bytes_literal(&r->const_);
		hex = hex_text(&r->const_);
		P(o, ind + 1, "if (!protobuf_c_validate_bytes_equal(&b, %s, %zu)) {", lit, r->const_.len);
		snprintf(msg, sizeof msg, "must be %s", hex);
		emit_fail(o, ind + 2, "bytes.const", msg);
		P(o, ind + 1, "}");
		free(lit); free(hex);
	}
	if (r->has_len) {
		P(o, ind + 1, "if (b.len != UINT64_C(%llu)) {", (unsigned long long) r->len);
		snprintf(msg, sizeof msg, "must be %llu bytes", (unsigned long long) r->len);
		emit_fail(o, ind + 2, "bytes.len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_min_len) {
		P(o, ind + 1, "if (b.len < UINT64_C(%llu)) {", (unsigned long long) r->min_len);
		snprintf(msg, sizeof msg, "must be at least %llu bytes", (unsigned long long) r->min_len);
		emit_fail(o, ind + 2, "bytes.min_len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_max_len) {
		P(o, ind + 1, "if (b.len > UINT64_C(%llu)) {", (unsigned long long) r->max_len);
		snprintf(msg, sizeof msg, "must be at most %llu bytes", (unsigned long long) r->max_len);
		emit_fail(o, ind + 2, "bytes.max_len", msg);
		P(o, ind + 1, "}");
	}
	if (r->has_prefix) {
		lit = bytes_literal(&r->prefix);
		hex = hex_text(&r->prefix);
		P(o, ind + 1, "if (!protobuf_c_validate_bytes_has_prefix(&b, %s, %zu)) {", lit, r->prefix.len);
		snprintf(msg, sizeof msg, "does not have prefix %s", hex);
		emit_fail(o, ind + 2, "bytes.prefix", msg);
		P(o, ind + 1, "}");
		free(lit); free(hex);
	}
	if (r->has_suffix) {
		lit = bytes_literal(&r->suffix);
		hex = hex_text(&r->suffix);
		P(o, ind + 1, "if (!protobuf_c_validate_bytes_has_suffix(&b, %s, %zu)) {", lit, r->suffix.len);
		snprintf(msg, sizeof msg, "does not have suffix %s", hex);
		emit_fail(o, ind + 2, "bytes.suffix", msg);
		P(o, ind + 1, "}");
		free(lit); free(hex);
	}
	if (r->has_contains) {
		lit = bytes_literal(&r->contains);
		hex = hex_text(&r->contains);
		P(o, ind + 1, "if (!protobuf_c_validate_bytes_contains(&b, %s, %zu)) {", lit, r->contains.len);
		snprintf(msg, sizeof msg, "does not contain %s", hex);
		emit_fail(o, ind + 2, "bytes.contains", msg);
		P(o, ind + 1, "}");
		free(lit); free(hex);
	}
	if (r->n_in > 0) {
		Str e = { 0 };

		for (i = 0; i < r->n_in; i++) {
			lit = bytes_literal(&r->in[i]);
			str_printf(&e, "%sprotobuf_c_validate_bytes_equal(&b, %s, %zu)", i ? " || " : "", lit, r->in[i].len);
			free(lit);
		}
		P(o, ind + 1, "if (!(%s)) {", e.p);
		emit_fail(o, ind + 2, "bytes.in", "must be in list");
		P(o, ind + 1, "}");
		free(e.p);
	}
	if (r->n_not_in > 0) {
		Str e = { 0 };

		for (i = 0; i < r->n_not_in; i++) {
			lit = bytes_literal(&r->not_in[i]);
			str_printf(&e, "%sprotobuf_c_validate_bytes_equal(&b, %s, %zu)", i ? " || " : "", lit, r->not_in[i].len);
			free(lit);
		}
		P(o, ind + 1, "if (%s) {", e.p);
		emit_fail(o, ind + 2, "bytes.not_in", "must not be in list");
		P(o, ind + 1, "}");
		free(e.p);
	}
	P(o, ind, "}");
}

/* the values that an enum type defines, for `defined_only` */
static void
emit_enum_rules(Str *o, int ind, const Field *fld, const Value *val, const Buf__Validate__EnumRules *r)
{
	NumRules nr;
	char msg[200];

	(void) fld;
	memset(&nr, 0, sizeof nr);
	nr.name = "enum";
	nr.nk = NK_I32;
	nr.has_const = r->has_const_;
	nr.c.i = r->const_;
	nr.n_in = r->n_in;
	nr.in = xmalloc(r->n_in * sizeof(Num));
	{
		size_t i;

		for (i = 0; i < r->n_in; i++)
			nr.in[i].i = r->in[i];
		nr.n_not_in = r->n_not_in;
		nr.not_in = xmalloc(r->n_not_in * sizeof(Num));
		for (i = 0; i < r->n_not_in; i++)
			nr.not_in[i].i = r->not_in[i];
	}
	P(o, ind, "{");
	P(o, ind + 1, "int32_t x = (int32_t) %s;", val->expr);
	emit_num_rules(o, ind + 1, val, &nr, "enum");
	if (r->has_defined_only && r->defined_only && val->en != NULL) {
		Str e = { 0 };
		size_t i;

		for (i = 0; i < val->en->d->n_value; i++)
			str_printf(&e, "%sx == %d", i ? " || " : "", (int) val->en->d->value[i]->number);
		P(o, ind + 1, "if (!(%s)) {", e.n ? e.p : "0");
		snprintf(msg, sizeof msg, "must be a defined value of the enum");
		emit_fail(o, ind + 2, "enum.defined_only", msg);
		P(o, ind + 1, "}");
	}
	P(o, ind, "}");
}

/* ------------------------------------------------------------------ */
/* a message's fields */

static int validatable(const Msg *m);
/* the type of the `value` of a wrapper message (google.protobuf.Int32Value...), else 0 */
static int
wrapper_type(const Msg *m)
{
	static const struct { const char *name; int type; } w[] = {
		{ "google.protobuf.DoubleValue", T_DOUBLE }, { "google.protobuf.FloatValue", T_FLOAT },
		{ "google.protobuf.Int64Value", T_INT64 }, { "google.protobuf.UInt64Value", T_UINT64 },
		{ "google.protobuf.Int32Value", T_INT32 }, { "google.protobuf.UInt32Value", T_UINT32 },
		{ "google.protobuf.BoolValue", T_BOOL }, { "google.protobuf.StringValue", T_STRING },
		{ "google.protobuf.BytesValue", T_BYTES }
	};
	size_t i;

	for (i = 0; i < sizeof w / sizeof w[0]; i++)
		if (strcmp(m->full_name, w[i].name) == 0)
			return w[i].type;
	return 0;
}
static int dep_generated(FileDesc *dep);

/* the rules that a value of this type has, in a FieldRules: the check of the right
 * kind, and what is in it (the items of a list, the keys and values of a map) */
static void emit_value(Str *o, int ind, const Field *fld, const Value *val, const FieldRules *r,
		       int in_container);

/* `x` is the value, of the C type for the rule kind */
static void
emit_scalar_check(Str *o, int ind, const Field *fld, const Value *val, const FieldRules *r)
{
	NumRules nr;

	if (r->n_cel > 0 || r->n_cel_expression > 0)
		cel_unsupported(fld->msg->full_name);
	switch (r->type_case) {
	case BUF__VALIDATE__FIELD_RULES__TYPE__NOT_SET:
	case BUF__VALIDATE__FIELD_RULES__TYPE_REPEATED:
	case BUF__VALIDATE__FIELD_RULES__TYPE_MAP:
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_BOOL: {
		char msg[40];

		if (val->type != T_BOOL)
			die("%s.%s: bool rules on a field that is not a bool", fld->msg->full_name, fld->f->name);
		if (r->bool_ != NULL && r->bool_->has_const_) {
			P(o, ind, "if ((%s != 0) != %d) {", val->expr, r->bool_->const_ ? 1 : 0);
			snprintf(msg, sizeof msg, "must equal %s", r->bool_->const_ ? "true" : "false");
			emit_fail(o, ind + 1, "bool.const", msg);
			P(o, ind, "}");
		}
		return;
	}
	case BUF__VALIDATE__FIELD_RULES__TYPE_STRING:
		if (val->type != T_STRING)
			die("%s.%s: string rules on a field that is not a string", fld->msg->full_name, fld->f->name);
		emit_string_rules(o, ind, fld, val, r->string);
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_BYTES:
		if (val->type != T_BYTES)
			die("%s.%s: bytes rules on a field that is not bytes", fld->msg->full_name, fld->f->name);
		emit_bytes_rules(o, ind, fld, val, r->bytes);
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_ENUM:
		if (val->type != T_ENUM)
			die("%s.%s: enum rules on a field that is not an enum", fld->msg->full_name, fld->f->name);
		emit_enum_rules(o, ind, fld, val, r->enum_);
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_ANY:
		unsupported(fld, "any rules");
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_DURATION:
		unsupported(fld, "duration rules");
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_TIMESTAMP:
		unsupported(fld, "timestamp rules");
		return;
	case BUF__VALIDATE__FIELD_RULES__TYPE_FIELD_MASK:
		unsupported(fld, "field_mask rules");
		return;
	default:
		break;
	}
	if (!load_num(r, &nr))
		die("%s.%s: unknown kind of rules", fld->msg->full_name, fld->f->name);
	{
		int good = 0;

		switch (r->type_case) {
		case BUF__VALIDATE__FIELD_RULES__TYPE_INT32: good = val->type == T_INT32; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_SINT32: good = val->type == T_SINT32; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_SFIXED32: good = val->type == T_SFIXED32; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_INT64: good = val->type == T_INT64; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_SINT64: good = val->type == T_SINT64; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_SFIXED64: good = val->type == T_SFIXED64; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_UINT32: good = val->type == T_UINT32; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_FIXED32: good = val->type == T_FIXED32; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_UINT64: good = val->type == T_UINT64; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_FIXED64: good = val->type == T_FIXED64; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_FLOAT: good = val->type == T_FLOAT; break;
		case BUF__VALIDATE__FIELD_RULES__TYPE_DOUBLE: good = val->type == T_DOUBLE; break;
		default: break;
		}
		if (!good)
			die("%s.%s: %s rules on a field of another type", fld->msg->full_name, fld->f->name, nr.name);
	}
	if (!nr.has_const && !nr.has_lt && !nr.has_lte && !nr.has_gt && !nr.has_gte && nr.n_in == 0 &&
	    nr.n_not_in == 0 && !(nr.has_finite && nr.finite))
		return;
	P(o, ind, "{");
	P(o, ind + 1, "%s x = %s;", nk_ctype(nr.nk), val->expr);
	emit_num_rules(o, ind + 1, val, &nr, nr.name);
	P(o, ind, "}");
}

/* does a value of this field need any code (rules, or a message to descend into) */
static int
rules_have_checks(const FieldRules *r)
{
	if (r == NULL)
		return 0;
	if (r->n_cel > 0 || r->n_cel_expression > 0)
		return 1;
	return r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE__NOT_SET || (r->has_required && r->required);
}

static int
ignore_always(const FieldRules *r)
{
	return r != NULL && r->has_ignore && r->ignore == BUF__VALIDATE__IGNORE__IGNORE_ALWAYS;
}

static int
ignore_if_zero(const FieldRules *r)
{
	return r != NULL && r->has_ignore && r->ignore == BUF__VALIDATE__IGNORE__IGNORE_IF_ZERO_VALUE;
}

/* the checks of one value (a field's, a list item, a map's key or value): its rules,
 * then, if it is a message that has a validator, that */
/* "this value is the zero of its type" for an item, a key or a value */
static char *
value_zero_expr(const Value *val)
{
	Str o = { 0 };

	switch (val->type) {
	case T_STRING:
		str_printf(&o, "(%s == NULL || %s[0] == 0)", val->expr, val->expr);
		break;
	case T_BYTES:
		str_printf(&o, "(%s).len == 0", val->expr);
		break;
	case T_MESSAGE:
	case T_GROUP:
		str_printf(&o, "%s == NULL", val->expr);
		break;
	default:
		str_printf(&o, "%s == 0", val->expr);
		break;
	}
	return o.p;
}

static void emit_value_checks(Str *o, int ind, const Field *fld, const Value *val, const FieldRules *r);

static void
emit_value(Str *o, int ind, const Field *fld, const Value *val, const FieldRules *r, int in_container)
{
	/* the `ignore` of the rules of items, keys and values */
	if (in_container && ignore_always(r))
		return;
	if (in_container && ignore_if_zero(r)) {
		char *z = value_zero_expr(val);

		P(o, ind, "if (!(%s)) {", z);
		emit_value_checks(o, ind + 1, fld, val, r);
		P(o, ind, "}");
		free(z);
		return;
	}
	emit_value_checks(o, ind, fld, val, r);
}

static void
emit_value_checks(Str *o, int ind, const Field *fld, const Value *val, const FieldRules *r)
{
	if (r != NULL && val->type == T_MESSAGE && val->msg != NULL && wrapper_type(val->msg) != 0 &&
	    r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE__NOT_SET) {
		/* the rules of a wrapper (google.protobuf.Int32Value...) are those of its `value` */
		Str e = { 0 };
		Value inner;

		str_printf(&e, "(%s)->value", val->expr);
		inner.type = wrapper_type(val->msg);
		inner.expr = e.p;
		inner.msg = NULL;
		inner.en = NULL;
		P(o, ind, "if (%s != NULL) {", val->expr);
		emit_scalar_check(o, ind + 1, fld, &inner, r);
		P(o, ind, "}");
		free(e.p);
	} else if (r != NULL) {
		emit_scalar_check(o, ind, fld, val, r);
	}
	if (val->type == T_MESSAGE && val->msg != NULL && validatable(val->msg) && !ignore_always(r)) {
		P(o, ind, "if (%s != NULL) {", val->expr);
		P(o, ind + 1, "(void) %s__validate(%s, v);", val->msg->lower, val->expr);
		P(o, ind + 1, "if (protobuf_c_validation_stopped(v)) return -1;");
		P(o, ind, "}");
	}
}

/* the C expression for "this field is set" (explicit presence) */
static char *
set_expr(const Field *fld)
{
	Str o = { 0 };

	switch (fld->pres) {
	case P_ONEOF:
		str_printf(&o, "m->%s == %d", fld->case_member, fld->number);
		break;
	case P_HAS:
		str_printf(&o, "m->has_%s", fld->cname);
		break;
	case P_PTR:
		if (fld->type == T_STRING && fld->f->default_value != NULL)	/* protobuf-c fills in the default */
			str_printf(&o, "(m->%s != NULL && !protobuf_c_validate_is_default(&%s__descriptor, %d, m->%s))",
				   fld->cname, fld->msg->lower, fld->number, fld->cname);
		else
			str_printf(&o, "m->%s != NULL", fld->cname);
		break;
	case P_REPEATED:
	case P_MAP:
		str_printf(&o, "m->n_%s != 0", fld->cname);
		break;
	default:
		str_puts(&o, "1");
		break;
	}
	return o.p;
}

/* "this field is zero" (implicit presence; also lists and maps) */
static char *
zero_expr(const Field *fld)
{
	Str o = { 0 };

	if (fld->pres == P_REPEATED || fld->pres == P_MAP) {
		str_printf(&o, "m->n_%s == 0", fld->cname);
		return o.p;
	}
	switch (fld->type) {
	case T_STRING:
		str_printf(&o, "m->%s == NULL || m->%s[0] == 0", fld->cname, fld->cname);
		break;
	case T_BYTES:
		str_printf(&o, "m->%s.len == 0", fld->cname);
		break;
	case T_MESSAGE:
	case T_GROUP:
		str_printf(&o, "m->%s == NULL", fld->cname);
		break;
	case T_BOOL:
		str_printf(&o, "!m->%s", fld->cname);
		break;
	default:
		str_printf(&o, "m->%s == 0", fld->cname);
		break;
	}
	return o.p;
}

static const char *
key_push(int type)
{
	switch (type) {
	case T_STRING: return "protobuf_c_validation_push_key_string(v, %s);";
	case T_BOOL: return "protobuf_c_validation_push_key_bool(v, %s);";
	case T_UINT32: case T_UINT64: case T_FIXED32: case T_FIXED64:
		return "protobuf_c_validation_push_key_uint(v, (uint64_t) %s);";
	default: return "protobuf_c_validation_push_key_int(v, (int64_t) %s);";
	}
}

static void
emit_field(Str *o, const Field *fld)
{
	const FieldRules *r = fld->rules;
	Str expr = { 0 };
	char *set, *zero;
	int ind = 1, in_set;
	/* a field that is always there (`required` of proto2) has no zero to ignore */
	int ignz = ignore_if_zero(r) && fld->pres != P_ALWAYS;

	if (ignore_always(r))
		return;
	if (r != NULL && (r->n_cel > 0 || r->n_cel_expression > 0))
		cel_unsupported(fld->msg->full_name);
	/* a message that has a validator is descended into even without rules */
	if (!rules_have_checks(r) &&
	    !(fld->type_msg != NULL && !fld->type_msg->is_map_entry && validatable(fld->type_msg)) &&
	    !(fld->pres == P_MAP && fld->value != NULL && fld->value->type_msg != NULL &&
	      validatable(fld->value->type_msg)))
		return;
	set = set_expr(fld);
	zero = zero_expr(fld);
	P(o, ind, "/* %s */", fld->f->name);
	P(o, ind, "{");
	ind++;
	P(o, ind, "protobuf_c_validation_push_name(v, \"%s\");", fld->f->name);
	/* does the field count: explicit presence only if set; the others always (unless zero is ignored) */
	{
		int explicit_ = fld->pres == P_ONEOF || fld->pres == P_HAS || fld->pres == P_PTR;

		in_set = 1;
		if (explicit_)
			P(o, ind, "if (%s) {", set);
		else if (ignz)
			P(o, ind, "if (!(%s)) {", zero);
		else if (r != NULL && r->has_required && r->required && fld->pres != P_ALWAYS) {
			/* implicit presence: zero is `required`'s failure, and the only one of the field */
			P(o, ind, "if (%s) {", zero);
			emit_fail(o, ind + 1, "required", "value is required");
			P(o, ind, "} else {");
		} else
			P(o, ind, "{");
		ind++;
		(void) in_set;
		if (explicit_ && r != NULL && r->has_required && r->required) {
			/* set: nothing more to say */
		}
		switch (fld->pres) {
		case P_REPEATED: {
			const Buf__Validate__RepeatedRules *rr =
				r != NULL && r->type_case == BUF__VALIDATE__FIELD_RULES__TYPE_REPEATED ? r->repeated : NULL;
			Value val;
			const FieldRules *items = rr != NULL ? rr->items : NULL;
			char msg[100];

			if (r != NULL && r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE__NOT_SET &&
			    r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE_REPEATED)
				die("%s.%s: rules for a single value on a repeated field (use `repeated`)",
				    fld->msg->full_name, fld->f->name);
			if (rr != NULL && rr->has_min_items) {
				P(o, ind, "if (m->n_%s < UINT64_C(%llu)) {", fld->cname, (unsigned long long) rr->min_items);
				snprintf(msg, sizeof msg, "must contain at least %llu item(s)", (unsigned long long) rr->min_items);
				emit_fail(o, ind + 1, "repeated.min_items", msg);
				P(o, ind, "}");
			}
			if (rr != NULL && rr->has_max_items) {
				P(o, ind, "if (m->n_%s > UINT64_C(%llu)) {", fld->cname, (unsigned long long) rr->max_items);
				snprintf(msg, sizeof msg, "must contain no more than %llu item(s)", (unsigned long long) rr->max_items);
				emit_fail(o, ind + 1, "repeated.max_items", msg);
				P(o, ind, "}");
			}
			if (rr != NULL && rr->has_unique && rr->unique) {
				const char *fn = NULL, *cast = "";

				switch (fld->type) {
				case T_INT32: case T_SINT32: case T_SFIXED32: fn = "i32"; break;
				case T_ENUM: fn = "i32"; cast = "(const int32_t *) "; break;
				case T_UINT32: case T_FIXED32: fn = "u32"; break;
				case T_INT64: case T_SINT64: case T_SFIXED64: fn = "i64"; break;
				case T_UINT64: case T_FIXED64: fn = "u64"; break;
				case T_FLOAT: fn = "f32"; break;
				case T_DOUBLE: fn = "f64"; break;
				case T_BOOL: fn = "bool"; break;
				case T_STRING: fn = "string"; break;
				case T_BYTES: fn = "bytes"; break;
				default:
					die("%s.%s: repeated.unique on a repeated field of messages", fld->msg->full_name, fld->f->name);
				}
				P(o, ind, "if (!protobuf_c_validate_unique_%s(%sm->%s, m->n_%s)) {", fn, cast, fld->cname, fld->cname);
				emit_fail(o, ind + 1, "repeated.unique", "repeated value must contain unique items");
				P(o, ind, "}");
			}
			if (items != NULL || (fld->type_msg != NULL && validatable(fld->type_msg))) {
				Str e = { 0 };

				str_printf(&e, "m->%s[i]", fld->cname);
				val.type = fld->type;
				val.expr = e.p;
				val.msg = fld->type_msg;
				val.en = fld->type_enum;
				P(o, ind, "{");
				P(o, ind + 1, "size_t i;");
				P(o, ind + 1, "for (i = 0; i < m->n_%s; i++) {", fld->cname);
				P(o, ind + 2, "protobuf_c_validation_push_index(v, i);");
				rule_prefix = "repeated.items.";
				emit_value(o, ind + 2, fld, &val, items, 1);
				rule_prefix = "";
				P(o, ind + 2, "protobuf_c_validation_pop(v);");
				P(o, ind + 1, "}");
				P(o, ind, "}");
			}
			break;
		}
		case P_MAP: {
			const Buf__Validate__MapRules *mr =
				r != NULL && r->type_case == BUF__VALIDATE__FIELD_RULES__TYPE_MAP ? r->map : NULL;
			char msg[100];

			if (r != NULL && r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE__NOT_SET &&
			    r->type_case != BUF__VALIDATE__FIELD_RULES__TYPE_MAP)
				die("%s.%s: rules for a single value on a map field (use `map`)",
				    fld->msg->full_name, fld->f->name);
			if (mr != NULL && mr->has_min_pairs) {
				P(o, ind, "if (m->n_%s < UINT64_C(%llu)) {", fld->cname, (unsigned long long) mr->min_pairs);
				snprintf(msg, sizeof msg, "map must be at least %llu entries", (unsigned long long) mr->min_pairs);
				emit_fail(o, ind + 1, "map.min_pairs", msg);
				P(o, ind, "}");
			}
			if (mr != NULL && mr->has_max_pairs) {
				P(o, ind, "if (m->n_%s > UINT64_C(%llu)) {", fld->cname, (unsigned long long) mr->max_pairs);
				snprintf(msg, sizeof msg, "map must be at most %llu entries", (unsigned long long) mr->max_pairs);
				emit_fail(o, ind + 1, "map.max_pairs", msg);
				P(o, ind, "}");
			}
			if ((mr != NULL && (mr->keys != NULL || mr->values != NULL)) ||
			    (fld->value != NULL && fld->value->type_msg != NULL && validatable(fld->value->type_msg))) {
				Str ke = { 0 }, ve = { 0 };
				Value kv, vv;

				str_printf(&ke, "m->%s[i]->key", fld->cname);
				str_printf(&ve, "m->%s[i]->value", fld->cname);
				kv.type = fld->key->type; kv.expr = ke.p; kv.msg = NULL; kv.en = fld->key->type_enum;
				vv.type = fld->value->type; vv.expr = ve.p; vv.msg = fld->value->type_msg; vv.en = fld->value->type_enum;
				P(o, ind, "{");
				P(o, ind + 1, "size_t i;");
				P(o, ind + 1, "for (i = 0; i < m->n_%s; i++) {", fld->cname);
				{
					Str push = { 0 };

					str_printf(&push, key_push(fld->key->type), ke.p);
					P(o, ind + 2, "%s", push.p);
				}
				if (mr != NULL && mr->keys != NULL) {
					P(o, ind + 2, "protobuf_c_validation_set_for_key(v, 1);");
					rule_prefix = "map.keys.";
					emit_value(o, ind + 2, fld, &kv, mr->keys, 1);
					rule_prefix = "";
					P(o, ind + 2, "protobuf_c_validation_set_for_key(v, 0);");
				}
				rule_prefix = "map.values.";
				emit_value(o, ind + 2, fld, &vv, mr != NULL ? mr->values : NULL, 1);
				rule_prefix = "";
				P(o, ind + 2, "protobuf_c_validation_pop(v);");
				P(o, ind + 1, "}");
				P(o, ind, "}");
			}
			break;
		}
		default: {
			Value val;

			expr.n = 0;
			str_printf(&expr, "m->%s", fld->cname);
			val.type = fld->type;
			val.expr = expr.p;
			val.msg = fld->type_msg;
			val.en = fld->type_enum;
			emit_value(o, ind, fld, &val, r, 0);
			break;
		}
		}
		ind--;
		P(o, ind, "}");
		/* `required`: not there (explicit), or zero (implicit, lists and maps) */
		if (r != NULL && r->has_required && r->required) {
			if (explicit_) {
				P(o, ind, "else {");
				emit_fail(o, ind + 1, "required", "value is required");
				P(o, ind, "}");
			}
		}
	}
	P(o, ind, "protobuf_c_validation_pop(v);");
	ind--;
	P(o, ind, "}");
	free(set);
	free(zero);
}

/* ------------------------------------------------------------------ */
/* which messages have a validator */

static int
in_message_oneof(Msg *m, const char *field_name)
{
	Buf__Validate__MessageRules *mr = message_rules_of(m->d);
	size_t i, k;

	for (i = 0; mr != NULL && i < mr->n_oneof; i++)
		for (k = 0; k < mr->oneof[i]->n_fields; k++)
			if (strcmp(mr->oneof[i]->fields[k], field_name) == 0)
				return 1;
	return 0;
}

static Field *
fields_of(Msg *m, size_t *n_out)
{
	size_t n = m->d->n_field, i;
	Field *f = xmalloc(n * sizeof *f);

	for (i = 0; i < n; i++) {
		classify(m, m->d->field[i], &f[i]);
		/* a field named in a message oneof is ignored when zero, unless it says otherwise */
		if (in_message_oneof(m, m->d->field[i]->name) && (f[i].rules == NULL || !f[i].rules->has_ignore)) {
			if (f[i].rules == NULL) {
				f[i].rules = xmalloc(sizeof *f[i].rules);
				buf__validate__field_rules__init(f[i].rules);
			}
			f[i].rules->has_ignore = 1;
			f[i].rules->ignore = BUF__VALIDATE__IGNORE__IGNORE_IF_ZERO_VALUE;
		}
		if (f[i].pres == P_MAP && f[i].type_msg != NULL && f[i].type_msg->d->n_field == 2) {
			Field *kv = xmalloc(2 * sizeof *kv);

			classify(f[i].type_msg, f[i].type_msg->d->field[0], &kv[0]);
			classify(f[i].type_msg, f[i].type_msg->d->field[1], &kv[1]);
			f[i].key = &kv[0];
			f[i].value = &kv[1];
		}
	}
	*n_out = n;
	return f;
}

/* does it check something of itself (rules), apart from what is in it */
static int
has_own_rules(Msg *m)
{
	size_t n, i, k;
	Field *f = fields_of(m, &n);
	Buf__Validate__MessageRules *mr = message_rules_of(m->d);
	int yes = 0;

	if (mr != NULL && (mr->n_oneof > 0 || mr->n_cel > 0 || mr->n_cel_expression > 0))
		yes = 1;
	for (k = 0; k < m->d->n_oneof_decl && !yes; k++) {
		Buf__Validate__OneofRules *orr = oneof_rules_of(m->d->oneof_decl[k]);

		if (orr != NULL && orr->has_required && orr->required)
			yes = 1;
	}
	for (i = 0; i < n && !yes; i++)
		if (rules_have_checks(f[i].rules))
			yes = 1;
	return yes;
}

static int
validatable(const Msg *m)
{
	return m->validatable && m->needs;
}

static void
compute_needs(void)
{
	size_t i;
	int changed = 1;

	for (i = 0; i < n_msgs; i++) {
		Msg *m = msgs[i];

		m->validatable = !m->is_map_entry && (m->generated || in_list(param_validated, m->file->name));
		m->needs = m->validatable && has_own_rules(m);
	}
	while (changed) {
		changed = 0;
		for (i = 0; i < n_msgs; i++) {
			Msg *m = msgs[i];
			size_t n, k;
			Field *f;

			if (m->needs || !m->validatable)
				continue;
			f = fields_of(m, &n);
			for (k = 0; k < n; k++) {
				const Msg *t = f[k].pres == P_MAP && f[k].value != NULL ? f[k].value->type_msg : f[k].type_msg;

				if (t != NULL && !t->is_map_entry && t->validatable && t->needs && !ignore_always(f[k].rules)) {
					m->needs = 1;
					changed = 1;
					break;
				}
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* a message's function */

static void
emit_message_oneof_rules(Str *o, Msg *m, Field *f, size_t n_f, Buf__Validate__MessageRules *mr)
{
	size_t i, k;

	for (i = 0; mr != NULL && i < mr->n_oneof; i++) {
		const Buf__Validate__MessageOneofRule *rule = mr->oneof[i];
		Str set_all = { 0 }, names = { 0 };
		size_t found = 0;

		if (rule->n_fields == 0)
			die("at least one field must be specified in oneof rule for the message %s", m->full_name);
		for (k = 0; k < rule->n_fields; k++) {
			size_t j;

			for (j = 0; j < k; j++)
				if (strcmp(rule->fields[j], rule->fields[k]) == 0)
					die("duplicate %s in oneof rule for the message %s", rule->fields[k], m->full_name);
		}

		P(o, 1, "{");
		P(o, 2, "int n_set = 0;");
		for (k = 0; k < rule->n_fields; k++) {
			size_t j;
			int ok = 0;

			for (j = 0; j < n_f; j++)
				if (strcmp(f[j].f->name, rule->fields[k]) == 0) {
					char *expr = f[j].pres == P_ONEOF || f[j].pres == P_HAS || f[j].pres == P_PTR
						? set_expr(&f[j]) : NULL;
					char *nz = expr == NULL ? zero_expr(&f[j]) : NULL;

					if (expr != NULL)
						P(o, 2, "if (%s) n_set++;", expr);
					else
						P(o, 2, "if (!(%s)) n_set++;", nz);
					ok = 1;
					found++;
					break;
				}
			if (!ok)
				die("%s: message.oneof names a field that is not there: %s", m->full_name, rule->fields[k]);
			str_printf(&names, "%s%s", k ? ", " : "", rule->fields[k]);
		}
		(void) set_all;
		(void) found;
		/* the rule is of the message: no path of a rule in FieldRules */
		P(o, 2, "if (n_set > 1) {");
		{
			char msg[400], *lit;

			snprintf(msg, sizeof msg, "only one of %s can be set", names.p);
			lit = c_literal(msg, strlen(msg));
			P(o, 3, "protobuf_c_validation_add(v, \"message.oneof\", \"\", %s);", lit);
			P(o, 3, "if (protobuf_c_validation_stopped(v)) return -1;");
			free(lit);
		}
		P(o, 2, "}");
		if (rule->has_required && rule->required) {
			char msg[400], *lit;

			P(o, 2, "if (n_set == 0) {");
			snprintf(msg, sizeof msg, "one of %s must be set", names.p);
			lit = c_literal(msg, strlen(msg));
			P(o, 3, "protobuf_c_validation_add(v, \"message.oneof\", \"\", %s);", lit);
			P(o, 3, "if (protobuf_c_validation_stopped(v)) return -1;");
			free(lit);
			P(o, 2, "}");
		}
		P(o, 1, "}");
	}
}

static void
emit_message(Str *o, Msg *m)
{
	size_t n, i, k;
	Field *f = fields_of(m, &n);
	Buf__Validate__MessageRules *mr = message_rules_of(m->d);

	if (mr != NULL && (mr->n_cel > 0 || mr->n_cel_expression > 0))
		cel_unsupported(m->full_name);
	P(o, 0, "int %s__validate(const %s *m, ProtobufCValidation *v)", m->lower, m->c_name);
	P(o, 0, "{");
	P(o, 1, "size_t before = protobuf_c_validation_n_violations(v);");
	P(o, 1, "if (m == NULL)");
	P(o, 2, "return 0;");
	emit_message_oneof_rules(o, m, f, n, mr);
	for (i = 0; i < n; i++)
		emit_field(o, &f[i]);
	for (k = 0; k < m->d->n_oneof_decl; k++) {
		Buf__Validate__OneofRules *orr = oneof_rules_of(m->d->oneof_decl[k]);
		char *l;

		if (orr != NULL && orr->has_required && orr->required) {
			Str msg = { 0 };

			/* a oneof of the proto, not the synthetic one of a proto3 optional */
			l = camel_to_lower(m->d->oneof_decl[k]->name);
			P(o, 1, "if (m->%s_case == 0) {", l);
			P(o, 2, "protobuf_c_validation_push_name(v, \"%s\");", m->d->oneof_decl[k]->name);
			str_puts(&msg, "exactly one field is required in oneof");
			{
				char *lit = c_literal(msg.p, strlen(msg.p));

				/* no rule path: the rule is of the oneof, not of a field */
				P(o, 2, "protobuf_c_validation_add(v, \"required\", \"\", %s);", lit);
				P(o, 2, "if (protobuf_c_validation_stopped(v)) return -1;");
				free(lit);
			}
			P(o, 2, "protobuf_c_validation_pop(v);");
			P(o, 1, "}");
		}
	}
	P(o, 1, "return protobuf_c_validation_n_violations(v) == before ? 0 : -1;");
	P(o, 0, "}");
	P(o, 0, "");
}

/* ------------------------------------------------------------------ */
/* files */

static void
for_each_validatable(FileDesc *file, void (*fn)(Msg *, void *), void *arg)
{
	size_t i;

	for (i = 0; i < n_msgs; i++)
		if (msgs[i]->file == file && validatable(msgs[i]))
			fn(msgs[i], arg);
}

static void
decl_fn(Msg *m, void *arg)
{
	P((Str *) arg, 0, "int %s__validate(const %s *message, ProtobufCValidation *v);", m->lower, m->c_name);
}

static void
body_fn(Msg *m, void *arg)
{
	Str piece = { 0 };
	jmp_buf jb;

	if (!broken_as_errors) {
		emit_message((Str *) arg, m);
		return;
	}
	/* rules that are wrong: the validator says so (rule id `!rules`), as an error of the schema */
	recover_to = &jb;
	if (setjmp(jb) == 0) {
		emit_message(&piece, m);
		recover_to = NULL;
		str_puts((Str *) arg, piece.p != NULL ? piece.p : "");
	} else {
		char *lit = c_literal(recover_msg, strlen(recover_msg));

		recover_to = NULL;
		rule_prefix = "";
		P((Str *) arg, 0, "int %s__validate(const %s *m, ProtobufCValidation *v)", m->lower, m->c_name);
		P((Str *) arg, 0, "{");
		P((Str *) arg, 1, "(void) m;");
		P((Str *) arg, 1, "protobuf_c_validation_add(v, \"!rules\", \"!rules\", %s);", lit);
		P((Str *) arg, 1, "return -1;");
		P((Str *) arg, 0, "}");
		P((Str *) arg, 0, "");
		free(lit);
	}
}

static void
table_fn(Msg *m, void *arg)
{
	P((Str *) arg, 1, "{ &%s__descriptor, (ProtobufCValidateFn) %s__validate },", m->lower, m->lower);
}

static size_t table_count;

static void
count_fn(Msg *m, void *arg)
{
	(void) m; (void) arg;
	table_count++;
}

static FileDesc *
find_file(const char *name, FileDesc **files, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(files[i]->name, name) == 0)
			return files[i];
	return NULL;
}

static Google__Protobuf__Compiler__CodeGeneratorResponse__File *
new_file(const char *name, const char *content)
{
	Google__Protobuf__Compiler__CodeGeneratorResponse__File *f = xmalloc(sizeof *f);

	google__protobuf__compiler__code_generator_response__file__init(f);
	f->name = xstrdup(name);
	f->content = xstrdup(content);
	return f;
}

static void
generate_file(FileDesc *file, FileDesc **all, size_t n_all,
	      Google__Protobuf__Compiler__CodeGeneratorResponse__File **out)
{
	Str h = { 0 }, c = { 0 }, name = { 0 };
	char *base = strip_proto(file->name), *ident = filename_identifier(base);
	char *guard = filename_identifier(file->name);
	const char *slash = strrchr(base, '/');
	size_t i;

	if (file_has_c_package(file))
		die("%s: the file option c_package is not supported by protoc-gen-c-validate", file->name);
	P(&h, 0, "/* Generated by protoc-gen-c-validate from: %s. DO NOT EDIT! */", file->name);
	P(&h, 0, "#ifndef PROTOBUF_C_VALIDATE_%s_INCLUDED", guard);
	P(&h, 0, "#define PROTOBUF_C_VALIDATE_%s_INCLUDED", guard);
	P(&h, 0, "");
	P(&h, 0, "#include \"%s.pb-c.h\"", base);
	P(&h, 0, "#include <protobuf-c-validate/protobuf-c-validate.h>");
	for (i = 0; i < file->n_dependency; i++) {
		FileDesc *dep = find_file(file->dependency[i], all, n_all);

		if (dep != NULL && (in_list(param_validated, dep->name) || dep_generated(dep))) {
			char *b = strip_proto(dep->name);

			P(&h, 0, "#include \"%s.validate.pb-c.h\"", b);
		}
	}
	P(&h, 0, "");
	P(&h, 0, "PROTOBUF_C__BEGIN_DECLS");
	P(&h, 0, "");
	for_each_validatable(file, decl_fn, &h);
	P(&h, 0, "");
	P(&h, 0, "/* the validators of this file, by message type */");
	P(&h, 0, "extern const ProtobufCValidatorEntry %s__validators[];", ident);
	P(&h, 0, "extern const size_t %s__n_validators;", ident);
	P(&h, 0, "");
	P(&h, 0, "PROTOBUF_C__END_DECLS");
	P(&h, 0, "");
	P(&h, 0, "#endif");

	P(&c, 0, "/* Generated by protoc-gen-c-validate from: %s. DO NOT EDIT! */", file->name);
	P(&c, 0, "#include <math.h>");
	P(&c, 0, "#include <stdint.h>");
	P(&c, 0, "#include <string.h>");
	P(&c, 0, "");
	P(&c, 0, "#include \"%s.validate.pb-c.h\"", slash != NULL ? slash + 1 : base);
	P(&c, 0, "");
	for_each_validatable(file, body_fn, &c);
	table_count = 0;
	for_each_validatable(file, count_fn, NULL);
	P(&c, 0, "const ProtobufCValidatorEntry %s__validators[] = {", ident);
	for_each_validatable(file, table_fn, &c);
	P(&c, 1, "{ NULL, NULL }");
	P(&c, 0, "};");
	P(&c, 0, "const size_t %s__n_validators = %zu;", ident, table_count);

	str_printf(&name, "%s.validate.pb-c.h", base);
	out[0] = new_file(name.p, h.p);
	name.n = 0;
	str_printf(&name, "%s.validate.pb-c.c", base);
	out[1] = new_file(name.p, c.p);
}

/* is `dep` one of the files that this run generates? */
static FileDesc **gen_files;
static size_t n_gen;

static int
dep_generated(FileDesc *dep)
{
	size_t i;

	for (i = 0; i < n_gen; i++)
		if (gen_files[i] == dep)
			return 1;
	return 0;
}

int
main(void)
{
	Google__Protobuf__Compiler__CodeGeneratorRequest *req;
	Google__Protobuf__Compiler__CodeGeneratorResponse rsp =
		GOOGLE__PROTOBUF__COMPILER__CODE_GENERATOR_RESPONSE__INIT;
	Google__Protobuf__Compiler__CodeGeneratorResponse__File **files;
	uint8_t *in = NULL, *out;
	size_t n_in = 0, cap = 0, len, i;
	ssize_t got;

	for (;;) {
		if (n_in == cap) {
			cap = cap ? cap * 2 : 65536;
			in = realloc(in, cap);
			if (in == NULL)
				return 1;
		}
		got = read(0, in + n_in, cap - n_in);
		if (got < 0)
			return 1;
		if (got == 0)
			break;
		n_in += (size_t) got;
	}
	req = google__protobuf__compiler__code_generator_request__unpack(NULL, n_in, in);
	if (req == NULL) {
		fputs("protoc-gen-c-validate: cannot read the request\n", stderr);
		return 1;
	}
	/* parameter: skip_cel, skip_unsupported, validated=a.proto;b.proto (comma separated) */
	if (req->parameter != NULL) {
		char *p = xstrdup(req->parameter), *tok = p;

		while (tok != NULL && *tok != 0) {
			char *comma = strchr(tok, ',');

			if (comma != NULL)
				*comma++ = 0;
			if (strcmp(tok, "skip_cel") == 0)
				skip_cel = 1;
			else if (strcmp(tok, "skip_unsupported") == 0)
				skip_unsupported = 1;
			else if (strcmp(tok, "broken_as_errors") == 0)
				broken_as_errors = 1;
			else if (strncmp(tok, "validated=", 10) == 0)
				param_validated = xstrdup(tok + 10);
			else if (tok[0] != 0)
				die("unknown parameter `%s` (skip_cel, skip_unsupported, broken_as_errors, validated=a.proto;b.proto)", tok);
			tok = comma;
		}
	}
	for (i = 0; i < req->n_proto_file; i++)
		collect_file(req->proto_file[i]);
	gen_files = xmalloc(req->n_file_to_generate * sizeof *gen_files);
	for (i = 0; i < req->n_file_to_generate; i++) {
		FileDesc *f = find_file(req->file_to_generate[i], req->proto_file, req->n_proto_file);
		size_t j;

		if (f == NULL)
			die("the file %s is not in the request", req->file_to_generate[i]);
		gen_files[n_gen++] = f;
		for (j = 0; j < n_msgs; j++)
			if (msgs[j]->file == f)
				msgs[j]->generated = 1;
	}
	compute_needs();
	files = xmalloc(2 * req->n_file_to_generate * sizeof *files);
	for (i = 0; i < req->n_file_to_generate; i++)
		generate_file(gen_files[i], req->proto_file, req->n_proto_file, &files[2 * i]);
	rsp.has_supported_features = 1;
	rsp.supported_features = 1 | 2;		/* proto3 optional, editions */
	rsp.has_minimum_edition = 1;
	rsp.minimum_edition = GOOGLE__PROTOBUF__EDITION__EDITION_PROTO2;
	rsp.has_maximum_edition = 1;
	rsp.maximum_edition = GOOGLE__PROTOBUF__EDITION__EDITION_2023;
	rsp.n_file = 2 * req->n_file_to_generate;
	rsp.file = files;
	len = google__protobuf__compiler__code_generator_response__get_packed_size(&rsp);
	out = xmalloc(len);
	google__protobuf__compiler__code_generator_response__pack(&rsp, out);
	fwrite(out, 1, len, stdout);
	return 0;
}
