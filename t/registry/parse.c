/*
 * Tests for the .proto parser of the registry. The main test: parse the very
 * .proto files that protoc-gen-c has made code for, and check that the
 * descriptors agree field by field, and that messages made with one kind
 * of descriptor are the same messages with the other.
 */

#include "t/test-assert.h"
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <protobuf-c-grpc/protobuf-c-json.h>
#include <protobuf-c-grpc/protobuf-c-registry.h>
#include "t/formats/json.pb-c.h"
#include "t/registry/parse-proto2.pb-c.h"

static char ctx[200];

#undef test_assert	/* this file prints its context too */
#define test_assert(x) do { if (!(x)) { fprintf(stderr, "FAIL [%s] %s (%s:%d)\n", ctx, #x, __FILE__, __LINE__); abort(); } } while (0)

#ifndef SRCDIR
#define SRCDIR "."
#endif

static char *
read_file(const char *name, size_t *len)
{
	char path[512];
	FILE *fp;
	char *buf;
	long n;

	snprintf(path, sizeof path, "%s/%s", SRCDIR, name);
	fp = fopen(path, "rb");
	if (fp == NULL) {
		fprintf(stderr, "cannot open %s\n", path);
		exit(1);
	}
	fseek(fp, 0, SEEK_END);
	n = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	buf = malloc((size_t) n + 1);
	test_assert(fread(buf, 1, (size_t) n, fp) == (size_t) n);
	buf[n] = '\0';
	fclose(fp);
	*len = (size_t) n;
	return buf;
}

static int
str_equal(const char *a, const char *b)
{
	if (a == NULL || b == NULL)
		return a == b;
	return strcmp(a, b) == 0;
}

/* ---- descriptors against descriptors ---- */

/* The JSON name of a field, as the JSON code has it: the one in ext, or else
 * the lowerCamelCase name that protoc derives (generated code leaves out that). */
static const char *
effective_json_name(const ProtobufCFieldDescriptor *f, char *buf)
{
	const char *n;
	char *o = buf;
	int up = 0;

	if (f->ext != NULL && f->ext->struct_size >= offsetof(ProtobufCFieldDescriptorExt, json_name) +
						      sizeof f->ext->json_name &&
	    f->ext->json_name != NULL)
		return f->ext->json_name;
	for (n = f->name; *n != '\0'; n++) {
		if (*n == '_') {
			up = 1;
			continue;
		}
		*o++ = up && *n >= 'a' && *n <= 'z' ? (char) (*n - 'a' + 'A') : *n;
		up = 0;
	}
	*o = '\0';
	return buf;
}

/* The features that apply to a field: its own, or else its message's. */
static const ProtobufCFeatures *
effective_features(const ProtobufCFieldDescriptor *f, const ProtobufCMessageDescriptor *m)
{
	if (f->ext != NULL && f->ext->struct_size >= offsetof(ProtobufCFieldDescriptorExt, features) +
						      sizeof f->ext->features &&
	    f->ext->features != NULL)
		return f->ext->features;
	return m->features;
}

/* Generated code records a field's features only where they differ from the
 * message's (not counting field presence and the encoding of repeated fields,
 * which the label and the packed flag say): so only the others are compared. */
static void
same_field_features(const ProtobufCFeatures *a, const ProtobufCFeatures *b)
{
	test_assert(a != NULL && b != NULL);
	test_assert(a->enum_type == b->enum_type);
	test_assert(a->utf8_validation == b->utf8_validation);
	test_assert(a->message_encoding == b->message_encoding);
	test_assert(a->json_format == b->json_format);
}

static void
same_features(const ProtobufCFeatures *a, const ProtobufCFeatures *b)
{
	test_assert(a != NULL && b != NULL);
	test_assert(a->field_presence == b->field_presence);
	test_assert(a->enum_type == b->enum_type);
	test_assert(a->repeated_field_encoding == b->repeated_field_encoding);
	test_assert(a->utf8_validation == b->utf8_validation);
	test_assert(a->message_encoding == b->message_encoding);
	test_assert(a->json_format == b->json_format);
}

static void
same_default(const ProtobufCFieldDescriptor *g, const ProtobufCFieldDescriptor *d)
{
	if (g->default_value == NULL) {
		/* a proto2 enum without a default has its first value as the
		 * default (what the C structure of generated code starts with) */
		test_assert(d->default_value == NULL || d->type == PROTOBUF_C_TYPE_ENUM);
		return;
	}
	test_assert(d->default_value != NULL);
	switch (g->type) {
	case PROTOBUF_C_TYPE_STRING:
		test_assert(strcmp(g->default_value, d->default_value) == 0);
		break;
	case PROTOBUF_C_TYPE_BYTES: {
		const ProtobufCBinaryData *a = g->default_value, *b = d->default_value;

		test_assert(a->len == b->len && memcmp(a->data, b->data, a->len) == 0);
		break;
	}
	case PROTOBUF_C_TYPE_INT64: case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_SFIXED64: case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_FIXED64: case PROTOBUF_C_TYPE_DOUBLE:
		test_assert(memcmp(g->default_value, d->default_value, 8) == 0);
		break;
	case PROTOBUF_C_TYPE_BOOL:
		test_assert(!*(const protobuf_c_boolean *) g->default_value ==
		       !*(const protobuf_c_boolean *) d->default_value);
		break;
	default:
		test_assert(memcmp(g->default_value, d->default_value, 4) == 0);
	}
}

static void
same_message_descriptor(const ProtobufCMessageDescriptor *g,
			const ProtobufCMessageDescriptor *d)
{
	unsigned i;

	snprintf(ctx, sizeof ctx, "%s", g->name);
	test_assert(d->magic == g->magic);
	test_assert(strcmp(g->name, d->name) == 0);
	test_assert(strcmp(g->short_name, d->short_name) == 0);
	test_assert(strcmp(g->c_name, d->c_name) == 0);
	test_assert(str_equal(g->package_name, d->package_name));
	same_features(g->features, d->features);
	test_assert(g->n_fields == d->n_fields);
	for (i = 0; i < g->n_fields; i++) {
		const ProtobufCFieldDescriptor *gf = &g->fields[i], *df = &d->fields[i];

		snprintf(ctx, sizeof ctx, "%s.%s", g->name, gf->name);
		test_assert(strcmp(gf->name, df->name) == 0);
		test_assert(gf->id == df->id);
		test_assert(gf->label == df->label);
		test_assert(gf->type == df->type);
		test_assert(gf->flags == df->flags);
		test_assert((gf->quantifier_offset == 0) == (df->quantifier_offset == 0));
		{
			char gb[256], db[256];

			test_assert(str_equal(effective_json_name(gf, gb), effective_json_name(df, db)));
		}
		if (gf->type == PROTOBUF_C_TYPE_MESSAGE)
			test_assert(strcmp(((const ProtobufCMessageDescriptor *) gf->descriptor)->name,
				      ((const ProtobufCMessageDescriptor *) df->descriptor)->name) == 0);
		if (gf->type == PROTOBUF_C_TYPE_ENUM)
			test_assert(strcmp(((const ProtobufCEnumDescriptor *) gf->descriptor)->name,
				      ((const ProtobufCEnumDescriptor *) df->descriptor)->name) == 0);
		same_default(gf, df);
		same_field_features(effective_features(gf, g), effective_features(df, d));
		test_assert(g->fields_sorted_by_name[i] == d->fields_sorted_by_name[i]);
	}
	test_assert(g->n_field_ranges == d->n_field_ranges);
	for (i = 0; i < g->n_field_ranges + (g->n_fields > 0); i++) {
		test_assert(g->field_ranges[i].start_value == d->field_ranges[i].start_value ||
		       i == g->n_field_ranges);
		test_assert(g->field_ranges[i].orig_index == d->field_ranges[i].orig_index);
	}
}

static void
same_enum_descriptor(const ProtobufCEnumDescriptor *g, const ProtobufCEnumDescriptor *d)
{
	unsigned i;

	test_assert(d->magic == g->magic);
	test_assert(strcmp(g->name, d->name) == 0);
	test_assert(strcmp(g->short_name, d->short_name) == 0);
	test_assert(strcmp(g->c_name, d->c_name) == 0);
	test_assert(str_equal(g->package_name, d->package_name));
	same_features(g->features, d->features);
	test_assert(g->n_values == d->n_values);
	for (i = 0; i < g->n_values; i++) {
		test_assert(strcmp(g->values[i].name, d->values[i].name) == 0);
		test_assert(strcmp(g->values[i].c_name, d->values[i].c_name) == 0);
		test_assert(g->values[i].value == d->values[i].value);
	}
	test_assert(g->n_value_names == d->n_value_names);
	for (i = 0; i < g->n_value_names; i++) {
		test_assert(strcmp(g->values_by_name[i].name, d->values_by_name[i].name) == 0);
		test_assert(g->values_by_name[i].index == d->values_by_name[i].index);
	}
	test_assert(g->n_value_ranges == d->n_value_ranges);
	for (i = 0; i < g->n_value_ranges; i++) {
		test_assert(g->value_ranges[i].start_value == d->value_ranges[i].start_value);
		test_assert(g->value_ranges[i].orig_index == d->value_ranges[i].orig_index);
	}
	/* the lookups work */
	for (i = 0; i < g->n_value_names; i++) {
		const ProtobufCEnumValue *a =
			protobuf_c_enum_descriptor_get_value_by_name(g, g->values_by_name[i].name);
		const ProtobufCEnumValue *b =
			protobuf_c_enum_descriptor_get_value_by_name(d, g->values_by_name[i].name);

		test_assert(a != NULL && b != NULL && a->value == b->value);
	}
	for (i = 0; i < g->n_values; i++)
		test_assert(protobuf_c_enum_descriptor_get_value(d, g->values[i].value) != NULL);
}

/* The parsed descriptors of `text` against those of generated code: the
 * registry `gen` has the generated ones. */
static void
compare_with_generated(ProtobufCRegistry *gen, ProtobufCRegistry *dyn, const char *text,
		       size_t len, size_t n_messages, size_t n_enums)
{
	ProtobufCRegistryResult r;
	size_t i;

	if (!protobuf_c_registry_parse_proto_string(dyn, len, text, NULL, &r))
		fprintf(stderr, "parse error %d at %zu:%zu: %s\n", (int) r.code, r.line, r.column, r.message);
	test_assert(r.code == PROTOBUF_C_REGISTRY_OK && r.line == 0 && r.message[0] == '\0');
	test_assert(r.n_messages == n_messages && r.n_enums == n_enums);
	for (i = 0; i < r.n_messages; i++) {
		const ProtobufCMessageDescriptor *g =
			protobuf_c_registry_find_message(gen, r.messages[i]->name);

		test_assert(g != NULL);
		test_assert(protobuf_c_registry_find_message(dyn, r.messages[i]->name) == r.messages[i]);
		same_message_descriptor(g, r.messages[i]);
	}
	for (i = 0; i < r.n_enums; i++) {
		const ProtobufCEnumDescriptor *g =
			protobuf_c_registry_find_enum(gen, r.enums[i]->name);

		test_assert(g != NULL);
		test_assert(protobuf_c_registry_find_enum(dyn, r.enums[i]->name) == r.enums[i]);
		same_enum_descriptor(g, r.enums[i]);
	}
	protobuf_c_registry_result_clear(&r);
	test_assert(r.code == 0 && r.messages == NULL && r.n_messages == 0);
}

/* ---- messages against messages ---- */

static void values_equal(const ProtobufCMessage *g, const ProtobufCMessage *d);

static void
value_equal(const ProtobufCFieldDescriptor *g, const void *gp,
	    const ProtobufCFieldDescriptor *d, const void *dp)
{
	switch (g->type) {
	case PROTOBUF_C_TYPE_STRING: {
		const char *a = *(const char *const *) gp, *b = *(const char *const *) dp;

		test_assert((a == NULL) == (b == NULL));
		test_assert(a == NULL || strcmp(a, b) == 0);
		break;
	}
	case PROTOBUF_C_TYPE_BYTES: {
		const ProtobufCBinaryData *a = gp, *b = dp;

		test_assert(a->len == b->len && (a->len == 0 || memcmp(a->data, b->data, a->len) == 0));
		break;
	}
	case PROTOBUF_C_TYPE_MESSAGE: {
		const ProtobufCMessage *a = *(const ProtobufCMessage *const *) gp,
				       *b = *(const ProtobufCMessage *const *) dp;

		test_assert((a == NULL) == (b == NULL));
		if (a != NULL)
			values_equal(a, b);
		break;
	}
	case PROTOBUF_C_TYPE_BOOL:
		test_assert(!*(const protobuf_c_boolean *) gp == !*(const protobuf_c_boolean *) dp);
		break;
	case PROTOBUF_C_TYPE_INT64: case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_SFIXED64: case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_FIXED64: case PROTOBUF_C_TYPE_DOUBLE:
		test_assert(memcmp(gp, dp, 8) == 0);
		break;
	default:
		test_assert(memcmp(gp, dp, 4) == 0);
	}
	(void) d;
}

static size_t
elt_size(ProtobufCType t)
{
	switch (t) {
	case PROTOBUF_C_TYPE_INT64: case PROTOBUF_C_TYPE_SINT64:
	case PROTOBUF_C_TYPE_SFIXED64: case PROTOBUF_C_TYPE_UINT64:
	case PROTOBUF_C_TYPE_FIXED64: case PROTOBUF_C_TYPE_DOUBLE:
		return 8;
	case PROTOBUF_C_TYPE_BYTES:
		return sizeof(ProtobufCBinaryData);
	case PROTOBUF_C_TYPE_STRING: case PROTOBUF_C_TYPE_MESSAGE:
		return sizeof(void *);
	case PROTOBUF_C_TYPE_BOOL:
		return sizeof(protobuf_c_boolean);
	default:
		return 4;
	}
}

/* Every member of two messages of the same type (one with a generated
 * descriptor, one with a parsed one) is the same. */
static void
values_equal(const ProtobufCMessage *g, const ProtobufCMessage *d)
{
	unsigned i;

	for (i = 0; i < g->descriptor->n_fields; i++) {
		const ProtobufCFieldDescriptor *gf = &g->descriptor->fields[i];
		const ProtobufCFieldDescriptor *df =
			protobuf_c_message_descriptor_get_field(d->descriptor, gf->id);
		const char *gp = (const char *) g + gf->offset;
		const char *dp = (const char *) d + df->offset;

		test_assert(df != NULL && strcmp(df->name, gf->name) == 0);
		if (gf->label == PROTOBUF_C_LABEL_REPEATED) {
			size_t gn = *(const size_t *) ((const char *) g + gf->quantifier_offset);
			size_t dn = *(const size_t *) ((const char *) d + df->quantifier_offset);
			size_t k, es = elt_size(gf->type);

			test_assert(gn == dn);
			for (k = 0; k < gn; k++)
				value_equal(gf, *(const char *const *) gp + k * es, df,
					    *(const char *const *) dp + k * es);
			continue;
		}
		if (gf->flags & PROTOBUF_C_FIELD_FLAG_ONEOF) {
			uint32_t gc = *(const uint32_t *) ((const char *) g + gf->quantifier_offset);
			uint32_t dc = *(const uint32_t *) ((const char *) d + df->quantifier_offset);

			test_assert(gc == dc);
			if (gc != gf->id)
				continue;
		} else if (gf->label == PROTOBUF_C_LABEL_OPTIONAL && gf->quantifier_offset != 0) {
			test_assert(!*(const protobuf_c_boolean *) ((const char *) g + gf->quantifier_offset) ==
			       !*(const protobuf_c_boolean *) ((const char *) d + df->quantifier_offset));
		}
		value_equal(gf, gp, df, dp);
	}
}

/* Whatever JSON text says, the bytes of the message as the generated
 * descriptor reads it. */
typedef struct {
	uint8_t *bytes;
	size_t len;
} Packed;

static protobuf_c_boolean
keep_packed(const ProtobufCMessage *m, void *data)
{
	Packed *p = data;

	p->len = protobuf_c_message_get_packed_size(m);
	p->bytes = malloc(p->len + 1);
	protobuf_c_message_pack(m, p->bytes);
	return 1;
}

static Packed
packed_from_json(const ProtobufCMessageDescriptor *desc, const char *json)
{
	Packed p = { NULL, 0 };
	ProtobufCJsonParserOptions o = PROTOBUF_C_JSON_PARSER_OPTIONS_INIT;
	ProtobufCJsonParser *r;

	o.descriptor = desc;
	o.on_message = keep_packed;
	o.user_data = &p;
	r = protobuf_c_json_parser_new(&o);
	test_assert(protobuf_c_json_parser_feed(r, json, strlen(json)) &&
	       protobuf_c_json_parser_finish(r));
	protobuf_c_json_parser_free(r);
	test_assert(p.bytes != NULL);
	return p;
}

#define TEST_PRETTY (1u << 30)

static char *
json_of(const ProtobufCMessage *m, unsigned flags)
{
	uint8_t pad[64];
	ProtobufCBufferSimple out = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);
	ProtobufCJsonPrintOptions o = PROTOBUF_C_JSON_PRINT_OPTIONS_INIT;
	char *rv;

	o.flags = flags & ~TEST_PRETTY;
	if (flags & TEST_PRETTY)
		o.format = PROTOBUF_C_JSON_PRINT_FORMAT_PRETTY;
	test_assert(protobuf_c_json_print(m, (ProtobufCBuffer *) &out, &o));
	rv = malloc(out.len + 1);
	memcpy(rv, out.data, out.len);
	rv[out.len] = '\0';
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&out);
	return rv;
}

/* A message, as bytes, is the same through a generated and a parsed
 * descriptor: unpack, values, pack, JSON in both directions. */
static void
same_message_both_ways(const ProtobufCMessageDescriptor *gdesc,
		       const ProtobufCMessageDescriptor *ddesc, const Packed *p)
{
	ProtobufCMessage *g = protobuf_c_message_unpack(gdesc, NULL, p->len, p->bytes);
	ProtobufCMessage *d = protobuf_c_message_unpack(ddesc, NULL, p->len, p->bytes);
	size_t n;
	uint8_t *again;
	char *gj, *dj;
	unsigned modes[] = { 0, TEST_PRETTY | PROTOBUF_C_JSON_PRINT_EMIT_DEFAULTS,
			     PROTOBUF_C_JSON_PRINT_PROTO_NAMES };
	size_t k;

	test_assert(g != NULL && d != NULL);
	test_assert(protobuf_c_message_check(d));
	values_equal(g, d);
	n = protobuf_c_message_get_packed_size(d);
	test_assert(n == p->len);
	again = malloc(n + 1);
	protobuf_c_message_pack(d, again);
	test_assert(memcmp(again, p->bytes, n) == 0);
	free(again);
	for (k = 0; k < 3; k++) {
		Packed back;
		char *dj2;

		gj = json_of(g, modes[k]);
		dj = json_of(d, modes[k]);
		test_assert(strcmp(gj, dj) == 0);
		/* and the JSON, read with the parsed descriptor, is the message */
		back = packed_from_json(ddesc, dj);
		test_assert(back.len == p->len && memcmp(back.bytes, p->bytes, p->len) == 0);
		dj2 = json_of(d, modes[k]);
		test_assert(strcmp(dj2, dj) == 0);
		free(dj2);
		free(back.bytes);
		free(gj);
		free(dj);
	}
	protobuf_c_message_free_unpacked(g, NULL);
	protobuf_c_message_free_unpacked(d, NULL);
}

static void
test_proto3_like_generated(void)
{
	static const char sample[] =
		"{\"i32\":-7,\"i64\":\"9007199254740993\",\"u32\":4294967295,\"u64\":\"1\","
		"\"s32\":-1,\"s64\":\"-1\",\"f32\":5,\"f64\":\"6\",\"sf32\":-5,\"sf64\":\"-6\","
		"\"flt\":0.1,\"dbl\":-1.5e300,\"flag\":true,\"str\":\"h\\u00e9llo\\n\","
		"\"data\":\"AQID\",\"color\":\"RED\",\"inner\":{\"name\":\"n\",\"value\":3},"
		"\"ints\":[1,2,-3],\"strs\":[\"a\",\"\"],\"inners\":[{},{\"value\":9}],"
		"\"colors\":[\"GREEN\",5],\"blobs\":[\"\",\"AA==\"],\"dbls\":[0.5,-2],"
		"\"counts\":{\"a\":1,\"b\":2},\"byId\":{\"7\":{\"name\":\"s\"},\"-1\":{}},"
		"\"flags\":{\"true\":\"y\",\"false\":\"n\"},\"nested\":{\"name\":\"z\"},"
		"\"snakeCaseName\":\"sc\",\"customName\":\"cn\"}";
	ProtobufCRegistry *gen = protobuf_c_registry_new(NULL);
	ProtobufCRegistry *dyn = protobuf_c_registry_new(NULL);
	ProtobufCRegistryResult r;
	size_t len;
	char *text = read_file("t/formats/json.proto", &len);
	const ProtobufCMessageDescriptor *dall;
	Packed p;

	test_assert(protobuf_c_registry_add_message_deep(gen, &json_test__all__descriptor));
	test_assert(protobuf_c_registry_add_message_deep(gen, &json_test__secret__descriptor));
	compare_with_generated(gen, dyn, text, len, 6, 1);
	dall = protobuf_c_registry_find_message(dyn, "json_test.All");
	test_assert(dall != NULL);

	p = packed_from_json(&json_test__all__descriptor, sample);
	same_message_both_ways(&json_test__all__descriptor, dall, &p);
	free(p.bytes);
	/* nothing at all */
	{
		Packed empty = { (uint8_t *) "", 0 };

		same_message_both_ways(&json_test__all__descriptor, dall, &empty);
	}
	{
		Packed secret = packed_from_json(&json_test__secret__descriptor,
			"{\"user\":\"u\",\"password\":\"p\",\"key\":\"AQ==\"}");

		same_message_both_ways(&json_test__secret__descriptor,
				       protobuf_c_registry_find_message(dyn, "json_test.Secret"),
				       &secret);
		free(secret.bytes);
	}
	(void) r;
	free(text);
	protobuf_c_registry_free(dyn);
	protobuf_c_registry_free(gen);
}

static void
test_proto2_like_generated(void)
{
	static const char sample[] =
		"{\"id\":7,\"name\":\"n\",\"packed\":[1,2,3],\"loose\":[4,5],\"tags\":[\"a\",\"b\"],"
		"\"levels\":[\"LOW\",\"HIGH\"],\"inner\":{\"lv\":\"ZERO\",\"kids\":[{\"kind\":\"B\"}]},"
		"\"byName\":{\"x\":{\"lv\":\"LOW\"}},\"blobs\":{\"5\":\"AQI=\"},\"num\":\"99\","
		"\"old\":1,\"CustomName\":\"cn\",\"snakeField\":\"sf\",\"kind\":\"B\"}";
	ProtobufCRegistry *gen = protobuf_c_registry_new(NULL);
	ProtobufCRegistry *dyn = protobuf_c_registry_new(NULL);
	size_t len;
	char *text = read_file("t/registry/parse-proto2.proto", &len);
	const ProtobufCMessageDescriptor *dshapes, *ddefaults;
	Packed p;

	test_assert(protobuf_c_registry_add_message_deep(gen, &pt2__shapes__descriptor));
	test_assert(protobuf_c_registry_add_message_deep(gen, &pt2__defaults__descriptor));
	compare_with_generated(gen, dyn, text, len, 6, 2);
	dshapes = protobuf_c_registry_find_message(dyn, "pt2.Shapes");
	ddefaults = protobuf_c_registry_find_message(dyn, "pt2.Defaults");
	test_assert(dshapes != NULL && ddefaults != NULL);

	p = packed_from_json(&pt2__shapes__descriptor, sample);
	same_message_both_ways(&pt2__shapes__descriptor, dshapes, &p);
	free(p.bytes);
	{
		Packed empty = { (uint8_t *) "", 0 };

		/* a required field is missing: unpack refuses it the same way */
		test_assert(protobuf_c_message_unpack(&pt2__shapes__descriptor, NULL, 0, empty.bytes) == NULL);
		test_assert(protobuf_c_message_unpack(dshapes, NULL, 0, empty.bytes) == NULL);
		/* all the defaults are the same, once a message is made */
		same_message_both_ways(&pt2__defaults__descriptor, ddefaults, &empty);
	}
	/* a freshly initialized message holds the defaults, in both */
	{
		Pt2__Defaults g = PT2__DEFAULTS__INIT;
		ProtobufCMessage *d = malloc(ddefaults->sizeof_message);

		protobuf_c_registry_message_init(ddefaults, d);
		values_equal(&g.base, d);
		free(d);
	}
	free(text);
	protobuf_c_registry_free(dyn);
	protobuf_c_registry_free(gen);
}

/* ---- small texts ---- */

typedef struct {
	long live, allocs, fail_after;
} Counter;

static void *
count_alloc(void *data, size_t size)
{
	Counter *c = data;

	if (c->fail_after >= 0 && c->allocs >= c->fail_after)
		return NULL;
	c->allocs++;
	c->live++;
	return malloc(size);
}

static void
count_free(void *data, void *p)
{
	Counter *c = data;

	if (p != NULL)
		c->live--;
	free(p);
}

static const ProtobufCRegistryParseOptions ignore_imports = {
	sizeof(ProtobufCRegistryParseOptions), 0, NULL, 1, NULL
};

/* Parse `text`; it must work. */
static void
parse_ok(ProtobufCRegistry *reg, const char *text, ProtobufCRegistryResult *r)
{
	ProtobufCRegistryResult local;

	if (r == NULL) {
		parse_ok(reg, text, &local);
		protobuf_c_registry_result_clear(&local);
		return;
	}
	/* some texts have imports that are not there, which is fine here */
	if (!protobuf_c_registry_parse_proto_string(reg, strlen(text), text, &ignore_imports, r))
		fprintf(stderr, "unexpected error %d at %zu:%zu: %s\ntext: %s\n", (int) r->code,
			r->line, r->column, r->message, text);
	test_assert(r->code == PROTOBUF_C_REGISTRY_OK && r->message[0] == '\0');
}

/* Parse `text`; it must fail with `code`, at the first byte of `where` (a
 * piece of the text; NULL for the end of the text). Nothing is added, and there are no descriptors. */
static void
parse_error(const char *text, ProtobufCRegistryErrorCode code, const char *where)
{
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCRegistryResult r;
	const char *at = where != NULL ? strstr(text, where) : text + strlen(text);
	size_t off, line = 1, col = 1, i;

	test_assert(at != NULL);
	off = (size_t) (at - text);
	for (i = 0; i < off; i++) {
		if (text[i] == '\n') {
			line++;
			col = 1;
		} else {
			col++;
		}
	}
	test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(text), text, NULL, &r) ||
	       (fprintf(stderr, "no error for: %s\n", text), 0));
	if (r.code != code || r.byte_offset != off || r.line != line || r.column != col)
		fprintf(stderr, "for: %s\n got error %d at %zu:%zu (offset %zu): %s\nwant error %d at %zu:%zu (offset %zu)\n",
			text, (int) r.code, r.line, r.column, r.byte_offset, r.message, (int) code,
			line, col, off);
	test_assert(r.code == code && r.byte_offset == off && r.line == line && r.column == col);
	test_assert(r.message[0] != '\0' && r.n_messages == 0 && r.n_enums == 0 &&
	       r.messages == NULL && r.enums == NULL);
	test_assert(protobuf_c_registry_namespace_n_messages(protobuf_c_registry_root(reg)) == 0 &&
	       protobuf_c_registry_namespace_n_namespaces(protobuf_c_registry_root(reg)) == 0);
	protobuf_c_registry_result_clear(&r);
	protobuf_c_registry_free(reg);
}

static void
test_errors(void)
{
	const ProtobufCRegistryErrorCode SYN = PROTOBUF_C_REGISTRY_ERROR_SYNTAX,
		UNS = PROTOBUF_C_REGISTRY_ERROR_UNSUPPORTED,
		DUP = PROTOBUF_C_REGISTRY_ERROR_DUPLICATE,
		NUM = PROTOBUF_C_REGISTRY_ERROR_FIELD_NUMBER,
		UNR = PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED,
		OPT = PROTOBUF_C_REGISTRY_ERROR_OPTION,
		SEM = PROTOBUF_C_REGISTRY_ERROR_SEMANTIC;
	const char *p3 = "syntax = \"proto3\";\n";
	char buf[2048];

	/* syntax */
	parse_error("message A { int32 x = 1; }", SYN, "int32");
	parse_error("message A { optional int32 x = 1 }", SYN, "}");
	parse_error("message A { optional int32 x = 1; ", SYN, NULL);
	parse_error("message A {\n  optional string s = 1 [default = \"abc];\n}", SYN, "\"abc");
	parse_error("/* never closed\nmessage A {}", SYN, "/* never");
	parse_error("message A { optional int32 x = 1; } @", SYN, "@");
	parse_error("message A { optional int32 x = 0x; }", SYN, "0x;");
	parse_error("message A { optional int32 x = 12abc; }", SYN, "abc");
	parse_error("message A { optional int32 x = 99999999999999999999999; }", SYN, "99999");
	parse_error("message { }", SYN, "{ }");
	parse_error("optional int32 x = 1;", SYN, "optional");
	parse_error("message A { optional int32 = 1; }", SYN, "=");
	parse_error("message A { optional string s = 1 [default = \"\\q\"]; }", SYN, "\\q");
	parse_error("message A { optional string s = 1 [default = \"\\u00\"]; }", SYN, "\\u00");
	parse_error("message A { optional string s = 1 [default = \"\\ud800\"]; }", SYN, "\\ud800");
	parse_error("syntax = proto3;", SYN, "proto3");
	parse_error("message A {} message", SYN, NULL);
	parse_error("enum E { A = 0 }", SYN, "}");
	parse_error("enum E { A = 1.5; }", SYN, "1.5");
	parse_error("message A { reserved foo; }", SYN, "foo");
	parse_error("message A { reserved 3 to 1; }", SEM, "3 to 1");
	parse_error("message A { optional int32 x = 1 [packed = ]; }", SYN, "]");
	parse_error("message A { oneof o { optional int32 x = 1; } }", SYN, "optional");
	parse_error("garbage", SYN, "garbage");
	/* unsupported */
	parse_error("edition = \"2023\";", UNS, "edition");
	parse_error("syntax = \"proto4\";", UNS, "\"proto4\"");
	parse_error("message A { optional group G = 1 { optional int32 x = 2; } }", UNS, "group");
	/* names and numbers */
	snprintf(buf, sizeof buf, "%smessage A {\n  int32 x = 1;\n  int32 x = 2;\n}", p3);
	parse_error(buf, DUP, "x = 2");
	snprintf(buf, sizeof buf, "%smessage A {\n  int32 x = 1;\n  int32 y = 1;\n}", p3);
	parse_error(buf, NUM, "1;\n}");
	parse_error("message A { optional int32 x = 0; }", NUM, "0;");
	parse_error("message A { optional int32 x = 19500; }", NUM, "19500");
	parse_error("message A { optional int32 x = 536870912; }", NUM, "536870912");
	parse_error("message A { optional int32 x = 5; reserved 5; }", NUM, "5;");
	parse_error("message A { optional int32 x = 250; reserved 200 to max; }", NUM, "250");
	parse_error("message A { optional int32 gone = 1; reserved \"gone\"; }", SEM, "gone =");
	parse_error("message A{} message A {}", DUP, "A {}");
	parse_error("message A{} enum A { X = 0; }", DUP, "A {");
	parse_error("enum E { X = 0; } enum F { Y = 0; X = 1; }", DUP, "X = 1");
	parse_error("enum E { X = 0; Y = 0; }", SEM, "Y");
	parse_error("enum E { X = 0; X = 1; }", DUP, "X = 1");
	parse_error("enum E { }", SEM, "E {");
	parse_error("enum E { X = 99999999999; }", SEM, "99999999999");
	parse_error("enum E { A = 1; reserved 1; }", SEM, "A =");
	snprintf(buf, sizeof buf, "%senum E { A = 1; }", p3);
	parse_error(buf, SEM, "A =");
	/* types */
	parse_error("message A { optional Foo f = 1; }", UNR, "Foo");
	parse_error("package p; message A { optional .q.Foo f = 1; }", UNR, ".q.Foo");
	parse_error("message A { message B {} optional B.C f = 1; }", UNR, "B.C");
	parse_error("message A { optional int32 n = 1; optional n.x f = 2; }", UNR, "n.x");
	parse_error("message A { map<float, int32> m = 1; }", SEM, "float");
	parse_error("message A { map<string, map<int32, int32>> m = 1; }", SEM, "map<int32");
	parse_error("message A { repeated map<string, int32> m = 1; }", SEM, "map");
	parse_error("message A { oneof o { } }", SEM, "o {");
	snprintf(buf, sizeof buf, "%smessage A { required int32 x = 1; }", p3);
	parse_error(buf, SEM, "required");
	/* options */
	parse_error("message A { optional int32 x = 1 [default = \"s\"]; }", OPT, "\"s\"");
	parse_error("message A { optional int32 x = 1 [default = 5000000000]; }", OPT, "5000000000");
	parse_error("message A { optional uint32 x = 1 [default = -1]; }", OPT, "-1");
	parse_error("message A { optional bool x = 1 [default = 1]; }", OPT, "1]");
	parse_error("message A { optional string x = 1 [default = 5]; }", OPT, "5]");
	parse_error("message A { repeated int32 x = 1 [default = 5]; }", OPT, "5]");
	parse_error("enum E { A = 0; } message M { optional E x = 1 [default = B]; }", OPT, "B]");
	parse_error("message A { optional int32 x = 1 [packed = true]; }", OPT, "x =");
	parse_error("message A { repeated string x = 1 [packed = true]; }", OPT, "x =");
	parse_error("message A { optional int32 x = 1 [deprecated = maybe]; }", OPT, "maybe");
	parse_error("message A { optional int32 x = 1 [json_name = 5]; }", OPT, "5]");
	snprintf(buf, sizeof buf, "%smessage A { int32 x = 1 [default = 5]; }", p3);
	parse_error(buf, OPT, "5]");
	/* depth: the 66th message, nested in 65 others, is too much */
	{
		char *deep = malloc(70 * 12 + 100), *q = deep;
		ProtobufCRegistryResult r;
		int i;

		for (i = 0; i < 70; i++)
			q += snprintf(q, 13, "message M { ");
		test_assert(!protobuf_c_registry_parse_proto_string(NULL, strlen(deep), deep, NULL, &r));
		test_assert(r.code == SYN && r.byte_offset == 65 * 12 && strstr(r.message, "deeply") != NULL);
		protobuf_c_registry_result_clear(&r);
		free(deep);
	}
}

static const ProtobufCFieldDescriptor *
field_named(const ProtobufCMessageDescriptor *d, const char *name)
{
	return protobuf_c_message_descriptor_get_field_by_name(d, name);
}

static const char *
type_name_of(const ProtobufCFieldDescriptor *f)
{
	return f->type == PROTOBUF_C_TYPE_MESSAGE
	       ? ((const ProtobufCMessageDescriptor *) f->descriptor)->name
	       : ((const ProtobufCEnumDescriptor *) f->descriptor)->name;
}

static void
test_scoping(void)
{
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCRegistryResult r;
	const ProtobufCMessageDescriptor *x, *z, *w;

	parse_ok(reg,
		"package a.b;\n"
		"message Y {}\n"			/* a.b.Y */
		"message X {\n"
		"  message Y {}\n"			/* a.b.X.Y, hides a.b.Y inside X */
		"  enum E { E0 = 0; }\n"
		"  optional Y y1 = 1;\n"		/* a.b.X.Y: the innermost */
		"  optional .a.b.Y y2 = 2;\n"		/* the outer one, said in full */
		"  optional a.b.X.Y y3 = 3;\n"
		"  optional b.X.Y y4 = 4;\n"		/* b is found in a, as a.b */
		"  optional X.Y y5 = 5;\n"
		"  optional E e = 6;\n"
		"  optional Later l = 7;\n"		/* defined below */
		"  optional Z.Deep d = 8;\n"
		"}\n"
		"message Z { message Deep { optional X back = 1; } optional Z z = 2; }\n"
		"message Later {}\n"
		"message W { optional Y y = 1; optional X.E e = 2; repeated .a.b.X.Y ys = 3; }\n",
		&r);
	test_assert(r.n_messages == 7 && r.n_enums == 1);
	x = protobuf_c_registry_find_message(reg, "a.b.X");
	z = protobuf_c_registry_find_message(reg, "a.b.Z");
	w = protobuf_c_registry_find_message(reg, "a.b.W");
	test_assert(x != NULL && z != NULL && w != NULL);
	test_assert(strcmp(type_name_of(field_named(x, "y1")), "a.b.X.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "y2")), "a.b.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "y3")), "a.b.X.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "y4")), "a.b.X.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "y5")), "a.b.X.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "e")), "a.b.X.E") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "l")), "a.b.Later") == 0);
	test_assert(strcmp(type_name_of(field_named(x, "d")), "a.b.Z.Deep") == 0);
	/* in W, Y is the outer one */
	test_assert(strcmp(type_name_of(field_named(w, "y")), "a.b.Y") == 0);
	test_assert(strcmp(type_name_of(field_named(w, "e")), "a.b.X.E") == 0);
	test_assert(field_named(w, "ys")->label == PROTOBUF_C_LABEL_REPEATED);
	/* the types are the ones in the registry */
	test_assert(field_named(x, "y1")->descriptor ==
	       protobuf_c_registry_find_message(reg, "a.b.X.Y"));
	test_assert(field_named(z, "z")->descriptor == z);		/* itself */
	protobuf_c_registry_result_clear(&r);

	/* what the registry has from before is found too */
	parse_ok(reg,
		"package c;\n"
		"message U { optional a.b.X x = 1; optional .a.b.X.E e = 2 [default = E0];\n"
		"  map<string, a.b.Z> zs = 3; }\n",
		&r);
	{
		const ProtobufCMessageDescriptor *u = protobuf_c_registry_find_message(reg, "c.U");

		test_assert(u != NULL && field_named(u, "x")->descriptor == x);
		test_assert(field_named(u, "e")->default_value != NULL &&
		       *(const int32_t *) field_named(u, "e")->default_value == 0);
		test_assert((field_named(u, "zs")->flags & PROTOBUF_C_FIELD_FLAG_MAP) != 0);
	}
	protobuf_c_registry_result_clear(&r);

	/* a type is not a namespace */
	{
		const char *text = "package q; message A { optional a.b.X.Nope n = 1; }";

		test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(text), text, NULL, &r));
		test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED);
		protobuf_c_registry_result_clear(&r);
	}
	protobuf_c_registry_free(reg);
}

static void
test_registry_behavior(void)
{
	static const char ok_text[] =
		"package lib;\nmessage One { optional int32 n = 1; }\nenum Two { T0 = 0; }\n";
	static const char bad_text[] =
		"package lib2;\nmessage Fine { optional int32 n = 1; }\n"
		"message Broken { optional Missing m = 1; }\n";
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCRegistryResult r, r2;
	const ProtobufCMessageDescriptor *one;

	/* success: added, and owned by the registry */
	parse_ok(reg, ok_text, &r);
	test_assert(r.n_messages == 1 && r.n_enums == 1);
	one = protobuf_c_registry_find_message(reg, "lib.One");
	test_assert(one == r.messages[0]);
	test_assert(protobuf_c_registry_find_enum(reg, "lib.Two") == r.enums[0]);
	protobuf_c_registry_result_clear(&r);
	/* clearing the result does not touch what the registry keeps */
	test_assert(protobuf_c_registry_find_message(reg, "lib.One") == one);
	test_assert(strcmp(one->name, "lib.One") == 0 && one->n_fields == 1);
	test_assert(protobuf_c_registry_find_namespace(reg, "lib") != NULL);

	/* an error: nothing from the text is added, not even what was good */
	test_assert(!protobuf_c_registry_parse_proto_string(reg, sizeof bad_text - 1, bad_text, NULL, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED && r.line == 3);
	test_assert(protobuf_c_registry_find_message(reg, "lib2.Fine") == NULL);
	test_assert(protobuf_c_registry_find_namespace(reg, "lib2") == NULL);
	protobuf_c_registry_result_clear(&r);

	/* a conflict: the descriptors are there to look at, not in the registry */
	test_assert(!protobuf_c_registry_parse_proto_string(reg, sizeof ok_text - 1, ok_text, NULL, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_CONFLICT && r.line == 2 && r.column == 9);
	test_assert(r.n_messages == 1 && r.n_enums == 1);
	test_assert(strcmp(r.messages[0]->name, "lib.One") == 0 && r.messages[0] != one);
	test_assert(r.messages[0]->n_fields == 1 && r.enums[0]->n_values == 1);
	test_assert(protobuf_c_registry_find_message(reg, "lib.One") == one);
	protobuf_c_registry_result_clear(&r);
	/* a second text with one new and one old name adds neither */
	{
		const char *mixed = "package lib; message Fresh {} message One {}";

		test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(mixed), mixed, NULL, &r));
		test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_CONFLICT);
		test_assert(protobuf_c_registry_find_message(reg, "lib.Fresh") == NULL);
		protobuf_c_registry_result_clear(&r);
	}
	/* a name that a message of the registry has, as an enum or a service */
	{
		const char *clash = "package lib; enum One { O = 0; }";

		test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(clash), clash, NULL, &r));
		test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_CONFLICT);
		protobuf_c_registry_result_clear(&r);
	}

	/* two results at once, each its own */
	parse_ok(reg, "package m1; message A {}", &r);
	parse_ok(reg, "package m2; message A {}", &r2);
	test_assert(r.messages[0] != r2.messages[0]);
	protobuf_c_registry_result_clear(&r2);
	protobuf_c_registry_result_clear(&r);
	protobuf_c_registry_result_clear(&r);			/* twice is fine */

	/* a result is not needed */
	test_assert(protobuf_c_registry_parse_proto_string(reg, sizeof "package n; message A {}" - 1,
						      "package n; message A {}", NULL, NULL));
	test_assert(protobuf_c_registry_find_message(reg, "n.A") != NULL);
	test_assert(!protobuf_c_registry_parse_proto_string(reg, 8, "message{", NULL, NULL));
	test_assert(protobuf_c_registry_parse_proto_string(reg, 0, "", NULL, NULL));	/* nothing */
	test_assert(protobuf_c_registry_parse_proto_string(reg, 4, "// x", NULL, NULL));
	test_assert(protobuf_c_registry_parse_proto_string(reg, 0, NULL, NULL, NULL));

	/* the text need not end in a NUL: only str_len bytes are read */
	{
		char tail[] = "message Cut {} message Other {}";

		test_assert(protobuf_c_registry_parse_proto_string(reg, 14, tail, NULL, &r));
		test_assert(r.n_messages == 1 && strcmp(r.messages[0]->name, "Cut") == 0);
		protobuf_c_registry_result_clear(&r);
	}

	/* without a registry: a check, and the descriptors are the result's */
	{
		const char *t = "package nr; message A { optional B b = 1; } message B { repeated A a = 1; }";

		test_assert(protobuf_c_registry_parse_proto_string(NULL, strlen(t), t, NULL, &r));
		test_assert(r.n_messages == 2 && r.messages[0]->fields[0].descriptor == r.messages[1]);
		test_assert(r.messages[1]->fields[0].descriptor == r.messages[0]);
		protobuf_c_registry_result_clear(&r);
		/* a name of another text cannot be resolved */
		t = "package nr; message A { optional lib.One b = 1; }";
		test_assert(!protobuf_c_registry_parse_proto_string(NULL, strlen(t), t, NULL, &r));
		test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED);
		protobuf_c_registry_result_clear(&r);
	}
	protobuf_c_registry_free(reg);
}

static void
test_misc_syntax(void)
{
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCRegistryResult r;
	const ProtobufCMessageDescriptor *d;
	const ProtobufCFieldDescriptor *f;

	/* what is accepted and ignored, any layout of white space and comments */
	parse_ok(reg,
		"// leading comment\n"
		"syntax\n=\n'proto3'\n;;\n"
		"package   misc . sub ;  /* c */\n"
		"import public \"x.proto\"; import weak \"y.proto\"; import \"z.proto\";\n"
		"option java_package = \"a.b\"; option (my.opt) = { a: 1 b: [2, 3] c { d: \"e\" } };\n"
		"option (other).sub.name = -5;\n"
		"extend google.protobuf.MessageOptions { optional int32 ext = 1000; }\n"
		"service Svc { rpc A(Req) returns (stream Resp); rpc B(stream Req) returns (Resp) {} }\n"
		"message Req {\n"
		"  option deprecated = true; option (x) = 5;\n"
		"  extensions 100 to 199, 300;\n"
		"  extend Foo { optional int32 inner = 100; }\n"
		"  reserved 1 to 3, 10, 15 to max; reserved \"x\", 'y';\n"
		"\tint32\tn\t=\t4\t[ (my.field_opt) = \"s\" , deprecated=false ]\t;\n"
		"  optional int32 opt = 5;\n"
		"  string message = 6; int32 enum = 7; bool option = 8; int32 map = 9;\n"
		"}\n"
		"message Resp {}\n"
		"enum Mode { option allow_alias = false; reserved 7, 8 to 9; reserved \"gone\";\n"
		"  UNKNOWN = 0 [deprecated = true]; ON = 1 [(a) = 1, (b) = \"x\"]; }\n",
		&r);
	test_assert(r.n_messages == 2 && r.n_enums == 1);
	d = protobuf_c_registry_find_message(reg, "misc.sub.Req");
	test_assert(d != NULL && d->n_fields == 6);
	test_assert(strcmp(d->package_name, "misc.sub") == 0 && strcmp(d->short_name, "Req") == 0);
	test_assert(strcmp(d->c_name, "Misc__Sub__Req") == 0);
	/* proto3 `optional` has presence, plain ones do not */
	f = field_named(d, "n");
	test_assert(f->label == PROTOBUF_C_LABEL_NONE && f->quantifier_offset == 0 &&
	       (f->flags & PROTOBUF_C_FIELD_FLAG_DEPRECATED) == 0);
	f = field_named(d, "opt");
	test_assert(f->label == PROTOBUF_C_LABEL_OPTIONAL && f->quantifier_offset != 0);
	test_assert(field_named(d, "message") != NULL && field_named(d, "enum") != NULL &&
	       field_named(d, "option") != NULL && field_named(d, "map") != NULL);
	{
		/* explicit presence: a zero that is set is not a zero that is not */
		static const uint8_t zero_set[] = { 0x28, 0x00 };	/* opt = 0 */
		ProtobufCMessage *m = protobuf_c_message_unpack(d, NULL, 2, zero_set);
		ProtobufCMessage *e = protobuf_c_message_unpack(d, NULL, 0, zero_set);
		uint8_t out[8];

		test_assert(m != NULL && e != NULL);
		test_assert(*(protobuf_c_boolean *) ((char *) m + field_named(d, "opt")->quantifier_offset));
		test_assert(!*(protobuf_c_boolean *) ((char *) e + field_named(d, "opt")->quantifier_offset));
		test_assert(protobuf_c_message_get_packed_size(m) == 2 && protobuf_c_message_get_packed_size(e) == 0);
		protobuf_c_message_pack(m, out);
		test_assert(out[0] == 0x28 && out[1] == 0);
		protobuf_c_message_free_unpacked(m, NULL);
		protobuf_c_message_free_unpacked(e, NULL);
	}
	/* a proto3 enum is open: an unknown value is kept */
	{
		static const uint8_t bytes[] = { 0x08, 0x63 };		/* field 1 = 99 */
		const ProtobufCMessageDescriptor *m3, *m2;
		ProtobufCRegistryResult r2;
		ProtobufCMessage *a, *b;

		protobuf_c_registry_result_clear(&r);
		parse_ok(reg, "syntax = \"proto3\"; package ee3; enum E { A = 0; } message M { E e = 1; }", &r);
		m3 = protobuf_c_registry_find_message(reg, "ee3.M");
		parse_ok(reg, "package ee2; enum E { A = 0; } message M { optional E e = 1; }", &r2);
		m2 = protobuf_c_registry_find_message(reg, "ee2.M");
		a = protobuf_c_message_unpack(m3, NULL, 2, bytes);
		b = protobuf_c_message_unpack(m2, NULL, 2, bytes);
		test_assert(a != NULL && b != NULL);
		test_assert(*(int32_t *) ((char *) a + field_named(m3, "e")->offset) == 99);
		/* (what a closed enum does with 99 is up to protobuf-c's unpack, which
		 * the descriptor's features do not change here) */
		protobuf_c_message_free_unpacked(a, NULL);
		protobuf_c_message_free_unpacked(b, NULL);
		protobuf_c_registry_result_clear(&r2);
	}
	protobuf_c_registry_result_clear(&r);

	/* no `syntax` is proto2, and names and escapes in defaults */
	parse_ok(reg,
		"package defs;\n"
		"message D {\n"
		"  optional string s = 1 [default = \"tab\\there \\x41\\101\\u00e9\\U0001F600 \\\\ \\' \\\" \\?\"];\n"
		"  optional bytes b = 2 [default = \"\\377\\0x\"];\n"
		"  optional double i = 3 [default = -inf];\n"
		"  optional double n = 4 [default = nan];\n"
		"  optional float f = 5 [default = 1e2f];\n"
		"  optional int64 m = 6 [default = -9223372036854775808];\n"
		"  optional uint64 u = 7 [default = 0xFFFFFFFFFFFFFFFF];\n"
		"  optional int32 o = 8 [default = -0x80000000];\n"
		"  optional double d = 9 [default = .5];\n"
		"  optional double e = 10 [default = 5.];\n"
		"}\n",
		&r);
	d = protobuf_c_registry_find_message(reg, "defs.D");
	test_assert(d != NULL);
	test_assert(strcmp(field_named(d, "s")->default_value,
		      "tab\there AA\xc3\xa9\xf0\x9f\x98\x80 \\ ' \" ?") == 0);
	test_assert(((const ProtobufCBinaryData *) field_named(d, "b")->default_value)->len == 3 &&
	       ((const ProtobufCBinaryData *) field_named(d, "b")->default_value)->data[0] == 0xff &&
	       ((const ProtobufCBinaryData *) field_named(d, "b")->default_value)->data[1] == 0 &&
	       ((const ProtobufCBinaryData *) field_named(d, "b")->default_value)->data[2] == 'x');
	test_assert(isinf(*(const double *) field_named(d, "i")->default_value) &&
	       *(const double *) field_named(d, "i")->default_value < 0);
	test_assert(isnan(*(const double *) field_named(d, "n")->default_value));
	test_assert(*(const float *) field_named(d, "f")->default_value == 100.0f);
	test_assert(*(const int64_t *) field_named(d, "m")->default_value == INT64_MIN);
	test_assert(*(const uint64_t *) field_named(d, "u")->default_value == UINT64_MAX);
	test_assert(*(const int32_t *) field_named(d, "o")->default_value == INT32_MIN);
	test_assert(*(const double *) field_named(d, "d")->default_value == 0.5);
	test_assert(*(const double *) field_named(d, "e")->default_value == 5.0);
	protobuf_c_registry_result_clear(&r);
	protobuf_c_registry_free(reg);
}

/* ---- memory ---- */

static const char oom_text[] =
	"syntax = \"proto3\"; package oom;\n"
	"enum Color { COLOR_UNSPECIFIED = 0; RED = 1; GREEN = 2; }\n"
	"message Inner { string name = 1; int32 value = 2; Color color = 3; }\n"
	"message All { int64 big = 1; repeated Inner inners = 2; map<string, Inner> by_name = 3;\n"
	"  oneof choice { string text = 4; Inner nested = 5; } bytes data = 6; optional int32 opt = 7; }\n";

static void
test_memory(void)
{
	Counter c = { 0, 0, -1 };
	ProtobufCAllocator a = { count_alloc, count_free, &c };
	ProtobufCRegistry *reg;
	ProtobufCRegistryResult r;
	long fail;
	int n_ok = 0;

	/* everything is freed with the registry; the result frees its own */
	reg = protobuf_c_registry_new(&a);
	parse_ok(reg, oom_text, &r);
	test_assert(c.live > 0);
	protobuf_c_registry_result_clear(&r);
	test_assert(c.live > 0);			/* the registry still has the descriptors */
	protobuf_c_registry_free(reg);
	test_assert(c.live == 0);
	/* and for a result of a failed text, a conflict, and no registry */
	reg = protobuf_c_registry_new(&a);
	parse_ok(reg, oom_text, NULL);
	test_assert(!protobuf_c_registry_parse_proto_string(reg, sizeof oom_text - 1, oom_text, NULL, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_CONFLICT && r.n_messages == 3);
	protobuf_c_registry_result_clear(&r);
	protobuf_c_registry_free(reg);
	test_assert(c.live == 0);

	/* out of memory at every allocation: no crash, no leak, no half result */
	for (fail = 0; fail < 400; fail++) {
		c.live = c.allocs = 0;
		c.fail_after = fail;
		reg = protobuf_c_registry_new(&a);
		if (reg != NULL) {
			int ok = protobuf_c_registry_parse_proto_string(reg, sizeof oom_text - 1,
									oom_text, NULL, &r);

			if (ok) {
				n_ok++;
				test_assert(r.n_messages == 3 && r.n_enums == 1);
				test_assert(protobuf_c_registry_find_message(reg, "oom.All") != NULL);
			} else {
				test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_NOMEM);
				/* all or nothing, unless the registry itself ran dry */
			}
			protobuf_c_registry_result_clear(&r);
			protobuf_c_registry_free(reg);
		}
		test_assert(c.live == 0);
	}
	test_assert(n_ok > 0);			/* it did work once memory sufficed */
	c.fail_after = -1;

	/* the same without a registry */
	for (fail = 0; fail < 300; fail++) {
		/* (the allocator is the registry's, so a throwaway registry gives it) */
		c.live = c.allocs = 0;
		c.fail_after = fail;
		reg = protobuf_c_registry_new(&a);
		if (reg != NULL) {
			c.fail_after = fail;
			(void) protobuf_c_registry_parse_proto_string(reg, sizeof "message A { optional " - 1,
							      "message A { optional ", NULL, NULL);
			protobuf_c_registry_free(reg);
		}
		test_assert(c.live == 0);
	}
}

/* ---- noise ---- */

static void
test_fuzz(void)
{
	size_t len1, len2;
	char *texts[2];
	size_t lens[2];
	unsigned long seed = 88172645463325252ul;
	const char *env = getenv("PARSE_FUZZ_ITERATIONS");
	int it, iterations = env != NULL ? atoi(env) : 4000;

	texts[0] = read_file("t/formats/json.proto", &len1);
	texts[1] = read_file("t/registry/parse-proto2.proto", &len2);
	lens[0] = len1;
	lens[1] = len2;
	for (it = 0; it < iterations; it++) {
		ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
		ProtobufCRegistryResult r;
		int which = it & 1, k;
		char *t;
		size_t n;
		int ok;

		n = lens[which];
		t = malloc(n + 8);
		memcpy(t, texts[which], n);
		for (k = 1 + it % 5; k > 0; k--) {
			size_t pos;

			seed ^= seed << 13;
			seed ^= seed >> 7;
			seed ^= seed << 17;
			pos = n > 0 ? (size_t) (seed % n) : 0;
			switch ((seed >> 40) % 5) {
			case 0: t[pos] = (char) (seed >> 20); break;
			case 1: t[pos] = "{}[]\";=,.<>-/*\\' 0xa"[(seed >> 16) % 20]; break;
			case 2: if (n > 1) { memmove(t + pos, t + pos + 1, n - pos - 1); n--; } break;
			case 3: n = pos; break;
			default: if (pos > 0) { memmove(t + pos - 1, t + pos, n - pos); n--; } break;
			}
		}
		ok = protobuf_c_registry_parse_proto_string(reg, n, t, NULL, &r);
		if (ok) {
			size_t i;

			test_assert(r.code == PROTOBUF_C_REGISTRY_OK);
			for (i = 0; i < r.n_messages; i++)
				test_assert(protobuf_c_registry_find_message(reg, r.messages[i]->name) ==
				       r.messages[i]);
			for (i = 0; i < r.n_enums; i++)
				test_assert(protobuf_c_registry_find_enum(reg, r.enums[i]->name) ==
				       r.enums[i]);
		} else {
			test_assert(r.code != PROTOBUF_C_REGISTRY_OK && r.line >= 1 && r.column >= 1 &&
			       r.byte_offset <= n && r.message[0] != '\0');
			test_assert(protobuf_c_registry_namespace_n_messages(protobuf_c_registry_root(reg)) == 0 &&
			       protobuf_c_registry_namespace_n_namespaces(protobuf_c_registry_root(reg)) == 0);
		}
		protobuf_c_registry_result_clear(&r);
		protobuf_c_registry_free(reg);
		free(t);
	}
	free(texts[0]);
	free(texts[1]);
}

/* ---- imports ---- */

static void
write_file(const char *dir, const char *name, const char *text)
{
	char path[512], *slash;
	FILE *fp;

	snprintf(path, sizeof path, "%s/%s", dir, name);
	slash = strrchr(path, '/');
	*slash = 0;
	{
		char cmd[600];

		snprintf(cmd, sizeof cmd, "mkdir -p '%s'", path);
		test_assert(system(cmd) == 0);
	}
	*slash = '/';
	fp = fopen(path, "w");
	test_assert(fp != NULL);
	fputs(text, fp);
	fclose(fp);
}

static void
test_imports(void)
{
	char root[128], d1[160], d2[160], cmd[400], path[400];
	const char *dirs[2];
	ProtobufCRegistryParseOptions o = PROTOBUF_C_REGISTRY_PARSE_OPTIONS_INIT;
	ProtobufCRegistryResult r;
	ProtobufCRegistry *reg;
	const char *main_text =
		"syntax = \"proto3\";\npackage app;\n"
		"import \"lib/base.proto\";\nimport public \"other/extra.proto\";\n"
		"import \"google/protobuf/any.proto\";\n"
		"message Top { lib.Base base = 1; other.Extra extra = 2; }\n";

	snprintf(root, sizeof root, "/tmp/pbc-imports-%d", (int) getpid());
	snprintf(d1, sizeof d1, "%s/one", root);
	snprintf(d2, sizeof d2, "%s/two", root);
	write_file(d1, "lib/base.proto",
		   "syntax = \"proto3\"; package lib;\n"
		   "import \"lib/leaf.proto\";  // twice reached\n"
		   "message Base { Leaf leaf = 1; string s = 2; }\n");
	write_file(d1, "lib/leaf.proto", "syntax = \"proto3\"; package lib; message Leaf { int32 n = 1; }\n");
	write_file(d2, "other/extra.proto",		/* in the second directory */
		   "syntax = \"proto3\"; package other;\n"
		   "import \"./lib/leaf.proto\";\n"
		   "message Extra { lib.Leaf leaf = 1; }\n");
	write_file(d2, "bad.proto", "syntax = \"proto3\"; message Bad { Nope n = 1; }\n");
	write_file(d2, "syn.proto", "syntax = \"proto3\"; message Syn {\n");
	write_file(d2, "cyc/a.proto", "import \"cyc/b.proto\"; message A {}\n");
	write_file(d2, "cyc/b.proto", "import \"cyc/a.proto\"; message B {}\n");
	write_file(d2, "needs-missing.proto", "import \"nowhere.proto\"; message M {}\n");
	write_file(d2, "importsbad.proto", "import \"bad.proto\"; message IB {}\n");
	dirs[0] = d1;
	dirs[1] = d2;
	o.import_dirs = dirs;
	o.n_import_dirs = 2;

	/* a text with imports: followed, once each, in two directories */
	reg = protobuf_c_registry_new(NULL);
	test_assert(protobuf_c_registry_parse_proto_string(reg, strlen(main_text), main_text, &o, &r));
	protobuf_c_registry_result_clear(&r);
	{
		const ProtobufCMessageDescriptor *top = protobuf_c_registry_find_message(reg, "app.Top");
		const ProtobufCMessageDescriptor *leaf = protobuf_c_registry_find_message(reg, "lib.Leaf");

		test_assert(top != NULL && leaf != NULL);
		test_assert(protobuf_c_registry_find_message(reg, "lib.Base") != NULL);
		test_assert(protobuf_c_registry_find_message(reg, "other.Extra") != NULL);
		test_assert(field_named(protobuf_c_registry_find_message(reg, "other.Extra"), "leaf")->descriptor == leaf);
	}
	/* a file asked for, whose imports are known already, and one asked for twice */
	snprintf(path, sizeof path, "%s/lib/base.proto", d1);
	test_assert(protobuf_c_registry_parse_proto_file(reg, path, &o, &r) && r.n_messages == 0);
	test_assert(protobuf_c_registry_parse_proto_file(reg, "lib/base.proto", &o, &r));
	protobuf_c_registry_result_clear(&r);
	/* by name, from the other directory; the same file under its path is the same file */
	test_assert(protobuf_c_registry_parse_proto_file(reg, "other/extra.proto", &o, &r));
	snprintf(path, sizeof path, "%s/other/extra.proto", d2);
	test_assert(protobuf_c_registry_parse_proto_file(reg, path, &o, &r));
	protobuf_c_registry_result_clear(&r);
	protobuf_c_registry_free(reg);

	/* by default there are no directories, so an import is not found: an error */
	reg = protobuf_c_registry_new(NULL);
	test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(main_text), main_text, NULL, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_IMPORT && r.line == 3 &&
		    strstr(r.message, "lib/base.proto") != NULL);
	protobuf_c_registry_result_clear(&r);
	/* ignoring them, the types must be there */
	{
		ProtobufCRegistryParseOptions ig = PROTOBUF_C_REGISTRY_PARSE_OPTIONS_INIT;

		ig.ignore_imports = 1;
		ig.import_dirs = dirs;		/* not looked at */
		ig.n_import_dirs = 2;
		test_assert(!protobuf_c_registry_parse_proto_string(reg, strlen(main_text), main_text, &ig, &r));
		test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED);
		protobuf_c_registry_result_clear(&r);
		test_assert(protobuf_c_registry_find_message(reg, "lib.Base") == NULL);
	}
	protobuf_c_registry_free(reg);

	/* a file asked for with a relative-to-directory name that is not there */
	reg = protobuf_c_registry_new(NULL);
	test_assert(!protobuf_c_registry_parse_proto_file(reg, "nope.proto", &o, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_IMPORT && strcmp(r.file, "nope.proto") == 0);
	protobuf_c_registry_result_clear(&r);
	/* an import that is not found, with where it is */
	test_assert(!protobuf_c_registry_parse_proto_file(reg, "needs-missing.proto", &o, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_IMPORT && r.line == 1 &&
		    strcmp(r.file, "needs-missing.proto") == 0 && strstr(r.message, "nowhere.proto") != NULL);
	protobuf_c_registry_result_clear(&r);
	/* an error in an imported file is reported in that file */
	test_assert(!protobuf_c_registry_parse_proto_file(reg, "importsbad.proto", &o, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_UNRESOLVED && strcmp(r.file, "bad.proto") == 0);
	protobuf_c_registry_result_clear(&r);
	test_assert(!protobuf_c_registry_parse_proto_file(reg, "syn.proto", &o, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_SYNTAX && strcmp(r.file, "syn.proto") == 0);
	protobuf_c_registry_result_clear(&r);
	/* a circle */
	test_assert(!protobuf_c_registry_parse_proto_file(reg, "cyc/a.proto", &o, &r));
	test_assert(r.code == PROTOBUF_C_REGISTRY_ERROR_IMPORT && strstr(r.message, "imports itself") != NULL);
	protobuf_c_registry_result_clear(&r);
	/* google/protobuf/ files are taken to be in the registry: no error for the import itself */
	{
		const char *t = "import \"google/protobuf/timestamp.proto\"; message G { optional int32 n = 1; }";

		if (!protobuf_c_registry_parse_proto_string(reg, strlen(t), t, &o, &r))
			fprintf(stderr, "%d %s: %s\n", r.code, r.file, r.message);
		test_assert(r.code == 0);
		protobuf_c_registry_result_clear(&r);
	}
	protobuf_c_registry_free(reg);

	snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
	test_assert(system(cmd) == 0);
	puts("parse: imports ok");
}

int
main(void)
{
	test_proto3_like_generated();
	test_proto2_like_generated();
	test_errors();
	test_scoping();
	test_registry_behavior();
	test_misc_syntax();
	test_imports();
	test_memory();
	test_fuzz();
	puts("parse: ok");
	return 0;
}
