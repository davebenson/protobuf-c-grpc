/*
 * A conformance test executor for the protovalidate harness
 * (https://github.com/bufbuild/protovalidate, tools/protovalidate-conformance):
 * reads a TestConformanceRequest on stdin, writes a TestConformanceResponse on stdout.
 *
 * Unlike executors that build their types from the request's FileDescriptorSet, this one
 * has the generated code of the case protos built in (`conformance/README.md`): a case's
 * message is unpacked by the descriptor that its type name finds in `all_descriptors`, and
 * checked by the validator that protoc-gen-c-validate made for it.
 *
 * The violations are made into buf.validate.Violation: the path of the field and the
 * path of the rule are walked in the descriptors, to give the numbers and types that
 * the harness compares.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "buf/validate/conformance/harness/harness.pb-c.h"
#include "buf/validate/validate.pb-c.h"
#include <protobuf-c-validate/protobuf-c-validate.h>

typedef Buf__Validate__Conformance__Harness__TestResult TestResult;
typedef Buf__Validate__Conformance__Harness__TestConformanceResponse__ResultsEntry ResultsEntry;
typedef Buf__Validate__FieldPathElement PathElement;

/* made by gen-table.sh from the generated headers */
extern const ProtobufCMessageDescriptor *const all_descriptors[];
extern const struct ValidatorTable {
	const ProtobufCValidatorEntry *entries;
	const size_t *n;
} all_validator_tables[];

static void *
xcalloc(size_t n)
{
	void *p = calloc(1, n ? n : 1);

	if (p == NULL) {
		fputs("executor: out of memory\n", stderr);
		exit(1);
	}
	return p;
}

static char *
xstrdup(const char *s)
{
	char *p = xcalloc(strlen(s) + 1);

	strcpy(p, s);
	return p;
}

/* FieldDescriptorProto.Type of a protobuf-c field type */
static int
fdp_type(ProtobufCType t)
{
	switch (t) {
	case PROTOBUF_C_TYPE_INT32: return 5;
	case PROTOBUF_C_TYPE_SINT32: return 17;
	case PROTOBUF_C_TYPE_SFIXED32: return 15;
	case PROTOBUF_C_TYPE_INT64: return 3;
	case PROTOBUF_C_TYPE_SINT64: return 18;
	case PROTOBUF_C_TYPE_SFIXED64: return 16;
	case PROTOBUF_C_TYPE_UINT32: return 13;
	case PROTOBUF_C_TYPE_FIXED32: return 7;
	case PROTOBUF_C_TYPE_UINT64: return 4;
	case PROTOBUF_C_TYPE_FIXED64: return 6;
	case PROTOBUF_C_TYPE_FLOAT: return 2;
	case PROTOBUF_C_TYPE_DOUBLE: return 1;
	case PROTOBUF_C_TYPE_BOOL: return 8;
	case PROTOBUF_C_TYPE_ENUM: return 14;
	case PROTOBUF_C_TYPE_STRING: return 9;
	case PROTOBUF_C_TYPE_BYTES: return 12;
	default: return 11;
	}
}

static const ProtobufCFieldDescriptor *
find_field(const ProtobufCMessageDescriptor *d, const char *name)
{
	unsigned i;

	for (i = 0; d != NULL && i < d->n_fields; i++)
		if (strcmp(d->fields[i].name, name) == 0)
			return &d->fields[i];
	return NULL;
}

static const ProtobufCFieldDescriptor *
field_by_number(const ProtobufCMessageDescriptor *d, unsigned number)
{
	unsigned i;

	for (i = 0; i < d->n_fields; i++)
		if (d->fields[i].id == number)
			return &d->fields[i];
	return NULL;
}

static PathElement *
new_element(const ProtobufCFieldDescriptor *f)
{
	PathElement *e = xcalloc(sizeof *e);

	buf__validate__field_path_element__init(e);
	e->has_field_number = 1;
	e->field_number = (int32_t) f->id;
	e->field_name = xstrdup(f->name);
	e->has_field_type = 1;
	e->field_type = (Google__Protobuf__FieldDescriptorProto__Type) fdp_type(f->type);
	return e;
}

static Buf__Validate__FieldPath *
new_path(PathElement **els, size_t n)
{
	Buf__Validate__FieldPath *p = xcalloc(sizeof *p);

	buf__validate__field_path__init(p);
	p->n_elements = n;
	p->elements = els;
	return p;
}

/* the path of a field in `d`, as the validator reported it in parts */
static Buf__Validate__FieldPath *
field_path_of(const ProtobufCMessageDescriptor *d, const ProtobufCViolation *x)
{
	PathElement **els = xcalloc((x->n_path + 1) * sizeof *els);
	size_t n = 0, i;

	for (i = 0; i < x->n_path; i++) {
		const ProtobufCPathElement *p = &x->path[i];
		const ProtobufCFieldDescriptor *f;

		if (p->kind == PROTOBUF_C_PATH_NAME) {
			f = find_field(d, p->name);
			if (f == NULL) {
				/* a oneof: only its name */
				PathElement *e = xcalloc(sizeof *e);

				buf__validate__field_path_element__init(e);
				e->field_name = xstrdup(p->name);
				els[n++] = e;
				d = NULL;
				continue;
			}
			els[n] = new_element(f);
			n++;
			d = f->type == PROTOBUF_C_TYPE_MESSAGE ? f->descriptor : NULL;
			continue;
		}
		/* a subscript of the field before it */
		{
			PathElement *e = els[n - 1];
			switch (p->kind) {
			case PROTOBUF_C_PATH_INDEX:
				e->subscript_case = BUF__VALIDATE__FIELD_PATH_ELEMENT__SUBSCRIPT_INDEX;
				e->index = p->index;
				break;
			case PROTOBUF_C_PATH_KEY_STRING:
				e->subscript_case = BUF__VALIDATE__FIELD_PATH_ELEMENT__SUBSCRIPT_STRING_KEY;
				e->string_key = xstrdup(p->name);
				break;
			case PROTOBUF_C_PATH_KEY_INT:
				e->subscript_case = BUF__VALIDATE__FIELD_PATH_ELEMENT__SUBSCRIPT_INT_KEY;
				e->int_key = p->key_int;
				break;
			case PROTOBUF_C_PATH_KEY_UINT:
				e->subscript_case = BUF__VALIDATE__FIELD_PATH_ELEMENT__SUBSCRIPT_UINT_KEY;
				e->uint_key = p->index;
				break;
			default:
				e->subscript_case = BUF__VALIDATE__FIELD_PATH_ELEMENT__SUBSCRIPT_BOOL_KEY;
				e->bool_key = p->key_int != 0;
				break;
			}
			if (p->kind != PROTOBUF_C_PATH_INDEX && d != NULL) {
				/* a map: the entry's key and value types, and on into the value */
				const ProtobufCFieldDescriptor *k = field_by_number(d, 1), *vf = field_by_number(d, 2);

				e->has_key_type = 1;
				e->key_type = (Google__Protobuf__FieldDescriptorProto__Type) fdp_type(k->type);
				e->has_value_type = 1;
				e->value_type = (Google__Protobuf__FieldDescriptorProto__Type) fdp_type(vf->type);
				d = vf->type == PROTOBUF_C_TYPE_MESSAGE ? vf->descriptor : NULL;
			}
		}
	}
	return new_path(els, n);
}

/* the path of a rule, `map.keys.string.min_len`, in FieldRules (or the rules of a message / oneof) */
static Buf__Validate__FieldPath *
rule_path_of(const char *path)
{
	const ProtobufCMessageDescriptor *d = &buf__validate__field_rules__descriptor;
	PathElement **els = xcalloc(16 * sizeof *els);
	size_t n = 0;
	char *copy = xstrdup(path), *p = copy;

	if (strncmp(p, "message.", 8) == 0) {
		d = &buf__validate__message_rules__descriptor;
		p += 8;
		/* (rules of a message are not in FieldRules: the harness's `rule` for these starts at `message`?) */
	}
	while (*p != 0 && n < 15) {
		char *dot = strchr(p, '.');
		const ProtobufCFieldDescriptor *f;

		if (dot != NULL)
			*dot = 0;
		f = find_field(d, p);
		if (f == NULL) {
			fprintf(stderr, "executor: no rule field %s in %s\n", p, d->name);
			break;
		}
		els[n++] = new_element(f);
		d = f->type == PROTOBUF_C_TYPE_MESSAGE ? f->descriptor : NULL;
		if (dot == NULL)
			break;
		p = dot + 1;
	}
	free(copy);
	return new_path(els, n);
}

static Buf__Validate__Violation *
violation_of(const ProtobufCMessageDescriptor *d, const ProtobufCViolation *x)
{
	Buf__Validate__Violation *v = xcalloc(sizeof *v);

	buf__validate__violation__init(v);
	v->rule_id = xstrdup(x->rule_id);
	v->message = xstrdup(x->message);
	if (x->for_key) {
		v->has_for_key = 1;
		v->for_key = 1;
	}
	v->field = field_path_of(d, x);
	if (v->field->n_elements == 0) {
		/* a violation of the message itself has no field */
		v->field = NULL;
	}
	v->rule = x->rule_path[0] != 0 ? rule_path_of(x->rule_path) : NULL;
	return v;
}

static const ProtobufCMessageDescriptor *
find_descriptor(const char *type_url)
{
	const char *name = strrchr(type_url, '/');
	size_t i;

	name = name != NULL ? name + 1 : type_url;
	for (i = 0; all_descriptors[i] != NULL; i++)
		if (strcmp(all_descriptors[i]->name, name) == 0)
			return all_descriptors[i];
	return NULL;
}

static ProtobufCValidateFn
find_validator(const ProtobufCMessageDescriptor *d)
{
	size_t t, i;

	for (t = 0; all_validator_tables[t].entries != NULL; t++)
		for (i = 0; i < *all_validator_tables[t].n; i++)
			if (all_validator_tables[t].entries[i].descriptor == d)
				return all_validator_tables[t].entries[i].validate;
	return NULL;
}

static void
run_case(const Google__Protobuf__Any *any, TestResult *r)
{
	const ProtobufCMessageDescriptor *d = find_descriptor(any->type_url);
	ProtobufCMessage *m;
	ProtobufCValidateFn fn;
	ProtobufCValidation *v;
	size_t i, n;

	buf__validate__conformance__harness__test_result__init(r);
	if (d == NULL) {
		r->result_case = BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_RESULT__RESULT_RUNTIME_ERROR;
		r->runtime_error = xstrdup("the type is not in this executor (protobuf-c cannot generate it)");
		return;
	}
	m = protobuf_c_message_unpack(d, NULL, any->value.len, any->value.data);
	if (m == NULL) {
		r->result_case = BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_RESULT__RESULT_UNEXPECTED_ERROR;
		r->unexpected_error = xstrdup("cannot unpack the message");
		return;
	}
	fn = find_validator(d);
	v = protobuf_c_validation_new(0);
	if (fn != NULL)
		(void) fn(m, v);
	n = protobuf_c_validation_n_violations(v);
	if (n == 0) {
		r->result_case = BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_RESULT__RESULT_SUCCESS;
		r->success = 1;
	} else if (strcmp(protobuf_c_validation_violation(v, 0)->rule_id, "!rules") == 0) {
		r->result_case = BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_RESULT__RESULT_COMPILATION_ERROR;
		r->compilation_error = xstrdup(protobuf_c_validation_violation(v, 0)->message);
	} else {
		Buf__Validate__Violations *vs = xcalloc(sizeof *vs);

		buf__validate__violations__init(vs);
		vs->n_violations = n;
		vs->violations = xcalloc(n * sizeof *vs->violations);
		for (i = 0; i < n; i++)
			vs->violations[i] = violation_of(d, protobuf_c_validation_violation(v, i));
		r->result_case = BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_RESULT__RESULT_VALIDATION_ERROR;
		r->validation_error = vs;
	}
	protobuf_c_validation_free(v);
	protobuf_c_message_free_unpacked(m, NULL);
}

int
main(void)
{
	Buf__Validate__Conformance__Harness__TestConformanceRequest *req;
	Buf__Validate__Conformance__Harness__TestConformanceResponse rsp =
		BUF__VALIDATE__CONFORMANCE__HARNESS__TEST_CONFORMANCE_RESPONSE__INIT;
	uint8_t *in = NULL, *out;
	size_t n_in = 0, cap = 0, i, len;
	ssize_t got;

	for (;;) {
		if (n_in == cap) {
			cap = cap ? cap * 2 : 1 << 16;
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
	req = buf__validate__conformance__harness__test_conformance_request__unpack(NULL, n_in, in);
	if (req == NULL) {
		fputs("executor: cannot read the request\n", stderr);
		return 1;
	}
	rsp.n_results = req->n_cases;
	rsp.results = xcalloc(req->n_cases * sizeof *rsp.results);
	for (i = 0; i < req->n_cases; i++) {
		ResultsEntry *e = xcalloc(sizeof *e);

		buf__validate__conformance__harness__test_conformance_response__results_entry__init(e);
		e->key = xstrdup(req->cases[i]->key);
		e->value = xcalloc(sizeof *e->value);
		run_case(req->cases[i]->value, e->value);
		rsp.results[i] = e;
	}
	len = buf__validate__conformance__harness__test_conformance_response__get_packed_size(&rsp);
	out = xcalloc(len);
	buf__validate__conformance__harness__test_conformance_response__pack(&rsp, out);
	fwrite(out, 1, len, stdout);
	return 0;
}
