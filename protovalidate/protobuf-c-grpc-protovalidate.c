/* A validator factory for the code that protoc-gen-c-protovalidate makes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-protovalidate.h"

#define DEFAULT_MAX_VIOLATIONS 5

typedef struct {
	ProtobufCGrpcValidatorFactory base;	/* must be first */
	ProtobufCValidatorEntry *entries;	/* sorted by descriptor address */
	size_t n;
	unsigned where;
	size_t max_violations;
} Factory;

typedef struct {
	ProtobufCGrpcValidator base;		/* must be first */
	ProtobufCValidateFn fn;
	size_t max_violations;
	ProtobufCErrorCode status;		/* of a message that fails */
} Validator;

static int
entry_cmp(const void *a, const void *b)
{
	const ProtobufCValidatorEntry *x = a, *y = b;

	return x->descriptor < y->descriptor ? -1 : x->descriptor > y->descriptor;
}

static ProtobufCValidateFn
find(const Factory *f, const ProtobufCMessageDescriptor *d)
{
	ProtobufCValidatorEntry key = { d, NULL }, *e;

	e = bsearch(&key, f->entries, f->n, sizeof *f->entries, entry_cmp);
	return e != NULL ? e->validate : NULL;
}

/* "field: message (rule_id); ..." for the first `max` violations */
static char *
failure_text(const ProtobufCValidation *v, size_t max)
{
	size_t n = protobuf_c_validation_n_violations(v), i, cap = 64, len = 0;
	char *out = malloc(cap);

	if (out == NULL)
		return NULL;
	out[0] = 0;
	for (i = 0; i < n && i < max; i++) {
		const ProtobufCViolation *x = protobuf_c_validation_violation(v, i);
		size_t need = strlen(x->field_path) + strlen(x->message) + strlen(x->rule_id) + 16;
		char *bigger;

		if (len + need > cap) {
			cap = (len + need) * 2;
			bigger = realloc(out, cap);
			if (bigger == NULL) {
				free(out);
				return NULL;
			}
			out = bigger;
		}
		len += (size_t) snprintf(out + len, cap - len, "%s%s%s%s%s (%s)", i > 0 ? "; " : "",
					 x->field_path, x->field_path[0] ? ": " : "",
					 x->for_key ? "key " : "", x->message, x->rule_id);
	}
	if (n > max) {
		char tail[40];

		snprintf(tail, sizeof tail, "; and %zu more", n - max);
		if (len + strlen(tail) + 1 <= cap)
			strcpy(out + len, tail);
	}
	return out;
}

static void
validator_destroy(ProtobufCGrpcValidator *self)
{
	free(self);
}

static int
validator_validate(ProtobufCGrpcValidator *self, const ProtobufCMessage *message,
		   ProtobufCGrpcValidationFailure *failure)
{
	Validator *v = (Validator *) self;
	ProtobufCValidation *report = protobuf_c_validation_new(
		v->max_violations == 1 ? PROTOBUF_C_VALIDATION_FAIL_FAST : 0);
	int rv;

	if (report == NULL)
		return 0;			/* no memory: the message is not checked */
	rv = v->fn(message, report);
	if (protobuf_c_validation_error(report) != NULL) {
		/* a rule that could not be checked (a pattern that took too long): not the caller's doing */
		failure->status = PROTOBUF_C_ERROR_INTERNAL;
		failure->message = strdup(protobuf_c_validation_error(report));
		rv = -1;
	} else if (rv != 0) {
		failure->status = v->status;
		failure->message = failure_text(report, v->max_violations);
	}
	protobuf_c_validation_free(report);
	return rv != 0 ? -1 : 0;
}

static ProtobufCGrpcValidator *
factory_create(ProtobufCGrpcValidatorFactory *self, bool server, const ProtobufCSvcDescriptor *service,
	       const ProtobufCSvcMethodDescriptor *method, ProtobufCGrpcValidatorSide side)
{
	Factory *f = (Factory *) self;
	unsigned bit = server
		? (side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_REQUESTS
							    : PROTOBUF_C_GRPC_PROTOVALIDATE_SERVER_RESPONSES)
		: (side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_REQUESTS
							    : PROTOBUF_C_GRPC_PROTOVALIDATE_CLIENT_RESPONSES);
	ProtobufCValidateFn fn;
	Validator *v;

	(void) service;
	if ((f->where & bit) == 0)
		return NULL;
	fn = find(f, side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? method->input : method->output);
	if (fn == NULL)
		return NULL;
	v = calloc(1, sizeof *v);
	if (v == NULL)
		return NULL;
	v->base.validate = validator_validate;
	v->base.destroy = validator_destroy;
	v->fn = fn;
	v->max_violations = f->max_violations;
	v->status = side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? PROTOBUF_C_ERROR_INVALID_ARGUMENT
							     : PROTOBUF_C_ERROR_INTERNAL;
	return &v->base;
}

ProtobufCGrpcValidatorFactory *
protobuf_c_grpc_protovalidate_factory_new(const ProtobufCGrpcProtovalidateOptions *options)
{
	Factory *f;
	size_t t, i, total = 0, k = 0;

	if (options == NULL || options->struct_size < sizeof *options ||
	    (options->n_tables > 0 && options->tables == NULL))
		return NULL;
	for (t = 0; t < options->n_tables; t++)
		total += *options->tables[t].n_entries;
	f = calloc(1, sizeof *f);
	if (f == NULL)
		return NULL;
	f->entries = malloc((total ? total : 1) * sizeof *f->entries);
	if (f->entries == NULL) {
		free(f);
		return NULL;
	}
	for (t = 0; t < options->n_tables; t++)
		for (i = 0; i < *options->tables[t].n_entries; i++)
			f->entries[k++] = options->tables[t].entries[i];
	f->n = k;
	qsort(f->entries, f->n, sizeof *f->entries, entry_cmp);
	f->where = options->where != 0 ? options->where : ~0u;
	f->max_violations = options->max_violations != 0 ? options->max_violations : DEFAULT_MAX_VIOLATIONS;
	f->base.create = factory_create;
	return &f->base;
}

void
protobuf_c_grpc_protovalidate_factory_free(ProtobufCGrpcValidatorFactory *factory)
{
	Factory *f = (Factory *) factory;

	if (f == NULL)
		return;
	free(f->entries);
	free(f);
}
