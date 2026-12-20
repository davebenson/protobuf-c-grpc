/* A validator factory for the code that protoc-gen-c-protovalidate makes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-protovalidate.h"
#include "protobuf-c-grpc/protobuf-c-grpc-features.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "protobuf-c-grpc/google/rpc/error_details.pb-c.h"
#endif

#define DEFAULT_MAX_VIOLATIONS 5

typedef struct {
	ProtobufCGrpcValidatorFactory base;	/* must be first */
	size_t n;
	ProtobufCValidatorEntry *entries;	/* sorted by descriptor address */
	unsigned where;
	size_t max_violations;
	int bad_request;
} Factory;

typedef struct {
	ProtobufCGrpcValidator base;		/* must be first */
	ProtobufCValidateFn func;
	size_t max_violations;
	ProtobufCErrorCode status;		/* of a message that fails */
	int bad_request;			/* tell the caller which fields were wrong */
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

#if PROTOBUF_C_GRPC_HAVE_REGISTRY
/* The most FieldViolations of a BadRequest, and of bytes of its strings: the header that
 * carries it is limited (see ProtobufCGrpcValidationFailure::status_details). */
#define MAX_FIELD_VIOLATIONS 64
#define MAX_FIELD_VIOLATION_BYTES 3000

/* The base64 of a google.rpc.Status that has the words and a BadRequest with a FieldViolation
 * for each violation of the report (as many as fit): field = the path of the field, description
 * = the sentence, reason = the rule that is broken. NULL if there is none or no memory. */
static char *
bad_request_status(const ProtobufCValidation *report, ProtobufCErrorCode code, const char *text)
{
	size_t n = protobuf_c_validation_n_violations(report), i, bytes = 0, used = 0;
	Google__Rpc__BadRequest__FieldViolation *fvs;
	Google__Rpc__BadRequest__FieldViolation **ptrs;
	Google__Rpc__BadRequest br = GOOGLE__RPC__BAD_REQUEST__INIT;
	ProtobufCGrpcStatus *st;
	char *b64 = NULL;

	if (n == 0)
		return NULL;
	if (n > MAX_FIELD_VIOLATIONS)
		n = MAX_FIELD_VIOLATIONS;
	fvs = calloc(n, sizeof *fvs);
	ptrs = calloc(n, sizeof *ptrs);
	if (fvs == NULL || ptrs == NULL)
		goto done;
	for (i = 0; i < n; i++) {
		const ProtobufCViolation *x = protobuf_c_validation_violation(report, i);
		Google__Rpc__BadRequest__FieldViolation init = GOOGLE__RPC__BAD_REQUEST__FIELD_VIOLATION__INIT;
		size_t cost = strlen(x->field_path) + strlen(x->message) + strlen(x->rule_id) + 12;

		if (used > 0 && bytes + cost > MAX_FIELD_VIOLATION_BYTES)
			break;
		fvs[used] = init;
		fvs[used].field = x->field_path;
		fvs[used].description = x->message;
		fvs[used].reason = x->rule_id;
		ptrs[used] = &fvs[used];
		bytes += cost;
		used++;
	}
	br.n_field_violations = used;
	br.field_violations = ptrs;
	st = protobuf_c_grpc_status_new((int32_t) code, text);
	if (st != NULL) {
		if (protobuf_c_grpc_status_add_detail(st, &br.base) == 0)
			b64 = protobuf_c_grpc_status_pack_base64(st);
		protobuf_c_grpc_status_free(st);
	}
done:
	free(fvs);
	free(ptrs);
	return b64;
}
#endif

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
	rv = v->func(message, report);
	if (protobuf_c_validation_error(report) != NULL) {
		/* a rule that could not be checked (a pattern that took too long): not the caller's doing */
		failure->status = PROTOBUF_C_ERROR_INTERNAL;
		failure->message = strdup(protobuf_c_validation_error(report));
		rv = -1;
	} else if (rv != 0) {
		failure->status = v->status;
		failure->message = failure_text(report, v->max_violations);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		if (v->bad_request)
			failure->status_details = bad_request_status(report, v->status,
								     failure->message != NULL ? failure->message : "");
#endif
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
	ProtobufCValidateFn func;
	Validator *v;

	(void) service;
	if ((f->where & bit) == 0)
		return NULL;
	func = find(f, side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? method->input : method->output);
	if (func == NULL)
		return NULL;
	v = calloc(1, sizeof *v);
	if (v == NULL)
		return NULL;
	v->base.validate = validator_validate;
	v->base.destroy = validator_destroy;
	v->func = func;
	v->max_violations = f->max_violations;
	v->status = side == PROTOBUF_C_GRPC_VALIDATE_REQUEST ? PROTOBUF_C_ERROR_INVALID_ARGUMENT
							     : PROTOBUF_C_ERROR_INTERNAL;
	/* a BadRequest is about a request, and is sent by a server (a client's own checks have no caller to tell) */
	v->bad_request = f->bad_request && server && side == PROTOBUF_C_GRPC_VALIDATE_REQUEST;
	return &v->base;
}

ProtobufCGrpcValidatorFactory *
protobuf_c_grpc_protovalidate_factory_try_new(const ProtobufCGrpcProtovalidateOptions *options,
			ProtobufCError *error)
{
	Factory *f;
	size_t t, i, total = 0, k = 0;

	if (options == NULL || options->struct_size < sizeof *options ||
	    (options->n_tables > 0 && options->tables == NULL)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	for (t = 0; t < options->n_tables; t++)
		total += *options->tables[t].n_entries;
	f = calloc(1, sizeof *f);
	if (f == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	f->entries = malloc((total ? total : 1) * sizeof *f->entries);
	if (f->entries == NULL) {
		free(f);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	for (t = 0; t < options->n_tables; t++)
		for (i = 0; i < *options->tables[t].n_entries; i++)
			f->entries[k++] = options->tables[t].entries[i];
	f->n = k;
	qsort(f->entries, f->n, sizeof *f->entries, entry_cmp);
	f->where = options->where;
	f->max_violations = options->max_violations != 0 ? options->max_violations : DEFAULT_MAX_VIOLATIONS;
	f->bad_request = options->bad_request;
	f->base.create = factory_create;
	return &f->base;
}

ProtobufCGrpcValidatorFactory *
protobuf_c_grpc_protovalidate_factory_new(const ProtobufCGrpcProtovalidateOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcValidatorFactory *made =
		protobuf_c_grpc_protovalidate_factory_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("protovalidate_factory_new", &error);
	return made;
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
