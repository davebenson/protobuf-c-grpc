/* The validators of the methods of the services of a server or a client. */
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

/* NULL-terminated array of what `factories` make for one side of one method, or NULL
 * for none. *oom is set if memory ran out. */
static ProtobufCGrpcValidator **
validators_for(ProtobufCGrpcValidatorFactory *const *factories, size_t n, bool server,
	       const ProtobufCSvcDescriptor *service, const ProtobufCSvcMethodDescriptor *method,
	       ProtobufCGrpcValidatorSide side, bool *oom)
{
	ProtobufCGrpcValidator **list = NULL;
	size_t i, k = 0;

	for (i = 0; i < n; i++) {
		ProtobufCGrpcValidator *v = factories[i]->create(factories[i], server, service, method, side);
		ProtobufCGrpcValidator **bigger;

		if (v == NULL)
			continue;
		bigger = realloc(list, (k + 2) * sizeof *list);
		if (bigger == NULL) {
			if (v->destroy != NULL)
				v->destroy(v);
			*oom = true;
			break;
		}
		list = bigger;
		list[k++] = v;
		list[k] = NULL;
	}
	return list;
}

static void
validator_list_free(ProtobufCGrpcValidator **list)
{
	size_t i;

	for (i = 0; list != NULL && list[i] != NULL; i++)
		if (list[i]->destroy != NULL)
			list[i]->destroy(list[i]);
	free(list);
}

void
protobuf_c_grpc__validators_free(ProtobufCGrpcMethodValidators *mv, size_t n_methods)
{
	size_t j;

	for (j = 0; mv != NULL && j < n_methods; j++) {
		validator_list_free(mv[j].req);
		validator_list_free(mv[j].resp);
	}
	free(mv);
}

int
protobuf_c_grpc__validators_new(ProtobufCGrpcValidatorFactory *const *factories, size_t n,
				bool server, const ProtobufCSvcDescriptor *service,
				ProtobufCGrpcMethodValidators **out)
{
	ProtobufCGrpcMethodValidators *mv;
	bool oom = false, any = false;
	size_t j;

	*out = NULL;
	if (n == 0 || service->n_methods == 0)
		return 0;
	mv = calloc(service->n_methods, sizeof *mv);
	if (mv == NULL)
		return -1;
	for (j = 0; j < service->n_methods && !oom; j++) {
		const ProtobufCSvcMethodDescriptor *m = &service->methods[j];

		mv[j].req = validators_for(factories, n, server, service, m, PROTOBUF_C_GRPC_VALIDATE_REQUEST, &oom);
		mv[j].resp = validators_for(factories, n, server, service, m, PROTOBUF_C_GRPC_VALIDATE_RESPONSE, &oom);
		any = any || mv[j].req != NULL || mv[j].resp != NULL;
	}
	if (oom) {
		protobuf_c_grpc__validators_free(mv, service->n_methods);
		return -1;
	}
	if (!any) {
		free(mv);
		return 0;
	}
	*out = mv;
	return 0;
}

int
protobuf_c_grpc__validators_run(ProtobufCGrpcValidator *const *list, const ProtobufCMessage *message,
				ProtobufCGrpcValidationFailure *failure)
{
	size_t i;

	for (i = 0; list != NULL && list[i] != NULL; i++) {
		memset(failure, 0, sizeof *failure);
		if (list[i]->validate(list[i], message, failure) != 0) {
			if (failure->status == 0)
				failure->status = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
			return -1;
		}
	}
	return 0;
}
