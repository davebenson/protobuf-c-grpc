/* The validators of the methods of the services of a server or a client. */
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

void
protobuf_c_grpc__validators_free(size_t n_methods, ProtobufCGrpcMethodValidators *mv)
{
	size_t j;

	for (j = 0; mv != NULL && j < n_methods; j++) {
		if (mv[j].req != NULL && mv[j].req->destroy != NULL)
			mv[j].req->destroy(mv[j].req);
		if (mv[j].resp != NULL && mv[j].resp->destroy != NULL)
			mv[j].resp->destroy(mv[j].resp);
	}
	free(mv);
}

int
protobuf_c_grpc__validators_new(ProtobufCGrpcValidatorFactory *factory, bool server,
				const ProtobufCSvcDescriptor *service, ProtobufCGrpcMethodValidators **out)
{
	ProtobufCGrpcMethodValidators *mv;
	bool any = false;
	size_t j;

	*out = NULL;
	if (factory == NULL || service->n_methods == 0)
		return 0;
	mv = calloc(service->n_methods, sizeof *mv);
	if (mv == NULL)
		return -1;
	for (j = 0; j < service->n_methods; j++) {
		const ProtobufCSvcMethodDescriptor *m = &service->methods[j];

		mv[j].req = factory->create(factory, server, service, m, PROTOBUF_C_GRPC_VALIDATE_REQUEST);
		mv[j].resp = factory->create(factory, server, service, m, PROTOBUF_C_GRPC_VALIDATE_RESPONSE);
		any = any || mv[j].req != NULL || mv[j].resp != NULL;
	}
	if (!any) {
		free(mv);
		return 0;
	}
	*out = mv;
	return 0;
}

int
protobuf_c_grpc__validators_run(ProtobufCGrpcValidator *validator, const ProtobufCMessage *message,
				ProtobufCGrpcValidationFailure *failure)
{
	if (validator == NULL)
		return 0;
	memset(failure, 0, sizeof *failure);
	if (validator->validate(validator, message, failure) != 0) {
		if (failure->status == 0)
			failure->status = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
		return -1;
	}
	return 0;
}
