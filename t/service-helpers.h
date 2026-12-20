/* For tests whose helpers run more than once on one client: the client's handle
 * for a service, added the first time. */
#ifndef SERVICE_HELPERS_H
#define SERVICE_HELPERS_H

#include "protobuf-c-grpc/protobuf-c-grpc-client.h"

static inline ProtobufCAsyncSvc *
test_service(ProtobufCGrpcClient *client, const ProtobufCSvcDescriptor *d)
{
	ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_get_service(client, d);

	return svc != NULL ? svc
			   : protobuf_c_grpc_client_add_service(client, d, NULL);
}

#endif
