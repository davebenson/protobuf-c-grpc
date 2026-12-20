/* One call, and wait for the answer.  usage: minimal-client-sync [port] */
#include <stdio.h>
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "echo.svc.pb-c.h"

int main(int argc, char **argv)
{
	ProtobufCGrpcSyncClientOptions co = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = argc > 1 ? atoi(argv[1]) : 50051;
	ProtobufCGrpcSyncClient *client = protobuf_c_grpc_sync_client_new(&co);

	ProtobufCSyncSvc *service =
		protobuf_c_grpc_sync_client_add_service(client, &demo__echo__svc_descriptor, NULL);
	Demo__Note note = DEMO__NOTE__INIT;
	note.text = "hello";

	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	Demo__Note *reply = demo__echo__sync_svc__say(service, &note, &error);
	if (reply == NULL) {
		fprintf(stderr, "error: %s\n", error.message ? error.message : "call failed");
		return 1;
	}
	puts(reply->text);

	demo__echo__sync_svc__say__free_response(service, reply);
	protobuf_c_grpc_sync_client_free(client);
	return 0;
}
