/* One call, and wait for the answer.  usage: minimal-client-sync [port] */
#include <stdio.h>
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "echo.svc.pb-c.h"

int main(int argc, char **argv)
{
	ProtobufCGrpcSyncClientOptions co = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcSyncClient *client;
	ProtobufCSyncSvc *service;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	Demo__Note note = DEMO__NOTE__INIT;
	Demo__Note *reply;

	co.host = "127.0.0.1";
	co.port = argc > 1 ? atoi(argv[1]) : 50051;
	client = protobuf_c_grpc_sync_client_new(&co);
	if (client == NULL)
		return 1;

	service = protobuf_c_grpc_sync_client_get_service(client, &demo__echo__svc_descriptor);
	note.text = "hello";
	reply = demo__echo__sync_svc__say(service, &note, &error);
	if (reply == NULL) {
		fprintf(stderr, "error: %s\n", error.message ? error.message : "call failed");
		return 1;
	}
	puts(reply->text);

	protobuf_c_sync_svc_free_message(service, reply);	/* not demo__note__free_unpacked() */
	protobuf_c_grpc_sync_client_free(client);
	return 0;
}
