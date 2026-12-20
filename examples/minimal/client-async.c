/* A call every second, answered in a callback.  usage: minimal-client-async [port] */
#include <stdio.h>
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "echo.svc.pb-c.h"

static void
on_reply(const Demo__Note *reply, const ProtobufCError *error, void *data)
{
	if (error != NULL)
		fprintf(stderr, "error: %s\n", error->message ? error->message : "call failed");
	else
		puts(reply->text);
	fflush(stdout);
}

static void
send_note(void *service)
{
	Demo__Note note = DEMO__NOTE__INIT;

	note.text = "hello";
	demo__echo__async_svc__say(service, &note, on_reply, NULL);
}

int main(int argc, char **argv)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	co.host = "127.0.0.1";
	co.port = argc > 1 ? atoi(argv[1]) : 50051;

	ProtobufCGrpcClient *client = protobuf_c_grpc_client_new(&co);
	ProtobufCAsyncSvc *service =
		protobuf_c_grpc_client_add_service(client, &demo__echo__svc_descriptor, NULL);
	protobuf_c_grpc_main_add_periodic(1000, send_note, service);
	protobuf_c_grpc_main_run();
	return 0;
}
