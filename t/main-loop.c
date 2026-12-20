/*
 * A server and a client that name no I/O system: both use the default one, which
 * protobuf_c_grpc_main_run() runs until protobuf_c_grpc_main_stop().
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "greeter.svc.pb-c.h"

#define check(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static int replies;

static void
say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
	  Example__HelloReply__AsyncSvcClosure closure, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s;
	reply.message = req->name;
	closure(&reply, NULL, d);
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *data)
{
	(void) data;
	check(error == NULL && reply != NULL && strcmp(reply->message, "main") == 0);
	replies++;
	protobuf_c_grpc_main_stop();
}

static Example__Greeter__AsyncSvc greeter = { EXAMPLE__GREETER__ASYNC_SVC_BASE_INIT, say_hello, NULL, NULL };

int
main(void)
{
	unsigned port = 20000 + (unsigned) (getpid() % 20000);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;

	server = protobuf_c_grpc_server_new(&so);
	check(server != NULL);
	check(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	check(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	client = protobuf_c_grpc_client_new(&co);
	check(client != NULL);

	/* the default is in use: it cannot be replaced */
	check(protobuf_c_grpc_main_try_set_io(
		      protobuf_c_grpc_main_get_io(), NULL) == -1);

	req.name = "main";
	example__greeter__async_svc__say_hello(
		protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor),
		&req, on_reply, NULL);
	check(protobuf_c_grpc_main_run() == 0);
	check(replies == 1);

	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_server_free(server);
	return 0;
}
