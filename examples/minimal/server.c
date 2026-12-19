/* usage: minimal-server [port] */
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "echo.svc.pb-c.h"

static void
say(Demo__Echo_AsyncSvc *svc, const Demo__Note *req,
    Demo__Note_AsyncSvcClosure closure, void *closure_data)
{
	Demo__Note reply = DEMO__NOTE__INIT;

	reply.text = req->text;
	closure(&reply, NULL, closure_data);
}

static Demo__Echo_AsyncSvc echo = { DEMO__ECHO__ASYNC_SVC_BASE_INIT, say };

int main(int argc, char **argv)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCAsyncSvc *services[] = { &echo.base };
	ProtobufCGrpcServer *server;
	unsigned port = argc > 1 ? atoi(argv[1]) : 50051;

	so.services = services;
	so.n_services = 1;
	server = protobuf_c_grpc_server_new(&so);
	if (server == NULL || protobuf_c_grpc_server_listen(server, "127.0.0.1", port) != 0)
		return 1;
	protobuf_c_grpc_main_run();
	return 0;
}
