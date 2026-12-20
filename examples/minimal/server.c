/* usage: minimal-server [port] */
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "echo.svc.pb-c.h"

static void
say(Demo__Echo__AsyncSvc         *svc,
    const Demo__Note             *req,
    Demo__Note__AsyncSvcClosure   closure,
    void                         *closure_data)
{
	Demo__Note reply = DEMO__NOTE__INIT;

	reply.text = req->text;
	closure(&reply, NULL, closure_data);
}

static Demo__Echo__AsyncSvc echo = { DEMO__ECHO__ASYNC_SVC_BASE_INIT, say };

int main(int argc, char **argv)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	unsigned port = argc > 1 ? atoi(argv[1]) : 50051;

	server = protobuf_c_grpc_server_new(&so);
	if (server == NULL ||
	    protobuf_c_grpc_server_add_service(server, &echo.base, NULL) != 0 ||
	    protobuf_c_grpc_server_listen(server, "127.0.0.1", port) != 0)
		return 1;
	protobuf_c_grpc_main_run();
	return 0;
}
