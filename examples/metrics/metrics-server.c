/*
 * A gRPC server with its ops endpoints on the same port:
 *
 *     metrics-server 50051
 *     curl http://127.0.0.1:50051/healthz
 *     curl http://127.0.0.1:50051/metrics
 *     curl --http2-prior-knowledge http://127.0.0.1:50051/metrics
 *     curl -H 'Content-Type: application/json' -d '{"text":"world"}' \
 *          http://127.0.0.1:50051/demo.Echo/Say
 *
 * The pages are not authenticated. Where the port is open to others, give them a
 * server of their own on a private address (a second ProtobufCGrpcServer with
 * `page` and no services, on the same I/O system).
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"
#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "echo.svc.pb-c.h"

static void
say(Demo__Echo_AsyncSvc *svc, const Demo__Note *req,
    Demo__Note_AsyncSvcClosure closure, void *closure_data)
{
	Demo__Note reply = DEMO__NOTE__INIT;

	(void) svc;
	reply.text = req->text;
	closure(&reply, NULL, closure_data);
}

static Demo__Echo_AsyncSvc echo = { DEMO__ECHO__ASYNC_SVC_BASE_INIT, say };

static bool
ops_page(void *data, const char *path, ProtobufCGrpcPage *page)
{
	ProtobufCGrpcPrometheus *prom = data;

	if (strcmp(path, "/healthz") == 0) {
		page->body = strdup("ok\n");
	} else if (strcmp(path, "/metrics") == 0) {
		page->body = protobuf_c_grpc_prometheus_render(prom);
		page->content_type = "text/plain; version=0.0.4; charset=utf-8";
	} else {
		return false;
	}
	if (page->body == NULL)
		page->status = 503;
	else
		page->body_len = strlen(page->body);
	return true;
}

int
main(int argc, char **argv)
{
	unsigned port = argc > 1 ? (unsigned) atoi(argv[1]) : 50051;
	ProtobufCGrpcPollLoop *loop = protobuf_c_grpc_poll_loop_new();
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(NULL);
	ProtobufCGrpcObserver *observers[1];
	ProtobufCAsyncSvc *services[1] = { &echo.base };
	ProtobufCGrpcServer *server;

	signal(SIGPIPE, SIG_IGN);
	observers[0] = protobuf_c_grpc_prometheus_observer_new_server(prom);
	po.loop = loop;
	so.io = protobuf_c_grpc_io_system_new_poll(&po);
	so.services = services;
	so.n_services = 1;
	so.observers = observers;
	so.n_observers = 1;
	so.http1 = true;
	so.page = ops_page;
	so.page_data = prom;
	server = protobuf_c_grpc_server_new(&so);
	if (server == NULL ||
	    protobuf_c_grpc_server_listen(server, "127.0.0.1", port) != 0) {
		fprintf(stderr, "metrics-server: cannot listen on port %u\n", port);
		return 1;
	}
	fprintf(stderr, "metrics-server: listening on 127.0.0.1:%u\n", port);
	protobuf_c_grpc_poll_loop_run(loop);
	return 0;
}
