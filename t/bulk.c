/*
 * Large messages and many connections over real sockets, on every I/O
 * backend: output that does not fit in the socket buffer (partial writes,
 * write-readiness), a message bigger than one read, and many clients
 * connected to one server at once.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "t/service-helpers.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

#define BIG (3u << 20)			/* 3 MiB: well above any socket buffer */
#define N_CLIENTS 24
#define MEDIUM (200u << 10)

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	size_t n = strlen(req->name);
	char *text = malloc(n + 16);
	(void) s;
	test_assert(text != NULL);
	snprintf(text, n + 16, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
	free(text);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *r,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) r;
	protobuf_c_push_stream_end(responses);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	cl(NULL, NULL, d);
}

static TestLoop *loop;
static ProtobufCGrpcIoSystem *timer_io;
static void *finish_timer;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *clients[N_CLIENTS + 1];
static int pending, n_ok, n_wrong;
typedef struct { size_t expect; } Expect;
static Expect expects[N_CLIENTS + 4];
static int n_calls;

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	Expect *e = d;

	if (r == NULL)
		return;
	if (strlen(r->message) == e->expect &&
	    strncmp(r->message, "Hello, ", 7) == 0)
		n_ok++;
	else
		n_wrong++;
}

static void
finish_cb(void *unused)
{
	int i;
	(void) unused;
	for (i = 0; i <= N_CLIENTS; i++) {
		protobuf_c_grpc_client_free(clients[i]);
		clients[i] = NULL;
	}
	protobuf_c_grpc_server_free(server);
	server = NULL;
	timer_io->timer_free(timer_io, finish_timer);
	timer_io->destroy(timer_io);
}

static void
on_call_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) ud;
	if (status != PROTOBUF_C_ERROR_OK)
		fprintf(stderr, "call failed: %d %s\n", status, msg ? msg : "");
	test_assert(status == PROTOBUF_C_ERROR_OK);
	if (--pending == 0)
		timer_io->timer_start(timer_io, finish_timer, 0);
}

static ProtobufCGrpcClient *
new_client(unsigned port, size_t max_msg)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *c;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.max_message_size = max_msg;
	co.on_call_done = on_call_done;
	test_assert(co.io != NULL);
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	return c;
}

static void
call(int i, size_t name_len)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCAsyncSvc *svc = test_service(clients[i],
					      &example__greeter__svc_descriptor);
	char *name = malloc(name_len + 1);

	test_assert(name != NULL);
	memset(name, 'a' + i % 26, name_len);
	name[name_len] = 0;
	req.name = name;
	expects[n_calls].expect = name_len + 8;	/* "Hello, " + name + "!" */
	pending++;
	example__greeter__async_svc__say_hello(svc, &req, on_reply, &expects[n_calls++]);
	free(name);			/* the request is serialized by now */
}

int
main(void)
{
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	unsigned port = test_free_port();
	int i, rv;

	loop = test_loop_new();
	test_assert(loop != NULL);
	so.io = test_loop_new_io(loop);
	so.max_message_size = 8u << 20;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);	/* claims the creation ref */
	finish_timer = timer_io->timer_new(timer_io, finish_cb, NULL);
	test_assert(finish_timer != NULL);

	for (i = 0; i < N_CLIENTS; i++)
		clients[i] = new_client(port, 0);
	clients[N_CLIENTS] = new_client(port, 8u << 20);
	for (i = 0; i < N_CLIENTS; i++)
		call(i, MEDIUM);
	call(N_CLIENTS, BIG);			/* one connection, one huge call */
	for (i = 0; i < 3; i++)			/* ... and calls queued behind it */
		call(N_CLIENTS, 1000 * (unsigned) (i + 1));

	test_loop_run(loop);

	test_assert(n_wrong == 0);
	test_assert(n_ok == N_CLIENTS + 4);
	test_assert(pending == 0 && server == NULL);
	rv = test_loop_close(loop);
	test_assert(rv == 0);
	printf("bulk[%s]: ok\n", test_backend_name());
	return 0;
}
