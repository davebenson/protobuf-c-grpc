/*
 * A server's limit of concurrent streams (max_concurrent_streams): a client queues the calls over it, as gRPC's
 * libraries do, and starts them as calls end, instead of failing them. The queue keeps deadlines and cancellation,
 * and the credentials of its calls.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-auth.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

#define MAX_CALLS 200

static Example__Greeter__AsyncSvc svc;
static TestLoop *loop;

/* ---- the server: it holds each call until the test answers it ---- */

static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} held[MAX_CALLS];
static int n_held;		/* waiting for an answer now */
static int n_invoked;		/* handlers that ran, in all */
static int max_concurrent;	/* the most that were held at once */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s; (void) req;
	test_assert(n_held < MAX_CALLS);
	held[n_held].cl = cl;
	held[n_held++].d = d;
	n_invoked++;
	if (n_held > max_concurrent)
		max_concurrent = n_held;
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req, ProtobufCPushStream *r)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(r);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *rq, Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(rq);
	cl(NULL, NULL, d);
}

/* answer what is held */
static void
answer_all(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	int i, n = n_held;

	reply.message = "hi";
	n_held = 0;
	for (i = 0; i < n; i++)
		held[i].cl(&reply, NULL, held[i].d);
}

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

static void
wait_ms(unsigned ms)
{
	ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
	void *t;

	io->ref(io);
	t = io->timer_new(io, wait_done, loop);
	io->timer_start(io, t, ms);
	test_loop_run(loop);
	io->timer_free(io, t);
	io->destroy(io);
}

static ProtobufCGrpcServer *
start(unsigned port, size_t max_streams)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	so.max_concurrent_streams = max_streams;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* ---- the client ---- */

static int codes[MAX_CALLS];	/* -1: not ended */
static int n_ended;
static ProtobufCGrpcClientCaller callers[MAX_CALLS];

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	codes[*(int *) data] = (int) st->code;
	n_ended++;
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *e, void *d)
{
	(void) r; (void) e; (void) d;
}

static int index_of[MAX_CALLS];

static ProtobufCGrpcClient *
new_client(unsigned port, ProtobufCGrpcCallCredentials *credentials)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.credentials = credentials;
	co.allow_insecure_credentials = credentials != NULL;
	return protobuf_c_grpc_client_new(&co);
}

/* make calls [from, from + n) */
static void
make_calls(ProtobufCAsyncSvc *s, int from, int n, uint64_t timeout_ms)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int i;

	req.name = "x";
	for (i = from; i < from + n; i++) {
		codes[i] = -1;
		index_of[i] = i;
		test_assert(protobuf_c_grpc_client_caller_init(&callers[i], s) == 0);
		callers[i].status = on_status;
		callers[i].data = &index_of[i];
		callers[i].timeout_ms = timeout_ms;
		example__greeter__async_svc__say_hello(&callers[i].service, &req, on_reply, NULL);
	}
}

static int
count_code(int from, int n, int code)
{
	int i, k = 0;

	for (i = from; i < from + n; i++)
		k += codes[i] == code;
	return k;
}

static void
reset(void)
{
	n_held = n_invoked = max_concurrent = n_ended = 0;
}

/* One call, answered: the connection is up and the server's SETTINGS (its limit) have been read. A client that has
 * not heard them assumes 100, and sends that many; a server with a lower limit refuses the rest (as HTTP/2 lets
 * it), which no queue can undo: so the cases that are about the queue begin with this. */
static void
warm_up(ProtobufCAsyncSvc *s)
{
	reset();
	make_calls(s, MAX_CALLS - 1, 1, 20000);
	wait_ms(400);
	test_assert(n_held == 1);
	answer_all();
	wait_ms(200);
	test_assert(codes[MAX_CALLS - 1] == PROTOBUF_C_ERROR_OK);
	reset();
}

/* ---- the cases ---- */

static void
test_default_limit(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 0);
	ProtobufCGrpcClient *client = new_client(port, NULL);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* 150 at once, as the first experiment had them: no longer is a third of them over a limit */
	warm_up(s);
	make_calls(s, 0, 150, 20000);
	wait_ms(1000);
	test_assert(n_invoked == 150 && n_ended == 0);
	answer_all();
	wait_ms(500);
	test_assert(count_code(0, 150, PROTOBUF_C_ERROR_OK) == 150);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: the default allows 150 calls at once ok");
}

static void
test_burst_on_a_new_connection(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 0);
	ProtobufCGrpcClient *client = new_client(port, NULL);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* nothing has been heard of the server's limit when these are made: 100 are sent, as RFC 9113 lets a client
	 * assume, the rest wait, and are sent when its SETTINGS (1000) arrive: none fails */
	reset();
	make_calls(s, 0, 150, 20000);
	wait_ms(1200);
	test_assert(n_invoked == 150 && n_ended == 0);
	answer_all();
	wait_ms(500);
	test_assert(count_code(0, 150, PROTOBUF_C_ERROR_OK) == 150);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: a burst of 150 on a new connection loses none ok");
}

static void
test_burst_over_a_low_limit(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 120);
	ProtobufCGrpcClient *client = new_client(port, NULL);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	int rounds = 0;

	/* 150 on a new connection, to a server that allows 120: 100 are sent before its SETTINGS are known, and
	 * not 150 (30 of which it would refuse); the 20 that its limit allows go when they arrive, and the rest wait */
	reset();
	make_calls(s, 0, 150, 20000);
	wait_ms(1200);
	test_assert(n_invoked == 120 && n_ended == 0);
	while (n_ended < 150 && rounds++ < 20) {
		answer_all();
		wait_ms(200);
	}
	test_assert(count_code(0, 150, PROTOBUF_C_ERROR_OK) == 150 && max_concurrent <= 120);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: a burst of 150 to a limit of 120 loses none ok");
}

static void
test_queue(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 10);
	ProtobufCGrpcClient *client = new_client(port, NULL);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	int rounds = 0;

	/* 35 calls, 10 at a time: 10 reach the server and the others wait, rather than fail */
	warm_up(s);
	make_calls(s, 0, 35, 20000);
	wait_ms(800);
	test_assert(n_invoked == 10 && n_ended == 0);
	while (n_ended < 35 && rounds++ < 20) {
		answer_all();		/* what is held: the next ones start */
		wait_ms(150);
	}
	test_assert(count_code(0, 35, PROTOBUF_C_ERROR_OK) == 35);
	test_assert(n_invoked == 35 && max_concurrent <= 10);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: calls over a limit of 10 wait, and go as calls end ok");
}

static void
test_deadline_and_cancel(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 5);
	ProtobufCGrpcClient *client = new_client(port, NULL);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	int64_t id;

	/* a deadline that passes while a call waits ends it, and it never reaches the server */
	warm_up(s);
	make_calls(s, 0, 5, 20000);		/* these fill the limit */
	wait_ms(300);
	test_assert(n_invoked == 5);
	make_calls(s, 5, 4, 300);		/* these wait, and are out of time */
	wait_ms(800);
	test_assert(count_code(5, 4, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED) == 4);
	answer_all();
	wait_ms(300);
	test_assert(count_code(0, 5, PROTOBUF_C_ERROR_OK) == 5);
	test_assert(n_invoked == 5);		/* no more: the four never went */

	/* a call that is cancelled while it waits ends CANCELLED, and the ones behind it still go */
	reset();
	make_calls(s, 10, 5, 20000);		/* fill the limit */
	wait_ms(300);
	test_assert(n_invoked == 5);
	id = protobuf_c_grpc_client_call_next_id(client);
	make_calls(s, 15, 1, 20000);		/* waits: this is the one to cancel */
	make_calls(s, 16, 2, 20000);		/* and two more behind it */
	protobuf_c_grpc_client_call_cancel(client, id);
	wait_ms(300);
	test_assert(codes[15] == PROTOBUF_C_ERROR_CANCELLED);
	answer_all();
	wait_ms(400);
	answer_all();
	wait_ms(300);
	test_assert(count_code(10, 5, PROTOBUF_C_ERROR_OK) == 5 && count_code(16, 2, PROTOBUF_C_ERROR_OK) == 2);
	test_assert(n_invoked == 7);		/* the cancelled one never went */
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: a call that waits keeps its deadline and can be cancelled ok");
}

static void
test_credentials(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 4);
	ProtobufCGrpcBearerCredentialsOptions bo = PROTOBUF_C_GRPC_BEARER_CREDENTIALS_OPTIONS_INIT;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	int rounds = 0;

	/* calls that have credentials wait for a stream as well, with the credentials' headers kept for it */
	bo.token = "secret";
	client = new_client(port, protobuf_c_grpc_call_credentials_new_bearer(&bo));
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	warm_up(s);
	make_calls(s, 0, 12, 20000);
	wait_ms(500);
	test_assert(n_invoked == 4 && n_ended == 0);
	while (n_ended < 12 && rounds++ < 20) {
		answer_all();
		wait_ms(150);
	}
	test_assert(count_code(0, 12, PROTOBUF_C_ERROR_OK) == 12 && max_concurrent <= 4);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("stream limit: calls with credentials wait too ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_default_limit();
	test_burst_on_a_new_connection();
	test_burst_over_a_low_limit();
	test_queue();
	test_deadline_and_cancel();
	test_credentials();
	return 0;
}
