/*
 * What a server knows of its own load (protobuf_c_grpc_server_get_load()): the calls that ended in a window and
 * those that the server failed (not the caller's mistakes), the calls under way, and how full the connections are.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

static Example__Greeter__AsyncSvc svc;
static TestLoop *loop;

/* ---- the server: SayHello is held until the test answers it ---- */

#define MAX_HELD 8
static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} held[MAX_HELD];
static int n_held;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	if (strcmp(req->name, "now") == 0) {		/* answered at once */
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "hi";
		cl(&reply, NULL, d);
		return;
	}
	if (strcmp(req->name, "internal") == 0 || strcmp(req->name, "bad") == 0 ||
	    strcmp(req->name, "unavailable") == 0) {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(
			strcmp(req->name, "internal") == 0 ? PROTOBUF_C_ERROR_INTERNAL
			: strcmp(req->name, "bad") == 0 ? PROTOBUF_C_ERROR_INVALID_ARGUMENT
			: PROTOBUF_C_ERROR_UNAVAILABLE, "scripted");

		cl(NULL, &e, d);
		return;
	}
	test_assert(n_held < MAX_HELD);
	held[n_held].cl = cl;
	held[n_held++].d = d;
}

static ProtobufCPushStream *held_stream;	/* a server-streaming call that the test keeps open */

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req, ProtobufCPushStream *r)
{
	(void) s;
	if (req->name != NULL && strcmp(req->name, "hold") == 0) {
		held_stream = r;
		return;
	}
	protobuf_c_push_stream_end(r);
}

static void
on_stream_reply(const ProtobufCMessage *m, const ProtobufCError *e, void *d)
{
	(void) m; (void) e; (void) d;
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *rq, Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(rq);
	cl(NULL, NULL, d);
}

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

static double
since(const struct timespec *t0)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double) (t.tv_sec - t0->tv_sec) * 1000.0 + (double) (t.tv_nsec - t0->tv_nsec) / 1e6;
}


static ProtobufCGrpcServer *
start(unsigned port, bool track, unsigned window_s, size_t max_pending, unsigned max_streams)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	n_held = 0;
	so.io = test_loop_new_io(loop);
	so.track_load = track;
	so.load_window_s = window_s;
	so.max_pending_calls = max_pending;
	so.max_concurrent_streams = max_streams;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

typedef struct {
	int code;
	bool ended;
} Result;

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	((Result *) data)->code = (int) st->code;
	((Result *) data)->ended = true;
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *e, void *d)
{
	(void) r; (void) e; (void) d;
}

static ProtobufCGrpcClient *
new_client(unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	return protobuf_c_grpc_client_new(&co);
}

static ProtobufCGrpcClientCaller callers[32];
static Result results[32];
static int n_callers;

static Result *
make_call(ProtobufCAsyncSvc *s, const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int slot = n_callers++;
	Result *r;

	test_assert(slot < 32);
	r = &results[slot];

		r->code = -1;
	r->ended = false;
	test_assert(protobuf_c_grpc_client_caller_init(&callers[slot], s) == 0);
	callers[slot].status = on_status;
	callers[slot].data = r;
	callers[slot].timeout_ms = 20000;
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(&callers[slot].service, &req, on_reply, NULL);
	return r;
}

#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { wait_ms(20); waited_ += 20; } \
		test_assert(cond); \
	} while (0)

static void
test_counts(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, true, 10, 0, 0);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	ProtobufCGrpcLoad ld;
	Result *r;
	int i;

	n_callers = 0;
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.struct_size == sizeof ld && ld.calls == 0 && ld.errors == 0 && ld.pending == 0 && ld.rps == 0);
	/* 10 that go well, 3 that the server fails, 4 that the caller got wrong, 2 UNAVAILABLE */
	for (i = 0; i < 10; i++) { r = make_call(s, "now"); WAIT_FOR(r->ended, 3000); test_assert(r->code == 0); }
	for (i = 0; i < 3; i++) { r = make_call(s, "internal"); WAIT_FOR(r->ended, 3000); test_assert(r->code == PROTOBUF_C_ERROR_INTERNAL); }
	for (i = 0; i < 4; i++) { r = make_call(s, "bad"); WAIT_FOR(r->ended, 3000); test_assert(r->code == PROTOBUF_C_ERROR_INVALID_ARGUMENT); }
	for (i = 0; i < 2; i++) { r = make_call(s, "unavailable"); WAIT_FOR(r->ended, 3000); }
	wait_ms(100);
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.calls == 19);
	test_assert(ld.errors == 5);		/* INTERNAL and UNAVAILABLE count; INVALID_ARGUMENT does not */
	test_assert(ld.pending == 0 && ld.n_connections == 1);
	test_assert(ld.window_s >= 1.0 && ld.window_s <= 10.0);
	test_assert(ld.rps > 19.0 / 10.0 - 1e-9 && ld.rps <= 19.0 + 1e-9);
	test_assert(ld.eps > 0 && ld.eps <= ld.rps);
	test_assert(ld.eps * 19.0 > ld.rps * 5.0 - 1e-6 && ld.eps * 19.0 < ld.rps * 5.0 + 1e-6);	/* 5 of 19 */
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("load: finished calls and the server's failures are counted, the caller's mistakes are not ok");
}

static void
test_window_passes(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, true, 2, 0, 0);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	ProtobufCGrpcLoad ld;
	Result *r;

	n_callers = 0;
	r = make_call(s, "now");
	WAIT_FOR(r->ended, 3000);
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0 && ld.calls == 1);
	wait_ms(2600);			/* longer than the 2 s window */
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.calls == 0 && ld.rps == 0);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("load: calls leave the window ok");
}

static void
test_utilization(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, true, 10, 4, 10);	/* 4 calls is full, and 10 streams */
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	ProtobufCGrpcLoad ld;
	Result *r0, *r1;

	n_callers = 0;
	r0 = make_call(s, "slow");
	r1 = make_call(s, "slow");
	WAIT_FOR(n_held == 2, 3000);
	wait_ms(1200);			/* the connections are looked at once a second */
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.pending == 2);
	test_assert(ld.pending_utilization > 0.499 && ld.pending_utilization < 0.501);
	test_assert(ld.streams_utilization > 0.199 && ld.streams_utilization < 0.201);	/* 2 of 10 */
	test_assert(ld.buffer_utilization >= 0 && ld.buffer_utilization < 0.01);
	test_assert(ld.utilization > 0.499 && ld.utilization < 0.501);			/* the greatest */
	/* two calls that are not streams have been running for about 1.2 s: told to the second, as at least that */
	test_assert(ld.pending_unary == 2);
	test_assert(ld.oldest_call_age_ms >= 150 && ld.oldest_call_age_ms <= 1300);
	/* a stream that is open is pending, but it is no sign of a call that is stuck: it is not counted in these, nor does it age */
	{
		Example__HelloRequest rq = EXAMPLE__HELLO_REQUEST__INIT;

		rq.name = "hold";
		example__greeter__async_svc__say_hello_many(s, &rq,
			test_responses(&example__hello_reply__descriptor, on_stream_reply, NULL));
		WAIT_FOR(held_stream != NULL, 3000);
		test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
		test_assert(ld.pending == 3 && ld.pending_unary == 2);
	}
	wait_ms(2100);				/* 3.3 s: they get older; the stream does not count */
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.pending_unary == 2 && ld.oldest_call_age_ms >= 2200 && ld.oldest_call_age_ms <= 3400);
	protobuf_c_push_stream_end(held_stream);
	held_stream = NULL;
	answer_all();
	WAIT_FOR(r0->ended && r1->ended, 3000);
	wait_ms(1200);
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0);
	test_assert(ld.pending == 0 && ld.pending_utilization == 0);
	test_assert(ld.streams_utilization == 0 && ld.utilization == 0);
	test_assert(ld.pending_unary == 0 && ld.oldest_call_age_ms == 0);	/* nothing is running: no age */
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("load: calls under way and how full the connection is, from a pass a second ok");
}

static void
test_off(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, false, 0, 0, 0);
	ProtobufCGrpcLoad ld;

	memset(&ld, 0x5a, sizeof ld);
	test_assert(protobuf_c_grpc_server_get_load(server, &ld) == -1);
	test_assert(((unsigned char *) &ld)[0] == 0x5a);	/* untouched */
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("load: off unless the options ask for it ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_counts();
	test_window_passes();
	test_utilization();
	test_off();
	return 0;
}
