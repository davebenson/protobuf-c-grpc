/*
 * What a call may have queued to send (max_buffered_bytes), and a connection in all its calls
 * (max_connection_buffered_bytes): a producer that does not stop when it is told to is ended with
 * RESOURCE_EXHAUSTED, and one that does is not affected, however much it sends in all.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

#define MSG_BYTES (100 * 1024)
#define MAX_CALLS 8

static Example__Greeter__AsyncSvc svc;
static TestLoop *loop;
static char big[MSG_BYTES + 1];

/* ---- the server: SayHelloMany sends `count` messages of 100 KiB, as `name` says ---- */

/* "burst": all at once, whatever it is told. "polite": one at a time from a timer, and not while paused. */
typedef struct {
	ProtobufCPushStream *r;
	int sent, total;
	bool paused, stopped;
	ProtobufCGrpcIoSystem *io;
	void *timer;
} Polite;

static void
polite_pause(ProtobufCPushStream *s, protobuf_c_boolean paused)
{
	((Polite *) s->producer_data)->paused = paused != 0;
}

static void
polite_cancel(ProtobufCPushStream *s)
{
	((Polite *) s->producer_data)->stopped = true;
}

static void
polite_tick(void *arg)
{
	Polite *p = arg;

	if (!p->stopped && !p->paused && p->sent < p->total) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = big;
		p->sent++;
		protobuf_c_push_stream_message(p->r, &reply.base);
		if (p->sent == p->total) {
			protobuf_c_push_stream_end(p->r);
			p->stopped = true;
		}
	}
	if (!p->stopped)
		p->io->timer_start(p->io, p->timer, 1);
}

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s; (void) req;
	reply.message = "hi";
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req, ProtobufCPushStream *r)
{
	(void) s;
	if (strcmp(req->name, "polite") == 0) {
		Polite *p = calloc(1, sizeof *p);

		p->r = r;
		p->total = req->count;
		p->io = test_loop_new_io(loop);
		p->io->ref(p->io);
		p->timer = p->io->timer_new(p->io, polite_tick, p);
		r->pause = polite_pause;
		r->cancel = polite_cancel;
		r->producer_data = p;
		p->io->timer_start(p->io, p->timer, 1);
	} else {
		/* all of it now, and whatever it is told is not heard (it has finished before it could be) */
		int i;

		for (i = 0; i < req->count; i++) {
			Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

			reply.message = big;
			protobuf_c_push_stream_message(r, &reply.base);
		}
		protobuf_c_push_stream_end(r);
	}
}

/* Collect: discards its requests, or (`collect_pauses`) reads them, pausing after the first until the test says */
static bool collect_pauses;
static struct {
	ProtobufCPushStream *rq;
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
	int received;
} collecting;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) m;
	if (++collecting.received == 1)
		protobuf_c_push_stream_pause(st, true);	/* the client is to wait */
}

static void
collect_end(ProtobufCPushStream *st)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) st;
	reply.message = "got it";
	collecting.cl(&reply, NULL, collecting.d);
}

static void
collect_error(ProtobufCPushStream *st, const ProtobufCError *e)
{
	(void) st; (void) e;
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *rq, Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	if (!collect_pauses) {
		protobuf_c_push_stream_discard(rq);
		cl(NULL, NULL, d);
		return;
	}
	collecting.rq = rq;
	collecting.cl = cl;
	collecting.d = d;
	collecting.received = 0;
	rq->message = collect_message;
	rq->end = collect_end;
	rq->error = collect_error;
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
start(unsigned port, size_t per_call, size_t per_connection)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	so.max_buffered_bytes = per_call;
	so.max_connection_buffered_bytes = per_connection;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* ---- the client ---- */

typedef struct {
	int n;			/* responses */
	bool ended;
	int code;
	char message[160];
} Many;

static Many many[MAX_CALLS];

static void
many_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) m;
	((Many *) st->consumer_data)->n++;
}

static void
many_end(ProtobufCPushStream *st)
{
	Many *m = st->consumer_data;

	m->ended = true;
	m->code = 0;
}

static void
many_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Many *m = st->consumer_data;

	m->ended = true;
	m->code = (int) error->code;
	snprintf(m->message, sizeof m->message, "%s", error->message != NULL ? error->message : "");
}

static ProtobufCGrpcClient *
new_client(unsigned port, size_t per_call)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.max_buffered_bytes = per_call;
	return protobuf_c_grpc_client_new(&co);
}

static unsigned
method_index(const char *name)
{
	unsigned i;

	for (i = 0; i < example__greeter__svc_descriptor.n_methods; i++)
		if (strcmp(example__greeter__svc_descriptor.methods[i].name, name) == 0)
			return i;
	test_assert(0);
	return 0;
}

/* SayHelloMany: `count` messages of 100 KiB, in the manner of `mode` */
static void
call_many(ProtobufCAsyncSvc *s, int slot, const char *mode, int count)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;
	ProtobufCAsyncInvokeData d;
	ProtobufCPushStream *responses = protobuf_c_push_stream_alloc(&example__hello_reply__descriptor, NULL);

	memset(&many[slot], 0, sizeof many[slot]);
	req.name = (char *) mode;
	req.count = count;
	responses->message = many_message;
	responses->end = many_end;
	responses->error = many_error;
	responses->consumer_data = &many[slot];
	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	d.method_index = method_index("SayHelloMany");
	d.input = &req.base;
	d.responses = responses;
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.timeout_ms = 30000;
	caller.service.invoke(&caller.service, &d);
}

static void
wait_for(int slot)
{
	unsigned i;

	for (i = 0; i < 1000 && !many[slot].ended; i++)
		wait_ms(10);
	test_assert(many[slot].ended);
}

/* ---- the cases ---- */

static void
test_handler_that_does_not_stop(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 1024 * 1024, SIZE_MAX);	/* 1 MiB for a call */
	ProtobufCGrpcClient *client = new_client(port, 0);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* 30 messages of 100 KiB, all at once: 3 MB, with 1 MiB allowed: the call ends, and says why */
	call_many(s, 0, "burst", 30);
	wait_for(0);
	test_assert(many[0].code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	test_assert(strstr(many[0].message, "too much queued") != NULL);
	test_assert(many[0].n < 30);		/* not all of it was sent */

	/* under the limit it is as before: 8 messages are 800 KiB */
	call_many(s, 1, "burst", 8);
	wait_for(1);
	test_assert(many[1].code == 0 && many[1].n == 8);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("buffer limit: a handler that does not stop is ended, and one under the limit is not ok");
}

static void
test_handler_that_stops(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 1024 * 1024, SIZE_MAX);
	ProtobufCGrpcClient *client = new_client(port, 0);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* 120 messages, 12 MB, 12 times the limit: sent as it is told to stop and go, so all of it arrives */
	call_many(s, 0, "polite", 120);
	wait_for(0);
	test_assert(many[0].code == 0 && many[0].n == 120);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("buffer limit: a producer that stops when told sends more than the limit in all ok");
}

static void
test_connection_limit(void)
{
	unsigned port = test_free_port();
	/* 1 MiB for each call, and 1 MiB for the connection: two calls of 700 KiB do not fit together */
	ProtobufCGrpcServer *server = start(port, 1024 * 1024, 1024 * 1024);
	ProtobufCGrpcClient *client = new_client(port, 0);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	int ok, failed;

	call_many(s, 0, "burst", 7);
	call_many(s, 1, "burst", 7);
	wait_for(0);
	wait_for(1);
	ok = (many[0].code == 0) + (many[1].code == 0);
	failed = (many[0].code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED) + (many[1].code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	test_assert(ok == 1 && failed == 1);	/* the one that came to the limit ends; the other goes on */
	test_assert((many[0].code == 0 ? many[0].n : many[1].n) == 7);

	/* each alone is within the limit of the connection */
	call_many(s, 2, "burst", 7);
	wait_for(2);
	test_assert(many[2].code == 0 && many[2].n == 7);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("buffer limit: the connection's limit holds for its calls together ok");
}

typedef struct { bool called; int code; } Outcome;

static void
collect_closure(const ProtobufCMessage *response, const ProtobufCError *error, void *data)
{
	Outcome *o = data;

	(void) response;
	o->called = true;
	o->code = error != NULL ? (int) error->code : 0;
}

/* the client's side: a stream of requests that is written whatever pause() says */
static void
test_client_requests(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 0, 0);
	ProtobufCGrpcClient *client = new_client(port, 1024 * 1024);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	ProtobufCGrpcClientCaller caller;
	ProtobufCAsyncInvokeData d;
	ProtobufCPushStream *requests = protobuf_c_push_stream_alloc(&example__hello_request__descriptor, NULL);
	static Outcome outcome;
	int i;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.timeout_ms = 30000;
	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	d.method_index = method_index("Collect");
	d.requests = requests;
	d.closure = collect_closure;	/* the response of a call that has one */
	d.closure_data = &outcome;
	caller.service.invoke(&caller.service, &d);
	for (i = 0; i < 30; i++) {		/* 3 MB, in one go, whatever pause() says */
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

		req.name = big;
		protobuf_c_push_stream_message(requests, &req.base);
	}
	wait_ms(500);
	test_assert(outcome.called && outcome.code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	protobuf_c_push_stream_end(requests);	/* a stream of requests is finished even if its call is over */
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("buffer limit: a client's requests that are not held back end the call ok");
}

/* the server's side: a handler that pauses its requests holds the client back, and loses nothing */
static void
test_server_requests_pause(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, 0, 0);
	ProtobufCGrpcClient *client = new_client(port, 0);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	ProtobufCGrpcClientCaller caller;
	ProtobufCAsyncInvokeData d;
	ProtobufCPushStream *requests = protobuf_c_push_stream_alloc(&example__hello_request__descriptor, NULL);
	static Outcome outcome;
	int i;

	collect_pauses = true;
	memset(&outcome, 0, sizeof outcome);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.timeout_ms = 30000;
	memset(&d, 0, sizeof d);
	d.struct_size = sizeof d;
	d.method_index = method_index("Collect");
	d.requests = requests;
	d.closure = collect_closure;
	d.closure_data = &outcome;
	caller.service.invoke(&caller.service, &d);
	for (i = 0; i < 40; i++) {		/* 4 MB */
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

		req.name = big;
		protobuf_c_push_stream_message(requests, &req.base);
	}
	protobuf_c_push_stream_end(requests);
	wait_ms(700);
	/* the handler paused after the first: what the stream's window allowed went, and the rest waits */
	test_assert(collecting.received == 1 && !outcome.called);
	protobuf_c_push_stream_pause(collecting.rq, false);
	for (i = 0; i < 300 && !outcome.called; i++)
		wait_ms(10);
	test_assert(outcome.called && outcome.code == 0 && collecting.received == 40);
	collect_pauses = false;
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("buffer limit: a handler that pauses its requests holds the client back, and loses nothing ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	memset(big, 'x', MSG_BYTES);
	big[MSG_BYTES] = '\0';
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_handler_that_does_not_stop();
	test_handler_that_stops();
	test_connection_limit();
	test_client_requests();
	test_server_requests_pause();
	return 0;
}
