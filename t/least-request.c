/*
 * least_request (gRFC A48): of the ready subchannels drawn at random, a call goes to the one with the fewest calls under way. One
 * backend never answers, the other does at once: the slow one is given very few. With nothing to tell them apart the calls are
 * spread; one that is not ready gets none.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc_a, svc_b;
static TestLoop *loop;
static unsigned served[2];		/* by backend */
static bool a_holds;			/* A keeps its calls, and never answers (until `release`) */

#define MAX_HELD 256
static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} held[MAX_HELD];
static unsigned n_held;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	(void) req;

	served[s == &svc_b ? 1 : 0]++;
	if (s == &svc_a && a_holds) {
		test_assert(n_held < MAX_HELD);
		held[n_held].cl = cl;
		held[n_held++].d = d;
		return;
	}
	reply.message = "hi";
	cl(&reply, NULL, d);
}

static void
release(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	unsigned i, n = n_held;

	reply.message = "hi";
	n_held = 0;
	for (i = 0; i < n; i++)
		held[i].cl(&reply, NULL, held[i].d);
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

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

static void
spin(unsigned ms)
{
	unsigned t;

	for (t = 0; t < ms; t++) {
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
		void *timer;

		io->ref(io);
		timer = io->timer_new(io, wait_done, loop);
		io->timer_start(io, timer, 1);
		test_loop_run(loop);
		io->timer_free(io, timer);
		io->destroy(io);
	}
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

#define MAX_CALLS 400
static ProtobufCGrpcClientCaller callers[MAX_CALLS];
static Result results[MAX_CALLS];
static unsigned n_calls_made;

/* `n` calls, begun one after the other, each given the time to reach its backend; those that the backend answers are over */
static void
begin_calls(ProtobufCAsyncSvc *s, unsigned n, unsigned out[2])
{
	unsigned i, before[2] = { served[0], served[1] };

	for (i = 0; i < n; i++) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		unsigned slot = n_calls_made++;
		unsigned waited;

		test_assert(slot < MAX_CALLS);
		memset(&results[slot], 0, sizeof results[slot]);
		test_assert(protobuf_c_grpc_client_caller_init(&callers[slot], s) == 0);
		callers[slot].status = on_status;
		callers[slot].data = &results[slot];
		callers[slot].timeout_ms = 20000;
		req.name = "x";
		example__greeter__async_svc__say_hello(&callers[slot].service, &req, on_reply, NULL);
		/* until the backend has it (a call that is held is not over, and must be counted before the next is picked) */
		for (waited = 0; waited < 3000 && served[0] + served[1] < before[0] + before[1] + i + 1; waited++)
			spin(1);
		test_assert(served[0] + served[1] == before[0] + before[1] + i + 1);
	}
	out[0] = served[0] - before[0];
	out[1] = served[1] - before[1];
}

typedef struct {
	ProtobufCGrpcServer *server[2];
	unsigned port[2];
} Pair;

static ProtobufCGrpcServer *
start(Example__Greeter__AsyncSvc *svc, unsigned port)
{
	ProtobufCAsyncSvc *services[] = { &svc->base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

static ProtobufCGrpcClient *
new_client(unsigned choices, const Pair *p)
{
	ProtobufCGrpcLbLeastRequestOptions o = PROTOBUF_C_GRPC_LB_LEAST_REQUEST_OPTIONS_INIT;
	ProtobufCGrpcLbAddress addrs[2];
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	unsigned i;

	o.choice_count = choices;
	for (i = 0; i < 2; i++) {
		memset(&addrs[i], 0, sizeof addrs[i]);
		addrs[i].host = "127.0.0.1";
		addrs[i].port = p->port[i];
	}
	co.host = "lr.test";
	co.io = test_loop_new_io(loop);
	co.keep_connected = true;
	lo.client = &co;
	lo.resolver = protobuf_c_grpc_lb_resolver_static_new(2, addrs);
	lo.policy = protobuf_c_grpc_lb_policy_least_request_new(&o);
	return protobuf_c_grpc_lb_client_new(&lo);
}

static void
pair_start(Pair *p)
{
	memset(p, 0, sizeof *p);
	p->port[0] = test_free_port();
	p->port[1] = test_free_port();
	p->server[0] = start(&svc_a, p->port[0]);
	p->server[1] = start(&svc_b, p->port[1]);
}

static void
pair_stop(Pair *p, ProtobufCGrpcClient *client)
{
	unsigned i;

	release();
	spin(200);
	protobuf_c_grpc_client_free(client);
	spin(100);
	for (i = 0; i < 2; i++)
		if (p->server[i] != NULL)
			protobuf_c_grpc_server_free(p->server[i]);
	spin(100);
	n_calls_made = 0;
}

static void
test_slow_backend(void)
{
	Pair p;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	unsigned c[2];

	pair_start(&p);
	client = new_client(10, &p);	/* 10 draws of 2 ready ones: the one with fewer calls under way is all but sure */
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	spin(300);
	a_holds = true;
	begin_calls(s, 60, c);
	/* A got the first calls until one was under way on it (a tie goes to the first drawn), then hardly any */
	test_assert(c[0] >= 1 && c[0] <= 4);
	test_assert(c[1] >= 56);
	spin(200);			/* the answers of B have reached the client */
	test_assert(protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 0)) == c[0]);
	test_assert(protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 1)) == 0);
	a_holds = false;
	pair_stop(&p, client);
	puts("least_request: the backend that calls pile up on gets very few ok");
}

static void
test_spread(void)
{
	Pair p;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	unsigned c[2];

	pair_start(&p);
	client = new_client(2, &p);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	spin(300);
	begin_calls(s, 200, c);		/* both answer at once: nothing tells them apart, and a tie is a draw */
	test_assert(c[0] >= 70 && c[0] <= 130);

	/* a backend that is gone gets none */
	protobuf_c_grpc_server_free(p.server[1]);
	p.server[1] = NULL;
	spin(500);
	begin_calls(s, 30, c);
	test_assert(c[1] == 0 && c[0] == 30);
	pair_stop(&p, client);
	puts("least_request: with nothing to tell them apart the calls are spread, and a backend that is gone gets none ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc_a = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	svc_b = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_slow_backend();
	test_spread();
	return 0;
}
