/*
 * weighted_round_robin (gRFC A58): two backends say how loaded they are (their ORCA reports: requests a second, and how
 * full), and the calls are shared as their weights say. The weights are learned from the out-of-band streams or from the
 * calls' own reports, are the average until a backend has reported for the blackout period, go stale, count errors as
 * load, and a backend that is not ready gets nothing.
 */
#include "t/test-assert.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-orca.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc_a, svc_b, svc_c;
static TestLoop *loop;
static unsigned served[3];		/* by backend */
static bool skew;			/* the calls say they are nearly idle, whatever the server says of itself */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	(void) req;

	served[s == &svc_c ? 2 : s == &svc_b ? 1 : 0]++;
	if (skew)
		(void) protobuf_c_grpc_invocation_orca_set(protobuf_c_grpc_current_invocation(),
							   PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, 0.01);
	reply.message = "hi";
	cl(&reply, NULL, d);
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

/* the loop runs for `ms`, in steps: the client works at the iterations of the loop */
static void
spin_ms(unsigned ms)
{
	unsigned t;

	for (t = 0; t < ms; t += 20) {
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
		void *timer;

		io->ref(io);
		timer = io->timer_new(io, wait_done, loop);
		io->timer_start(io, timer, 20);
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

/* the loop runs for a moment: a call does not wait for the next 20 ms */
static void
spin_short(void)
{
	ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
	void *timer;

	io->ref(io);
	timer = io->timer_new(io, wait_done, loop);
	io->timer_start(io, timer, 1);
	test_loop_run(loop);
	io->timer_free(io, timer);
	io->destroy(io);
}

/* one call, to its end */
static int
call_once(ProtobufCAsyncSvc *s)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;
	Result r = { -1, false };
	unsigned waited = 0;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_status;
	caller.data = &r;
	caller.timeout_ms = 20000;
	req.name = "x";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	while (!r.ended && waited < 5000) {
		spin_short();
		waited++;
	}
	test_assert(r.ended);
	return r.code;
}

/* `n` calls; how many each backend served */
static void
calls(ProtobufCAsyncSvc *s, unsigned n, unsigned out[3])
{
	unsigned i, before[3] = { served[0], served[1], served[2] };

	for (i = 0; i < n; i++)
		test_assert(call_once(s) == 0);
	out[0] = served[0] - before[0];
	out[1] = served[1] - before[1];
	out[2] = served[2] - before[2];
}

typedef struct {
	ProtobufCGrpcServer *server[3];
	unsigned port[3];
	unsigned n;			/* 2, or 3: the third says nothing of its load (no ORCA) */
} Pair;

static ProtobufCGrpcServer *
start(Example__Greeter__AsyncSvc *svc, unsigned port, bool orca)
{
	ProtobufCAsyncSvc *services[] = { &svc->base };
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	oo.per_call_reports = true;
	oo.oob_service = true;
	oo.oob_min_interval_ms = 200;
	so.io = test_loop_new_io(loop);
	so.orca = orca ? &oo : NULL;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* what a backend says of itself: it serves `rps` a second, and is `app` full, and fails `eps` a second */
static void
say(ProtobufCGrpcServer *server, double rps, double app, double eps)
{
	ProtobufCGrpcOrca *orca = protobuf_c_grpc_server_orca(server);

	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_RPS, rps) == 0);
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, app) == 0);
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_EPS, eps) == 0);
}

static void
pair_start(Pair *p, unsigned n)
{
	memset(p, 0, sizeof *p);
	p->n = n;
	p->port[0] = test_free_port();
	p->port[1] = test_free_port();
	p->server[0] = start(&svc_a, p->port[0], true);
	p->server[1] = start(&svc_b, p->port[1], true);
	if (n == 3) {
		p->port[2] = test_free_port();
		p->server[2] = start(&svc_c, p->port[2], false);
	}
	/* A serves twice what B does at the same load: its weight is 200 and B's 100 */
	say(p->server[0], 100, 0.5, 0);
	say(p->server[1], 50, 0.5, 0);
}

static ProtobufCGrpcClient *
new_client(ProtobufCGrpcLbPolicy *policy, const Pair *p)
{
	ProtobufCGrpcLbAddress addrs[3];
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	unsigned i;

	for (i = 0; i < p->n; i++) {
		memset(&addrs[i], 0, sizeof addrs[i]);
		addrs[i].host = "127.0.0.1";
		addrs[i].port = p->port[i];
	}
	co.host = "wrr.test";
	co.io = test_loop_new_io(loop);
	co.keep_connected = true;
	lo.client = &co;
	lo.resolver = protobuf_c_grpc_lb_resolver_static_new(p->n, addrs);
	lo.policy = policy;
	return protobuf_c_grpc_lb_client_new(&lo);
}

static double
weight_of(const ProtobufCGrpcLbPolicy *policy, const ProtobufCGrpcClient *client, unsigned i)
{
	return protobuf_c_grpc_lb_policy_weighted_round_robin_weight(policy,
		protobuf_c_grpc_lb_client_subchannel(client, i));
}

static void
pair_stop(Pair *p, ProtobufCGrpcClient *client)
{
	unsigned i;

	protobuf_c_grpc_client_free(client);
	spin_ms(100);
	for (i = 0; i < 3; i++) {
		if (p->server[i] != NULL)
			protobuf_c_grpc_server_free(p->server[i]);
		p->server[i] = NULL;
	}
	spin_ms(100);
}

#define NEAR(x, lo, hi) ((x) >= (lo) && (x) <= (hi))

static ProtobufCGrpcLbWeightedRoundRobinOptions
fast_options(bool oob)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions o = PROTOBUF_C_GRPC_LB_WEIGHTED_ROUND_ROBIN_OPTIONS_INIT;

	o.enable_oob_load_report = oob;
	o.oob_reporting_period_ms = 200;
	o.blackout_period_ms = 600;
	o.weight_expiration_period_ms = 1500;
	o.weight_update_period_ms = 100;
	return o;
}

/* from the out-of-band streams: equal in the blackout, then as the weights say, and equal again when they go stale */
static void
test_oob(void)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions o = fast_options(true);
	ProtobufCGrpcLbPolicy *policy = protobuf_c_grpc_lb_policy_weighted_round_robin_new(&o);
	Pair p;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	unsigned c[3];

	pair_start(&p, 2);
	client = new_client(policy, &p);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* the reports have arrived, but the backends have not reported for the blackout period: each counts for the average */
	spin_ms(300);
	test_assert(weight_of(policy, client, 0) == 0 && weight_of(policy, client, 1) == 0);
	calls(s, 40, c);
	test_assert(NEAR(c[0], 18u, 22u) && c[0] + c[1] == 40);

	/* then the weights are what the reports give: 100 a second at half full is 200, and 50 is 100 */
	spin_ms(1000);
	test_assert(NEAR(weight_of(policy, client, 0), 199.9, 200.1));
	test_assert(NEAR(weight_of(policy, client, 1), 99.9, 100.1));
	calls(s, 90, c);
	test_assert(NEAR(c[0], 54u, 66u) && c[0] + c[1] == 90);		/* 2 to 1: 60 and 30 */

	/* with the stream the reports of the calls are not read: these say 0.01, which would make A weigh 10000 */
	skew = true;
	calls(s, 30, c);
	test_assert(NEAR(weight_of(policy, client, 0), 199.9, 200.1));
	skew = false;

	/* the backends change: B is now the busy one that serves more */
	say(p.server[0], 20, 0.5, 0);
	say(p.server[1], 80, 0.5, 0);
	spin_ms(1800);							/* heard from, and past the blackout of the changed ones */
	test_assert(NEAR(weight_of(policy, client, 0), 39.9, 40.1));
	test_assert(NEAR(weight_of(policy, client, 1), 159.9, 160.1));
	calls(s, 100, c);
	test_assert(NEAR(c[1], 74u, 86u) && c[0] + c[1] == 100);	/* 1 to 4: 20 and 80 */

	/* no more reports: the weights go stale, and the average is what each counts for */
	policy->oob_interval_ms = 0;
	spin_ms(2400);
	test_assert(weight_of(policy, client, 0) == 0 && weight_of(policy, client, 1) == 0);
	calls(s, 40, c);
	test_assert(NEAR(c[0], 18u, 22u) && c[0] + c[1] == 40);

	pair_stop(&p, client);
	puts("wrr: equal while the backends are new, then as their reports weigh them, and equal again when they go stale ok");
}

/* errors count as load: a backend that fails half of what it serves is weighed as though it were twice as busy */
static void
test_errors(void)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions o = fast_options(true);
	ProtobufCGrpcLbPolicy *policy;
	Pair p;
	ProtobufCGrpcClient *client;

	pair_start(&p, 2);
	say(p.server[0], 100, 0.5, 0);
	say(p.server[1], 100, 0.5, 50);		/* utilization 0.5 + 50/100 * 1.0 = 1.0 */
	policy = protobuf_c_grpc_lb_policy_weighted_round_robin_new(&o);
	client = new_client(policy, &p);
	spin_ms(1400);
	test_assert(NEAR(weight_of(policy, client, 0), 199.9, 200.1));
	test_assert(NEAR(weight_of(policy, client, 1), 99.9, 100.1));
	pair_stop(&p, client);

	/* with no penalty they are the same */
	o.error_utilization_penalty = 0;
	pair_start(&p, 2);
	say(p.server[0], 100, 0.5, 0);
	say(p.server[1], 100, 0.5, 50);
	policy = protobuf_c_grpc_lb_policy_weighted_round_robin_new(&o);
	client = new_client(policy, &p);
	spin_ms(1400);
	test_assert(NEAR(weight_of(policy, client, 1), 199.9, 200.1));
	pair_stop(&p, client);
	puts("wrr: errors count as load, by the penalty ok");
}

/* without the out-of-band stream the reports of the calls give the weights */
static void
test_per_call(void)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions o = fast_options(false);
	ProtobufCGrpcLbPolicy *policy = protobuf_c_grpc_lb_policy_weighted_round_robin_new(&o);
	Pair p;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	unsigned c[3];

	test_assert(policy->oob_interval_ms == 0);		/* no stream is asked for */
	pair_start(&p, 2);
	client = new_client(policy, &p);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	calls(s, 20, c);					/* equal, and the reports start the blackout */
	test_assert(NEAR(c[0], 9u, 11u));
	test_assert(weight_of(policy, client, 0) == 0);
	spin_ms(800);
	calls(s, 10, c);					/* past the blackout: the next reports count */
	spin_ms(200);
	test_assert(NEAR(weight_of(policy, client, 0), 199.9, 200.1));
	test_assert(NEAR(weight_of(policy, client, 1), 99.9, 100.1));
	calls(s, 90, c);
	test_assert(NEAR(c[0], 54u, 66u));

	/* a backend that is gone gets nothing, and the other gets it all */
	protobuf_c_grpc_server_free(p.server[1]);
	p.server[1] = NULL;
	spin_ms(500);
	calls(s, 20, c);
	test_assert(c[1] == 0 && c[0] == 20);
	pair_stop(&p, client);
	puts("wrr: the reports of the calls give the weights too, and a backend that is gone gets none ok");
}

/* a backend that does not report is given the average of those that do */
static void
test_unknown(void)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions o = fast_options(true);
	ProtobufCGrpcLbPolicy *policy = protobuf_c_grpc_lb_policy_weighted_round_robin_new(&o);
	Pair p;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	unsigned c[3];

	pair_start(&p, 3);
	client = new_client(policy, &p);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	spin_ms(1500);
	test_assert(NEAR(weight_of(policy, client, 0), 199.9, 200.1) && NEAR(weight_of(policy, client, 1), 99.9, 100.1));
	test_assert(weight_of(policy, client, 2) == 0);		/* nothing said: no weight of its own */
	calls(s, 90, c);				/* 200, 100 and the average of them, 150: 40, 20 and 30 of 90 */
	test_assert(NEAR(c[0], 36u, 44u) && NEAR(c[1], 16u, 24u) && NEAR(c[2], 26u, 34u) && c[0] + c[1] + c[2] == 90);
	pair_stop(&p, client);
	puts("wrr: a backend that has not reported counts for the average ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc_a = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	svc_b = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	svc_c = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_oob();
	test_errors();
	test_per_call();
	test_unknown();
	return 0;
}
