/*
 * What a load-balancing policy gets of ORCA: a notice for each call that ends (with its status and the parsed report
 * of its trailers), the number of calls under way on a subchannel, and the reports of the out-of-band streams that the client
 * keeps to the ready subchannels for a policy that asks for them. A policy of this test's own is the test's eyes.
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
#include "protobuf-c-grpc/protobuf-c-grpc-orca.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "xds/data/orca/v3/orca_load_report.pb-c.h"
#include "xds/service/orca/v3/orca.pb-c.h"
#include "xds/service/orca/v3/orca.svc.pb-c.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "stream-helpers.h"
#include "loop-backend.h"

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
	if (strcmp(req->name, "slow") == 0) {		/* held until the test answers */
		test_assert(n_held < MAX_HELD);
		held[n_held].cl = cl;
		held[n_held++].d = d;
		return;
	}
	if (strcmp(req->name, "record") == 0) {		/* says what it knows of the call, and answers */
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();

		test_assert(protobuf_c_grpc_invocation_orca_set(call, PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION, 0.25) == 0);
		test_assert(protobuf_c_grpc_invocation_orca_set_in(call, PROTOBUF_C_GRPC_ORCA_REQUEST_COST, "bytes", 1234) == 0);
		test_assert(protobuf_c_grpc_invocation_orca_set_in(call, PROTOBUF_C_GRPC_ORCA_NAMED, "k", 7) == 0);
		test_assert(protobuf_c_grpc_invocation_orca_set(call, PROTOBUF_C_GRPC_ORCA_MEM_UTILIZATION, 2.0)
			    == PROTOBUF_C_ERROR_INVALID_ARGUMENT);		/* a fraction above 1 */
		test_assert(protobuf_c_grpc_invocation_orca_set(call, PROTOBUF_C_GRPC_ORCA_EPS, -1.0)
			    == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		reply.message = "hi";
		cl(&reply, NULL, d);
		return;
	}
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



#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { wait_ms(20); waited_ += 20; } \
		test_assert(cond); \
	} while (0)

/* the loop runs for `ms`, in steps: the client works at the iterations of the loop, which a single timer does not give */
static void
spin_ms(unsigned ms)
{
	unsigned t;

	for (t = 0; t < ms; t += 20)
		wait_ms(20);
}

static int64_t
now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* counts the requests that the server turns away (a service that it does not have) */
static unsigned n_rejected;

static void
reject_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self; (void) ev;
	n_rejected++;
}

static ProtobufCGrpcObserver reject_observer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_REJECTED), 0, reject_event
};

static ProtobufCGrpcServer *
start(unsigned port, const ProtobufCGrpcOrcaOptions *orca, bool track)
{
	ProtobufCGrpcObserver *observers[] = { &reject_observer };

	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	so.orca = orca;
	so.track_load = track;
	so.observers = observers;
	so.n_observers = 1;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* ---- the policy: ready subchannels in turn; it notes what it is told ---- */

#define MAX_SUBS 2
typedef struct {
	unsigned port;
	unsigned n_oob;			/* reports of the stream */
	double last_oob_app;
	int64_t oob_ms[64];
	unsigned n_finished;		/* calls that ended on it */
	int last_status;
	double last_call_app;		/* of the report of the last: -1 if it had none */
	size_t n_calls_seen;		/* subchannel's n_calls when the policy last looked */
} Seen;

typedef struct {
	ProtobufCGrpcLbPolicy base;
	size_t n;
	ProtobufCGrpcLbSubchannel *const *subs;
	size_t next;
	Seen seen[MAX_SUBS];
	unsigned n_seen;
	unsigned n_finished_all;
} TestPolicy;

static Seen *
seen_of(TestPolicy *tp, ProtobufCGrpcLbSubchannel *sub)
{
	unsigned port = protobuf_c_grpc_lb_subchannel_address(sub)->port;
	unsigned i;

	for (i = 0; i < tp->n_seen; i++)
		if (tp->seen[i].port == port)
			return &tp->seen[i];
	test_assert(tp->n_seen < MAX_SUBS);
	tp->seen[tp->n_seen].port = port;
	tp->seen[tp->n_seen].last_call_app = -1;
	return &tp->seen[tp->n_seen++];
}

static void
tp_update(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subs)
{
	TestPolicy *tp = (TestPolicy *) self;
	size_t i;

	tp->n = n;
	tp->subs = subs;
	for (i = 0; i < n; i++)
		protobuf_c_grpc_lb_subchannel_connect(subs[i]);
}

static ProtobufCGrpcLbSubchannel *
tp_pick(ProtobufCGrpcLbPolicy *self)
{
	TestPolicy *tp = (TestPolicy *) self;
	size_t k;

	for (k = 0; k < tp->n; k++) {
		size_t i = (tp->next + k) % tp->n;

		if (protobuf_c_grpc_lb_subchannel_state(tp->subs[i]) == PROTOBUF_C_GRPC_LB_READY) {
			tp->next = i + 1;
			return tp->subs[i];
		}
	}
	return tp->n > 0 ? tp->subs[0] : NULL;
}

static void
tp_destroy(ProtobufCGrpcLbPolicy *self)
{
	(void) self;
}

static void
tp_call_finished(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *sub, ProtobufCErrorCode status,
		 const struct Xds__Data__Orca__V3__OrcaLoadReport *report)
{
	TestPolicy *tp = (TestPolicy *) self;
	Seen *s = seen_of(tp, sub);

	s->n_finished++;
	tp->n_finished_all++;
	s->last_status = (int) status;
	s->last_call_app = report != NULL ? report->application_utilization : -1;
	s->n_calls_seen = protobuf_c_grpc_lb_subchannel_n_calls(sub);
}

static void
tp_oob_report(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *sub,
	      const struct Xds__Data__Orca__V3__OrcaLoadReport *report)
{
	Seen *s = seen_of((TestPolicy *) self, sub);

	if (s->n_oob < 64)
		s->oob_ms[s->n_oob] = now_ms();
	s->n_oob++;
	s->last_oob_app = report->application_utilization;
}

static void
policy_init(TestPolicy *tp, uint64_t oob_ms)
{
	memset(tp, 0, sizeof *tp);
	tp->base.name = "test";
	tp->base.update = tp_update;
	tp->base.pick = tp_pick;
	tp->base.destroy = tp_destroy;
	tp->base.call_finished = tp_call_finished;
	tp->base.oob_report = tp_oob_report;
	tp->base.oob_interval_ms = oob_ms;
}

/* ---- the client ---- */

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
new_client(TestPolicy *tp, unsigned n, const unsigned *ports)
{
	ProtobufCGrpcLbAddress addrs[MAX_SUBS];
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	unsigned i;

	for (i = 0; i < n; i++) {
		memset(&addrs[i], 0, sizeof addrs[i]);
		addrs[i].host = "127.0.0.1";
		addrs[i].port = ports[i];
	}
	co.host = "orca.test";
	co.io = test_loop_new_io(loop);
	co.keep_connected = true;		/* the connections are there before the calls */
	lo.client = &co;
	lo.resolver = protobuf_c_grpc_lb_resolver_static_new(n, addrs);
	lo.policy = &tp->base;
	return protobuf_c_grpc_lb_client_new(&lo);
}

static ProtobufCGrpcClientCaller callers[32];
static Result results[32];
static int n_callers;

static Result *
begin_call(ProtobufCAsyncSvc *s, const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int slot = n_callers++;
	Result *r;

	test_assert(slot < 32);
	r = &results[slot];
	memset(r, 0, sizeof *r);
	test_assert(protobuf_c_grpc_client_caller_init(&callers[slot], s) == 0);
	callers[slot].status = on_status;
	callers[slot].data = r;
	callers[slot].timeout_ms = 20000;
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(&callers[slot].service, &req, on_reply, NULL);
	return r;
}

static Result *
call(ProtobufCAsyncSvc *s, const char *name)
{
	Result *r = begin_call(s, name);

	WAIT_FOR(r->ended, 5000);
	return r;
}

static void
test_reports(void)
{
	unsigned ports[2] = { test_free_port(), 0 };
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServer *a, *b;
	ProtobufCGrpcClient *client;
	TestPolicy tp;
	ProtobufCAsyncSvc *s;
	Seen *sa, *sb;
	unsigned i;
	Result *r;

	ports[1] = test_free_port();
	oo.per_call_reports = true;
	oo.oob_service = true;
	oo.oob_min_interval_ms = 200;
	a = start(ports[0], &oo, false);
	b = start(ports[1], &oo, false);
	test_assert(protobuf_c_grpc_orca_set(protobuf_c_grpc_server_orca(a), PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, 0.6) == 0);
	test_assert(protobuf_c_grpc_orca_set(protobuf_c_grpc_server_orca(b), PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, 0.2) == 0);
	policy_init(&tp, 300);
	client = new_client(&tp, 2, ports);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* no calls at all: the backends are heard from anyway, each in its own figures, about every 300 ms */
	wait_ms(1700);
	sa = seen_of(&tp, protobuf_c_grpc_lb_client_subchannel(client, 0) == NULL ? NULL :
		     (ProtobufCGrpcLbSubchannel *) protobuf_c_grpc_lb_client_subchannel(client, 0));
	sb = seen_of(&tp, (ProtobufCGrpcLbSubchannel *) protobuf_c_grpc_lb_client_subchannel(client, 1));
	test_assert(sa->port == ports[0] && sb->port == ports[1]);
	test_assert(sa->n_oob >= 3 && sa->n_oob <= 8 && sb->n_oob >= 3 && sb->n_oob <= 8);
	test_assert(sa->last_oob_app == 0.6 && sb->last_oob_app == 0.2);
	test_assert(sa->oob_ms[2] - sa->oob_ms[1] >= 250 && sa->oob_ms[2] - sa->oob_ms[1] < 450);
	test_assert(tp.n_finished_all == 0);		/* the stream is no call of the policy's: no notice, no count */
	test_assert(protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 0)) == 0);
	test_assert(protobuf_c_grpc_orca_n_streams(protobuf_c_grpc_server_orca(a)) == 1);

	/* calls: told of each end, with its status and the report of its trailers (the server's figure) */
	for (i = 0; i < 6; i++) {
		r = call(s, "now");
		test_assert(r->code == 0);
	}
	test_assert(tp.n_finished_all == 6);
	test_assert(sa->n_finished == 3 && sb->n_finished == 3);
	test_assert(sa->last_call_app == 0.6 && sb->last_call_app == 0.2);
	test_assert(sa->last_status == 0 && sa->n_calls_seen == 0);
	r = call(s, "internal");
	test_assert(r->code == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(tp.n_finished_all == 7);
	test_assert(sa->last_status == PROTOBUF_C_ERROR_INTERNAL || sb->last_status == PROTOBUF_C_ERROR_INTERNAL);

	/* calls under way are counted, on the subchannel that has them */
	n_held = 0;
	r = begin_call(s, "slow");
	WAIT_FOR(n_held == 1, 3000);
	test_assert(protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 0)) +
		    protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 1)) == 1);
	answer_all();
	WAIT_FOR(r->ended, 3000);
	test_assert(protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 0)) == 0 &&
		    protobuf_c_grpc_lb_subchannel_n_calls(protobuf_c_grpc_lb_client_subchannel(client, 1)) == 0);

	/* a policy that changes its interval has the streams started again with it */
	{
		unsigned before = sa->n_oob;

		tp.base.oob_interval_ms = 1000;
		wait_ms(600);			/* the new stream is started at once: a report, and then one a second */
		test_assert(sa->n_oob >= before + 1);
		before = sa->n_oob;
		wait_ms(2300);
		test_assert(sa->n_oob >= before + 2 && sa->n_oob <= before + 3);	/* not one every 300 ms */
	}

	/* a policy that stops asking has the streams ended */
	tp.base.oob_interval_ms = 0;
	spin_ms(600);
	test_assert(protobuf_c_grpc_orca_n_streams(protobuf_c_grpc_server_orca(a)) == 0);
	test_assert(protobuf_c_grpc_orca_n_streams(protobuf_c_grpc_server_orca(b)) == 0);
	{
		unsigned quiet = sa->n_oob + sb->n_oob;

		spin_ms(900);
		test_assert(sa->n_oob + sb->n_oob == quiet);	/* nothing is made again for a policy that does not want it */
	}
	/* the streams that were ended, and made again with another interval, were never a call of the policy's */
	test_assert(tp.n_finished_all == 8);		/* the 6, the failing one and the slow one */

	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(a);
	protobuf_c_grpc_server_free(b);
	wait_ms(100);
	n_callers = 0;
	puts("lb-orca: the policy is told of every call and its report, hears the idle backends, and the interval is its to change ok");
}

static void
test_unimplemented(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcServer *server = start(port, NULL, true);	/* no ORCA at all; counts its calls */
	ProtobufCGrpcClient *client;
	TestPolicy tp;

	n_rejected = 0;
	policy_init(&tp, 200);
	client = new_client(&tp, 1, &port);
	spin_ms(2500);
	/* one try, which the server refused (UNIMPLEMENTED): not again on that connection, not after a backoff either */
	test_assert(n_rejected == 1);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(server);
	wait_ms(100);
	puts("lb-orca: a backend without ORCA is asked once on a connection, not again ok");
}

static void
test_reconnect(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	TestPolicy tp;
	Seen *s;
	unsigned n;

	oo.oob_service = true;
	oo.oob_min_interval_ms = 200;
	server = start(port, &oo, false);
	policy_init(&tp, 200);
	client = new_client(&tp, 1, &port);
	wait_ms(700);
	s = seen_of(&tp, (ProtobufCGrpcLbSubchannel *) protobuf_c_grpc_lb_client_subchannel(client, 0));
	test_assert(s->n_oob >= 2);

	/* the backend goes away and another takes its place: the stream is made again, on the new connection */
	protobuf_c_grpc_server_free(server);
	wait_ms(300);
	n = s->n_oob;
	server = start(port, &oo, false);
	WAIT_FOR(s->n_oob >= n + 2, 15000);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(server);
	wait_ms(100);
	puts("lb-orca: the stream is made again when the subchannel is ready again ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_reports();
	test_unimplemented();
	test_reconnect();
	return 0;
}
