/*
 * ORCA (protobuf-c-grpc-orca.h): the report that goes with a call's trailers, and the out-of-band stream; what the
 * program records for the server and for a call, and what the library measures.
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

static ProtobufCGrpcServer *
start(unsigned port, const ProtobufCGrpcOrcaOptions *orca)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	n_held = 0;
	so.io = test_loop_new_io(loop);
	so.orca = orca;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* ---- the client: the report in the trailers of a call ---- */

typedef struct {
	int code;
	bool ended;
	bool has_report;			/* the trailers had one */
	unsigned n_reports;			/* ...how many headers of that name */
	Xds__Data__Orca__V3__OrcaLoadReport *report;	/* parsed, to free */
} Result;

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	((Result *) data)->code = (int) st->code;
	((Result *) data)->ended = true;
}

static void
on_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	Result *r = data;
	size_t i;

	for (i = 0; i < info->n_headers; i++) {
		size_t len;
		uint8_t *bin;

		if (strcmp(info->headers[i].name, "endpoint-load-metrics-bin") != 0)
			continue;
		r->n_reports++;
		bin = protobuf_c_grpc_bin_header_decode(strlen(info->headers[i].value), info->headers[i].value, &len);
		test_assert(bin != NULL);
		r->report = xds__data__orca__v3__orca_load_report__unpack(NULL, len, bin);
		test_assert(r->report != NULL);
		free(bin);
		r->has_report = true;
	}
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

static ProtobufCGrpcClientCaller callers[16];
static Result results[16];
static int n_callers;

static Result *
call(ProtobufCAsyncSvc *s, const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int slot = n_callers++;
	Result *r;

	test_assert(slot < 16);
	r = &results[slot];
	memset(r, 0, sizeof *r);
	test_assert(protobuf_c_grpc_client_caller_init(&callers[slot], s) == 0);
	callers[slot].status = on_status;
	callers[slot].headers = on_headers;
	callers[slot].data = r;
	callers[slot].timeout_ms = 20000;
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(&callers[slot].service, &req, on_reply, NULL);
	WAIT_FOR(r->ended, 5000);
	return r;
}

static void
free_results(void)
{
	int i;

	for (i = 0; i < n_callers; i++)
		if (results[i].report != NULL)
			xds__data__orca__v3__orca_load_report__free_unpacked(results[i].report, NULL);
	n_callers = 0;
}

static double
entry(size_t n, Xds__Data__Orca__V3__OrcaLoadReport__UtilizationEntry **e, const char *key)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(e[i]->key, key) == 0)
			return e[i]->value;
	return -1;
}

static void
test_per_call(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcOrca *orca;
	Result *r;
	int i;

	oo.per_call_reports = true;
	server = start(port, &oo);
	orca = protobuf_c_grpc_server_orca(server);
	test_assert(orca != NULL);
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* what the program says of the server, and what it says of a call: the call's is the one that is sent */
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION, 0.1) == 0);
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_MEM_UTILIZATION, 0.5) == 0);
	test_assert(protobuf_c_grpc_orca_set_in(orca, PROTOBUF_C_GRPC_ORCA_UTILIZATION, "disk", 0.4) == 0);
	test_assert(protobuf_c_grpc_orca_set_in(orca, PROTOBUF_C_GRPC_ORCA_NAMED, "queue", 3) == 0);
	test_assert(protobuf_c_grpc_orca_set_in(orca, PROTOBUF_C_GRPC_ORCA_REQUEST_COST, "x", 1)
		    == PROTOBUF_C_ERROR_INVALID_ARGUMENT);		/* the server has no request costs */
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION, -0.5)
		    == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(protobuf_c_grpc_orca_set_in(orca, PROTOBUF_C_GRPC_ORCA_UTILIZATION, "disk", 1.5)
		    == PROTOBUF_C_ERROR_INVALID_ARGUMENT);

	r = call(s, "record");
	test_assert(r->code == 0 && r->has_report && r->n_reports == 1);
	test_assert(r->report->cpu_utilization == 0.25);		/* the call's, not the server's 0.1 */
	test_assert(r->report->mem_utilization == 0.5);			/* the server's */
	test_assert(entry(r->report->n_utilization, r->report->utilization, "disk") == 0.4);
	test_assert(r->report->n_request_cost == 1 && strcmp(r->report->request_cost[0]->key, "bytes") == 0 &&
		    r->report->request_cost[0]->value == 1234);
	test_assert(r->report->n_named_metrics == 2);			/* the server's "queue" and the call's "k" */
	test_assert(r->report->application_utilization >= 0);		/* the library's */

	/* a call that does not say anything gets the server's figures, and none of the call's */
	r = call(s, "now");
	test_assert(r->code == 0 && r->has_report);
	test_assert(r->report->cpu_utilization == 0.1 && r->report->n_request_cost == 0);

	/* the figures the library measures: calls a second, and none of errors */
	for (i = 0; i < 4; i++)
		(void) call(s, "now");
	r = call(s, "now");
	test_assert(r->has_report && r->report->rps_fractional > 0.0 && r->report->eps == 0.0);

	/* a call that fails has the report too (it is a Trailers-Only response) */
	r = call(s, "internal");
	test_assert(r->code == PROTOBUF_C_ERROR_INTERNAL && r->has_report && r->n_reports == 1);
	test_assert(r->report->eps == 0.0 || r->report->eps > 0.0);

	/* cleared: what is measured is reported again */
	test_assert(protobuf_c_grpc_orca_clear(orca, PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION) == 0);
	test_assert(protobuf_c_grpc_orca_remove(orca, PROTOBUF_C_GRPC_ORCA_UTILIZATION, "disk") == 0);
	r = call(s, "now");
	test_assert(r->has_report && r->report->cpu_utilization == 0.0 && r->report->n_utilization == 0);

	free_results();
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("orca: the report goes with the trailers: the call's figures over the server's, the library's measured ok");
}

static void
test_off(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServer *server = start(port, NULL);
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	Result *r;

	/* no options: nothing is sent, and the server has no recorder */
	test_assert(protobuf_c_grpc_server_orca(server) == NULL);
	r = call(s, "now");
	test_assert(r->code == 0 && !r->has_report);
	free_results();
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);

	/* options, but not per-call reports: the recorder is there, and nothing goes with the calls */
	port = test_free_port();
	server = start(port, &oo);
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	test_assert(protobuf_c_grpc_server_orca(server) != NULL);
	r = call(s, "now");
	test_assert(r->code == 0 && !r->has_report);
	free_results();
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("orca: nothing is sent unless the options say so ok");
}

/* ---- the out-of-band stream ---- */

typedef struct {
	unsigned n;
	double last_app;
	int64_t t_ms[32];
	bool ended;
	int code;
} Oob;

static int64_t
now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void
on_oob(const Xds__Data__Orca__V3__OrcaLoadReport *rpt, const ProtobufCError *e, void *d)
{
	Oob *o = d;

	(void) e;
	if (rpt == NULL)
		return;
	if (o->n < 32)
		o->t_ms[o->n] = now_ms();
	o->n++;
	o->last_app = rpt->application_utilization;
}

static void
on_oob_status(const ProtobufCGrpcCallStatus *st, void *d)
{
	((Oob *) d)->ended = true;
	((Oob *) d)->code = (int) st->code;
}

static void
test_oob(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcOrcaOptions oo = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcOrca *orca;
	ProtobufCGrpcClientCaller caller;
	Xds__Service__Orca__V3__OrcaLoadReportRequest rq = XDS__SERVICE__ORCA__V3__ORCA_LOAD_REPORT_REQUEST__INIT;
	Google__Protobuf__Duration dur = GOOGLE__PROTOBUF__DURATION__INIT;
	Oob oob;

	oo.oob_service = true;
	oo.oob_min_interval_ms = 250;
	server = start(port, &oo);
	orca = protobuf_c_grpc_server_orca(server);
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, 0.7) == 0);
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &xds__service__orca__v3__open_rca_service__svc_descriptor, NULL);

	/* no interval asked for: the server's, and the first report at the start */
	memset(&oob, 0, sizeof oob);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_oob_status;
	caller.data = &oob;
	caller.timeout_ms = 20000;
	xds__service__orca__v3__open_rca_service__async_svc__stream_core_metrics(&caller.service, &rq,
		test_responses(&xds__data__orca__v3__orca_load_report__descriptor, (ProtobufCAsyncSvcClosure) on_oob, &oob));
	WAIT_FOR(oob.n >= 1, 3000);
	test_assert(oob.last_app == 0.7);
	wait_ms(900);
	test_assert(oob.n >= 3 && oob.n <= 5);				/* the start, and one every 250 ms */
	test_assert(oob.t_ms[2] - oob.t_ms[1] >= 200 && oob.t_ms[2] - oob.t_ms[1] < 450);
	test_assert(protobuf_c_grpc_orca_set(orca, PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION, 0.3) == 0);
	wait_ms(600);
	test_assert(oob.last_app == 0.3);				/* what changed is in the next report */

	/* the stream ends when the client goes: the call is over for the server (it is the load's `pending`), and what it had
	 * for it is freed (checked by a sanitizer) */
	{
		ProtobufCGrpcLoad ld;

		test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0 && ld.pending == 1);
		test_assert(protobuf_c_grpc_orca_n_streams(orca) == 1);
		protobuf_c_grpc_client_free(client);
		wait_ms(500);
		test_assert(protobuf_c_grpc_server_get_load(server, &ld) == 0 && ld.pending == 0);
		test_assert(protobuf_c_grpc_orca_n_streams(orca) == 0);	/* its timer and state are gone, not waiting for the server's end */
	}

	/* an interval of the client's that is shorter than the server's minimum is not kept: 50 ms is 250 */
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &xds__service__orca__v3__open_rca_service__svc_descriptor, NULL);
	memset(&oob, 0, sizeof oob);
	dur.seconds = 0;
	dur.nanos = 50 * 1000000;
	rq.report_interval = &dur;
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_oob_status;
	caller.data = &oob;
	caller.timeout_ms = 20000;
	xds__service__orca__v3__open_rca_service__async_svc__stream_core_metrics(&caller.service, &rq,
		test_responses(&xds__data__orca__v3__orca_load_report__descriptor, (ProtobufCAsyncSvcClosure) on_oob, &oob));
	WAIT_FOR(oob.n >= 1, 3000);
	wait_ms(900);
	test_assert(oob.n >= 3 && oob.n <= 5);				/* not 18 */
	protobuf_c_grpc_client_free(client);
	wait_ms(300);
	dur.nanos = 0;

	/* an interval of the client's that is longer than the server's minimum is the one that is kept */
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &xds__service__orca__v3__open_rca_service__svc_descriptor, NULL);
	memset(&oob, 0, sizeof oob);
	dur.seconds = 1;
	rq.report_interval = &dur;
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_oob_status;
	caller.data = &oob;
	caller.timeout_ms = 20000;
	xds__service__orca__v3__open_rca_service__async_svc__stream_core_metrics(&caller.service, &rq,
		test_responses(&xds__data__orca__v3__orca_load_report__descriptor, (ProtobufCAsyncSvcClosure) on_oob, &oob));
	WAIT_FOR(oob.n >= 1, 3000);
	wait_ms(2300);
	test_assert(oob.n >= 3 && oob.n <= 4);				/* 0 s, 1 s, 2 s: not one every 250 ms */
	protobuf_c_grpc_client_free(client);
	wait_ms(300);
	/* the server is freed while a stream is open */
	client = new_client(port);
	s = protobuf_c_grpc_client_add_service(client, &xds__service__orca__v3__open_rca_service__svc_descriptor, NULL);
	memset(&oob, 0, sizeof oob);
	rq.report_interval = NULL;
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.status = on_oob_status;
	caller.data = &oob;
	caller.timeout_ms = 20000;
	xds__service__orca__v3__open_rca_service__async_svc__stream_core_metrics(&caller.service, &rq,
		test_responses(&xds__data__orca__v3__orca_load_report__descriptor, (ProtobufCAsyncSvcClosure) on_oob, &oob));
	WAIT_FOR(oob.n >= 1, 3000);
	protobuf_c_grpc_server_free(server);
	WAIT_FOR(oob.ended, 5000);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	puts("orca: the out-of-band stream: a report at the start and every interval, never more often than the server's minimum ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_per_call();
	test_off();
	test_oob();
	return 0;
}
