/*
 * The health service as a table (protobuf-c-grpc-health.h): Check and Watch for what the program set, a name that is not in the
 * table, the shutdown of the server (NOT_SERVING first, before the end), and the streams that are left when the table or the
 * client goes.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-health.h"
#include "protobuf-c-grpc/protobuf-c-grpc-log.h"
#include "health.svc.pb-c.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

#define SERVING PROTOBUF_C_GRPC_HEALTH_SERVING
#define NOT_SERVING PROTOBUF_C_GRPC_HEALTH_NOT_SERVING
#define UNKNOWN_SERVICE PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN

static TestLoop *loop;

static void
wait_done(void *data)
{
	test_loop_stop(data);
}

static void
spin(unsigned ms)
{
	unsigned t;

	for (t = 0; t < ms; t += 5) {
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);
		void *timer;

		io->ref(io);
		timer = io->timer_new(io, wait_done, loop);
		io->timer_start(io, timer, 5);
		test_loop_run(loop);
		io->timer_free(io, timer);
		io->destroy(io);
	}
}

#define WAIT_FOR(cond, ms) do { \
		unsigned waited_ = 0; \
		while (!(cond) && waited_ < (ms)) { spin(5); waited_ += 5; } \
		test_assert(cond); \
	} while (0)

/* ---- what the table tells the program ---- */

typedef struct {
	unsigned n;
	char service[8][32];
	int old_status[8], new_status[8];
	char reason[8][32];
} Changes;

static void
on_changed(ProtobufCGrpcHealth *health, const char *service, ProtobufCGrpcHealthStatus old_status,
	   ProtobufCGrpcHealthStatus new_status, const char *reason, void *data)
{
	Changes *c = data;

	(void) health;
	if (c->n < 8) {
		snprintf(c->service[c->n], sizeof c->service[0], "%s", service);
		c->old_status[c->n] = (int) old_status;
		c->new_status[c->n] = (int) new_status;
		snprintf(c->reason[c->n], sizeof c->reason[0], "%s", reason);
	}
	c->n++;
}

/* ---- the server, and a client of it ---- */

/* what the observers of the server were told of health */
typedef struct {
	unsigned n;
	struct {
		int kind;
		char service[32], message[64], text[400];
		int old_status, new_status, probe_result;
		uint64_t duration_ns;
		int level;
	} e[32];
} HealthEvents;

static HealthEvents events;
static bool events_wanted;

static void
on_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	unsigned i = events.n++;

	(void) self;
	if (i >= 32)
		return;
	events.e[i].kind = (int) ev->kind;
	snprintf(events.e[i].service, sizeof events.e[i].service, "%s", ev->health_service != NULL ? ev->health_service : "?");
	snprintf(events.e[i].message, sizeof events.e[i].message, "%s", ev->message != NULL ? ev->message : "");
	events.e[i].old_status = ev->health_old_status;
	events.e[i].new_status = ev->health_new_status;
	events.e[i].probe_result = ev->probe_result;
	events.e[i].duration_ns = ev->duration_ns;
	events.e[i].level = (int) ev->level;
	protobuf_c_grpc_event_format(ev, PROTOBUF_C_GRPC_LOG_TEXT, sizeof events.e[i].text, events.e[i].text);
}

static ProtobufCGrpcObserver health_observer = {
	PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED) | PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE),
	0, on_event
};

/* a Greeter on the server, for calls that go well, fail, or hang (the recent calls) */
static bool want_greeter;
static Example__Greeter__AsyncSvc greeter_svc;
#define MAX_HELD 64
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
	(void) s;

	if (strcmp(req->name, "hold") == 0) {		/* kept until the test lets it go */
		test_assert(n_held < MAX_HELD);
		held[n_held].cl = cl;
		held[n_held++].d = d;
		return;
	}
	if (strcmp(req->name, "bad") == 0 || strcmp(req->name, "mistake") == 0) {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(strcmp(req->name, "bad") == 0 ? PROTOBUF_C_ERROR_INTERNAL
							 : PROTOBUF_C_ERROR_INVALID_ARGUMENT, "scripted");

		cl(NULL, &e, d);
		return;
	}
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
release_held(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	unsigned i, n = n_held;

	reply.message = "hi";
	n_held = 0;
	for (i = 0; i < n; i++)
		held[i].cl(&reply, NULL, held[i].d);
}

static ProtobufCGrpcServer *
start(ProtobufCGrpcHealth *health, unsigned port)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *observers[] = { &health_observer };
	ProtobufCAsyncSvc *greeter = &greeter_svc.base;

	if (want_greeter) {
		so.track_load = true;
		so.load_window_s = 1;		/* the shortest: the tests wait for it to pass */
	}
	if (events_wanted) {
		so.observers = observers;
		so.n_observers = 1;
	}
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_health_attach(health, server, &error) == 0);
	if (want_greeter)
		test_assert(protobuf_c_grpc_server_try_add_service(server, greeter, NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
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

typedef struct {
	int code;			/* of the call: -1 until it ends */
	int status;			/* of the answer: -1 if none */
} CheckResult;

static void
on_check(const Grpc__Health__V1__HealthCheckResponse *r, const ProtobufCError *e, void *data)
{
	CheckResult *c = data;

	c->status = r != NULL ? (int) r->status : -1;
	c->code = e != NULL ? (int) e->code : 0;
}

/* Check(service): the status, or -code if the call failed */
static int
check(ProtobufCAsyncSvc *svc, const char *service)
{
	Grpc__Health__V1__HealthCheckRequest req = GRPC__HEALTH__V1__HEALTH_CHECK_REQUEST__INIT;
	CheckResult c = { -1, -1 };

	req.service = (char *) service;
	grpc__health__v1__health__async_svc__check(svc, &req, on_check, &c);
	WAIT_FOR(c.code != -1, 3000);
	return c.code != 0 ? -c.code : c.status;
}

/* what a Watch was told, in order */
typedef struct {
	unsigned n;
	int status[16];
	bool ended;
} Watched;

static void
on_watch(const Grpc__Health__V1__HealthCheckResponse *r, const ProtobufCError *e, void *data)
{
	Watched *w = data;

	(void) e;
	if (r == NULL) {
		w->ended = true;
		return;
	}
	if (w->n < 16)
		w->status[w->n] = (int) r->status;
	w->n++;
}

static void
watch(ProtobufCAsyncSvc *svc, const char *service, Watched *w)
{
	Grpc__Health__V1__HealthCheckRequest req = GRPC__HEALTH__V1__HEALTH_CHECK_REQUEST__INIT;

	memset(w, 0, sizeof *w);
	req.service = (char *) service;
	grpc__health__v1__health__async_svc__watch(svc, &req,
		test_responses(&grpc__health__v1__health_check_response__descriptor, (ProtobufCAsyncSvcClosure) on_watch, w));
}

/* ---- the cases ---- */

static void
test_check(void)
{
	Changes changes;
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	unsigned port = test_free_port();

	memset(&changes, 0, sizeof changes);
	o.changed = on_changed;
	o.changed_data = &changes;
	health = protobuf_c_grpc_health_new(&o);
	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);

	/* a server that has not said it works does not say so: the whole server starts as NOT_SERVING */
	test_assert(check(svc, "") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	test_assert(check(svc, "example.Greeter") == -PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Greeter") == UNKNOWN_SERVICE);

	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);
	test_assert(check(svc, "") == SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Greeter", NOT_SERVING) == 0);
	test_assert(check(svc, "example.Greeter") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Greeter", SERVING) == 0);
	test_assert(check(svc, "example.Greeter") == SERVING && check(svc, "") == SERVING);

	/* a name that was taken out is unknown again; the server as a whole cannot be taken out */
	protobuf_c_grpc_health_remove(health, "example.Greeter");
	test_assert(check(svc, "example.Greeter") == -PROTOBUF_C_ERROR_NOT_FOUND);
	protobuf_c_grpc_health_remove(health, "");
	test_assert(check(svc, "") == SERVING);

	/* only SERVING and NOT_SERVING are for a program to say */
	test_assert(protobuf_c_grpc_health_set_status(health, "x", PROTOBUF_C_GRPC_HEALTH_UNKNOWN) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(protobuf_c_grpc_health_set_status(health, "x", UNKNOWN_SERVICE) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(check(svc, "x") == -PROTOBUF_C_ERROR_NOT_FOUND);

	/* what the program was told: each change of what a Check says, with who and why, and none for a repeat */
	test_assert(changes.n == 4);
	test_assert(strcmp(changes.service[0], "") == 0 && changes.old_status[0] == NOT_SERVING && changes.new_status[0] == SERVING);
	test_assert(strcmp(changes.service[1], "example.Greeter") == 0 && changes.old_status[1] == UNKNOWN_SERVICE &&
		    changes.new_status[1] == NOT_SERVING && strcmp(changes.reason[1], "set by the program") == 0);
	test_assert(changes.old_status[2] == NOT_SERVING && changes.new_status[2] == SERVING);
	test_assert(changes.old_status[3] == SERVING && changes.new_status[3] == UNKNOWN_SERVICE && strcmp(changes.reason[3], "removed") == 0);

	protobuf_c_grpc_client_free(client);
	spin(50);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: Check answers from the table, NOT_FOUND for a name that is not in it, and the program is told of changes ok");
}

static void
test_watch(void)
{
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched all, part;
	unsigned port = test_free_port();

	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);

	watch(svc, "", &all);
	watch(svc, "example.Part", &part);
	WAIT_FOR(all.n == 1 && part.n == 1, 3000);
	test_assert(all.status[0] == NOT_SERVING);		/* at once, what it is */
	test_assert(part.status[0] == UNKNOWN_SERVICE);		/* a name that is not there: said so, and the call goes on */
	test_assert(protobuf_c_grpc_health_n_watchers(health) == 2);

	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);
	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);	/* the same again: nothing to tell */
	WAIT_FOR(all.n == 2, 3000);
	spin(100);
	test_assert(all.n == 2 && all.status[1] == SERVING && part.n == 1);

	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", SERVING) == 0);
	WAIT_FOR(part.n == 2, 3000);
	test_assert(part.status[1] == SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", NOT_SERVING) == 0);
	protobuf_c_grpc_health_remove(health, "example.Part");
	WAIT_FOR(part.n == 4, 3000);
	test_assert(part.status[2] == NOT_SERVING && part.status[3] == UNKNOWN_SERVICE);
	test_assert(check(svc, "example.Part") == -PROTOBUF_C_ERROR_NOT_FOUND);	/* (a name that is watched is kept: it is still not there) */
	test_assert(!part.ended && !all.ended);

	/* the client goes: the streams are over, and the table has none */
	protobuf_c_grpc_client_free(client);
	WAIT_FOR(protobuf_c_grpc_health_n_watchers(health) == 0, 3000);
	spin(50);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: Watch says what it is at once and every change after, SERVICE_UNKNOWN for a name that is not there, and ends with the client ok");
}

static void
test_shutdown(void)
{
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched all, part;
	Changes changes;
	unsigned port = test_free_port();

	memset(&changes, 0, sizeof changes);
	o.initial_status = SERVING;
	o.changed = on_changed;
	o.changed_data = &changes;
	health = protobuf_c_grpc_health_new(&o);
	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	test_assert(check(svc, "") == SERVING);			/* initial_status */
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", SERVING) == 0);
	watch(svc, "", &all);
	watch(svc, "example.Part", &part);
	WAIT_FOR(all.n == 1 && part.n == 1, 3000);
	test_assert(all.status[0] == SERVING && part.status[0] == SERVING);
	changes.n = 0;

	/* the server begins to shut down: everything says NOT_SERVING now, before the first GOAWAY, and stays so */
	protobuf_c_grpc_server_shutdown(server, 800, NULL, NULL);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Part") == NOT_SERVING);
	WAIT_FOR(all.n == 2 && part.n == 2, 3000);
	test_assert(all.status[1] == NOT_SERVING && part.status[1] == NOT_SERVING);
	test_assert(changes.n == 2 && strcmp(changes.reason[0], "shutting down") == 0 && changes.new_status[0] == NOT_SERVING);
	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);	/* too late to say otherwise */
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	spin(100);
	test_assert(all.n == 2);

	protobuf_c_grpc_client_free(client);
	spin(100);
	protobuf_c_grpc_server_free(server);
	spin(50);
	protobuf_c_grpc_health_free(health);
	puts("health: a shutdown of the server says NOT_SERVING for everything, to the watchers too, and it stays so ok");
}

static void
test_table_freed_first(void)
{
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched w;
	unsigned port = test_free_port();

	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	watch(svc, "", &w);
	WAIT_FOR(w.n == 1, 3000);

	/* the server is freed while a stream is open, and the table at once after it, before the server is destroyed (which waits
	 * for the connection): the server's service goes on until it is, and what is left finishes itself (a sanitizer checks) */
	protobuf_c_grpc_server_free(server);
	protobuf_c_grpc_health_free(health);
	spin(300);
	protobuf_c_grpc_client_free(client);
	spin(100);
	puts("health: freeing the server and then the table with a stream open is clean ok");
}

/* ---- probes ---- */

/* A probe that the test drives: it answers at once (sync), or keeps the run for the test to answer (async) */
typedef struct {
	bool sync;			/* answer at once with `sync_ok` */
	bool sync_ok;
	unsigned n_runs;		/* started */
	unsigned n_abandoned;
	unsigned outstanding;		/* started and not answered or given up */
	unsigned max_outstanding;
	int64_t started_ms[64];
	ProtobufCGrpcHealthProbeRun *held;	/* the last run, when async */
	const char *fail_reason;
} TestProbe;

static int64_t
now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void
test_probe_run(ProtobufCGrpcHealth *health, const char *service, ProtobufCGrpcHealthProbeRun *run, void *data)
{
	TestProbe *tp = data;

	(void) health; (void) service;
	if (tp->n_runs < 64)
		tp->started_ms[tp->n_runs] = now_ms();
	tp->n_runs++;
	tp->outstanding++;
	if (tp->outstanding > tp->max_outstanding)
		tp->max_outstanding = tp->outstanding;
	if (tp->sync) {
		tp->outstanding--;
		protobuf_c_grpc_health_probe_done(run, tp->sync_ok, tp->sync_ok ? NULL : tp->fail_reason);
	} else {
		tp->held = run;
	}
}

static void
test_probe_abandoned(ProtobufCGrpcHealth *health, const char *service, void *data)
{
	TestProbe *tp = data;

	(void) health; (void) service;
	tp->n_abandoned++;
	tp->outstanding--;
}

/* the test answers the run that it holds */
static void
answer(TestProbe *tp, bool ok)
{
	ProtobufCGrpcHealthProbeRun *run = tp->held;

	test_assert(run != NULL);
	tp->held = NULL;
	tp->outstanding--;
	protobuf_c_grpc_health_probe_done(run, ok, ok ? NULL : "the disk is full");
}

static ProtobufCGrpcHealthProbeOptions
probe_options(TestProbe *tp)
{
	ProtobufCGrpcHealthProbeOptions po = PROTOBUF_C_GRPC_HEALTH_PROBE_OPTIONS_INIT;

	po.probe = test_probe_run;
	po.probe_data = tp;
	po.abandoned = test_probe_abandoned;
	po.interval_ms = 60;
	po.timeout_ms = 150;
	return po;
}

/* a service whose probe decides: NOT_SERVING until the first success; then it takes two failures in a row to go, and two successes to
 * come back; the reason says why */
static void
test_probe_flap(void)
{
	ProtobufCGrpcHealthProbeOptions po;
	TestProbe tp;
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Watched w;
	Changes changes;
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	unsigned port = test_free_port();

	protobuf_c_grpc_health_free(health);
	memset(&changes, 0, sizeof changes);
	o.changed = on_changed;
	o.changed_data = &changes;
	health = protobuf_c_grpc_health_new(&o);
	memset(&tp, 0, sizeof tp);
	tp.sync = true;
	tp.sync_ok = false;
	tp.fail_reason = "the database does not answer";
	po = probe_options(&tp);
	/* set before the table is on a server: it begins when it is */
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Db", &po) == 0);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Db") == NOT_SERVING);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Db"), "waiting for the first probe") == 0);
	spin(150);
	test_assert(tp.n_runs == 0);		/* no I/O system yet */
	server = start(health, port);
	client = new_client(port);
	svc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	watch(svc, "example.Db", &w);
	WAIT_FOR(w.n == 1, 3000);
	test_assert(w.status[0] == NOT_SERVING);

	/* it fails: still NOT_SERVING, and the reason is the probe's */
	WAIT_FOR(tp.n_runs >= 2, 3000);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Db") == NOT_SERVING);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Db"), "the database does not answer") == 0);

	/* the first success is enough to begin (it is the first) */
	tp.sync_ok = true;
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Db") == SERVING, 3000);
	WAIT_FOR(w.n == 2, 3000);
	test_assert(w.status[1] == SERVING);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Db"), "") == 0);

	/* one failure changes nothing: two in a row do */
	tp.sync_ok = false;
	tp.fail_reason = "slow";
	{
		unsigned runs = tp.n_runs;

		WAIT_FOR(tp.n_runs >= runs + 1, 3000);
		spin(10);
		if (tp.n_runs == runs + 1)	/* only one failure so far */
			test_assert(protobuf_c_grpc_health_get_status(health, "example.Db") == SERVING);
	}
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Db") == NOT_SERVING, 3000);
	WAIT_FOR(w.n == 3, 3000);
	test_assert(w.status[2] == NOT_SERVING);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Db"), "slow") == 0);

	/* and it takes two successes in a row to be trusted again: a success between two failures does not do it */
	tp.sync_ok = true;
	{
		unsigned runs = tp.n_runs;

		WAIT_FOR(tp.n_runs >= runs + 1, 3000);
		tp.sync_ok = false;			/* the next fails: one success, then a failure */
		WAIT_FOR(tp.n_runs >= runs + 2, 3000);
		spin(10);
		test_assert(protobuf_c_grpc_health_get_status(health, "example.Db") == NOT_SERVING);
	}
	tp.sync_ok = true;
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Db") == SERVING, 3000);
	WAIT_FOR(w.n == 4, 3000);
	test_assert(w.status[3] == SERVING);
	test_assert(tp.max_outstanding == 1);	/* never two at once */

	/* told to the program, each with its why: it began waiting for the probe, the first success, the failures of the probe in its own
	 * words, and the return */
	test_assert(changes.n == 4);
	test_assert(strcmp(changes.service[0], "example.Db") == 0 && changes.old_status[0] == UNKNOWN_SERVICE &&
		    changes.new_status[0] == NOT_SERVING && strcmp(changes.reason[0], "waiting for the first probe") == 0);
	test_assert(changes.old_status[1] == NOT_SERVING && changes.new_status[1] == SERVING &&
		    strcmp(changes.reason[1], "probe passed") == 0);
	test_assert(changes.old_status[2] == SERVING && changes.new_status[2] == NOT_SERVING &&
		    strcmp(changes.reason[2], "slow") == 0);
	test_assert(changes.old_status[3] == NOT_SERVING && changes.new_status[3] == SERVING);
	protobuf_c_grpc_client_free(client);
	spin(50);
	protobuf_c_grpc_server_free(server);
	spin(100);
	protobuf_c_grpc_health_free(health);
	puts("health: a probe decides: NOT_SERVING until it works, two failures to go and two successes to return, with the reason ok");
}

/* a probe that takes its time: one run at a time, the next only an interval after the end of the last; one that takes too long is a
 * failure, and its late answer is ignored */
static void
test_probe_async(void)
{
	ProtobufCGrpcHealthProbeOptions po;
	TestProbe tp;
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	unsigned port = test_free_port();
	int64_t answered_at;

	memset(&tp, 0, sizeof tp);
	po = probe_options(&tp);
	po.failures_to_unhealthy = 1;
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Slow", &po) == 0);
	server = start(health, port);

	WAIT_FOR(tp.held != NULL, 3000);
	test_assert(tp.n_runs == 1 && protobuf_c_grpc_health_get_status(health, "example.Slow") == NOT_SERVING);
	spin(80);				/* it has not answered yet, and no second run is started */
	test_assert(tp.n_runs == 1);
	answer(&tp, true);			/* now it works */
	answered_at = now_ms();
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Slow") == SERVING);
	WAIT_FOR(tp.held != NULL, 3000);
	test_assert(tp.n_runs == 2);
	test_assert(tp.started_ms[1] - answered_at >= 50);	/* an interval after the end of the last, not after its start */

	/* too long: the timeout counts as a failure (1 is enough here), and the program is told that it is given up */
	{
		ProtobufCGrpcHealthProbeRun *late = tp.held;

		WAIT_FOR(tp.n_abandoned == 1, 3000);
		test_assert(protobuf_c_grpc_health_get_status(health, "example.Slow") == NOT_SERVING);
		test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Slow"), "probe timed out") == 0);
		tp.held = NULL;
		/* the next run is made; the late answer of the first is ignored: it does not make the service SERVING, nor count as the
		 * answer of the run that is under way */
		WAIT_FOR(tp.held != NULL && tp.n_runs == 3, 3000);
		protobuf_c_grpc_health_probe_done(late, true, NULL);
		spin(20);
		test_assert(protobuf_c_grpc_health_get_status(health, "example.Slow") == NOT_SERVING);
		test_assert(tp.held != NULL);		/* the third is still waiting for its own answer */
		answer(&tp, true);
		test_assert(protobuf_c_grpc_health_get_status(health, "example.Slow") == NOT_SERVING);	/* one success: two are wanted */
		WAIT_FOR(tp.held != NULL && tp.n_runs == 4, 3000);
		answer(&tp, true);
		test_assert(protobuf_c_grpc_health_get_status(health, "example.Slow") == SERVING);
	}
	test_assert(tp.max_outstanding == 1);

	/* the table is freed with a run under way: its answer, when it comes, is ignored (a sanitizer checks the rest) */
	WAIT_FOR(tp.held != NULL, 3000);
	{
		ProtobufCGrpcHealthProbeRun *under_way = tp.held;

		unsigned runs;

		protobuf_c_grpc_server_free(server);
		spin(100);
		/* the server is destroyed (nothing held it): the probes stop with it, though the table is still there */
		runs = tp.n_runs;
		spin(300);
		test_assert(tp.n_runs == runs && tp.n_abandoned >= 2);
		protobuf_c_grpc_health_free(health);
		protobuf_c_grpc_health_probe_done(under_way, true, NULL);
	}
	spin(100);
	puts("health: a slow probe runs one at a time, an interval after the last, a timeout is a failure, and a late answer is ignored ok");
}

/* a probe and what the program says: both must say SERVING; a shutdown stops the probes */
static void
test_probe_and_manual(void)
{
	ProtobufCGrpcHealthProbeOptions po;
	TestProbe tp;
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	unsigned port = test_free_port();
	unsigned runs;

	memset(&tp, 0, sizeof tp);
	tp.sync = true;
	tp.sync_ok = true;
	po = probe_options(&tp);
	server = start(health, port);
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Both", &po) == 0);	/* set after: it begins at once */
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Both") == SERVING, 3000);

	/* the program says no: NOT_SERVING though the probe is well */
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Both", NOT_SERVING) == 0);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == NOT_SERVING);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, "example.Both"), "set by the program") == 0);
	spin(150);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == NOT_SERVING);	/* a probe that passes does not undo it */
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Both", SERVING) == 0);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == SERVING);

	/* and the probe says no: setting SERVING does not override it */
	tp.sync_ok = false;
	tp.fail_reason = "no";
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Both") == NOT_SERVING, 3000);
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Both", SERVING) == 0);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == NOT_SERVING);

	/* the probe is taken away: what the program said is what counts */
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Both", NULL) == 0);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == SERVING);
	runs = tp.n_runs;
	spin(200);
	test_assert(tp.n_runs == runs);

	/* a probe that is not usable is refused; a name that goes takes its probe with it */
	po.probe = NULL;
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Bad", &po) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	po = probe_options(&tp);
	po.interval_ms = 0;
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Bad", &po) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Bad") == UNKNOWN_SERVICE);
	tp.sync_ok = true;
	po = probe_options(&tp);
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Gone", &po) == 0);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Gone") == SERVING, 3000);
	protobuf_c_grpc_health_remove(health, "example.Gone");
	runs = tp.n_runs;
	spin(200);
	test_assert(tp.n_runs == runs && protobuf_c_grpc_health_get_status(health, "example.Gone") == UNKNOWN_SERVICE);

	/* a shutdown stops the probes: no more runs, and everything says NOT_SERVING */
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Both", &po) == 0);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Both") == SERVING, 3000);
	protobuf_c_grpc_server_shutdown(server, 300, NULL, NULL);
	runs = tp.n_runs;
	test_assert(protobuf_c_grpc_health_get_status(health, "example.Both") == NOT_SERVING);
	spin(300);
	test_assert(tp.n_runs == runs);
	protobuf_c_grpc_server_free(server);
	spin(100);
	protobuf_c_grpc_health_free(health);
	puts("health: a probe and the program both have to say SERVING, a name that goes takes its probe, and a shutdown stops the probes ok");
}

/* ---- the recent calls ---- */

static unsigned greeter_done;
static ProtobufCGrpcClientCaller gcallers[160];
static unsigned n_gcallers;

static void
on_greeter_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	(void) st; (void) data;
	greeter_done++;
}

static void
on_greeter_reply(const Example__HelloReply *r, const ProtobufCError *e, void *d)
{
	(void) r; (void) e; (void) d;
}

/* `n` calls of the Greeter with that name, begun at once */
static void
greet(ProtobufCAsyncSvc *gs, const char *name, unsigned n)
{
	unsigned i;

	for (i = 0; i < n; i++) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		unsigned slot = n_gcallers++;

		test_assert(slot < 160);
		test_assert(protobuf_c_grpc_client_caller_init(&gcallers[slot], gs) == 0);
		gcallers[slot].status = on_greeter_status;
		gcallers[slot].timeout_ms = 20000;
		req.name = (char *) name;
		example__greeter__async_svc__say_hello(&gcallers[slot].service, &req, on_greeter_reply, NULL);
	}
}

/* The window is counted by the second, so a burst that begins just before a second ends is split by it: with a window of one second (the
 * shortest, which the tests use to be quick) that would leave too few calls in it. Begin at the start of a second. */
static void
align_to_second(void)
{
	while (now_ms() % 1000 > 250 || now_ms() % 1000 < 30)
		spin(5);
}

static bool
reason_starts(const ProtobufCGrpcHealth *h, const char *service, const char *prefix)
{
	return strncmp(protobuf_c_grpc_health_get_reason(h, service), prefix, strlen(prefix)) == 0;
}

static void
test_stats(void)
{
	ProtobufCGrpcHealthStatsOptions so = PROTOBUF_C_GRPC_HEALTH_STATS_OPTIONS_INIT;
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *gs, *hsvc;
	Watched w;
	unsigned port = test_free_port();
	int64_t tripped_at;

	want_greeter = true;
	greeter_svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	o.initial_status = SERVING;
	health = protobuf_c_grpc_health_new(&o);
	/* the table has to be on a server that keeps the figures */
	test_assert(protobuf_c_grpc_health_set_stats(health, "", &so) == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	server = start(health, port);
	client = new_client(port);
	gs = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	hsvc = protobuf_c_grpc_client_add_service(client, &grpc__health__v1__health__svc_descriptor, NULL);
	so.min_calls = 10;
	so.max_call_age_ms = 1000;
	so.min_pending = 4;
	so.recover_ms = 600;
	so.interval_ms = 100;
	so.max_error_percent = 0;
	test_assert(protobuf_c_grpc_health_set_stats(health, "", &so) == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	so.max_error_percent = 50;
	test_assert(protobuf_c_grpc_health_set_stats(health, "", &so) == 0);
	watch(hsvc, "", &w);
	WAIT_FOR(w.n == 1 && w.status[0] == SERVING, 3000);

	/* too few calls to say anything: all of them fail, and it does not matter */
	greet(gs, "bad", 5);
	WAIT_FOR(greeter_done == 5, 3000);
	spin(400);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == SERVING);

	/* enough of them: the share that failed is over the limit, and it goes at once, and says why */
	align_to_second();
	greet(gs, "bad", 10);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING, 3000);
	test_assert(reason_starts(health, "", "error rate 100%"));
	WAIT_FOR(w.n == 2 && w.status[1] == NOT_SERVING, 3000);
	tripped_at = now_ms();

	/* the window passes, nothing is wrong with what is left of it: it is back after the quiet time as well (not as soon as the
	 * window is empty, which is some 0.8 s after the burst, with 0.6 s more to wait) */
	spin(500);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == SERVING, 5000);
	test_assert(now_ms() - tripped_at >= 1200);
	test_assert(strcmp(protobuf_c_grpc_health_get_reason(health, ""), "") == 0);
	WAIT_FOR(w.n == 3 && w.status[2] == SERVING, 3000);

	/* the caller's mistakes are not the server's: a server that is asked wrong is not an unhealthy one */
	align_to_second();
	greet(gs, "mistake", 20);
	WAIT_FOR(greeter_done == 35, 3000);
	spin(500);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == SERVING);

	/* many are running and none ends: calls come in and do not go out (which no error rate can see) */
	spin(1200);					/* the window is empty */
	greet(gs, "hold", 4);
	WAIT_FOR(n_held == 4, 3000);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING, 3000);
	test_assert(reason_starts(health, "", "no call ended in"));
	release_held();
	WAIT_FOR(greeter_done == 39, 3000);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == SERVING, 6000);

	/* a call that has been running too long: two of them are not many, but they are old */
	spin(1200);
	greet(gs, "hold", 2);
	WAIT_FOR(n_held == 2, 3000);
	spin(600);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == SERVING);	/* not yet a second */
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == NOT_SERVING, 6000);
	test_assert(reason_starts(health, "", "a call has been running for"));
	release_held();
	WAIT_FOR(greeter_done == 41, 3000);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "") == SERVING, 6000);

	/* taken away: the calls count no more */
	test_assert(protobuf_c_grpc_health_set_stats(health, "", NULL) == 0);
	spin(1200);
	greet(gs, "bad", 15);
	WAIT_FOR(greeter_done == 56, 3000);
	spin(400);
	test_assert(protobuf_c_grpc_health_get_status(health, "") == SERVING);

	protobuf_c_grpc_client_free(client);
	spin(100);
	protobuf_c_grpc_server_free(server);
	spin(100);
	protobuf_c_grpc_health_free(health);
	want_greeter = false;
	puts("health: the recent calls: too few say nothing, the server's failures trip it, the caller's mistakes do not, stuck calls trip it, and it comes back after a quiet time ok");
}

/* `recover_needs_probe`: after a trip the service waits for the probe to pass again, which is later than the calls are fine */
static void
test_stats_needs_probe(bool needs)
{
	ProtobufCGrpcHealthStatsOptions so = PROTOBUF_C_GRPC_HEALTH_STATS_OPTIONS_INIT;
	ProtobufCGrpcHealthProbeOptions po;
	ProtobufCGrpcHealthOptions o = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *health;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *gs;
	TestProbe tp;
	unsigned port = test_free_port();
	int64_t t0;

	n_gcallers = 0;
	greeter_done = 0;
	want_greeter = true;
	greeter_svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	o.initial_status = SERVING;
	health = protobuf_c_grpc_health_new(&o);
	server = start(health, port);
	client = new_client(port);
	gs = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	memset(&tp, 0, sizeof tp);
	tp.sync = true;
	tp.sync_ok = true;
	po = probe_options(&tp);
	po.interval_ms = 3000;			/* the second run is 3 s after the first */
	po.timeout_ms = 1000;
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.P", &po) == 0);
	t0 = now_ms();
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.P") == SERVING, 3000);
	so.min_calls = 10;
	so.recover_ms = 200;
	so.interval_ms = 100;
	so.recover_needs_probe = needs;
	test_assert(protobuf_c_grpc_health_set_stats(health, "example.P", &so) == 0);
	align_to_second();
	greet(gs, "bad", 12);
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.P") == NOT_SERVING, 3000);
	test_assert(reason_starts(health, "example.P", "error rate"));
	while (now_ms() < t0 + 2400)
		spin(20);
	if (needs) {
		/* the calls have been fine for a while (the window is a second): and still it waits for the probe, which runs at 3 s */
		test_assert(protobuf_c_grpc_health_get_status(health, "example.P") == NOT_SERVING);
		test_assert(reason_starts(health, "example.P", "error rate"));
		WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.P") == SERVING, 6000);
		test_assert(now_ms() >= t0 + 2900);
	} else {
		test_assert(protobuf_c_grpc_health_get_status(health, "example.P") == SERVING);
	}
	protobuf_c_grpc_client_free(client);
	spin(100);
	protobuf_c_grpc_server_free(server);
	spin(100);
	protobuf_c_grpc_health_free(health);
	want_greeter = false;
	puts(needs ? "health: with recover_needs_probe it waits for the probe to pass again after a trip ok"
		   : "health: without it, it is back as soon as the calls have been fine ok");
}

/* events: each change of what a service says, with why, and each run of a probe, with how it went */
static void
test_events(void)
{
	ProtobufCGrpcHealthProbeOptions po;
	TestProbe tp;
	ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);
	ProtobufCGrpcServer *server;
	unsigned port = test_free_port();
	unsigned i, passed = 0, failed = 0, timed_out = 0, changes_to_serving = 0;
	bool saw_attach_unknown = false, saw_waiting = false, saw_probe_reason = false, saw_text_changed = false, saw_text_probe = false;

	memset(&events, 0, sizeof events);
	events_wanted = true;
	memset(&tp, 0, sizeof tp);
	tp.sync = true;
	tp.sync_ok = true;
	po = probe_options(&tp);
	po.failures_to_unhealthy = 1;
	test_assert(protobuf_c_grpc_health_set_probe(health, "example.Db", &po) == 0);
	server = start(health, port);

	/* the table was attached: what each service says is told, as the first of it */
	test_assert(events.n >= 2);
	for (i = 0; i < 2; i++) {
		test_assert(events.e[i].kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED && events.e[i].old_status == UNKNOWN_SERVICE &&
			    events.e[i].new_status == NOT_SERVING);
		if (strcmp(events.e[i].service, "") == 0 && strcmp(events.e[i].message, "set by the program") == 0)
			saw_attach_unknown = true;
		if (strcmp(events.e[i].service, "example.Db") == 0 && strcmp(events.e[i].message, "waiting for the first probe") == 0)
			saw_waiting = true;
	}
	test_assert(saw_attach_unknown && saw_waiting);

	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Db") == SERVING, 3000);
	tp.sync_ok = false;
	tp.fail_reason = "the cache is cold";
	WAIT_FOR(protobuf_c_grpc_health_get_status(health, "example.Db") == NOT_SERVING, 3000);
	tp.sync = false;			/* now it hangs: a run that is given up */
	WAIT_FOR(tp.n_abandoned >= 1, 3000);
	protobuf_c_grpc_health_probe_done(tp.held, true, NULL);		/* (the late answer: nothing) */
	tp.held = NULL;
	test_assert(protobuf_c_grpc_health_set_status(health, "example.Part", SERVING) == 0);
	test_assert(protobuf_c_grpc_health_set_status(health, "", SERVING) == 0);

	for (i = 0; i < events.n && i < 32; i++) {
		if (events.e[i].kind == PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE) {
			test_assert(strcmp(events.e[i].service, "example.Db") == 0);
			if (events.e[i].probe_result == 0) {
				passed++;
				test_assert(events.e[i].level == PROTOBUF_C_GRPC_LOG_DEBUG);
			} else if (events.e[i].probe_result == 1) {
				failed++;
				test_assert(events.e[i].level == PROTOBUF_C_GRPC_LOG_WARN);
				if (strcmp(events.e[i].message, "the cache is cold") == 0)
					saw_probe_reason = true;
			} else {
				timed_out++;
				test_assert(events.e[i].duration_ns >= 100 * 1000000u && strcmp(events.e[i].message, "probe timed out") == 0);
			}
			if (strstr(events.e[i].text, "health_probe") != NULL && strstr(events.e[i].text, "service=example.Db") != NULL &&
			    strstr(events.e[i].text, "result=") != NULL)
				saw_text_probe = true;
		} else if (events.e[i].new_status == SERVING) {
			changes_to_serving++;
			test_assert(events.e[i].level == PROTOBUF_C_GRPC_LOG_INFO);
		} else if (events.e[i].new_status == NOT_SERVING) {
			test_assert(events.e[i].level == PROTOBUF_C_GRPC_LOG_WARN);
		}
		if (events.e[i].kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED &&
		    strstr(events.e[i].text, "health_changed") != NULL && strstr(events.e[i].text, "was=not_serving") != NULL &&
		    strstr(events.e[i].text, "now=serving") != NULL)
			saw_text_changed = true;
	}
	test_assert(passed >= 1 && failed >= 1 && timed_out >= 1 && saw_probe_reason);
	test_assert(changes_to_serving >= 3);	/* the probe's first success, "example.Part" (new: from unknown), and "" */
	test_assert(saw_text_changed && saw_text_probe);

	/* the shutdown is told with its reason */
	events.n = 0;
	protobuf_c_grpc_server_shutdown(server, 300, NULL, NULL);
	{
		bool shutting = false;

		for (i = 0; i < events.n && i < 32; i++)
			if (events.e[i].kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED && strcmp(events.e[i].message, "shutting down") == 0 &&
			    events.e[i].new_status == NOT_SERVING)
				shutting = true;
		test_assert(shutting);
	}
	events_wanted = false;
	protobuf_c_grpc_server_free(server);
	spin(100);
	protobuf_c_grpc_health_free(health);
	puts("health: the observers are told of every change with why, and of every run of a probe with how it went ok");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	loop = test_loop_new();
	test_assert(loop != NULL);
	test_check();
	test_watch();
	test_shutdown();
	test_table_freed_first();
	test_probe_flap();
	test_probe_async();
	test_probe_and_manual();
	test_events();
	n_gcallers = 0;
	test_stats();
	test_stats_needs_probe(false);
	test_stats_needs_probe(true);
	return 0;
}
