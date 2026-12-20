/*
 * Keepalive pings, and the server's limits on how long a connection may be
 * idle or old. The first part moves the bytes between two connections itself,
 * so that it can stop delivering them; the second has a client keep calling
 * through a server that keeps closing its connections.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

/* ---- the service ---- */

static Example__Greeter__AsyncSvc greeter;
static Example__HelloReply__AsyncSvcClosure parked_cl;
static void *parked_data;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	(void) s;

	if (strcmp(req->name, "park") == 0) {
		parked_cl = cl;
		parked_data = d;
		return;
	}
	reply.message = "hello";
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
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

/* ---- two connections, joined by hand ---- */

typedef struct {
	ProtobufCGrpcServer *server;
	ProtobufCGrpcConn *s, *c;
	int status;		/* of the last call; -1: not over */
} Pair;

static void
on_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	*(int *) data = status->code;
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) r; (void) d;
}

/* deliver what each side has to send; returns the bytes moved */
static size_t
pump(Pair *p)
{
	uint8_t buf[4096];
	size_t moved = 0, round;

	do {
		ssize_t n;

		round = 0;
		n = protobuf_c_grpc_conn_write(p->c, sizeof buf, buf);
		if (n > 0) {
			protobuf_c_grpc_conn_read(p->s, (size_t) n, buf);
			round += (size_t) n;
		}
		n = protobuf_c_grpc_conn_write(p->s, sizeof buf, buf);
		if (n > 0) {
			protobuf_c_grpc_conn_read(p->c, (size_t) n, buf);
			round += (size_t) n;
		}
		moved += round;
	} while (round > 0);
	return moved;
}

static void
pair_new(Pair *p, const ProtobufCGrpcConnOptions *copts,
	 const ProtobufCGrpcConnOptions *sopts)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;

	p->server = protobuf_c_grpc_server_new(&o);
	test_assert(p->server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(p->server,
			services[0], NULL, NULL) == 0);
	p->s = protobuf_c_grpc_conn_server_new(p->server, sopts);
	p->c = protobuf_c_grpc_conn_client_new(copts);
	test_assert(p->s != NULL && p->c != NULL);
	p->status = -1;
	pump(p);
}

static void
pair_call(Pair *p, const char *name)
{
	ProtobufCAsyncSvc *svc = protobuf_c_grpc_conn_client_service(
		p->c, &example__greeter__svc_descriptor);
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	caller.status = on_status;
	caller.data = &p->status;
	p->status = -1;
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	pump(p);
}

static void
pair_free(Pair *p)
{
	protobuf_c_grpc_conn_free(p->c);
	protobuf_c_grpc_conn_free(p->s);
	if (parked_cl != NULL) {
		parked_cl(NULL, NULL, parked_data);
		parked_cl = NULL;
	}
	protobuf_c_grpc_server_free(p->server);
}

static int
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int) ((ts.tv_sec % 100000) * 1000 + ts.tv_nsec / 1000000);
}

/* Run `conn`'s timers for up to `ms`, delivering or not; returns the time
 * (ms) at which handle_expiry() said to close, or -1. */
static int
run_timers(Pair *p, ProtobufCGrpcConn *conn, int ms, int deliver)
{
	int start = now_ms(), t;

	while ((t = now_ms() - start) < ms) {
		if (protobuf_c_grpc_conn_handle_expiry(conn) < 0)
			return t;
		if (deliver)
			pump(p);
		usleep(5000);
	}
	return -1;
}

static ProtobufCGrpcConnOptions
keepalive_options(uint64_t time_ms, int without_calls)
{
	ProtobufCGrpcConnOptions o = PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;

	o.keepalive_time_ms = time_ms;
	o.keepalive_timeout_ms = 100;
	o.keepalive_without_calls = without_calls;
	return o;
}

static void
test_keepalive(void)
{
	ProtobufCGrpcConnOptions k = keepalive_options(40, 0),
		w = keepalive_options(40, 1);
	Pair p;
	int t;

	/* a peer that answers stays connected */
	pair_new(&p, &k, NULL);
	pair_call(&p, "park");
	test_assert(run_timers(&p, p.c, 400, 1) == -1);
	test_assert(p.status == -1);
	pair_free(&p);

	/* one that has gone quiet is given up on, after time + timeout */
	pair_new(&p, &k, NULL);
	pair_call(&p, "park");
	t = run_timers(&p, p.c, 2000, 0);
	test_assert(t >= 100);
	pair_free(&p);
	test_assert(p.status == PROTOBUF_C_ERROR_UNAVAILABLE);

	/* no calls, no pings (so nothing to miss) unless asked for */
	pair_new(&p, &k, NULL);
	pair_call(&p, "x");
	test_assert(p.status == PROTOBUF_C_ERROR_OK);
	test_assert(run_timers(&p, p.c, 300, 0) == -1);
	pair_free(&p);
	pair_new(&p, &w, NULL);
	test_assert(run_timers(&p, p.c, 2000, 0) >= 0);
	pair_free(&p);

	/* the server can do the same, and many pings are put up with */
	pair_new(&p, NULL, &w);
	test_assert(run_timers(&p, p.s, 300, 1) == -1);
	test_assert(run_timers(&p, p.s, 2000, 0) >= 0);
	pair_free(&p);
	pair_new(&p, &(ProtobufCGrpcConnOptions) {
			.struct_size = sizeof(ProtobufCGrpcConnOptions),
			.keepalive_time_ms = 1,
			.keepalive_without_calls = true }, NULL);
	test_assert(run_timers(&p, p.c, 600, 1) == -1);
	pair_call(&p, "x");
	test_assert(p.status == PROTOBUF_C_ERROR_OK);
	pair_free(&p);
	puts("keepalive: pings ok");
}

static void
keep_id(const ProtobufCGrpcBeginCallInfo *info, void *data)
{
	*(int64_t *) data = info->call_id;
}

/* protobuf_c_grpc_conn_call_cancel(), for connections of one's own */
static void
test_conn_cancel(void)
{
	Pair p;
	ProtobufCAsyncSvc *svc;
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	int64_t id = 0;

	pair_new(&p, NULL, NULL);
	svc = protobuf_c_grpc_conn_client_service(p.c,
						   &example__greeter__svc_descriptor);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	caller.begin_call = keep_id;
	caller.data = &id;
	req.name = "park";
	test_assert(protobuf_c_grpc_conn_call_next_id(p.c) == 1);
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_assert(id == 1);
	test_assert(protobuf_c_grpc_conn_call_next_id(p.c) == 2);
	pump(&p);
	protobuf_c_grpc_conn_call_cancel(p.c, id);
	test_assert(run_timers(&p, p.c, 50, 1) == -1);
	/* the request was reset, and the connection is none the worse */
	protobuf_c_grpc_conn_call_cancel(p.c, id);
	pair_call(&p, "x");
	test_assert(p.status == PROTOBUF_C_ERROR_OK);
	pair_free(&p);
	puts("keepalive: conn cancel ok");
}

static void
test_limits(void)
{
	ProtobufCGrpcConnOptions idle = PROTOBUF_C_GRPC_CONN_OPTIONS_INIT,
		age = PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	Pair p;
	int t;

	idle.max_connection_idle_ms = 100;
	/* idle: closed, but not while a call is in progress */
	pair_new(&p, NULL, &idle);
	pair_call(&p, "park");
	test_assert(run_timers(&p, p.s, 300, 1) == -1);
	parked_cl(NULL, NULL, parked_data);
	parked_cl = NULL;
	pump(&p);
	t = run_timers(&p, p.s, 3000, 1);
	test_assert(t >= 100);
	pair_free(&p);

	/* age: the call under way is left to finish... */
	age.max_connection_age_ms = 100;
	pair_new(&p, NULL, &age);
	pair_call(&p, "park");
	test_assert(run_timers(&p, p.s, 900, 1) == -1);
	test_assert(p.status == -1);
	{
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "late";
		parked_cl(&reply, NULL, parked_data);
		parked_cl = NULL;
	}
	pump(&p);
	test_assert(p.status == PROTOBUF_C_ERROR_OK);
	test_assert(run_timers(&p, p.s, 3000, 1) >= 0);
	/* ...and the client, which was told, closes its end too */
	test_assert(run_timers(&p, p.c, 3000, 0) >= 0);
	pair_free(&p);

	/* ...but not for longer than the grace period */
	age.max_connection_age_grace_ms = 200;
	pair_new(&p, NULL, &age);
	pair_call(&p, "park");
	t = run_timers(&p, p.s, 3000, 1);
	test_assert(t >= 250 && t < 1500);
	pair_free(&p);
	puts("keepalive: idle and age limits ok");
}

/* ---- calls across connections that come and go ---- */

#define N_CALLS 60

static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCGrpcObserver *cstats;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *timer_io;
static void *call_timer, *watchdog;
static int n_started, n_ok, n_failed;

static void
loop_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	(void) data;
	if (status->code == PROTOBUF_C_ERROR_OK) {
		n_ok++;
	} else {
		n_failed++;
		fprintf(stderr, "keepalive: call failed: %s %s\n",
			protobuf_c_grpc_status_name(status->code),
			status->message ? status->message : "");
	}
}

static void
call_cb(void *unused)
{
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	(void) unused;

	if (n_started < N_CALLS) {
		test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
		caller.status = loop_status;
		req.name = "x";
		n_started++;
		example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	} else if (n_ok + n_failed == N_CALLS) {
		ProtobufCGrpcStats *stats = protobuf_c_grpc_client_get_stats(client);

		/* 60 calls, 40 ms apart, on connections 300 ms old at most */
		test_assert(stats != NULL && stats->connections_opened >= 3);
		protobuf_c_grpc_client_free_stats(client, stats);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_server_free(server);
		timer_io->timer_free(timer_io, watchdog);
		timer_io->timer_free(timer_io, call_timer);
		timer_io->destroy(timer_io);
		return;
	}
	timer_io->timer_start(timer_io, call_timer, 40);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "keepalive: timed out\n");
	abort();
}

static void
keep_code(const ProtobufCGrpcCallStatus *status, void *data)
{
	*(int *) data = status->code;
}

typedef struct {
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	int first, at_once;
} NextId;

/* the first attempt has failed, so the client is backing off */
static void
while_backing_off(const ProtobufCGrpcCallStatus *status, void *data)
{
	NextId *n = data;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;
	int64_t id;

	n->first = status->code;
	req.name = "x";
	/* a call that fails at once uses its ID, wanted or not */
	id = protobuf_c_grpc_client_call_next_id(n->client);
	example__greeter__async_svc__say_hello(n->svc, &req, on_reply, NULL);
	test_assert(protobuf_c_grpc_client_call_next_id(n->client) == id + 1);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, n->svc) == 0);
	caller.status = keep_code;
	caller.data = &n->at_once;
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_assert(n->at_once == PROTOBUF_C_ERROR_UNAVAILABLE);
}

/* protobuf_c_grpc_client_call_next_id() and no begin_call */
static void
test_next_call_id(void)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	TestLoop *loop = test_loop_new();
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	NextId n = { .first = -1, .at_once = -1 };
	int status = -1;
	int64_t id;

	test_assert(loop != NULL);
	co.host = "127.0.0.1";
	co.port = test_free_port();	/* nothing there */
	co.io = test_loop_new_io(loop);
	co.initial_backoff_ms = 20;
	n.client = protobuf_c_grpc_client_new(&co);
	test_assert(n.client != NULL);
	n.svc = protobuf_c_grpc_client_get_service_or_die(n.client,
						    &example__greeter__svc_descriptor);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, n.svc) == 0);
	req.name = "x";

	test_assert(protobuf_c_grpc_client_call_next_id(n.client) == 1);
	caller.status = while_backing_off;
	caller.data = &n;
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_loop_run(loop);	/* the failure, and then the backoff */
	test_assert(n.first == PROTOBUF_C_ERROR_UNAVAILABLE);

	/* cancelled by the ID asked for beforehand */
	id = protobuf_c_grpc_client_call_next_id(n.client);
	test_assert(id == 4);
	caller.status = keep_code;
	caller.data = &status;
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	protobuf_c_grpc_client_call_cancel(n.client, id);
	test_loop_run(loop);
	test_assert(status == PROTOBUF_C_ERROR_CANCELLED);

	protobuf_c_grpc_client_free(n.client);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	puts("keepalive: next call id ok");
}

static void
test_reconnect(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	TestLoop *loop = test_loop_new();
	unsigned port = test_free_port();

	test_assert(loop != NULL);
	so.io = test_loop_new_io(loop);
	so.max_connection_age_ms = 300;
	so.keepalive_time_ms = 50;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.keepalive_time_ms = 30;
	co.keepalive_without_calls = true;
	/* it counts connections */
	cstats = protobuf_c_grpc_stats_observer_new_client_small();
	test_assert(cstats != NULL);
	co.observers = &cstats;
	co.n_observers = 1;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client,
						  &example__greeter__svc_descriptor);
	test_assert(svc != NULL);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	call_timer = timer_io->timer_new(timer_io, call_cb, NULL);
	watchdog = timer_io->timer_new(timer_io, watchdog_cb, NULL);
	timer_io->timer_start(timer_io, watchdog, 30000);
	timer_io->timer_start(timer_io, call_timer, 0);

	test_loop_run(loop);
	test_assert(n_ok == N_CALLS && n_failed == 0);
	test_assert(test_loop_close(loop) == 0);
	protobuf_c_grpc_stats_observer_free(cstats);
}

int
main(void)
{
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_keepalive();
	test_limits();
	test_conn_cancel();
	test_next_call_id();
	test_reconnect();
	printf("keepalive (%s): ok\n", test_backend_name());
	return 0;
}
