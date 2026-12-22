/*
 * Wait for ready: a call that has no connection waits for one (until its deadline), and one whose request
 * never left because its connection failed waits too, instead of failing UNAVAILABLE at once.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#include "protobuf-c-grpc/protobuf-c-grpc-retry.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static Example__Greeter__AsyncSvc svc;
static TestLoop *loop;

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
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s; (void) req;
	reply.message = "one";
	protobuf_c_push_stream_message(r, &reply.base);
	reply.message = "two";
	protobuf_c_push_stream_message(r, &reply.base);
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
start(unsigned port)
{
	ProtobufCAsyncSvc *services[] = { &svc.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	return server;
}

/* something that happens on the loop after a while: start a server, cancel a call, free a client */
typedef struct {
	void (*func)(void *);
	void *data;
	void *timer;
	ProtobufCGrpcIoSystem *io;
} Later;

static void
later_fire(void *arg)
{
	Later *l = arg;

	l->func(l->data);
}

static Later *
later(unsigned ms, void (*func)(void *), void *data)
{
	Later *l = calloc(1, sizeof *l);

	l->func = func;
	l->data = data;
	l->io = test_loop_new_io(loop);
	l->io->ref(l->io);
	l->timer = l->io->timer_new(l->io, later_fire, l);
	l->io->timer_start(l->io, l->timer, ms);
	return l;
}

static void
later_free(Later *l)
{
	l->io->timer_free(l->io, l->timer);
	l->io->destroy(l->io);
	free(l);
}

typedef struct {
	unsigned port;
	ProtobufCGrpcServer *server;
} Late;

static void
start_late(void *arg)
{
	Late *l = arg;

	l->server = start(l->port);
}

/* ---- one call ---- */

typedef struct {
	int code;			/* -1: not ended */
	char message[300];
	char reply[64];
	int n_replies;
	bool ended;
	double elapsed_ms;
	struct timespec began;
} Result;

static double
since(const struct timespec *t0)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double) (t.tv_sec - t0->tv_sec) * 1000.0 + (double) (t.tv_nsec - t0->tv_nsec) / 1e6;
}

static void
on_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	Result *r = data;

	r->code = (int) st->code;
	snprintf(r->message, sizeof r->message, "%s", st->message != NULL ? st->message : "");
	r->elapsed_ms = since(&r->began);
	r->ended = true;
	test_loop_stop(loop);
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *data)
{
	Result *r = data;

	(void) error;
	if (reply != NULL && reply->message != NULL)
		snprintf(r->reply, sizeof r->reply, "%s", reply->message);
}

static ProtobufCGrpcClient *
new_client(unsigned port)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 100;
	return protobuf_c_grpc_client_new(&co);
}

/* start the call; `result` says when it has ended */
static void
begin_call(ProtobufCGrpcClientCaller *caller, ProtobufCAsyncSvc *s, Result *r, ProtobufCGrpcWaitForReady wfr,
	   uint64_t timeout_ms)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	memset(r, 0, sizeof *r);
	r->code = -1;
	test_assert(protobuf_c_grpc_client_caller_init(caller, s) == 0);
	caller->status = on_status;
	caller->data = r;
	caller->wait_for_ready = wfr;
	caller->timeout_ms = timeout_ms;
	req.name = "x";
	clock_gettime(CLOCK_MONOTONIC, &r->began);
	example__greeter__async_svc__say_hello(&caller->service, &req, on_reply, r);
}

static void
run_until_ended(Result *r)
{
	unsigned i;

	for (i = 0; i < 600 && !r->ended; i++)
		wait_ms(20);
	test_assert(r->ended);
}

static ProtobufCAsyncSvc *
service_of(ProtobufCGrpcClient *client)
{
	return protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
}

/* ---- the cases ---- */

static void
test_no_server(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = service_of(client);
	ProtobufCGrpcClientCaller caller;
	Result r;

	/* without it: at once, as ever */
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT, 0);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1000);
	/* with it, and a deadline: it waits for that, and says why there was no connection */
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 400);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	test_assert(r.elapsed_ms >= 350 && r.elapsed_ms < 2000);
	test_assert(strstr(r.message, "deadline exceeded while waiting for a connection") != NULL);
	test_assert(strstr(r.message, "127.0.0.1") != NULL || strstr(r.message, "connect") != NULL);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	puts("wait for ready: no server: fails at once without it, at the deadline with it ok");
}

static void
test_late_server(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = service_of(client);
	ProtobufCGrpcClientCaller caller;
	Result r;
	Late late = { port, NULL };
	Later *l;

	/* the server comes up half a second after the call is made */
	l = later(500, start_late, &late);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 10000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "hi") == 0);
	test_assert(r.elapsed_ms >= 450);
	later_free(l);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(late.server);
	wait_ms(50);
	puts("wait for ready: a call made before its server is up is made when it is ok");
}

static void
cancel_call(void *arg)
{
	void **a = arg;

	protobuf_c_grpc_client_call_cancel(a[0], *(int64_t *) a[1]);
}

static void
free_client_now(void *arg)
{
	protobuf_c_grpc_client_free(arg);
}

static void
test_cancel_and_free(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = service_of(client);
	ProtobufCGrpcClientCaller caller;
	Result r;
	int64_t id;
	void *args[2];
	Later *l;

	/* cancelled while it waits */
	id = protobuf_c_grpc_client_call_next_id(client);
	args[0] = client;
	args[1] = &id;
	l = later(150, cancel_call, args);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 0);	/* no deadline: it would wait for ever */
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_CANCELLED && r.elapsed_ms >= 100 && r.elapsed_ms < 3000);
	later_free(l);

	/* the client freed while it waits */
	l = later(150, free_client_now, client);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 0);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	later_free(l);
	wait_ms(100);
	puts("wait for ready: cancelled while it waits, and the client freed while it waits ok");
}

static void
test_settings(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcWaitForReady methods[3];
	const ProtobufCSvcDescriptor *d = &example__greeter__svc_descriptor;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcClientCaller caller;
	Result r;
	unsigned i, say_hello = 0;

	test_assert(d->n_methods == 3);
	for (i = 0; i < 3; i++)
		if (strcmp(d->methods[i].name, "SayHello") == 0)
			say_hello = i;

	/* the service says yes: a caller that does not say waits; one that says no does not */
	so.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
	s = protobuf_c_grpc_client_add_service(client, d, &so);
	test_assert(protobuf_c_grpc_client_service_wait_for_ready(s, say_hello) == PROTOBUF_C_GRPC_WAIT_FOR_READY_YES);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT, 250);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_NO, 250);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 200);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);

	/* the method's entry beats the service's: the service says yes, SayHello says no */
	client = new_client(port);
	memset(methods, 0, sizeof methods);
	methods[say_hello] = PROTOBUF_C_GRPC_WAIT_FOR_READY_NO;
	so.n_method_wait_for_ready = 3;
	so.method_wait_for_ready = methods;
	s = protobuf_c_grpc_client_add_service(client, d, &so);
	test_assert(protobuf_c_grpc_client_service_wait_for_ready(s, say_hello) == PROTOBUF_C_GRPC_WAIT_FOR_READY_NO);
	for (i = 0; i < 3; i++)
		if (i != say_hello)
			test_assert(protobuf_c_grpc_client_service_wait_for_ready(s, i) == PROTOBUF_C_GRPC_WAIT_FOR_READY_YES);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT, 250);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 200);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);

	/* the wrong number of settings, and a value that is not one */
	client = new_client(port);
	so.n_method_wait_for_ready = 2;
	test_assert(protobuf_c_grpc_client_try_add_service(client, d, &so, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    strstr(error.message, "2 wait-for-ready settings for 3 methods") != NULL);
	protobuf_c_error_clear(&error);
	so.n_method_wait_for_ready = 3;
	methods[0] = (ProtobufCGrpcWaitForReady) 9;
	test_assert(protobuf_c_grpc_client_try_add_service(client, d, &so, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_error_clear(&error);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	puts("wait for ready: the caller, the method and the service settings, and their checks ok");
}

typedef struct {
	int n_started, n_ended;
	int last_attempt;
	int n_wait_events, wait_attempt;	/* CALL_RETRY, for waiting for a connection */
	int n_other_retry_events;
	long fin_retries;			/* CALL_FINISHED */
} Seen;

static Seen seen;

static void
observe(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED)
		seen.n_started++;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED)
		seen.n_ended++;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED)
		seen.last_attempt = ev->attempt;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_RETRY) {
		if (ev->retry_reason == PROTOBUF_C_GRPC_RETRY_REASON_WAIT_FOR_READY) {
			seen.n_wait_events++;
			seen.wait_attempt = ev->attempt;
			test_assert(ev->retry_delay_ns == 0 && ev->message != NULL);	/* it says why there is none */
		} else {
			seen.n_other_retry_events++;
		}
	}
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_FINISHED)
		seen.fin_retries = (long) ev->n_retries + (long) ev->n_transparent_retries + (long) ev->n_hedges;
}

static void
test_retry_policy(void)
{
	/* waiting is not an attempt: with two attempts allowed, the call that waited for its server is the first */
	unsigned port = test_free_port();
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcObserver observer;
	ProtobufCGrpcObserver *list[1] = { &observer };
	ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *policy;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcClientCaller caller;
	Result r;
	Late late = { port, NULL };
	Later *l;

	memset(&observer, 0, sizeof observer);
	observer.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
			    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) |
			    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) |
			    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED);
	observer.event = observe;
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 100;
	co.observers = list;
	co.n_observers = 1;
	client = protobuf_c_grpc_client_new(&co);
	po.max_attempts = 2;
	po.retryable_codes = PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE);
	po.initial_backoff_ms = 10;
	po.max_backoff_ms = 20;
	po.backoff_multiplier = 1;
	policy = protobuf_c_grpc_retry_policy_new(&po);
	{
		ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

		so.retry = policy;
		s = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, &so);
	}
	memset(&seen, 0, sizeof seen);
	l = later(400, start_late, &late);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 10000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && r.elapsed_ms >= 350);
	/* each try of the connection that was down was an attempt of the transport, which the observers hear of,
	 * but none was an attempt of the call: the one that got through is the first, whatever came before */
	test_assert(seen.n_started >= 1 && seen.last_attempt == 1 && seen.n_ended == seen.n_started);
	/* each wait for a connection is told, as the wait for the first attempt (not as a retry); and the call
	 * finishes with no retry, transparent retry or hedge counted: waiting is none of them */
	test_assert(seen.n_wait_events >= 1 && seen.wait_attempt == 1 && seen.n_other_retry_events == 0);
	test_assert(seen.fin_retries == 0);
	later_free(l);
	protobuf_c_grpc_retry_policy_unref(policy);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(late.server);
	wait_ms(50);
	puts("wait for ready: with a retry policy, the call that waited succeeds ok");
}

/* a balancer: the address that it picks first is nobody's, the second is a server */
static void
test_balancer(void)
{
	unsigned dead = test_free_port(), live = test_free_port();
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	ProtobufCGrpcLbAddress addrs[2];
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcClientCaller caller;
	Result r;

	test_assert(dead != live);
	server = start(live);
	memset(addrs, 0, sizeof addrs);
	addrs[0].host = "127.0.0.1"; addrs[0].port = dead;
	addrs[1].host = "127.0.0.1"; addrs[1].port = live;
	co.host = "greeter.test";
	co.io = test_loop_new_io(loop);
	co.initial_backoff_ms = 20;
	co.max_backoff_ms = 100;
	lo.client = &co;
	lo.resolver = protobuf_c_grpc_lb_resolver_static_new(2, addrs);
	client = protobuf_c_grpc_lb_client_new(&lo);
	s = service_of(client);

	/* without: the first pick fails, and so does the call (this is why it exists) */
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT, 5000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);

	/* with: the call that never left waits, and goes to the address that works */
	memset(addrs, 0, sizeof addrs);
	addrs[0].host = "127.0.0.1"; addrs[0].port = dead;
	addrs[1].host = "127.0.0.1"; addrs[1].port = live;
	co.io = test_loop_new_io(loop);
	lo.resolver = protobuf_c_grpc_lb_resolver_static_new(2, addrs);
	client = protobuf_c_grpc_lb_client_new(&lo);
	s = service_of(client);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 5000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "hi") == 0);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("wait for ready: a balancer's first pick that fails, then the address that works ok");
}

/* a balancer with no address: nothing changes, and nothing is tried; only the deadline ends the call, and
 * an address that arrives lets it through */
typedef struct {
	ProtobufCGrpcLbResolver *resolver;
	ProtobufCGrpcLbAddress addr;
} Arrive;

static void
address_arrives(void *arg)
{
	Arrive *a = arg;

	test_assert(protobuf_c_grpc_lb_resolver_static_set(a->resolver, 1, &a->addr) == 0);
}

static void
test_empty_balancer(void)
{
	unsigned live = test_free_port();
	ProtobufCGrpcServer *server = start(live);
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
	ProtobufCGrpcLbAddress none[1];
	ProtobufCGrpcLbResolver *res;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *s;
	ProtobufCGrpcClientCaller caller;
	Result r;
	Arrive arrive;
	Later *l;

	memset(none, 0, sizeof none);
	res = protobuf_c_grpc_lb_resolver_static_new(0, none);
	test_assert(res != NULL);
	co.host = "greeter.test";
	co.io = test_loop_new_io(loop);
	lo.client = &co;
	lo.resolver = res;
	client = protobuf_c_grpc_lb_client_new(&lo);
	s = service_of(client);

	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT, 5000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 500);	/* without it: at once */
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 400);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED && r.elapsed_ms >= 350 && r.elapsed_ms < 2000);

	memset(&arrive, 0, sizeof arrive);
	arrive.resolver = res;
	arrive.addr.host = "127.0.0.1";
	arrive.addr.port = live;
	l = later(300, address_arrives, &arrive);
	begin_call(&caller, s, &r, PROTOBUF_C_GRPC_WAIT_FOR_READY_YES, 10000);
	run_until_ended(&r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "hi") == 0 && r.elapsed_ms >= 250);
	later_free(l);
	protobuf_c_grpc_client_free(client);
	wait_ms(100);
	protobuf_c_grpc_server_free(server);
	wait_ms(50);
	puts("wait for ready: a balancer with no address: the deadline ends it, an address lets it through ok");
}

/* a stream of responses */
typedef struct {
	int n;
	bool ended;
	int code;
} Many;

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
	test_loop_stop(loop);
}

static void
many_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Many *m = st->consumer_data;

	m->ended = true;
	m->code = (int) error->code;
	test_loop_stop(loop);
}

static void
test_streaming_responses(void)
{
	unsigned port = test_free_port();
	ProtobufCGrpcClient *client = new_client(port);
	ProtobufCAsyncSvc *s = service_of(client);
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	Many many;
	Late late = { port, NULL };
	Later *l;
	unsigned i;

	memset(&many, 0, sizeof many);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, s) == 0);
	caller.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
	caller.timeout_ms = 10000;
	req.name = "x";
	{
		ProtobufCPushStream *responses = protobuf_c_push_stream_alloc(&example__hello_reply__descriptor, NULL);
		ProtobufCAsyncInvokeData d;

		responses->message = many_message;
		responses->end = many_end;
		responses->error = many_error;
		responses->consumer_data = &many;
		memset(&d, 0, sizeof d);
		d.struct_size = sizeof d;
		for (i = 0; i < example__greeter__svc_descriptor.n_methods; i++)
			if (strcmp(example__greeter__svc_descriptor.methods[i].name, "SayHelloMany") == 0)
				d.method_index = i;
		d.input = &req.base;
		d.responses = responses;
		l = later(300, start_late, &late);
		caller.service.invoke(&caller.service, &d);
	}
	for (i = 0; i < 600 && !many.ended; i++)
		wait_ms(20);
	test_assert(many.ended && many.code == 0 && many.n == 2);
	later_free(l);
	protobuf_c_grpc_client_free(client);
	wait_ms(50);
	protobuf_c_grpc_server_free(late.server);
	wait_ms(50);
	puts("wait for ready: a stream of responses, started when the server is up ok");
}

int
main(void)
{
	loop = test_loop_new();
	test_assert(loop != NULL);
	svc = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	test_no_server();
	test_late_server();
	test_cancel_and_free();
	test_settings();
	test_retry_policy();
	test_balancer();
	test_empty_balancer();
	test_streaming_responses();
	return 0;
}
