/*
 * Statistics of a server and of the client that calls it: unary,
 * server-streaming and client-streaming calls, a failing call, a call seen
 * pending from inside its handler, and calls that fail at once (a client
 * whose connection attempts fail). The server counts with a custom stats
 * observer that wraps the default one and notes every event it is told of; the
 * client uses the default observer and the client of nobody the small one.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

static TestLoop *loop;
static ProtobufCGrpcIoSystem *tio;		/* only for the timers */
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client, *dead_client;
static void *finish_timer, *watchdog, *retry_timer;
static size_t n_done, n_dead_done;
static bool finished;
static ProtobufCAsyncSvc *dead_svc;

#define N_FAKE 8		/* services nobody serves, called once each */
#define N_CALLS (7 + N_FAKE)	/* on the live client */
#define DEAD_CALLS 2		/* on the client of nobody */

/* ---- the server's stats observer: the default one, with a tally of the events ---- */

typedef struct {
	ProtobufCGrpcObserver base;		/* must be first */
	ProtobufCGrpcObserver *inner;
	int n_start, n_input, n_output, n_end, n_service_added;
	int n_opened, n_closed, n_failed_end, n_destroyed;
	int n_duration;
	uint64_t longest_ns;
	void *last_cookie;
} Tally;

static Tally *tally;

static void
t_event(ProtobufCGrpcObserver *o, const ProtobufCGrpcEvent *ev)
{
	Tally *t = (Tally *) o;

	switch (ev->kind) {
	case PROTOBUF_C_GRPC_EVENT_CALL_STARTED:
		test_assert(ev->service == &example__greeter__svc_descriptor && ev->method_index < 3);
		t->n_start++;
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED:
		t->n_input++;
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT:
		t->n_output++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CALL_ENDED:
		t->n_end++;
		if (ev->status != PROTOBUF_C_ERROR_OK)
			t->n_failed_end++;
		t->n_duration++;
		if (ev->duration_ns > t->longest_ns)
			t->longest_ns = ev->duration_ns;
		test_assert(ev->duration_ns < 30ull * 1000000000ull);	/* well under the watchdog */
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_OPENED:
		t->n_opened++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_CLOSED:
		t->n_closed++;
		break;
	default:
		break;
	}
	t->inner->event(t->inner, ev);		/* the same state slot: it is the inner one's cookie */
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED)
		t->last_cookie = *ev->state;
}

static int
t_service_added(ProtobufCGrpcObserver *o, const ProtobufCSvcDescriptor *d)
{
	Tally *t = (Tally *) o;

	t->n_service_added++;
	return t->inner->service_added(t->inner, d);
}

static ProtobufCGrpcStats *
t_get(ProtobufCGrpcObserver *o)
{
	Tally *t = (Tally *) o;

	return t->inner->get_stats(t->inner);
}

static void
t_free_stats(ProtobufCGrpcObserver *o, ProtobufCGrpcStats *s)
{
	Tally *t = (Tally *) o;

	t->inner->free_stats(t->inner, s);
}

static void
t_destroy(ProtobufCGrpcObserver *o)
{
	Tally *t = (Tally *) o;

	protobuf_c_grpc_stats_observer_free(t->inner);
	t->n_destroyed++;		/* the Tally outlives what it counts for */
}

static int
t_attached(ProtobufCGrpcObserver *o, int is_server, const char *target)
{
	Tally *t = (Tally *) o;

	return t->inner->attached(t->inner, is_server, target);
}

static ProtobufCGrpcObserver *
tally_new(void)
{
	static Tally t;

	t.inner = protobuf_c_grpc_stats_observer_new_server_default();
	test_assert(t.inner != NULL);
	t.base.interest = t.inner->interest;
	t.base.wants_duration = 1;
	t.base.event = t_event;
	t.base.service_added = t_service_added;
	t.base.get_stats = t_get;
	t.base.free_stats = t_free_stats;
	t.base.destroy = t_destroy;
	t.base.attached = t_attached;
	tally = &t;
	return &t.base;
}

/* ---- looking at the numbers ---- */

static void
expect(const char *what, const ProtobufCGrpcMethodStats *s, uint64_t pending,
       uint64_t completed, uint64_t failed, uint64_t inbound, uint64_t outbound)
{
	if (s->pending != pending || s->completed != completed ||
	    s->failed != failed || s->inbound != inbound ||
	    s->outbound != outbound)
		fprintf(stderr,
			"stats of %s %s: pending %llu completed %llu failed %llu "
			"in %llu out %llu; wanted %llu %llu %llu %llu %llu\n",
			what, s->method != NULL ? s->method->name : "(total)",
			(unsigned long long) s->pending,
			(unsigned long long) s->completed,
			(unsigned long long) s->failed,
			(unsigned long long) s->inbound,
			(unsigned long long) s->outbound,
			(unsigned long long) pending,
			(unsigned long long) completed,
			(unsigned long long) failed,
			(unsigned long long) inbound,
			(unsigned long long) outbound);
	test_assert(s->pending == pending && s->completed == completed &&
	       s->failed == failed && s->inbound == inbound &&
	       s->outbound == outbound);
}

/* the totals of a snapshot, as a method's numbers */
static ProtobufCGrpcMethodStats
totals(const ProtobufCGrpcStats *s)
{
	ProtobufCGrpcMethodStats m;

	memset(&m, 0, sizeof m);
	m.pending = s->pending;
	m.completed = s->completed;
	m.failed = s->failed;
	m.inbound = s->inbound;
	m.outbound = s->outbound;
	return m;
}

/* ---- the service ---- */

static int in_flight_seen;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	ProtobufCGrpcStats *st;
	size_t i;
	(void) s;

	/* the call being handled is pending */
	st = protobuf_c_grpc_server_get_stats(server);
	test_assert(st != NULL && st->n_methods >= 1);
	test_assert(st->pending >= 1);
	for (i = 0; i < st->n_methods; i++)
		if (strcmp(st->methods[i].method->name, "SayHello") == 0)
			test_assert(st->methods[i].pending >= 1);
	protobuf_c_grpc_server_free_stats(server, st);
	in_flight_seen++;

	if (strcmp(req->name, "fail") == 0) {
		cl(NULL, NULL, d);
		return;
	}
	reply.message = (char *) req->name;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	int i;
	(void) s;
	for (i = 0; i < req->count; i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "again";
		protobuf_c_push_stream_message(responses, &reply.base);
	}
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	int total;
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} SumStream;

static void
sum_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	SumStream *ss = st->consumer_data;

	ss->total += ((const Example__HelloRequest *) m)->count;
}

static void
sum_end(ProtobufCPushStream *st)
{
	SumStream *ss = st->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	reply.message = "sum";
	ss->cl(&reply, NULL, ss->d);
}

static void
sum_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	SumStream *ss = st->consumer_data;

	ss->cl(NULL, error, ss->d);
}

static void
sum_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	SumStream *ss = calloc(1, sizeof(*ss));
	(void) s;
	test_assert(ss != NULL);
	ss->cl = cl;
	ss->d = d;
	requests->message = sum_message;
	requests->end = sum_end;
	requests->error = sum_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = sum_destroy;
}

/* ---- more services, to put the client's table through its paces ---- */

static ProtobufCSvcMethodDescriptor fake_methods[N_FAKE][2];
static ProtobufCSvcDescriptor fake[N_FAKE];

static void
fake_services_init(void)
{
	int i;

	for (i = 0; i < N_FAKE; i++) {
		static char names[N_FAKE][8];

		snprintf(names[i], sizeof names[i], "s%d", i);
		fake_methods[i][0].name = "Alpha";
		fake_methods[i][0].input = &example__hello_request__descriptor;
		fake_methods[i][0].output = &example__hello_reply__descriptor;
		fake_methods[i][1].name = "Beta";
		fake_methods[i][1].input = &example__hello_request__descriptor;
		fake_methods[i][1].output = &example__hello_reply__descriptor;
		fake[i].magic = PROTOBUF_C__SVC_DESCRIPTOR_MAGIC;
		fake[i].name = names[i];
		fake[i].short_name = names[i];
		fake[i].c_name = names[i];
		fake[i].package = "";
		fake[i].n_methods = 2;
		fake[i].methods = fake_methods[i];
	}
}

/* A call to the first method of a service the server does not have. */
static ProtobufCAsyncSvc *fake_svc[N_FAKE];

static void
fake_closure(const ProtobufCMessage *m, const ProtobufCError *error,
	     void *data)
{
	(void) m; (void) error; (void) data;
}

static void
call_fake(ProtobufCAsyncSvc *svc)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = "nobody";
	{
		ProtobufCAsyncInvokeData data = {
			sizeof data, 0, &req.base, NULL, NULL, fake_closure,
			NULL
		};

		svc->invoke(svc, &data);
	}
}

static ProtobufCPushStream *
replies_to(ProtobufCAsyncSvcClosure func, void *data)
{
	return test_responses(&example__hello_reply__descriptor, func, data);
}

/* ---- the stock observers, driven by hand ---- */

static void
fire(ProtobufCGrpcObserver *o, ProtobufCGrpcEventKind kind, void **state, ProtobufCErrorCode status,
     uint64_t ns, int is_server)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = kind;
	ev.is_server = is_server;
	ev.state = state;
	ev.service = &example__greeter__svc_descriptor;
	ev.method_index = 0;
	ev.status = status;
	ev.duration_ns = ns;
	ev.message_bytes = ev.wire_bytes = 3;
	test_assert(o->interest & PROTOBUF_C_GRPC_EVENT_BIT(kind));
	o->event(o, &ev);
}

static void
check_stock(ProtobufCGrpcObserver *(*new_server)(void), ProtobufCGrpcObserver *(*new_client)(void),
	    bool methods, bool timed)
{
	ProtobufCGrpcObserver *o[2];
	int i;

	o[0] = new_client();
	o[1] = new_server();
	test_assert(o[0] != NULL && o[1] != NULL);
	for (i = 0; i < 2; i++) {
		ProtobufCGrpcStats *s;
		void *a = NULL, *b = NULL;

		/* it is for one side only */
		test_assert(o[i]->attached(o[i], i == 1, NULL) == 0);
		test_assert(o[i]->attached(o[i], i == 0, NULL) == -1);
		test_assert((o[i]->wants_duration != 0) == timed);
		test_assert(o[i]->service_added(o[i], &example__greeter__svc_descriptor) == 0);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_CALL_STARTED, &a, 0, 0, i);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_CALL_STARTED, &b, 0, 0, i);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, &a, 0, 0, i);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT, &a, 0, 0, i);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_CALL_ENDED, &a, PROTOBUF_C_ERROR_OK, 5000, i);
		fire(o[i], PROTOBUF_C_GRPC_EVENT_CALL_ENDED, &b, PROTOBUF_C_ERROR_CANCELLED, 9000, i);
		s = o[i]->get_stats(o[i]);
		test_assert(s != NULL);
		test_assert(s->is_server == (i == 1));
		test_assert(s->has_timings == timed);
		test_assert(s->completed == 2 && s->failed == 1 && s->pending == 0);
		test_assert(s->inbound == 1 && s->outbound == 1);
		test_assert(s->total_duration_ns == (timed ? 14000 : 0));
		test_assert(s->max_duration_ns == (timed ? 9000 : 0));
		if (methods) {
			/* only the method that was called is listed */
			test_assert(s->n_methods == 1 && s->methods[0].completed == 2);
			test_assert(s->methods[0].method == &example__greeter__svc_descriptor.methods[0]);
			test_assert(s->methods[0].total_duration_ns == (timed ? 14000 : 0));
			test_assert(s->methods[0].max_duration_ns == (timed ? 9000 : 0));
		} else {
			test_assert(s->n_methods == 0 && s->methods == NULL);
		}
		o[i]->free_stats(o[i], s);
		protobuf_c_grpc_stats_observer_free(o[i]);
	}
}

/* ---- the run ---- */

static void
check_everything(void *unused)
{
	ProtobufCGrpcStats *srv, *cli, *dead;
	ProtobufCGrpcMethodStats t;
	int k;
	(void) unused;

	srv = protobuf_c_grpc_server_get_stats(server);
	cli = protobuf_c_grpc_client_get_stats(client);
	dead = protobuf_c_grpc_client_get_stats(dead_client);
	test_assert(srv != NULL && cli != NULL && dead != NULL);
	test_assert(srv->struct_size == sizeof *srv);
	test_assert(srv->is_server && !cli->is_server);
	test_assert(srv->n_methods == 3 && cli->n_methods == 3 + N_FAKE);

	/* SayHello: five calls, one of which fails; the server gets every
	 * request and answers those that did not */
	expect("server", &srv->methods[0], 0, 5, 1, 5, 4);
	expect("client", &cli->methods[0], 0, 5, 1, 4, 5);
	/* SayHelloMany: one request, three responses */
	expect("server", &srv->methods[1], 0, 1, 0, 1, 3);
	expect("client", &cli->methods[1], 0, 1, 0, 3, 1);
	/* Collect: three requests, one response */
	expect("server", &srv->methods[2], 0, 1, 0, 3, 1);
	expect("client", &cli->methods[2], 0, 1, 0, 1, 3);
	test_assert(srv->methods[0].service == &example__greeter__svc_descriptor);
	test_assert(strcmp(srv->methods[2].method->name, "Collect") == 0);

	/* the other services, handed out in a scrambled order and called once
	 * each (which the server answers UNIMPLEMENTED), are listed in the order
	 * of their names after "example.Greeter"; their uncalled "Beta" methods
	 * are not listed at all */
	for (k = 0; k < N_FAKE; k++) {
		const ProtobufCGrpcMethodStats *m = &cli->methods[3 + k];

		test_assert(m->service == &fake[k] && strcmp(m->method->name, "Alpha") == 0);
		expect("client", m, 0, 1, 1, 0, 1);
		test_assert(m->total_duration_ns > 0);
	}

	/* the totals */
	t = totals(srv);
	expect("server", &t, 0, 7, 1, 9, 8);	/* services it lacks are not counted */
	t = totals(cli);
	expect("client", &t, 0, 7 + N_FAKE, 1 + N_FAKE, 8, 9 + N_FAKE);

	/* connections: one, still open; nothing failed */
	test_assert(srv->connections_opened == 1 && srv->connections_closed == 0);
	test_assert(cli->connections_opened == 1 && cli->connections_closed == 0);
	test_assert(cli->connect_failures == 0 && srv->connect_failures == 0);

	/* the custom observer was told of every event, and handed its cookies on */
	test_assert(tally->n_start == 7 && tally->n_end == 7 && tally->n_failed_end == 1);
	test_assert(tally->n_input == 9 && tally->n_output == 8);
	test_assert(tally->n_service_added == 1);
	test_assert(tally->n_opened == 1 && tally->n_closed == 0);
	test_assert(tally->last_cookie != NULL);
	/* timed: one duration per call, each a little over zero */
	test_assert(tally->n_duration == 7 && tally->longest_ns > 0);

	/* the client that could not connect, with the small factory: its
	 * calls failed, all of them counted, none still pending; no methods */
	test_assert(dead->n_methods == 0 && dead->methods == NULL);
	test_assert(dead->pending == 0 && dead->completed == DEAD_CALLS &&
	       dead->failed == DEAD_CALLS && dead->inbound == 0);
	test_assert(dead->connect_failures >= 1);
	test_assert(dead->has_timings);		/* small_timed: totals only */
	test_assert(dead->max_duration_ns <= dead->total_duration_ns);

	/* timing: the client measured every call, the server (default factory
	 * under the tally) none */
	test_assert(cli->has_timings && !srv->has_timings && !dead->methods);
	test_assert(cli->total_duration_ns > 0 && cli->max_duration_ns > 0);
	test_assert(cli->max_duration_ns <= cli->total_duration_ns);
	test_assert(srv->total_duration_ns == 0 && srv->max_duration_ns == 0);
	test_assert(srv->methods[0].total_duration_ns == 0);
	for (k = 0; k < 3; k++) {
		test_assert(cli->methods[k].total_duration_ns > 0);
		test_assert(cli->methods[k].max_duration_ns <= cli->methods[k].total_duration_ns);
		test_assert(cli->methods[k].max_duration_ns > 0);
	}
	/* the sum of the methods' times is the total */
	{
		uint64_t sum = 0, longest = 0;

		for (k = 0; k < (int) cli->n_methods; k++) {
			sum += cli->methods[k].total_duration_ns;
			if (cli->methods[k].max_duration_ns > longest)
				longest = cli->methods[k].max_duration_ns;
		}
		test_assert(sum == cli->total_duration_ns && longest == cli->max_duration_ns);
	}
	test_assert(dead->connections_opened == 0);

	/* as text: the server (untimed) has no durations, the client has */
	{
		char *text = protobuf_c_grpc_stats_to_string(srv);
		char *ctext = protobuf_c_grpc_stats_to_string(cli);
		char *dtext = protobuf_c_grpc_stats_to_string(dead);

		test_assert(text != NULL && ctext != NULL && dtext != NULL);
		static const char first[] =
			"server: 7 calls (0 pending, 7 completed, 1 failed), "
			"9 in, 8 out; 1 connections opened, 0 closed\n";

		test_assert(strncmp(text, first, sizeof first - 1) == 0);
		test_assert(strstr(text, "  example.Greeter/SayHello: 0 pending, 5 completed "
			      "(1 failed), 5 in, 4 out\n") != NULL);
		test_assert(strstr(text, "total") == NULL);
		test_assert(strncmp(ctext, "client: 15 calls", 16) == 0);
		test_assert(strstr(ctext, "s3/Alpha: 0 pending, 1 completed (1 failed), "
			      "0 in, 1 out, total ") != NULL);
		test_assert(strstr(ctext, "Beta") == NULL);
		test_assert(strstr(ctext, "0 connection attempts failed, total ") != NULL);
		test_assert(strstr(ctext, "mean") != NULL && strstr(ctext, "max") != NULL);
		test_assert(strstr(ctext, "Collect: 0 pending, 1 completed (0 failed), "
			      "1 in, 3 out, total ") != NULL);
		test_assert(strstr(dtext, "client: 2 calls") == dtext);
		test_assert(strchr(dtext, '\n') == dtext + strlen(dtext) - 1);	/* one line */
		free(text);
		free(ctext);
		free(dtext);
		test_assert(protobuf_c_grpc_stats_to_string(NULL) == NULL);
	}

	protobuf_c_grpc_server_free_stats(server, srv);
	protobuf_c_grpc_client_free_stats(client, cli);
	protobuf_c_grpc_client_free_stats(dead_client, dead);
	test_assert(in_flight_seen == 5);

	finished = true;
	tio->timer_start(tio, finish_timer, 0);
}

static void
maybe_check(void)
{
	if (!finished && n_done == N_CALLS && n_dead_done == DEAD_CALLS)
		check_everything(NULL);
}

static void
finish_cb(void *unused)
{
	(void) unused;
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_client_free(dead_client);
	protobuf_c_grpc_server_free(server);
	tio->timer_free(tio, watchdog);
	tio->timer_free(tio, finish_timer);
	tio->timer_free(tio, retry_timer);
	tio->destroy(tio);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "stats: timed out (%zu of %d calls, %zu of %d dead)\n",
		n_done, N_CALLS, n_dead_done, DEAD_CALLS);
	abort();
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) status; (void) msg; (void) ud;
	n_done++;
	maybe_check();
}

static void
dead_second_call(void *unused)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	(void) unused;

	/* by now the failed attempt has put the client into its backoff, so
	 * this call fails at once */
	req.name = "dead";
	example__greeter__async_svc__say_hello(dead_svc, &req, NULL, NULL);
}

static void
on_dead_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	test_assert(status == PROTOBUF_C_ERROR_UNAVAILABLE);
	n_dead_done++;
	if (n_dead_done == 1)
		tio->timer_start(tio, retry_timer, 20);
	maybe_check();
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *ud)
{
	(void) error;
	(void) r; (void) ud;
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { NULL };
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClientOptions dco = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	TestUp *in;
	ProtobufCAsyncSvc *svc;
	unsigned port = test_free_port(), dead_port = test_free_port();
	ProtobufCGrpcStats *st;
	ProtobufCGrpcObserver *tally_obs, *client_obs, *dead_obs;
	size_t i;
	int k;

	check_stock(protobuf_c_grpc_stats_observer_new_server_default,
		    protobuf_c_grpc_stats_observer_new_client_default, true, false);
	check_stock(protobuf_c_grpc_stats_observer_new_server_default_timed,
		    protobuf_c_grpc_stats_observer_new_client_default_timed, true, true);
	check_stock(protobuf_c_grpc_stats_observer_new_server_small,
		    protobuf_c_grpc_stats_observer_new_client_small, false, false);
	check_stock(protobuf_c_grpc_stats_observer_new_server_small_timed,
		    protobuf_c_grpc_stats_observer_new_client_small_timed, false, true);

	services[0] = &greeter.base;
	loop = test_loop_new();
	test_assert(loop != NULL);
	tio = test_loop_new_io(loop);
	tio->ref(tio);
	finish_timer = tio->timer_new(tio, finish_cb, NULL);
	retry_timer = tio->timer_new(tio, dead_second_call, NULL);
	watchdog = tio->timer_new(tio, watchdog_cb, NULL);
	tio->timer_start(tio, watchdog, 30000);

	so.io = test_loop_new_io(loop);
	tally_obs = tally_new();
	so.observers = &tally_obs;
	so.n_observers = 1;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	/* before anything has happened: no method listed */
	st = protobuf_c_grpc_server_get_stats(server);
	test_assert(st != NULL && st->n_methods == 0 && st->methods == NULL);
	protobuf_c_grpc_server_free_stats(server, st);
	test_assert(tally->n_service_added == 1);
	test_assert(protobuf_c_grpc_server_get_stats(NULL) == NULL);
	protobuf_c_grpc_server_free_stats(NULL, NULL);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.on_call_done = on_done;
	client_obs = protobuf_c_grpc_stats_observer_new_client_default_timed();
	test_assert(client_obs != NULL);
	co.observers = &client_obs;
	co.n_observers = 1;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	/* a client lists nothing until it has handed out a service */
	st = protobuf_c_grpc_client_get_stats(client);
	test_assert(st != NULL && st->n_methods == 0 && st->methods == NULL);
	protobuf_c_grpc_client_free_stats(client, st);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);
	test_assert(svc != NULL);

	fake_services_init();
	for (k = 0; k < N_FAKE / 2; k++) {
		static const int first[] = { 4, 0, 6, 2 };

		fake_svc[k] = protobuf_c_grpc_client_get_service_or_die(client, &fake[first[k]]);
		test_assert(fake_svc[k] != NULL);
	}
	req.name = "a";
	for (k = 0; k < 4; k++)
		example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	req.name = "fail";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	/* a second handle of the same service adds to the same counters */
	svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);
	test_assert(svc != NULL);
	req.name = "many";
	req.count = 3;
	example__greeter__async_svc__say_hello_many(svc, &req,
		replies_to((ProtobufCAsyncSvcClosure) on_reply, NULL));
	in = test_up(&example__hello_request__descriptor);
	example__greeter__async_svc__collect(svc, in->stream, on_reply, NULL);
	for (k = 1; k <= 3; k++) {
		req.count = k;
		test_send(in, &req.base);
	}
	test_end(in);

	/* calls on the first four fake services, in flight while four more
	 * services are handed out and called: the table is reshuffled under
	 * the cookies of the calls in flight */
	for (k = 0; k < N_FAKE / 2; k++)
		call_fake(fake_svc[k]);
	for (k = 0; k < N_FAKE / 2; k++) {
		static const int later[] = { 7, 3, 1, 5 };

		fake_svc[N_FAKE / 2 + k] =
			protobuf_c_grpc_client_get_service_or_die(client, &fake[later[k]]);
		test_assert(fake_svc[N_FAKE / 2 + k] != NULL);
		call_fake(fake_svc[N_FAKE / 2 + k]);
	}

	/* nobody listens on dead_port */
	dco.host = "127.0.0.1";
	dco.port = dead_port;
	dco.io = test_loop_new_io(loop);
	dco.on_call_done = on_dead_done;
	dco.initial_backoff_ms = 500;
	dead_obs = protobuf_c_grpc_stats_observer_new_client_small_timed();
	test_assert(dead_obs != NULL);
	dco.observers = &dead_obs;
	dco.n_observers = 1;
	dead_client = protobuf_c_grpc_client_new(&dco);
	test_assert(dead_client != NULL);
	dead_svc = protobuf_c_grpc_client_get_service_or_die(dead_client,
						       &example__greeter__svc_descriptor);
	test_assert(dead_svc != NULL);
	req.name = "dead";
	example__greeter__async_svc__say_hello(dead_svc, &req, NULL, NULL);

	test_loop_run(loop);
	test_assert(finished);
	test_assert(tally->n_destroyed == 0);	/* the library does not free what is not its own */
	protobuf_c_grpc_stats_observer_free(tally_obs);
	test_assert(tally->n_destroyed == 1);
	protobuf_c_grpc_stats_observer_free(client_obs);
	protobuf_c_grpc_stats_observer_free(dead_obs);
	printf("stats: ok\n");
	return test_loop_close(loop) != 0;
}
