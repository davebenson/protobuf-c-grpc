/*
 * The stress test's C implementation: a protobuf-c-grpc server and client,
 * on the event loop of whichever backend (t/loop-backend-*.c) it is linked
 * with.
 */
#include "t/test-assert.h"
#include "t/stream-helpers.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "loop-backend.h"
#include "stress.svc.pb-c.h"

/* ------------------------------------------------------------------ */
/* the server */

static ProtobufCGrpcIoSystem *server_io;

static void
stress_noop(Stress__Stress__AsyncSvc *s, const Stress__Req *req,
	    Stress__Rsp__AsyncSvcClosure closure, void *d)
{
	Stress__Rsp rsp = STRESS__RSP__INIT;
	(void) s;
	rsp.id = req->id;
	rsp.sent_ns = req->sent_ns;
	closure(&rsp, NULL, d);
}

static void
stress_spin(Stress__Stress__AsyncSvc *s, const Stress__Req *req,
	    Stress__Rsp__AsyncSvcClosure closure, void *d)
{
	int64_t end = now_us_gtod() + (int64_t) req->duration_ms * 1000;

	while (now_us_gtod() < end)
		;
	stress_noop(s, req, closure, d);
}

typedef struct {
	void *timer;
	int64_t id, sent_ns;
	Stress__Rsp__AsyncSvcClosure closure;
	void *closure_data;
} DelayState;

static void
delay_fire(void *arg)
{
	DelayState *st = arg;
	Stress__Rsp rsp = STRESS__RSP__INIT;

	rsp.id = st->id;
	rsp.sent_ns = st->sent_ns;
	st->closure(&rsp, NULL, st->closure_data);
	server_io->timer_free(server_io, st->timer);
	free(st);
}

static void
stress_delay(Stress__Stress__AsyncSvc *s, const Stress__Req *req,
	     Stress__Rsp__AsyncSvcClosure closure, void *d)
{
	DelayState *st = calloc(1, sizeof(*st));
	(void) s;

	test_assert(st != NULL);
	st->id = req->id;
	st->sent_ns = req->sent_ns;
	st->closure = closure;
	st->closure_data = d;
	st->timer = server_io->timer_new(server_io, delay_fire, st);
	test_assert(st->timer != NULL);
	server_io->timer_start(server_io, st->timer, (uint64_t) req->duration_ms);
}

static void
stress_lookup(Stress__Stress__AsyncSvc *s, const Stress__Query *q,
	      ProtobufCPushStream *responses)
{
	size_t i;
	(void) s;

	for (i = 0; i < n_book; i++) {
		const Row *r = &book[i];
		Stress__Address a = STRESS__ADDRESS__INIT;

		if (!row_matches(r, q->first_name, q->last_name))
			continue;
		a.id = q->id;
		a.sent_ns = q->sent_ns;
		a.first_name = r->first;
		a.last_name = r->last;
		a.street = r->street;
		a.city = r->city;
		a.state = r->state;
		a.zip = r->zip;
		a.phone = r->phone;
		protobuf_c_push_stream_message(responses, &a.base);
	}
	protobuf_c_push_stream_end(responses);
}

/* the responses are the consumer's data of the requests */
static void
echo_message(ProtobufCPushStream *requests, const ProtobufCMessage *msg)
{
	const Stress__Req *req = (const Stress__Req *) msg;
	Stress__Rsp rsp = STRESS__RSP__INIT;

	rsp.id = req->id;
	rsp.sent_ns = req->sent_ns;
	protobuf_c_push_stream_message(requests->consumer_data, &rsp.base);
}

static void
echo_end(ProtobufCPushStream *requests)
{
	protobuf_c_push_stream_end(requests->consumer_data);
}

static void
echo_error(ProtobufCPushStream *requests, const ProtobufCError *error)
{
	protobuf_c_push_stream_error(requests->consumer_data, error);
}

static void
stress_echo(Stress__Stress__AsyncSvc *s, ProtobufCPushStream *requests,
	    ProtobufCPushStream *responses)
{
	(void) s;
	requests->message = echo_message;
	requests->end = echo_end;
	requests->error = echo_error;
	requests->consumer_data = responses;
}

/* Collect: the one answer says which call it is for (the first message's) and
 * how many messages there were. */
typedef struct {
	int64_t id, sent_ns, count;
	Stress__Rsp__AsyncSvcClosure closure;
	void *closure_data;
} CollectState;

static void
collect_message(ProtobufCPushStream *requests, const ProtobufCMessage *msg)
{
	CollectState *cs = requests->consumer_data;
	const Stress__Req *req = (const Stress__Req *) msg;

	if (cs->count++ == 0) {
		cs->id = req->id;
		cs->sent_ns = req->sent_ns;
	}
}

static void
collect_end(ProtobufCPushStream *requests)
{
	CollectState *cs = requests->consumer_data;
	Stress__Rsp rsp = STRESS__RSP__INIT;

	rsp.id = cs->id;
	rsp.sent_ns = cs->sent_ns;
	rsp.count = cs->count;
	cs->closure(&rsp, NULL, cs->closure_data);
}

static void
collect_error(ProtobufCPushStream *requests, const ProtobufCError *error)
{
	CollectState *cs = requests->consumer_data;

	cs->closure(NULL, error, cs->closure_data);
}

static void
collect_destroy(ProtobufCPushStream *requests)
{
	free(requests->consumer_data);
}

static void
stress_collect(Stress__Stress__AsyncSvc *s, ProtobufCPushStream *requests,
	       Stress__Rsp__AsyncSvcClosure closure, void *d)
{
	CollectState *cs = calloc(1, sizeof *cs);
	(void) s;

	test_assert(cs != NULL);
	cs->closure = closure;
	cs->closure_data = d;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = cs;
	requests->consumer_destroy = collect_destroy;
}

/* Runs in the server process: says "ready" on `out_fd` once it listens, then
 * serves until it is killed. */
void
run_server_c(int out_fd)
{
	Stress__Stress__AsyncSvc service = STRESS__STRESS__ASYNC_SVC_INIT(stress_);
	ProtobufCGrpcServerOptions opts = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	TestLoop *loop = test_loop_new();

	test_assert(loop != NULL);
	server_io = test_loop_new_io(loop);
	test_assert(server_io != NULL);
	opts.io = server_io;
	opts.glitch_ratelim_burst = cfg.glitch_limit;
	opts.glitch_ratelim_rate = cfg.glitch_limit;
	server = protobuf_c_grpc_server_new(&opts);	/* takes its own ref */
	protobuf_c_grpc_server_add_service(server, &service.base, NULL);
	protobuf_c_grpc_server_listen(server, "127.0.0.1", cfg.port);
	proto_ready(out_fd);
	test_loop_run(loop);	/* until killed */
	_exit(0);
}

/* ------------------------------------------------------------------ */
/* a client */

static ProtobufCGrpcClient *client;
static ProtobufCGrpcIoSystem *client_io;
static void *finish_timer;
static ProtobufCAsyncSvc *svc;
static long issued, completed, pending, errors;
static uint64_t replies_expected, replies_got, wrong_replies;
static int filling;
static int64_t t_start, t_end;
static int driver_fd;		/* the connection to the driver */
static int warming;		/* the throw-away call that connects is out */


/* A response (or, with NULL, the end of a stream or a failure; the failure
 * itself is counted in on_call_done). The call's id travels as the closure
 * data, so that no per-call memory is needed. */
static void
on_rsp(const Stress__Rsp *rsp, const ProtobufCError *error, void *closure_data)
{
	(void) error;
	if (rsp == NULL)
		return;
	replies_got++;
	if (rsp->id != (int64_t) (intptr_t) closure_data)
		wrong_replies++;
	latency_record(rsp->sent_ns);
}

/* The one answer of a Collect: for the call, and counting every message sent. */
static void
on_collected(const Stress__Rsp *rsp, const ProtobufCError *error, void *closure_data)
{
	(void) error;
	if (rsp == NULL)
		return;
	replies_got++;
	if (rsp->id != (int64_t) (intptr_t) closure_data ||
	    rsp->count != (int64_t) (cfg.echo_count > 0 ? cfg.echo_count : 1))
		wrong_replies++;
	latency_record(rsp->sent_ns);
}

/* One record of the answer to call `id`: it must be one the book has, for a
 * name that the query matches. */
static void
on_address(const Stress__Address *a, const ProtobufCError *error,
	   void *closure_data)
{
	(void) error;
	int64_t id = (int64_t) (intptr_t) closure_data;
	Row got;

	if (a == NULL)
		return;
	replies_got++;
	got.first = a->first_name;
	got.last = a->last_name;
	got.street = a->street;
	got.city = a->city;
	got.state = a->state;
	got.zip = a->zip;
	got.phone = a->phone;
	if (a->id != id || !address_valid(id, &got))
		wrong_replies++;
	latency_record(a->sent_ns);
}

static void
start_one(void)
{
	Stress__Req req = STRESS__REQ__INIT;
	int64_t id = ++issued;
	Method m = method_for(id);
	void *tag = (void *) (intptr_t) id;

	req.id = id;
	req.duration_ms = cfg.duration_ms;
	pending++;
	switch (m) {
	case M_NOOP:
	case M_SPIN:
	case M_DELAY:
		req.sent_ns = now_ns();
		replies_expected++;
		if (m == M_NOOP)
			stress__stress__async_svc__noop(svc, &req, on_rsp, tag);
		else if (m == M_SPIN)
			stress__stress__async_svc__spin(svc, &req, on_rsp, tag);
		else
			stress__stress__async_svc__delay(svc, &req, on_rsp, tag);
		break;
	case M_LOOKUP: {
		Stress__Query q = STRESS__QUERY__INIT;
		const char *first, *last;

		query_for(id, &first, &last);
		q.id = id;
		q.sent_ns = now_ns();
		q.first_name = (char *) first;
		q.last_name = (char *) last;
		replies_expected += count_matches(first, last);
		stress__stress__async_svc__lookup(svc, &q, test_responses(
			&stress__address__descriptor,
			(ProtobufCAsyncSvcClosure) on_address, tag));
		break;
	}
	case M_COLLECT: {
		TestUp *in = test_up(&stress__req__descriptor);
		int i, n = cfg.echo_count > 0 ? cfg.echo_count : 1;

		stress__stress__async_svc__collect(svc, in->stream, on_collected, tag);
		replies_expected++;
		for (i = 0; i < n; i++) {
			req.sent_ns = now_ns();
			test_send(in, &req.base);
		}
		test_end(in);
		break;
	}
	default: {
		TestUp *in = test_up(&stress__req__descriptor);
		int i;

		stress__stress__async_svc__echo(svc, in->stream, test_responses(
			&stress__rsp__descriptor, (ProtobufCAsyncSvcClosure) on_rsp,
			tag));
		for (i = 0; i < cfg.echo_count; i++) {
			req.sent_ns = now_ns();
			if (test_send(in, &req.base))
				replies_expected++;
		}
		test_end(in);
		break;
	}
	}
}

static void
fill(void)
{
	if (filling)
		return;		/* a call failed synchronously: the loop below goes on */
	filling = 1;
	while (pending < cfg.pending && issued < cfg.requests)
		start_one();
	filling = 0;
}

static void
finish(void *arg)
{
	(void) arg;
	/* Not from inside the client's own callback: from a timer. */
	protobuf_c_grpc_client_free(client);
	client_io->timer_free(client_io, finish_timer);
	client_io->destroy(client_io);		/* our reference */
}

/* Called once for every finished call, whatever its type. */
static void
on_call_done(const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCGrpcCallStatus *call_status, void *user_data)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	(void) user_data;
	if (warming) {
		/* The connection is up. Say so, and wait for the others: the
		 * loop has nothing else to do meanwhile. */
		warming = 0;
		if (status != PROTOBUF_C_ERROR_OK) {
			fprintf(stderr, "client %d: cannot connect: %s\n",
				(int) getpid(), protobuf_c_grpc_status_name(status));
			_exit(1);
		}
		proto_ready(driver_fd);
		if (proto_wait_go(driver_fd) != 0)
			_exit(1);
		t_start = now_ns();
		fill();
		return;
	}
	pending--;
	completed++;
	if (status != PROTOBUF_C_ERROR_OK) {
		if (errors++ == 0)
			fprintf(stderr, "client %d: %s failed: %s%s%s\n",
				(int) getpid(), method ? method->name : "?",
				protobuf_c_grpc_status_name(status),
				message ? " - " : "", message ? message : "");
	}
	if (completed == cfg.requests) {
		t_end = now_ns();
		client_io->timer_start(client_io, finish_timer, 0);
	} else {
		fill();
	}
}


static void
on_warm(const Stress__Rsp *rsp, const ProtobufCError *error,
	void *closure_data)
{
	(void) rsp; (void) error; (void) closure_data;
}

/* Runs in a client process; returns its exit status. */
int
run_client_c(int fd)
{
	TestLoop *loop = test_loop_new();
	ProtobufCGrpcClientOptions opts = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	Result r;
	int bad;

	test_assert(loop != NULL);
	client_io = test_loop_new_io(loop);
	test_assert(client_io != NULL);
	opts.host = "127.0.0.1";
	opts.port = cfg.port;
	opts.io = client_io;
	opts.on_call_done = on_call_done;
	client = protobuf_c_grpc_client_new(&opts);
	client_io->ref(client_io);		/* ours, for the finish timer */
	finish_timer = client_io->timer_new(client_io, finish, NULL);
	test_assert(finish_timer != NULL);
	svc = protobuf_c_grpc_client_add_service(client,
						  &stress__stress__svc_descriptor, NULL);
	test_assert(svc != NULL);

	/* one call that is not counted, to connect; its end (on_call_done)
	 * reports ready, waits for "go" and starts the real calls */
	driver_fd = fd;
	warming = 1;
	{
		Stress__Req req = STRESS__REQ__INIT;

		stress__stress__async_svc__noop(svc, &req, on_warm, NULL);
	}
	test_loop_run(loop);

	bad = errors != 0 || wrong_replies != 0 || replies_got != replies_expected;
	if (wrong_replies != 0)
		fprintf(stderr, "client %d: %" PRIu64 " replies for the wrong call\n",
			(int) getpid(), wrong_replies);
	if (replies_got != replies_expected)
		fprintf(stderr, "client %d: %" PRIu64 " replies, expected %" PRIu64 "\n",
			(int) getpid(), replies_got, replies_expected);
	if (test_loop_close(loop) != 0) {
		fprintf(stderr, "client %d: leaked something on the loop\n",
			(int) getpid());
		bad = 1;
	}
	result_summarize(&r, (uint64_t) completed, (uint64_t) errors,
			 replies_got, t_start, t_end);
	proto_result(fd, &r);
	return bad;
}
