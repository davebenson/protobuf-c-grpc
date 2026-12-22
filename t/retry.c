/*
 * Retrying after a status that the policy lists, with a wait between attempts:
 * how many attempts, what the server is told, the deadline, a cancel, and a
 * client that is freed, while the call waits. The server is a real one, whose
 * handler fails a set number of times.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-retry.h"
#include "protobuf-c-grpc/protobuf-c-grpc-invocation.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static TestLoop *loop;
static ProtobufCGrpcClient *client;

/* ---- what an observer of the client hears ---- */

typedef struct {
	ProtobufCGrpcEventKind kind;
	int attempt;
	ProtobufCErrorCode status;
	uint64_t duration_ns;
	int reason;			/* CALL_RETRY */
	uint64_t retry_delay_ns;	/* CALL_RETRY, CALL_FINISHED */
	unsigned n_retries, n_transparent, n_hedges;	/* CALL_FINISHED */
} Seen;

static Seen seen[64];
static int n_seen;
static ProtobufCGrpcObserver observer;

static void
observe(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	if (ev->state != NULL && ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED)
		*ev->state = &observer;	/* a call's pointer: any */
	if (n_seen < 64) {
		seen[n_seen].kind = ev->kind;
		seen[n_seen].attempt = ev->attempt;
		seen[n_seen].status = ev->status;
		seen[n_seen].duration_ns = ev->duration_ns;
		seen[n_seen].reason = ev->retry_reason;
		seen[n_seen].retry_delay_ns = ev->retry_delay_ns;
		seen[n_seen].n_retries = ev->n_retries;
		seen[n_seen].n_transparent = ev->n_transparent_retries;
		seen[n_seen].n_hedges = ev->n_hedges;
		n_seen++;
	}
}

static int
count_seen(ProtobufCGrpcEventKind kind)
{
	int i, n = 0;

	for (i = 0; i < n_seen; i++)
		n += seen[i].kind == kind;
	return n;
}

static const Seen *
find_seen(ProtobufCGrpcEventKind kind, int attempt)
{
	int i;

	for (i = 0; i < n_seen; i++)
		if (seen[i].kind == kind && seen[i].attempt == attempt)
			return &seen[i];
	return NULL;
}

/* ---- the server: fails the first `fail_first` requests with `fail_code` ---- */

static int fail_first, n_requests;
static ProtobufCErrorCode fail_code;

/* A script, if there is one: what each request gets, in turn: after `delay_ms`, an answer
 * or the failure `fail` (OK: an answer). */
typedef struct {
	unsigned delay_ms;
	ProtobufCErrorCode fail;
} Step;

static const Step *script;
static int script_n;
static ProtobufCGrpcIoSystem *delay_io;

typedef struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
	ProtobufCErrorCode fail;
	char text[128];
	void *timer;
	bool answered;
} Pending;

static Pending pending[16];
static int n_pending;

static void
answer(void *arg)
{
	Pending *p = arg;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	p->answered = true;
	if (p->fail != PROTOBUF_C_ERROR_OK) {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(p->fail, "scripted");

		p->cl(NULL, &e, p->d);
		return;
	}
	reply.message = p->text;
	p->cl(&reply, NULL, p->d);
}
static int previous[16];	/* what each request said of the attempts before it, or -1 */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	size_t n, i;
	const ProtobufCGrpcHeader *h =
		protobuf_c_grpc_invocation_request_headers(protobuf_c_grpc_current_invocation(), &n);
	char text[128];
	int seen = -1;

	(void) s;
	for (i = 0; i < n; i++)
		if (strcmp(h[i].name, "grpc-previous-rpc-attempts") == 0)
			seen = atoi(h[i].value);
	if (n_requests < 16)
		previous[n_requests] = seen;
	if (script != NULL) {
		Step step = n_requests < script_n ? script[n_requests] : (Step) { 0, PROTOBUF_C_ERROR_OK };
		Pending *p = &pending[n_pending < 16 ? n_pending++ : 15];

		n_requests++;
		memset(p, 0, sizeof *p);
		p->cl = cl;
		p->d = d;
		p->fail = step.fail;
		snprintf(p->text, sizeof p->text, "Hello, %s!", req->name);
		if (step.delay_ms == 0) {
			answer(p);
		} else {
			p->timer = delay_io->timer_new(delay_io, answer, p);
			delay_io->timer_start(delay_io, p->timer, step.delay_ms);
		}
		return;
	}
	if (++n_requests <= fail_first) {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(fail_code, "try again");

		cl(NULL, &e, d);
		return;
	}
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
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

/* ---- one call ---- */

typedef struct {
	int fail_first;
	ProtobufCErrorCode fail_code;
	unsigned max_attempts;
	uint32_t codes;
	uint64_t initial_ms, max_ms;
	uint64_t deadline_ms;		/* 0: none */
	enum { NOTHING, CANCEL, FREE_CLIENT } action;
	unsigned action_at_ms;
	bool hedge;			/* hedge, with this delay, instead of retrying */
	uint64_t hedge_delay_ms;
	const Step *script;		/* what each request gets */
	int script_n;
	uint64_t method_timeout_ms;	/* the service's, for every method: 0: none */
} Case;

typedef struct {
	int calls;
	ProtobufCErrorCode code;
	char reply[64];
	double elapsed_ms;
} Result;

static Result *result;
static struct timespec began;
static int64_t call_id;
static int action;

static double
since(const struct timespec *t0)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double) (t.tv_sec - t0->tv_sec) * 1e3 + (double) (t.tv_nsec - t0->tv_nsec) / 1e6;
}

static void
on_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	Result *r = data;

	r->calls++;
	r->code = status->code;
	r->elapsed_ms = since(&began);
	test_loop_stop(loop);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error; (void) d;
	if (r != NULL && result != NULL)
		snprintf(result->reply, sizeof result->reply, "%s", r->message);
}

static void
act(void *data)
{
	(void) data;
	if (action == CANCEL)
		protobuf_c_grpc_client_call_cancel(client, call_id);
	else if (action == FREE_CLIENT) {
		protobuf_c_grpc_client_free(client);
		client = NULL;
	}
}

static void
run_case(const Case *c, Result *r)
{
	Example__Greeter__AsyncSvc greeter =
		(Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClientAddServiceOptions cso = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *policy;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcIoSystem *tio = NULL;
	void *timer = NULL;
	unsigned port = test_free_port();
	int i;

	memset(r, 0, sizeof *r);
	for (i = 0; i < 16; i++)
		previous[i] = -2;
	fail_first = c->fail_first;
	fail_code = c->fail_code;
	n_requests = 0;
	n_pending = 0;
	script = c->script;
	script_n = c->script_n;
	result = r;
	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	delay_io = test_loop_new_io(loop);
	delay_io->ref(delay_io);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	{
		static ProtobufCGrpcObserver *list[1] = { &observer };

		memset(&observer, 0, sizeof observer);
		observer.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
				    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) |
				    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) |
				    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_RETRY);
		observer.wants_duration = 1;
		observer.event = observe;
		n_seen = 0;
		co.observers = list;
		co.n_observers = 1;
	}
	client = protobuf_c_grpc_client_new(&co);
	po.max_attempts = c->max_attempts;
	po.allow_hedging = c->hedge;
	po.hedging_delay_ms = c->hedge_delay_ms;
	po.retryable_codes = c->codes;
	po.initial_backoff_ms = c->initial_ms;
	po.max_backoff_ms = c->max_ms;
	po.backoff_multiplier = 2;
	policy = protobuf_c_grpc_retry_policy_new(&po);
	cso.retry = policy;
	if (c->method_timeout_ms > 0) {
		static uint64_t timeouts[16];	/* the descriptor's methods, all the same */
		unsigned i;

		test_assert(example__greeter__svc_descriptor.n_methods <= 16);
		for (i = 0; i < example__greeter__svc_descriptor.n_methods; i++)
			timeouts[i] = c->method_timeout_ms;
		cso.n_method_timeouts_ms = example__greeter__svc_descriptor.n_methods;
		cso.method_timeouts_ms = timeouts;
	}
	test_assert(protobuf_c_grpc_client_caller_init(&caller,
		protobuf_c_grpc_client_add_service(client,
			&example__greeter__svc_descriptor, &cso)) == 0);
	protobuf_c_grpc_retry_policy_unref(policy);
	caller.status = on_status;
	caller.data = r;
	caller.timeout_ms = c->deadline_ms;
	req.name = "x";
	action = c->action;
	if (c->action != NOTHING) {
		tio = test_loop_new_io(loop);
		tio->ref(tio);
		timer = tio->timer_new(tio, act, NULL);
		tio->timer_start(tio, timer, c->action_at_ms);
	}
	call_id = protobuf_c_grpc_client_call_next_id(client);
	clock_gettime(CLOCK_MONOTONIC, &began);
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_loop_run(loop);
	test_assert(r->calls == 1);

	if (client != NULL)
		protobuf_c_grpc_client_free(client);
	client = NULL;
	/* the answers that were still to come: nobody is waiting for them, but the server
	 * has the calls (and the closures that it holds a reference for) until they are
	 * answered, so they are, now that the client has gone */
	for (i = 0; i < n_pending; i++) {
		if (pending[i].timer != NULL) {
			delay_io->timer_free(delay_io, pending[i].timer);
			pending[i].timer = NULL;
		}
		if (!pending[i].answered)
			answer(&pending[i]);
	}
	protobuf_c_grpc_server_free(server);
	if (tio != NULL) {
		tio->timer_free(tio, timer);
		tio->destroy(tio);
	}
	delay_io->destroy(delay_io);
	delay_io = NULL;
	script = NULL;
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	result = NULL;
}

#define UNAVAILABLE PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE)

static void
test_retries(void)
{
	Case c = { 2, PROTOBUF_C_ERROR_UNAVAILABLE, 5, UNAVAILABLE, 10, 40, 0, NOTHING, 0 };
	Result r;

	/* two failures, then the server takes it: the program sees only that */
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "Hello, x!") == 0);
	test_assert(n_requests == 3);
	/* the server is told how many attempts came before: nothing the first time */
	test_assert(previous[0] == -1 && previous[1] == 1 && previous[2] == 2);
	puts("retry: after a listed status ok");

	/* the observers hear of each attempt (numbered), and of the call, once */
	{
		const Seen *fin = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3);
		const Seen *a1 = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 1);
		const Seen *a2 = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 2);
		const Seen *a3 = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 3);

		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) == 3);
		test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 1) != NULL &&
			    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 2) != NULL &&
			    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 3) != NULL);
		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) == 3);
		test_assert(a1 != NULL && a1->status == PROTOBUF_C_ERROR_UNAVAILABLE &&
			    a2 != NULL && a2->status == PROTOBUF_C_ERROR_UNAVAILABLE &&
			    a3 != NULL && a3->status == PROTOBUF_C_ERROR_OK);
		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) == 1);
		test_assert(fin != NULL && fin->status == PROTOBUF_C_ERROR_OK);
		/* the call lasted from the first attempt to the end: the attempts and the
		 * waits between them */
		test_assert(fin->duration_ns >= a1->duration_ns + a2->duration_ns + a3->duration_ns);
		test_assert(fin->duration_ns > a3->duration_ns);
	}
	/* and of the retries: one for each wait, numbered by the attempt that follows, with the status that ended
	 * the one before, and the call's end counts them */
	{
		const Seen *r2 = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, 2);
		const Seen *r3 = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, 3);
		const Seen *fin = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3);

		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) == 2);
		test_assert(r2 != NULL && r2->reason == PROTOBUF_C_GRPC_RETRY_REASON_RETRY &&
			    r2->status == PROTOBUF_C_ERROR_UNAVAILABLE);
		test_assert(r3 != NULL && r3->reason == PROTOBUF_C_GRPC_RETRY_REASON_RETRY &&
			    r3->status == PROTOBUF_C_ERROR_UNAVAILABLE);
		/* a wait is a share of the backoff (here 10 ms, then up to 20, at most 40) */
		test_assert(r2->retry_delay_ns <= UINT64_C(40) * 1000000 && r3->retry_delay_ns <= UINT64_C(40) * 1000000);
		test_assert(fin->n_retries == 2 && fin->n_transparent == 0 && fin->n_hedges == 0);
		/* the time between attempts, with none under way, was spent in those waits: no more than the call took,
		 * and no more than they were */
		test_assert(fin->retry_delay_ns <= fin->duration_ns);
		test_assert(fin->retry_delay_ns >= r2->retry_delay_ns && fin->retry_delay_ns >= r3->retry_delay_ns);
	}
	puts("retry: events of attempts and of the call ok");

	/* no more attempts than the policy allows: the call ends as the last did */
	c.fail_first = 100;
	c.max_attempts = 3;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 3);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3)->n_retries == 2);
	/* the call's end says how it ended, and after how many attempts */
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) == 1 &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3) != NULL &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3)->status == PROTOBUF_C_ERROR_UNAVAILABLE);
	puts("retry: no more than max_attempts ok");

	/* a status that is not listed is not retried */
	c.fail_first = 1;
	c.fail_code = PROTOBUF_C_ERROR_NOT_FOUND;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_NOT_FOUND && n_requests == 1);
	/* nothing was retried: no event of it, and none counted */
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) == 0);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 1)->n_retries == 0);
	puts("retry: a status that is not listed ok");

	/* a wait that the deadline does not allow is not made: the call ends now */
	c.fail_first = 100;
	c.fail_code = PROTOBUF_C_ERROR_UNAVAILABLE;
	c.max_attempts = 5;
	c.initial_ms = c.max_ms = 5000;
	c.deadline_ms = 50;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1000);
	puts("retry: the deadline ok");

	/* the method's timeout is a deadline too, where the caller has none */
	c.deadline_ms = 0;
	c.method_timeout_ms = 50;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1000);
	/* and the sooner of the two counts: the method's... */
	c.deadline_ms = 20000;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1000);
	/* ...or the caller's */
	c.deadline_ms = 50;
	c.method_timeout_ms = 20000;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1000);
	puts("retry: the timeout of a method ok");
}

static void
test_waiting(void)
{
	/* always failing, with long waits: the call is waiting when the program acts */
	Case c = { 1000, PROTOBUF_C_ERROR_UNAVAILABLE, 100, UNAVAILABLE, 3000, 3000, 0, CANCEL, 60 };
	Result r;

	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_CANCELLED && r.elapsed_ms < 1500);
	puts("retry: a cancel during the wait ok");

	c.action = FREE_CLIENT;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && r.elapsed_ms < 1500);
	puts("retry: freeing the client during the wait ok");
}

static void
test_hedging(void)
{
	/* hedge after 60 ms, up to 3 attempts; UNAVAILABLE is not fatal */
	Case c = { 0, PROTOBUF_C_ERROR_UNAVAILABLE, 3, UNAVAILABLE, 0, 0, 0, NOTHING, 0, true, 60, NULL, 0 };
	Result r;
	const Step slow_then_quick[] = { { 600, PROTOBUF_C_ERROR_OK }, { 0, PROTOBUF_C_ERROR_OK } };
	const Step fails_then_ok[] = { { 0, PROTOBUF_C_ERROR_UNAVAILABLE }, { 0, PROTOBUF_C_ERROR_OK } };
	const Step fatal[] = { { 0, PROTOBUF_C_ERROR_NOT_FOUND } };
	const Step both_fail[] = { { 0, PROTOBUF_C_ERROR_UNAVAILABLE }, { 0, PROTOBUF_C_ERROR_UNAVAILABLE } };
	const Step three[] = { { 400, PROTOBUF_C_ERROR_OK }, { 400, PROTOBUF_C_ERROR_OK }, { 0, PROTOBUF_C_ERROR_OK } };
	const Step stuck[] = { { 3000, PROTOBUF_C_ERROR_OK }, { 3000, PROTOBUF_C_ERROR_OK }, { 3000, PROTOBUF_C_ERROR_OK } };

	/* the first is slow: after the delay a second is made, and answers first */
	c.script = slow_then_quick;
	c.script_n = 2;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "Hello, x!") == 0);
	test_assert(n_requests == 2 && r.elapsed_ms < 400);
	test_assert(previous[0] == -1 && previous[1] == 1);
	/* the program hears of one call; the observers of two attempts, the first ended by
	 * the second's win, and of the call once */
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) == 2);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 2) != NULL &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 2)->status == PROTOBUF_C_ERROR_OK);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 1) != NULL &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 1)->status == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) == 1 &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 2) != NULL);
	/* the hedge is told, and counted as one (and not as a retry) */
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) == 1);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, 2) != NULL &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, 2)->reason == PROTOBUF_C_GRPC_RETRY_REASON_HEDGE &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, 2)->retry_delay_ns == 0);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 2)->n_hedges == 1 &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 2)->n_retries == 0 &&
		    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 2)->retry_delay_ns == 0);
	puts("hedging: a second attempt that answers first wins ok");

	/* all at once, and all answer: the first wins, and the others' answers are not the
	 * call's: they end however they end (CANCELLED, or OK if theirs came first), but not as
	 * a second response to a call that has one (INTERNAL) */
	{
		const Step all_quick[] = { { 0, PROTOBUF_C_ERROR_OK }, { 0, PROTOBUF_C_ERROR_OK }, { 0, PROTOBUF_C_ERROR_OK } };
		int attempt;

		c.hedge_delay_ms = 0;
		c.script = all_quick;
		c.script_n = 3;
		run_case(&c, &r);
		test_assert(r.code == PROTOBUF_C_ERROR_OK && strcmp(r.reply, "Hello, x!") == 0);
		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) == 1);
		for (attempt = 1; attempt <= 3; attempt++) {
			const Seen *e = find_seen(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, attempt);

			test_assert(e == NULL || e->status == PROTOBUF_C_ERROR_OK || e->status == PROTOBUF_C_ERROR_CANCELLED);
		}
		/* all at once: the two that follow the first are hedges */
		test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) == 2);
		test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3) != NULL &&
			    find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 3)->n_hedges == 2);
		puts("hedging: attempts that lose do not end INTERNAL ok");
	}

	/* a status that the policy lists makes the next attempt at once, not after the delay */
	c.script = fails_then_ok;
	c.hedge_delay_ms = 5000;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && n_requests == 2 && r.elapsed_ms < 2000);
	puts("hedging: a failure that is not fatal starts the next at once ok");

	/* any other status is the call's, and no more attempts are made */
	c.script = fatal;
	c.script_n = 1;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_NOT_FOUND && n_requests == 1 && r.elapsed_ms < 2000);
	puts("hedging: a fatal failure ends the call ok");

	/* every attempt fails with a status that is not fatal: the call ends with the last, after all of them */
	c.script = both_fail;
	c.script_n = 2;
	c.max_attempts = 2;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 2);
	test_assert(find_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, 2) != NULL);
	puts("hedging: every attempt failing ends the call ok");

	/* a delay of 0 makes them all at once */
	c.script = three;
	c.script_n = 3;
	c.max_attempts = 3;
	c.hedge_delay_ms = 0;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && n_requests == 3 && r.elapsed_ms < 300);
	puts("hedging: all at once ok");

	/* a cancel ends them all */
	c.script = stuck;
	c.hedge_delay_ms = 30;
	c.action = CANCEL;
	c.action_at_ms = 120;
	run_case(&c, &r);
	test_assert(r.code == PROTOBUF_C_ERROR_CANCELLED && r.elapsed_ms < 1500);
	test_assert(count_seen(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) == 1);
	puts("hedging: a cancel ends all the attempts ok");
}

/* a call on a client that already exists, with the server failing `fails` times */
static void
call_again(ProtobufCGrpcClientCaller *caller, Result *r, int fails)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	memset(r, 0, sizeof *r);
	fail_first = fails;
	fail_code = PROTOBUF_C_ERROR_UNAVAILABLE;
	n_requests = 0;
	result = r;
	caller->data = r;
	req.name = "x";
	clock_gettime(CLOCK_MONOTONIC, &began);
	example__greeter__async_svc__say_hello(&caller->service, &req, on_reply, NULL);
	test_loop_run(loop);
	test_assert(r->calls == 1);
	result = NULL;
}

static void
test_throttling(void)
{
	Example__Greeter__AsyncSvc greeter =
		(Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClientAddServiceOptions cso = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *policy;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClientCaller caller;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	unsigned port = test_free_port();
	Result r;
	int i;

	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.retry_max_tokens = 4;
	co.retry_token_ratio = 0;	/* throttling on, with no ratio: refused */
	co.io = test_loop_new_io(loop);
	test_assert(protobuf_c_grpc_client_try_new(&co, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    strstr(error.message, "retry_token_ratio") != NULL);
	protobuf_c_error_clear(&error);
	co.retry_token_ratio = 1.0;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	po.max_attempts = 10;
	po.retryable_codes = UNAVAILABLE;
	po.initial_backoff_ms = 2;
	po.max_backoff_ms = 5;
	po.backoff_multiplier = 2;
	policy = protobuf_c_grpc_retry_policy_new(&po);
	cso.retry = policy;
	test_assert(protobuf_c_grpc_client_caller_init(&caller,
		protobuf_c_grpc_client_add_service(client,
			&example__greeter__svc_descriptor, &cso)) == 0);
	protobuf_c_grpc_retry_policy_unref(policy);
	caller.status = on_status;

	/* 4 tokens: a failure takes one, and a retry needs more than 2 to be left */
	call_again(&caller, &r, 100);	/* 4 to 3: tried again; 3 to 2: not */
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 2);
	call_again(&caller, &r, 100);	/* 2 to 1: not tried again */
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 1);
	puts("throttling: retries stop when the budget is spent ok");

	/* each success gives one back (the ratio): 1 to 4 */
	for (i = 0; i < 3; i++) {
		call_again(&caller, &r, 0);
		test_assert(r.code == PROTOBUF_C_ERROR_OK);
	}
	call_again(&caller, &r, 1);	/* 4 to 3: tried again, and served */
	test_assert(r.code == PROTOBUF_C_ERROR_OK && n_requests == 2);
	puts("throttling: successes refill it ok");

	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
}

/* ---- the caller's own policy ---- */

typedef struct {
	ProtobufCGrpcClientCaller *caller;
	Example__HelloRequest *req;
} ThreadCall;

static void *
call_from_a_thread(void *arg)
{
	ThreadCall *tc = arg;

	example__greeter__async_svc__say_hello(&tc->caller->service, tc->req, on_reply, NULL);
	return NULL;
}

static ProtobufCGrpcRetryPolicy *
make_policy(unsigned max_attempts)
{
	ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

	po.max_attempts = max_attempts;
	po.retryable_codes = UNAVAILABLE;
	po.initial_backoff_ms = 2;
	po.max_backoff_ms = 5;
	po.backoff_multiplier = 2;
	return protobuf_c_grpc_retry_policy_new(&po);
}

static void
test_caller_policy(void)
{
	Example__Greeter__AsyncSvc greeter =
		(Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *retrying = make_policy(5), *once = make_policy(1);
	ProtobufCGrpcServer *server;
	ProtobufCAsyncSvc *plain;
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	unsigned port = test_free_port();
	Result r;

	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.thread_safe = true;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	plain = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	test_assert(plain != NULL);

	/* the handle has no policy: the caller's gives the call its retries */
	test_assert(protobuf_c_grpc_client_caller_init(&caller, plain) == 0);
	caller.status = on_status;
	caller.retry = retrying;
	call_again(&caller, &r, 1);
	test_assert(r.code == PROTOBUF_C_ERROR_OK && n_requests == 2);
	puts("caller policy: gives a call retries that the handle does not ok");

	/* with none, the call is as it was */
	caller.retry = NULL;
	call_again(&caller, &r, 1);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 1);
	puts("caller policy: none leaves the handle's ok");

	/* a call from another thread: the program drops its policy as soon as it has
	 * made the call, before the loop has taken it up, which must still have it */
	{
		pthread_t th;
		ThreadCall tc;
		ProtobufCGrpcRetryPolicy *mine = make_policy(5);

		caller.retry = mine;
		caller.data = &r;
		memset(&r, 0, sizeof r);
		fail_first = 1;
		fail_code = PROTOBUF_C_ERROR_UNAVAILABLE;
		n_requests = 0;
		result = &r;
		req.name = "x";
		tc.caller = &caller;
		tc.req = &req;
		test_assert(pthread_create(&th, NULL, call_from_a_thread, &tc) == 0);
		test_assert(pthread_join(th, NULL) == 0);
		caller.retry = NULL;
		protobuf_c_grpc_retry_policy_unref(mine);
		test_loop_run(loop);
		test_assert(r.calls == 1 && r.code == PROTOBUF_C_ERROR_OK && n_requests == 2);
		result = NULL;
	}
	puts("caller policy: kept for a call from another thread ok");

	protobuf_c_grpc_retry_policy_unref(retrying);
	protobuf_c_grpc_retry_policy_unref(once);
	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
}

/* a caller's policy of one attempt turns off what the handle has */
static void
test_caller_off(void)
{
	Example__Greeter__AsyncSvc greeter =
		(Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClientAddServiceOptions cso = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *retrying = make_policy(5), *once = make_policy(1);
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClientCaller caller;
	unsigned port = test_free_port();
	Result r;

	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	cso.retry = retrying;
	test_assert(protobuf_c_grpc_client_caller_init(&caller,
		protobuf_c_grpc_client_add_service(client,
			&example__greeter__svc_descriptor, &cso)) == 0);
	caller.status = on_status;

	call_again(&caller, &r, 1);		/* the handle's policy retries */
	test_assert(r.code == PROTOBUF_C_ERROR_OK && n_requests == 2);
	caller.retry = once;			/* this caller's calls are not retried */
	call_again(&caller, &r, 1);
	test_assert(r.code == PROTOBUF_C_ERROR_UNAVAILABLE && n_requests == 1);
	puts("caller policy: one attempt turns the handle's retries off ok");

	protobuf_c_grpc_retry_policy_unref(retrying);
	protobuf_c_grpc_retry_policy_unref(once);
	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	alarm(90);			/* a hang is a failure */
	test_retries();
	test_waiting();
	test_throttling();
	test_hedging();
	test_caller_policy();
	test_caller_off();
	return 0;
}
