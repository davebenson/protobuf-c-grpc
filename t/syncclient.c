/*
 * ProtobufCGrpcSyncClient: calls that wait, with the waiting threads taking
 * turns to run the loop that sync clients share. The server runs on a thread
 * and loop of its own.
 */
#include "test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "protobuf-c-grpc/protobuf-c-grpc-features.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "protobuf-c-grpc/protobuf-c-grpc-status.h"
#include "protobuf-c-grpc/google/rpc/error_details.pb-c.h"
#endif
#include "greeter.svc.pb-c.h"
#include "t/loopback.svc.pb-c.h"
#include "loop-backend.h"
#include "free-port.h"

enum { M_SAY_HELLO, M_SAY_HELLO_MANY, M_COLLECT };

#define N_THREADS 4
#define N_CALLS 50

/* ---- the service (on the server's thread) ---- */

#if PROTOBUF_C_GRPC_HAVE_REGISTRY
/* an error with a status that has a BadRequest of one violation (field "name": `why`) */
static void
status_error(ProtobufCError *e, ProtobufCErrorCode code, const char *message, const char *why)
{
	Google__Rpc__BadRequest__FieldViolation fv = GOOGLE__RPC__BAD_REQUEST__FIELD_VIOLATION__INIT;
	Google__Rpc__BadRequest__FieldViolation *fvs[1] = { &fv };
	Google__Rpc__BadRequest br = GOOGLE__RPC__BAD_REQUEST__INIT;
	ProtobufCGrpcStatus *st = protobuf_c_grpc_status_new(code, message);

	test_assert(st != NULL);
	fv.field = "name";
	fv.description = (char *) why;
	br.n_field_violations = 1;
	br.field_violations = fvs;
	test_assert(protobuf_c_grpc_status_add_detail(st, &br.base) == 0);
	protobuf_c_error_init(e);
	e->code = code;
	e->message = message;
	protobuf_c_error_add_detail(e, &protobuf_c_grpc_status_key, st);
}

/* does `e` have that status, with that BadRequest? */
static void
check_status(const ProtobufCError *e, ProtobufCErrorCode code, const char *message, const char *why)
{
	const ProtobufCGrpcStatus *st = protobuf_c_error_get_detail(e, &protobuf_c_grpc_status_key);
	const Google__Rpc__BadRequest *br;

	test_assert(st != NULL && st->code == code && strcmp(st->message, message) == 0);
	br = protobuf_c_grpc_status_find_detail_bad_request(st);
	test_assert(br != NULL && br->n_field_violations == 1);
	test_assert(strcmp(br->field_violations[0]->field, "name") == 0);
	test_assert(strcmp(br->field_violations[0]->description, why) == 0);
}
#endif

/* calls of "park" are answered only as the server stops */
#define MAX_PARKED 16
static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} parked[MAX_PARKED];
static int n_parked;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	static const ProtobufCError not_found =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND,
				      "nobody of that name");
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];
	(void) s;

	if (strcmp(req->name, "park") == 0) {
		test_assert(n_parked < MAX_PARKED);
		parked[n_parked].cl = cl;
		parked[n_parked++].d = d;
		return;
	}
	if (strcmp(req->name, "nobody") == 0) {
		cl(NULL, &not_found, d);
		return;
	}
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	if (strcmp(req->name, "detail") == 0) {
		ProtobufCError e;

		status_error(&e, PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad name", "unary");
		cl(NULL, &e, d);
		protobuf_c_error_clear(&e);
		return;
	}
#endif
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
}

/*
 * A feed of `count` responses of a few KiB, written a few at a time from a
 * timer: so a client that stops reading is seen to hold it up (the server's
 * output does not drain), though the server has no pause() yet to obey.
 */
static ProtobufCGrpcIoSystem *server_io;
static void *feed_timer;
static ProtobufCPushStream *feed;
static int feed_left;
static atomic_int feed_written, feed_cancelled;
static char padding[4096];

static void
feed_tick(void *unused)
{
	int i;
	(void) unused;

	if (atomic_load(&feed_cancelled)) {
		protobuf_c_push_stream_end(feed);
		feed = NULL;
		return;
	}
	for (i = 0; i < 4 && feed_left > 0; i++, feed_left--) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = padding;
		protobuf_c_push_stream_message(feed, &reply.base);
		atomic_fetch_add(&feed_written, 1);
	}
	if (feed_left == 0) {
		protobuf_c_push_stream_end(feed);
		feed = NULL;
		return;
	}
	server_io->timer_start(server_io, feed_timer, 1);
}

static void
feed_cancel(ProtobufCPushStream *s)
{
	(void) s;
	atomic_store(&feed_cancelled, 1);
}

static void
feed_start(int count, ProtobufCPushStream *responses)
{
	test_assert(feed == NULL);
	feed = responses;
	feed_left = count;
	atomic_store(&feed_written, 0);
	atomic_store(&feed_cancelled, 0);
	responses->cancel = feed_cancel;
	server_io->timer_start(server_io, feed_timer, 1);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s;
	if (strcmp(req->name, "feed") == 0) {
		feed_start(req->count, responses);
		return;
	}
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	if (strcmp(req->name, "detail") == 0) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		ProtobufCError e;

		reply.message = "one";
		protobuf_c_push_stream_message(responses, &reply.base);
		status_error(&e, PROTOBUF_C_ERROR_UNAVAILABLE, "stream broke", "stream");
		protobuf_c_push_stream_error(responses, &e);
		protobuf_c_error_clear(&e);
		return;
	}
#endif
	if (strcmp(req->name, "fail") == 0) {
		static const ProtobufCError broke =
			PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_ABORTED,
					      "broke off");
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "one";
		protobuf_c_push_stream_message(responses, &reply.base);
		protobuf_c_push_stream_error(responses, &broke);
		return;
	}
	protobuf_c_push_stream_end(responses);
}

/* Collect: counts the requests, and the bytes of their names. A request for
 * "reject" is answered at once. */
typedef struct {
	int n;
	long bytes;
	int answered;
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} Collect;

static atomic_int collect_ends, collect_errors;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	const Example__HelloRequest *req = (const Example__HelloRequest *) m;
	Collect *c = st->consumer_data;

	c->n++;
	c->bytes += (long) strlen(req->name);
	if (strcmp(req->name, "reject") == 0 && !c->answered) {
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		ProtobufCError no;

		status_error(&no, PROTOBUF_C_ERROR_PERMISSION_DENIED, "not you", "upload");
#else
		static const ProtobufCError no =
			PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_PERMISSION_DENIED,
					      "not you");
#endif

		c->answered = 1;
		c->cl(NULL, &no, c->d);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		protobuf_c_error_clear(&no);
#endif
	}
}

static void
collect_end(ProtobufCPushStream *st)
{
	Collect *c = st->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[64];

	atomic_fetch_add(&collect_ends, 1);
	if (c->answered)
		return;
	snprintf(text, sizeof text, "%d %ld", c->n, c->bytes);
	reply.message = text;
	c->cl(&reply, NULL, c->d);
}

static void
collect_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Collect *c = st->consumer_data;

	atomic_fetch_add(&collect_errors, 1);
	if (!c->answered)
		c->cl(NULL, error, c->d);
}

static void
collect_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Collect *c = calloc(1, sizeof(*c));
	(void) s;

	test_assert(c != NULL);
	c->cl = cl;
	c->d = d;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = c;
	requests->consumer_destroy = collect_destroy;
}

/* Counter.Both: each request is answered with ten times its number. */
static void
both_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

	rsp.n = 10 * ((const Loopback__Req *) m)->n;
	protobuf_c_push_stream_message(st->consumer_data, &rsp.base);
}

static void
both_end(ProtobufCPushStream *st)
{
	protobuf_c_push_stream_end(st->consumer_data);
}

static void
both_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	protobuf_c_push_stream_error(st->consumer_data, error);
}

static void
counter_both(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	     ProtobufCPushStream *responses)
{
	(void) s;
	requests->message = both_message;
	requests->end = both_end;
	requests->error = both_error;
	requests->consumer_data = responses;
}

/* ---- the server's thread ---- */

static unsigned port;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static ProtobufCGrpcServer *server;

/* the headers `x-test` of the calls that have them, as the server's
 * authenticator saw them (a call ends after it has been decided) */
static char auth_seen[8][64];
static int n_auth_seen;

static void
check_x_test(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
	     size_t n_headers, const ProtobufCGrpcHeader *headers,
	     ProtobufCGrpcAuthDone done, void *done_data)
{
	size_t i;
	(void) self; (void) info;

	pthread_mutex_lock(&mu);
	for (i = 0; i < n_headers && n_auth_seen < 8; i++)
		snprintf(auth_seen[n_auth_seen++], sizeof auth_seen[0], "%s=%s",
			 headers[i].name, headers[i].value);
	pthread_mutex_unlock(&mu);
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, NULL);
}

static const char *const x_test_names[] = { "x-test", "x-multi" };
static ProtobufCGrpcServerAuth x_test_auth = {
	2, x_test_names, check_x_test, NULL, NULL
};

static void *
serve(void *unused)
{
	static Example__Greeter__AsyncSvc greeter;
	static Loopback__Counter__AsyncSvc counter;	/* only Both is called */
	ProtobufCAsyncSvc *services[] = { &greeter.base, &counter.base };
	ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	TestLoop *loop = test_loop_new();
	(void) unused;

	test_assert(loop != NULL);
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	loopback__counter__async_svc_init(&counter, NULL);
	counter.both = counter_both;
	o.auth = &x_test_auth;
	pthread_mutex_lock(&mu);
	server_io = test_loop_new_io(loop);
	o.io = server_io;
	feed_timer = server_io->timer_new(server_io, feed_tick, NULL);
	test_assert(feed_timer != NULL);
	memset(padding, 'x', sizeof padding - 1);
	server = protobuf_c_grpc_server_new(&o);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[1], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	pthread_cond_signal(&cond);
	pthread_mutex_unlock(&mu);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	return NULL;
}

static void
stop_server(void *unused)
{
	int i;
	(void) unused;

	server_io->timer_free(server_io, feed_timer);
	protobuf_c_grpc_server_free(server);
	for (i = 0; i < n_parked; i++)
		parked[i].cl(NULL, NULL, parked[i].d);
}

/* ---- calls ---- */

static ProtobufCSyncSvc *svc;
static ProtobufCGrpcSyncClient *client;

/* the four kinds of call, by method index, as the generated helpers make them */
static ProtobufCSyncCallResult
invoke_result(ProtobufCSyncSvc *service, unsigned method,
	      const ProtobufCMessage *input, ProtobufCPullStream *requests)
{
	ProtobufCSyncCallResult r = { PROTOBUF_C_ERROR_INIT, NULL };
	ProtobufCSyncInvokeData d = { sizeof d, method, input, requests, &r,
				      NULL };

	protobuf_c_sync_svc_invoke(service, service->descriptor, &d);
	return r;
}

static ProtobufCPullStream *
invoke_stream(ProtobufCSyncSvc *service, unsigned method,
	      const ProtobufCMessage *input, ProtobufCPullStream *requests)
{
	ProtobufCPullStream *s = NULL;
	ProtobufCSyncInvokeData d = { sizeof d, method, input, requests, NULL,
				      &s };

	protobuf_c_sync_svc_invoke(service, service->descriptor, &d);
	return s;
}

static ProtobufCSyncCallResult
say(ProtobufCSyncSvc *service, const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = (char *) name;
	return invoke_result(service, M_SAY_HELLO, &req.base, NULL);
}

static void
expect(ProtobufCSyncSvc *service, const char *name, ProtobufCErrorCode code)
{
	ProtobufCSyncCallResult r = say(service, name);

	if (r.error.code != code)
		fprintf(stderr, "syncclient: %s: %s (%s), want %s\n", name,
			protobuf_c_grpc_status_name(r.error.code),
			r.error.message ? r.error.message : "",
			protobuf_c_grpc_status_name(code));
	test_assert(r.error.code == code);
	if (code == PROTOBUF_C_ERROR_OK) {
		char want[128];

		snprintf(want, sizeof want, "Hello, %s!", name);
		test_assert(strcmp(((Example__HelloReply *) r.response)->message,
				   want) == 0);
	} else {
		test_assert(r.response == NULL);
	}
	protobuf_c_sync_call_result_clear(service, &r);
}

static char sync_headers_log[256];
static pthread_t sync_main_thread;

static void
sync_headers_cb(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	size_t i;

	test_assert(data == &sync_headers_log && info->call_id > 0);
	snprintf(sync_headers_log + strlen(sync_headers_log),
		 sizeof sync_headers_log - strlen(sync_headers_log), "%c[",
		 info->kind == PROTOBUF_C_GRPC_HEADERS_INITIAL ? 'I' : 'T');
	for (i = 0; i < info->n_headers; i++)
		snprintf(sync_headers_log + strlen(sync_headers_log),
			 sizeof sync_headers_log - strlen(sync_headers_log), "%s%s=%s",
			 i ? "," : "", info->headers[i].name, info->headers[i].value);
	strncat(sync_headers_log, "]", sizeof sync_headers_log - strlen(sync_headers_log) - 1);
}

/* request headers, and the response's, of a call that waits */
static void
test_sync_headers(void)
{
	ProtobufCGrpcSyncCaller caller;
	ProtobufCGrpcHeader h[3];
	ProtobufCSyncCallResult r;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	char value[16];

	(void) sync_main_thread;
	snprintf(value, sizeof value, "hello");
	h[0].name = "x-test";
	h[0].value = value;
	h[1].name = "x-multi";
	h[1].value = "1";
	h[2].name = "x-multi";
	h[2].value = "2";
	test_assert(protobuf_c_grpc_sync_caller_init(&caller, svc) == 0);
	caller.request_headers = h;
	caller.n_request_headers = 3;
	caller.headers = sync_headers_cb;
	caller.data = &sync_headers_log;
	n_auth_seen = 0;
	sync_headers_log[0] = 0;
	req.name = "headers";
	r = invoke_result(&caller.service, M_SAY_HELLO, &req.base, NULL);
	test_assert(r.error.code == PROTOBUF_C_ERROR_OK);
	protobuf_c_sync_call_result_clear(&caller.service, &r);
	/* the server saw them in order; the server's headers came before the end */
	pthread_mutex_lock(&mu);
	test_assert(n_auth_seen == 3);
	test_assert(strcmp(auth_seen[0], "x-test=hello") == 0);
	test_assert(strcmp(auth_seen[1], "x-multi=1") == 0);
	test_assert(strcmp(auth_seen[2], "x-multi=2") == 0);
	pthread_mutex_unlock(&mu);
	test_assert(strcmp(sync_headers_log, "I[content-type=application/grpc]") == 0);

	/* a bad one fails the call, and sends nothing */
	h[0].name = "Bad-Name";
	n_auth_seen = 0;
	r = invoke_result(&caller.service, M_SAY_HELLO, &req.base, NULL);
	test_assert(r.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && n_auth_seen == 0);
	protobuf_c_sync_call_result_clear(&caller.service, &r);
	puts("syncclient: headers ok");
}

static void
expect_timeout(void)
{
	ProtobufCGrpcSyncCaller caller;

	test_assert(protobuf_c_grpc_sync_caller_init(&caller, svc) == 0);
	caller.timeout_ms = 30;
	expect(&caller.service, "park", PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
}

/* ---- streams of responses ---- */

static ProtobufCPullStream *
hello_many(const char *name, int count)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCPullStream *s;

	req.name = (char *) name;
	req.count = count;
	s = invoke_stream(svc, M_SAY_HELLO_MANY, &req.base, NULL);
	test_assert(s != NULL);
	return s;
}

/* read up to `limit` responses; what stopped it */
static ProtobufCPullResult
read_some(ProtobufCPullStream *s, int limit, int *n, ProtobufCError *error)
{
	ProtobufCPullResult r = PROTOBUF_C_PULL_MESSAGE;
	ProtobufCMessage *m;

	while (limit-- > 0 &&
	       (r = protobuf_c_pull_stream_get_message(s, &m, error)) ==
			PROTOBUF_C_PULL_MESSAGE) {
		(*n)++;
		protobuf_c_pull_stream_free_message(s, m);
	}
	return r;
}

static void
test_server_streaming(void)
{
	ProtobufCPullStream *s;
	ProtobufCError error;
	int n, i, written;

	/* a long feed, read to the end */
	s = hello_many("feed", 500);
	n = 0;
	test_assert(read_some(s, 1000, &n, &error) == PROTOBUF_C_PULL_END);
	test_assert(n == 500);
	protobuf_c_pull_stream_close(s);

#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	/* a failure with a status: the stream's error has it, until the stream is closed */
	s = hello_many("detail", 0);
	n = 0;
	test_assert(read_some(s, 10, &n, &error) == PROTOBUF_C_PULL_ERROR);
	test_assert(n == 1 && error.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	check_status(&error, PROTOBUF_C_ERROR_UNAVAILABLE, "stream broke", "stream");
	protobuf_c_pull_stream_close(s);
#endif

	/* a failure after a response is not an end */
	s = hello_many("fail", 0);
	n = 0;
	test_assert(read_some(s, 10, &n, &error) == PROTOBUF_C_PULL_ERROR);
	test_assert(n == 1 && error.code == PROTOBUF_C_ERROR_ABORTED);
	test_assert(strcmp(error.message, "broke off") == 0);
	protobuf_c_pull_stream_close(s);

	/*
	 * A consumer that stops, while other calls keep the loop running: what
	 * arrives is bounded by the queue and the stream's window (64 KiB,
	 * some 16 responses), and the other calls go on.
	 */
	s = hello_many("feed", 500);
	n = 0;
	test_assert(read_some(s, 1, &n, &error) == PROTOBUF_C_PULL_MESSAGE);
	for (i = 0; i < 100; i++) {
		expect(svc, "meanwhile", PROTOBUF_C_ERROR_OK);
		usleep(1000);
	}
	/* then the rest of it is all there */
	test_assert(read_some(s, 1000, &n, &error) == PROTOBUF_C_PULL_END);
	test_assert(n == 500);
	protobuf_c_pull_stream_close(s);

	/* closing early cancels, and the server hears */
	s = hello_many("feed", 100000);
	n = 0;
	test_assert(read_some(s, 5, &n, &error) == PROTOBUF_C_PULL_MESSAGE);
	protobuf_c_pull_stream_close(s);
	for (i = 0; i < 2000 && !atomic_load(&feed_cancelled); i++)
		usleep(1000);
	test_assert(atomic_load(&feed_cancelled));
	written = atomic_load(&feed_written);
	test_assert(written < 100000);
	expect(svc, "after", PROTOBUF_C_ERROR_OK);

	/* closed without reading anything */
	protobuf_c_pull_stream_close(hello_many("none", 0));

	/* refused */
	s = invoke_stream(svc, M_SAY_HELLO_MANY, NULL, NULL);
	n = 0;
	test_assert(read_some(s, 1, &n, &error) == PROTOBUF_C_PULL_ERROR);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_pull_stream_close(s);
}

/* ---- streams of requests ---- */

enum { M_BOTH = 3 };			/* of Counter */

static ProtobufCSyncSvc *counter_svc;

/*
 * A source of requests: `left` of them, then END (or ERROR). With `gated`, it
 * says BLOCKED whenever `allowed` has run out. It checks that it is only read
 * by the thread that made it.
 */
typedef struct {
	const ProtobufCMessageDescriptor *type;
	const char *name;		/* of a HelloRequest */
	int left, next;
	int fail;
	int gated;
	atomic_int allowed;
	int ended;			/* said END or ERROR */
	int live;			/* messages not freed */
	int closed;
	atomic_int blocks;		/* times it has said BLOCKED */
	/* held around ready() and producer_destroy, when another thread
	 * calls ready() */
	pthread_mutex_t *lock;
	pthread_t owner;
	ProtobufCPullStream *stream;
} Source;

static ProtobufCPullResult
source_get(ProtobufCPullStream *ps, ProtobufCMessage **m, ProtobufCError *e)
{
	Source *src = ps->producer_data;

	test_assert(pthread_equal(pthread_self(), src->owner));
	test_assert(!src->ended && !src->closed);
	if (src->gated && atomic_load(&src->allowed) == 0 &&
	    (src->left > 0 || src->gated == 2)) {
		atomic_fetch_add(&src->blocks, 1);
		return PROTOBUF_C_PULL_BLOCKED;
	}
	if (src->left == 0) {
		src->ended = 1;
		if (!src->fail)
			return PROTOBUF_C_PULL_END;
		e->code = PROTOBUF_C_ERROR_DATA_LOSS;
		e->message = "the file is torn";
		return PROTOBUF_C_PULL_ERROR;
	}
	if (src->gated)
		atomic_fetch_sub(&src->allowed, 1);
	src->left--;
	src->live++;
	if (src->type == &loopback__req__descriptor) {
		Loopback__Req *req = malloc(sizeof(*req));

		test_assert(req != NULL);
		loopback__req__init(req);
		req->n = src->next++;
		*m = &req->base;
	} else {
		Example__HelloRequest *req = malloc(sizeof(*req));

		test_assert(req != NULL);
		example__hello_request__init(req);
		req->name = (char *) src->name;
		*m = &req->base;
	}
	return PROTOBUF_C_PULL_MESSAGE;
}

static void
source_free_message(ProtobufCPullStream *ps, ProtobufCMessage *m)
{
	((Source *) ps->producer_data)->live--;
	free(m);
}

static void
source_destroy(ProtobufCPullStream *ps)
{
	Source *src = ps->producer_data;

	if (src->lock != NULL)
		pthread_mutex_lock(src->lock);
	src->closed++;
	if (src->lock != NULL)
		pthread_mutex_unlock(src->lock);
}

static ProtobufCPullStream *
source_open(Source *src, const ProtobufCMessageDescriptor *type, int count)
{
	ProtobufCPullStream *ps = protobuf_c_pull_stream_alloc(type, NULL);

	test_assert(ps != NULL);
	src->type = type;
	if (src->name == NULL)
		src->name = "x";
	src->left = count;
	src->owner = pthread_self();
	src->stream = ps;
	ps->get_message = source_get;
	ps->free_message = source_free_message;
	ps->producer_data = src;
	ps->producer_destroy = source_destroy;
	return ps;
}

static ProtobufCSyncCallResult
collect_from(ProtobufCSyncSvc *service, Source *src, int count)
{
	ProtobufCSyncCallResult r;

	r = invoke_result(service, M_COLLECT, NULL,
		source_open(src, &example__hello_request__descriptor, count));
	test_assert(src->closed == 1 && src->live == 0);
	return r;
}

static void
expect_collected(ProtobufCSyncCallResult r, const char *want)
{
	if (r.error.code != PROTOBUF_C_ERROR_OK)
		fprintf(stderr, "syncclient: collect: %s (%s)\n",
			protobuf_c_grpc_status_name(r.error.code),
			r.error.message ? r.error.message : "");
	test_assert(r.error.code == PROTOBUF_C_ERROR_OK);
	test_assert(strcmp(((Example__HelloReply *) r.response)->message,
			   want) == 0);
	protobuf_c_sync_call_result_clear(svc, &r);
}

/* what another thread does for a blocked source, a little later */
static void *
unblock(void *arg)
{
	Source *src = arg;
	int i;

	for (i = 0; i < 3; i++) {
		/* only once it has said that it is blocked */
		while (atomic_load(&src->blocks) <= i)
			usleep(1000);
		usleep(5000);
		pthread_mutex_lock(src->lock);
		test_assert(!src->closed);
		atomic_fetch_add(&src->allowed, 1);
		protobuf_c_pull_stream_ready(src->stream);
		pthread_mutex_unlock(src->lock);
	}
	return NULL;
}

static void
test_client_streaming(ProtobufCSyncSvc *dead_svc)
{
	static char kilobyte[1024];
	ProtobufCSyncCallResult r;
	pthread_t helper;
	int i, errors;

	memset(kilobyte, 'k', sizeof kilobyte - 1);
	{
		Source src = { 0 };

		expect_collected(collect_from(svc, &src, 3), "3 3");
		test_assert(src.ended);
	}
	{	/* none at all */
		Source src = { 0 };

		expect_collected(collect_from(svc, &src, 0), "0 0");
	}
	{	/* much more than the window */
		Source src = { 0 };

		src.name = kilobyte;
		expect_collected(collect_from(svc, &src, 3000),
				 "3000 3069000");
	}
	{	/* a source that fails is never taken for a whole one */
		Source src = { 0 };

		errors = atomic_load(&collect_errors);
		i = atomic_load(&collect_ends);
		src.fail = 1;
		r = collect_from(svc, &src, 5);
		test_assert(r.error.code == PROTOBUF_C_ERROR_DATA_LOSS);
		test_assert(strcmp(r.error.message, "the file is torn") == 0);
		test_assert(r.response == NULL);
		protobuf_c_sync_call_result_clear(svc, &r);
		expect(svc, "then", PROTOBUF_C_ERROR_OK);
		for (; atomic_load(&collect_errors) == errors; )
			usleep(1000);
		test_assert(atomic_load(&collect_ends) == i);
	}
	{	/* the server answers early: the source is closed unread */
		Source src = { 0 };

		src.name = "reject";
		r = collect_from(svc, &src, 1000000000);
		test_assert(r.error.code == PROTOBUF_C_ERROR_PERMISSION_DENIED);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		/* the server's status is in the result's error (a copy: it is ours to clear) */
		check_status(&r.error, PROTOBUF_C_ERROR_PERMISSION_DENIED, "not you", "upload");
#endif
		test_assert(!src.ended && src.left > 0);
		protobuf_c_sync_call_result_clear(svc, &r);
	}
	{	/* blocked, until another thread says it is ready */
		Source src = { 0 };
		pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

		src.gated = 1;
		src.lock = &lock;
		{
			ProtobufCPullStream *ps = source_open(&src,
				&example__hello_request__descriptor, 3);

			test_assert(pthread_create(&helper, NULL, unblock,
						   &src) == 0);
			r = invoke_result(svc, M_COLLECT, NULL, ps);
		}
		test_assert(pthread_join(helper, NULL) == 0);
		test_assert(src.closed == 1 && src.ended);
		expect_collected(r, "3 3");
	}
	{	/* blocked for ever: the deadline ends it */
		ProtobufCGrpcSyncCaller caller;
		Source src = { 0 };

		test_assert(protobuf_c_grpc_sync_caller_init(&caller,
							      svc) == 0);
		caller.timeout_ms = 30;
		src.gated = 1;
		r = collect_from(&caller.service, &src, 3);
		test_assert(r.error.code == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
		protobuf_c_sync_call_result_clear(svc, &r);
	}
	{	/* no server, and refused: closed all the same */
		Source src = { 0 }, wrong = { 0 };

		r = collect_from(dead_svc, &src, 3);
		test_assert(r.error.code == PROTOBUF_C_ERROR_UNAVAILABLE);
		protobuf_c_sync_call_result_clear(svc, &r);
		r = invoke_result(svc, M_COLLECT, NULL,
			source_open(&wrong, &loopback__req__descriptor, 1));
		test_assert(r.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		test_assert(wrong.closed == 1);
		protobuf_c_sync_call_result_clear(svc, &r);
	}
}

/* the next response of Both: its number, or -1 at the end */
static int
next_n(ProtobufCPullStream *s)
{
	ProtobufCMessage *m;
	ProtobufCError error;
	ProtobufCPullResult r;
	int n;

	r = protobuf_c_pull_stream_get_message(s, &m, &error);
	if (r == PROTOBUF_C_PULL_END)
		return -1;
	if (r != PROTOBUF_C_PULL_MESSAGE)
		fprintf(stderr, "syncclient: both: %s (%s)\n",
			protobuf_c_grpc_status_name(error.code),
			error.message ? error.message : "");
	test_assert(r == PROTOBUF_C_PULL_MESSAGE);
	n = ((Loopback__Rsp *) m)->n;
	protobuf_c_pull_stream_free_message(s, m);
	return n;
}

static ProtobufCPullStream *
both_from(Source *src, int count)
{
	ProtobufCPullStream *s = invoke_stream(counter_svc, M_BOTH, NULL,
		source_open(src, &loopback__req__descriptor, count));

	test_assert(s != NULL);
	return s;
}

static void
test_bidi(void)
{
	ProtobufCPullStream *s;
	int i;

	{	/* all sent without waiting for anything */
		Source src = { 0 };

		s = both_from(&src, 5000);
		for (i = 0; i < 5000; i++)
			test_assert(next_n(s) == 10 * i);
		test_assert(next_n(s) == -1);
		test_assert(src.closed == 1 && src.ended && src.live == 0);
		protobuf_c_pull_stream_close(s);
		test_assert(src.closed == 1);
	}
	{	/* a conversation, in one thread */
		Source src = { 0 };

		src.gated = 2;		/* even END waits to be allowed */
		atomic_store(&src.allowed, 1);
		s = both_from(&src, 20);
		for (i = 0; i < 20; i++) {
			test_assert(next_n(s) == 10 * i);
			if (i + 1 < 20) {
				atomic_fetch_add(&src.allowed, 1);
				src.stream->ready(src.stream);
			}
		}
		src.gated = 0;		/* no more to say */
		src.stream->ready(src.stream);
		test_assert(next_n(s) == -1);
		test_assert(src.closed == 1);
		protobuf_c_pull_stream_close(s);
	}
	{	/* given up half way */
		Source src = { 0 };

		s = both_from(&src, 1000000);
		test_assert(next_n(s) == 0);
		protobuf_c_pull_stream_close(s);
		test_assert(src.closed == 1 && !src.ended && src.live == 0);
		expect(svc, "after", PROTOBUF_C_ERROR_OK);
	}
	{	/* a source that fails */
		Source src = { 0 };
		ProtobufCMessage *m;
		ProtobufCError error;
		ProtobufCPullResult r;

		src.fail = 1;
		s = both_from(&src, 3);
		while ((r = protobuf_c_pull_stream_get_message(s, &m, &error))
		       == PROTOBUF_C_PULL_MESSAGE)
			protobuf_c_pull_stream_free_message(s, m);
		test_assert(r == PROTOBUF_C_PULL_ERROR);
		test_assert(error.code == PROTOBUF_C_ERROR_DATA_LOSS);
		protobuf_c_pull_stream_close(s);
		test_assert(src.closed == 1);
	}
}

static void *
worker(void *arg)
{
	long w = (long) arg;
	int i;

	for (i = 0; i < N_CALLS; i++) {
		char name[32];

		snprintf(name, sizeof name, "w%ld-%d", w, i);
		expect(svc, name, PROTOBUF_C_ERROR_OK);
		if (i % 10 == 3) {
			Source src = { 0 };

			expect_collected(collect_from(svc, &src, 200),
					 "200 200");
		}
		if (i % 10 == 5) {
			Source src = { 0 };
			ProtobufCPullStream *s = both_from(&src, 100);
			int k;

			for (k = 0; k < 100; k++)
				test_assert(next_n(s) == 10 * k);
			test_assert(next_n(s) == -1);
			protobuf_c_pull_stream_close(s);
		}
		/* some wait longer than others, and one asks for the loop */
		if (i % 20 == 7)
			expect_timeout();
		if (i == 25)
			test_assert(protobuf_c_grpc_sync_client_get_service_or_die(
					    client,
					    &example__greeter__svc_descriptor) != NULL);
	}
	return NULL;
}

static ProtobufCGrpcSyncClient *
new_client(unsigned to_port)
{
	ProtobufCGrpcSyncClientOptions o =
		PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;

	o.host = "127.0.0.1";
	o.port = to_port;
	return protobuf_c_grpc_sync_client_new(&o);
}

int
main(void)
{
	pthread_t server_thread, threads[N_THREADS];
	ProtobufCGrpcSyncClient *dead;
	ProtobufCSyncSvc *dead_svc;
	long i;

	port = test_free_port();
	pthread_mutex_lock(&mu);
	test_assert(pthread_create(&server_thread, NULL, serve, NULL) == 0);
	while (server == NULL)
		pthread_cond_wait(&cond, &mu);
	pthread_mutex_unlock(&mu);

	client = new_client(port);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_sync_client_get_service_or_die(client,
					&example__greeter__svc_descriptor);
	test_assert(svc != NULL);

	/* one thread: it runs the loop itself */
	expect(svc, "a", PROTOBUF_C_ERROR_OK);
	expect(svc, "b", PROTOBUF_C_ERROR_OK);
	expect(svc, "nobody", PROTOBUF_C_ERROR_NOT_FOUND);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	{	/* an error with a status: the result's error has the status too */
		ProtobufCSyncCallResult r = say(svc, "detail");

		test_assert(r.error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && r.response == NULL);
		check_status(&r.error, PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad name", "unary");
		protobuf_c_sync_call_result_clear(svc, &r);
		/* and one without has none */
		r = say(svc, "nobody");
		test_assert(protobuf_c_error_get_detail(&r.error, &protobuf_c_grpc_status_key) == NULL);
		protobuf_c_sync_call_result_clear(svc, &r);
	}
#endif
	expect_timeout();
	expect(svc, "c", PROTOBUF_C_ERROR_OK);
	test_sync_headers();

	test_server_streaming();
	counter_svc = protobuf_c_grpc_sync_client_get_service_or_die(client,
					&loopback__counter__svc_descriptor);
	test_assert(counter_svc != NULL);
	test_bidi();

	/* several: they take turns */
	for (i = 0; i < N_THREADS; i++)
		test_assert(pthread_create(&threads[i], NULL, worker,
					   (void *) i) == 0);
	for (i = 0; i < N_THREADS; i++)
		test_assert(pthread_join(threads[i], NULL) == 0);

	/* nothing listens there */
	dead = new_client(test_free_port());
	test_assert(dead != NULL);
	dead_svc = protobuf_c_grpc_sync_client_get_service_or_die(dead,
					&example__greeter__svc_descriptor);
	expect(dead_svc, "x", PROTOBUF_C_ERROR_UNAVAILABLE);
	expect(dead_svc, "x", PROTOBUF_C_ERROR_UNAVAILABLE);	/* backing off */
	test_client_streaming(dead_svc);
	protobuf_c_grpc_sync_client_free(dead);

	protobuf_c_grpc_sync_client_free(client);

	test_assert(server_io->post(server_io, stop_server, NULL) == 0);
	test_assert(pthread_join(server_thread, NULL) == 0);
	printf("syncclient (%s): ok\n", test_backend_name());
	return 0;
}
