/*
 * A thread safe client: worker threads make unary, server-streaming and
 * client-streaming calls through one client while the loop runs in the main
 * thread, which also hosts the server. Every closure and on_call_done must
 * run in the main thread.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

#define N_THREADS 4
#define N_ROUNDS 25

/* ---- the service ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];
	(void) s;
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	int i;
	(void) s;
	for (i = 1; i <= req->count; i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		char text[64];
		snprintf(text, sizeof text, "#%d", i);
		reply.message = text;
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
	char text[64];

	snprintf(text, sizeof text, "total=%d", ss->total);
	reply.message = text;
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

/* ---- the test ---- */

/* The headers that unary calls are made with, from other threads, whose arrays
 * are gone by the time the loop sends them: the server's authenticator sees
 * them, and the response headers come to a callback on the loop thread. */
static atomic_int n_auth_ok, n_auth_bad;
static atomic_int n_headers_seen;

static void
check_seq(ProtobufCGrpcServerAuth *self, const ProtobufCGrpcAuthCallInfo *info,
	  size_t n_headers, const ProtobufCGrpcHeader *headers,
	  ProtobufCGrpcAuthDone done, void *done_data)
{
	size_t i;
	(void) self; (void) info;

	for (i = 0; i < n_headers; i++) {
		if (strncmp(headers[i].value, "seq-", 4) == 0)
			atomic_fetch_add(&n_auth_ok, 1);
		else
			atomic_fetch_add(&n_auth_bad, 1);
	}
	done(done_data, PROTOBUF_C_ERROR_OK, NULL, NULL);
}

static const char *const seq_names[] = { "x-seq" };
static ProtobufCGrpcServerAuth seq_auth = { 1, seq_names, check_seq, NULL, NULL };

static pthread_t main_thread;
static TestLoop *loop;
static Example__Greeter__AsyncSvc greeter;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCGrpcIoSystem *timer_io;
static void *finish_timer, *watchdog;

static const int total_calls = N_THREADS * N_ROUNDS * 3 + 1;
/* calls started and not yet done: the workers keep it below the number of
 * streams a connection allows at once (calls past that fail, they are not
 * queued) */
static atomic_int outstanding;
#define MAX_OUTSTANDING 60

static int n_done, n_failed, n_bad, n_wrong_thread;
static int n_unary, n_many, n_sum;

static void
in_main_thread(void)
{
	if (!pthread_equal(pthread_self(), main_thread))
		n_wrong_thread++;
}

static void
finish_cb(void *unused)
{
	(void) unused;
	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	server = NULL;
	timer_io->timer_free(timer_io, watchdog);
	timer_io->timer_free(timer_io, finish_timer);
	timer_io->destroy(timer_io);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "threads: timed out (%d of %d calls done)\n", n_done,
		total_calls);
	abort();
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	in_main_thread();
	atomic_fetch_sub(&outstanding, 1);
	if (status != PROTOBUF_C_ERROR_OK) {
		if (n_failed++ < 3)
			fprintf(stderr, "call failed: %s %s (%s)\n", protobuf_c_grpc_status_name(status), msg ? msg : "", m ? m->name : "?");
	}
	if (++n_done == total_calls)
		timer_io->timer_start(timer_io, finish_timer, 0);
}

/* the reply closures: text is checked against what the worker sent */
static void
on_hello(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	in_main_thread();
	if (r == NULL)
		return;
	n_unary++;
	if (strncmp(r->message, "Hello, w", 8) != 0 || d != (void *) 1)
		n_bad++;
}

static int many_seen;
static void
on_many(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	in_main_thread();
	(void) d;
	if (r == NULL) {
		n_many++;
		return;
	}
	many_seen++;
}

static void
on_sum(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	in_main_thread();
	(void) d;
	if (r == NULL)
		return;
	n_sum++;
	if (strcmp(r->message, "total=10") != 0)
		n_bad++;
}

static ProtobufCPushStream *
replies_to(ProtobufCAsyncSvcClosure func, void *data)
{
	return test_responses(&example__hello_reply__descriptor, func, data);
}

static ProtobufCAsyncSvc *svc;	/* obtained on the loop thread */

static void
on_response_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	size_t i;

	in_main_thread();
	if (data != (void *) 7 || info->kind != PROTOBUF_C_GRPC_HEADERS_INITIAL)
		n_bad++;
	for (i = 0; i < info->n_headers; i++)
		if (strcmp(info->headers[i].name, "content-type") == 0)
			atomic_fetch_add(&n_headers_seen, 1);
}

static void *
worker(void *arg)
{
	long w = (long) arg;
	int i, k;

	for (i = 0; i < N_ROUNDS; i++) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		TestUp *in;
		char name[32];

		while (atomic_load(&outstanding) > MAX_OUTSTANDING - 3)
			sched_yield();
		atomic_fetch_add(&outstanding, 3);
		snprintf(name, sizeof name, "w%ld-%d", w, i);
		req.name = name;		/* copied: the stack is reused */
		{
			ProtobufCGrpcClientCaller caller;
			char seq[32];
			ProtobufCGrpcHeader h[1];

			snprintf(seq, sizeof seq, "seq-%ld-%d", w, i);
			h[0].name = "x-seq";
			h[0].value = seq;
			test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
			caller.request_headers = h;
			caller.n_request_headers = 1;
			caller.headers = on_response_headers;
			caller.data = (void *) 7;
			example__greeter__async_svc__say_hello(&caller.service, &req,
							       on_hello, (void *) 1);
			memset(seq, 'x', sizeof seq - 1);	/* must not matter now */
			h[0].name = "y";
		}
		req.count = 3;
		example__greeter__async_svc__say_hello_many(svc, &req,
			replies_to((ProtobufCAsyncSvcClosure) on_many, NULL));
		in = test_up(&example__hello_request__descriptor);
		example__greeter__async_svc__collect(svc, in->stream, on_sum, NULL);
		for (k = 1; k <= 4; k++) {
			req.count = k;
			test_send(in, &req.base);
		}
		test_end(in);
		memset(name, 'x', sizeof name - 1);	/* must not matter now */
	}
	return NULL;
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	pthread_t th[N_THREADS];
	unsigned port = test_free_port();
	long i;

	main_thread = pthread_self();
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);

	loop = test_loop_new();
	test_assert(loop != NULL);
	so.io = test_loop_new_io(loop);
	so.auth = &seq_auth;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	/* a system that cannot post cannot serve a thread safe client */
	{
		ProtobufCGrpcClientOptions bad = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
		ProtobufCGrpcIoSystem *real = test_loop_new_io(loop);
		ProtobufCGrpcIoSystem fake = *real;

		fake.post = NULL;
		bad.host = "127.0.0.1";
		bad.port = port;
		bad.io = &fake;
		bad.thread_safe = true;
		test_assert(protobuf_c_grpc_client_try_new(&bad, NULL) == NULL);
		real->ref(real);	/* claim the creation reference, then drop it */
		real->destroy(real);
	}

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.thread_safe = true;
	co.on_call_done = on_done;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client,
						  &example__greeter__svc_descriptor);
	test_assert(svc != NULL);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	finish_timer = timer_io->timer_new(timer_io, finish_cb, NULL);
	watchdog = timer_io->timer_new(timer_io, watchdog_cb, NULL);
	timer_io->timer_start(timer_io, watchdog, 30000);	/* also keeps the loop running */

	/* a call from the loop thread goes straight through */
	req.name = "w-main";
	atomic_fetch_add(&outstanding, 1);
	example__greeter__async_svc__say_hello(svc, &req, on_hello, (void *) 1);

	for (i = 0; i < N_THREADS; i++)
		test_assert(pthread_create(&th[i], NULL, worker, (void *) i) == 0);
	test_loop_run(loop);
	for (i = 0; i < N_THREADS; i++)
		test_assert(pthread_join(th[i], NULL) == 0);

	test_assert(n_done == total_calls);
	if (n_failed || n_bad || n_wrong_thread)
		fprintf(stderr, "failed=%d bad=%d wrong_thread=%d\n", n_failed, n_bad, n_wrong_thread);
	test_assert(n_failed == 0 && n_bad == 0 && n_wrong_thread == 0);
	test_assert(n_unary == N_THREADS * N_ROUNDS + 1);
	/* every unary call of a worker had its header, and was told the response's */
	test_assert(atomic_load(&n_auth_ok) == N_THREADS * N_ROUNDS && atomic_load(&n_auth_bad) == 0);
	test_assert(atomic_load(&n_headers_seen) == N_THREADS * N_ROUNDS);
	test_assert(n_many == N_THREADS * N_ROUNDS && many_seen == 3 * n_many);
	test_assert(n_sum == N_THREADS * N_ROUNDS);
	test_assert(test_loop_close(loop) == 0);
	printf("threads (%s): ok\n", test_backend_name());
	return 0;
}
