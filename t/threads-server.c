/*
 * A thread safe server: the handlers hand each request to a pool of worker
 * threads, which answer through the response closure from there. The loop, the
 * server and a client run in the main thread.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

#define N_WORKERS 4
#define N_ROUNDS 40

/* trailers set from a worker thread, through a reference the handler took */
static atomic_int n_trailers_ok, n_trailers_bad;
/* the deadline and cancellation, read from the workers; the end, told on the loop */
static atomic_int n_deadline_ok, n_deadline_bad, n_cancel_bad, n_end_ok, n_end_bad;

/* ---- the worker pool ---- */

typedef struct Job Job;
struct Job {
	Job *next;
	int kind;			/* 0 hello, 1 many, 2 sum */
	int count;
	char name[48];
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
	ProtobufCPushStream *responses;	/* of kind 1 */
	ProtobufCGrpcServerCall *call;	/* of kind 0: referenced by the handler */
	char who[48];			/* the request's `x-who` header */
};

static pthread_mutex_t qmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qcv = PTHREAD_COND_INITIALIZER;
static Job *queue, *queue_tail;
static int stopping;

static void
enqueue(Job *j)
{
	pthread_mutex_lock(&qmu);
	if (queue_tail != NULL)
		queue_tail->next = j;
	else
		queue = j;
	queue_tail = j;
	pthread_cond_signal(&qcv);
	pthread_mutex_unlock(&qmu);
}

static void *
worker(void *arg)
{
	(void) arg;
	for (;;) {
		Job *j;
		int i;

		pthread_mutex_lock(&qmu);
		while (queue == NULL && !stopping)
			pthread_cond_wait(&qcv, &qmu);
		if (queue == NULL) {
			pthread_mutex_unlock(&qmu);
			return NULL;
		}
		j = queue;
		queue = j->next;
		if (queue == NULL)
			queue_tail = NULL;
		pthread_mutex_unlock(&qmu);

		/* answer from this thread; the closure is the library's */
		if (j->kind == 0) {
			Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
			char text[96];

			snprintf(text, sizeof text, "Hello, %s!", j->name);
			reply.message = text;
			if (j->call != NULL && j->who[0] != 0) {
				char echo[64];
				ProtobufCGrpcHeader t[1];
				uint64_t left;

				/* the deadline the client gave, and the call not cancelled */
				if (protobuf_c_grpc_server_call_remaining_ms(j->call, &left) == 1 &&
				    left > 0 && left <= 30000)
					atomic_fetch_add(&n_deadline_ok, 1);
				else
					atomic_fetch_add(&n_deadline_bad, 1);
				if (protobuf_c_grpc_server_call_is_cancelled(j->call))
					atomic_fetch_add(&n_cancel_bad, 1);

				snprintf(echo, sizeof echo, "%s!", j->who);
				t[0].name = "x-echo";
				t[0].value = echo;
				if (protobuf_c_grpc_server_call_set_trailers(j->call, 1, t) == 0)
					atomic_fetch_add(&n_trailers_ok, 1);
				else
					atomic_fetch_add(&n_trailers_bad, 1);
				/* once for a call */
				if (protobuf_c_grpc_server_call_set_trailers(j->call, 1, t) == 0)
					atomic_fetch_add(&n_trailers_bad, 1);
			}
			j->cl(&reply, NULL, j->d);
			if (j->call != NULL) {
				/* answered: the status is decided, no more trailers */
				if (protobuf_c_grpc_server_call_set_trailers(j->call, 0, NULL) == 0)
					atomic_fetch_add(&n_trailers_bad, 1);
				protobuf_c_grpc_server_call_unref(j->call);
			}
		} else if (j->kind == 1) {
			for (i = 1; i <= j->count; i++) {
				Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
				char text[32];

				snprintf(text, sizeof text, "#%d", i);
				reply.message = text;
				protobuf_c_push_stream_message(j->responses,
							       &reply.base);
			}
			protobuf_c_push_stream_end(j->responses);
		} else {
			Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
			char text[32];

			snprintf(text, sizeof text, "total=%d", j->count);
			reply.message = text;
			j->cl(&reply, NULL, j->d);
		}
		free(j);
	}
}

/* ---- the service (handlers run on the loop thread) ---- */

static pthread_t main_thread;
static Job *late_job;
static int finished;	/* the client is freed */
static int n_handler_wrong_thread;

static void
check_loop_thread(void)
{
	if (!pthread_equal(pthread_self(), main_thread))
		n_handler_wrong_thread++;
}

/* told, on the loop thread, when the call is over: the worker's answer ended it */
static void
on_server_end(const ProtobufCGrpcCallStatus *status, void *data)
{
	(void) data;
	check_loop_thread();
	atomic_fetch_add(status->code == PROTOBUF_C_ERROR_OK ? &n_end_ok : &n_end_bad, 1);
}

static Job *
new_job(int kind, const char *name, int count, Example__HelloReply__AsyncSvcClosure cl,
	void *d)
{
	Job *j = calloc(1, sizeof(*j));

	j->kind = kind;
	snprintf(j->name, sizeof j->name, "%s", name ? name : "");
	j->count = count;
	j->cl = cl;
	j->d = d;
	return j;
}

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	check_loop_thread();
	if (strcmp(req->name, "late") == 0) {
		/* parked: answered from a worker long after the connection and
		 * the server are gone */
		late_job = new_job(0, req->name, 0, cl, d);
		return;
	}
	{
		Job *j = new_job(0, req->name, 0, cl, d);
		ProtobufCGrpcServerCall *call = protobuf_c_grpc_current_call();
		const ProtobufCGrpcHeader *h;
		size_t n, i;

		test_assert(call != NULL);
		/* the headers of the request, read here; the call kept for the worker */
		h = protobuf_c_grpc_server_call_request_headers(call, &n);
		for (i = 0; i < n; i++)
			if (strcmp(h[i].name, "x-who") == 0)
				snprintf(j->who, sizeof j->who, "%s", h[i].value);
		j->call = protobuf_c_grpc_server_call_ref(call);
		test_assert(j->call == call);
		test_assert(protobuf_c_grpc_server_call_on_end(call, on_server_end, NULL) == 0);
		enqueue(j);
	}
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	Job *j = new_job(1, req->name, req->count, NULL, NULL);

	(void) s;
	check_loop_thread();
	j->responses = responses;
	enqueue(j);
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

	check_loop_thread();
	ss->total += ((const Example__HelloRequest *) m)->count;
}

static void
sum_end(ProtobufCPushStream *st)
{
	SumStream *ss = st->consumer_data;

	check_loop_thread();
	enqueue(new_job(2, "", ss->total, ss->cl, ss->d));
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

/* ---- the client ---- */

static TestLoop *loop;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *timer_io;
static void *finish_timer, *watchdog, *pump_timer;
static int issued, outstanding;
#define MAX_OUTSTANDING 45	/* calls past the stream limit fail */
static int n_done, n_failed, n_bad, n_hello, n_many_end, n_many_msgs, n_sum;
static const int total_calls = N_ROUNDS * 3;

static void
finish_cb(void *unused)
{
	(void) unused;
	finished = 1;
	protobuf_c_grpc_client_free(client);
	client = NULL;
	protobuf_c_grpc_server_free(server);
	server = NULL;
	timer_io->timer_free(timer_io, watchdog);
	timer_io->timer_free(timer_io, pump_timer);
	timer_io->timer_free(timer_io, finish_timer);
	timer_io->destroy(timer_io);
}

static atomic_int n_echo_ok, n_echo_bad, n_status_freed;

/* the trailers of a hello: x-echo is the name of the call, and `data` is it */
static void
on_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	size_t i;
	char want[64];

	if (info->kind == PROTOBUF_C_GRPC_HEADERS_INITIAL)
		return;
	snprintf(want, sizeof want, "%s!", (const char *) data);
	for (i = 0; i < info->n_headers; i++)
		if (strcmp(info->headers[i].name, "x-echo") == 0) {
			if (strcmp(info->headers[i].value, want) == 0)
				atomic_fetch_add(&n_echo_ok, 1);
			else
				atomic_fetch_add(&n_echo_bad, 1);
		}
}

static void
on_call_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	(void) status;
	free(data);		/* the per-call state: freed when the call is over */
	atomic_fetch_add(&n_status_freed, 1);
}

static void on_hello(const Example__HelloReply *r, const ProtobufCError *error,
		     void *d);
static void on_many(const Example__HelloReply *r, const ProtobufCError *error,
		    void *d);
static void on_sum(const Example__HelloReply *r, const ProtobufCError *error,
		   void *d);

static void
pump_cb(void *unused)
{
	(void) unused;
	while (issued < N_ROUNDS && outstanding + 3 <= MAX_OUTSTANDING) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		TestUp *in;
		char name[32];
		int k;

		snprintf(name, sizeof name, "c%d", issued++);
		req.name = name;
		{
			ProtobufCGrpcClientCaller caller;
			ProtobufCGrpcHeader h[1];

			h[0].name = "x-who";
			h[0].value = name;
			test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
			caller.request_headers = h;
			caller.n_request_headers = 1;
			caller.timeout_ms = 30000;
			caller.headers = on_headers;
			caller.status = on_call_status;
			caller.data = strdup(name);	/* this call's, freed by `status` */
			example__greeter__async_svc__say_hello(&caller.service, &req,
							       on_hello, NULL);
		}
		req.count = 3;
		example__greeter__async_svc__say_hello_many(svc, &req,
			test_responses(&example__hello_reply__descriptor,
				       (ProtobufCAsyncSvcClosure) on_many, NULL));
		in = test_up(&example__hello_request__descriptor);
		example__greeter__async_svc__collect(svc, in->stream, on_sum, NULL);
		for (k = 1; k <= 4; k++) {
			req.count = k;
			test_send(in, &req.base);
		}
		test_end(in);
		outstanding += 3;
	}
}

static ProtobufCGrpcIoSystem *keepalive_io;
static void *keepalive;

static void
keepalive_cb(void *unused)
{
	(void) unused;
	keepalive_io->timer_free(keepalive_io, keepalive);
	keepalive_io->destroy(keepalive_io);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "threads-server: timed out (%d of %d calls done)\n",
		n_done, total_calls);
	abort();
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) msg; (void) ud;
	if (finished)		/* the parked call, ended by the client's free */
		return;
	outstanding--;
	if (issued < N_ROUNDS)
		timer_io->timer_start(timer_io, pump_timer, 0);
	if (status != PROTOBUF_C_ERROR_OK) {
		if (n_failed++ < 3)
			fprintf(stderr, "failed: %s %s\n",
				protobuf_c_grpc_status_name(status), msg ? msg : "");
	}
	if (++n_done == total_calls)
		timer_io->timer_start(timer_io, finish_timer, 0);
}

static void
on_hello(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r == NULL)
		return;
	n_hello++;
	if (strncmp(r->message, "Hello, c", 8) != 0)
		n_bad++;
}

static void
on_many(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r == NULL)
		n_many_end++;
	else if (r->message[0] == '#')
		n_many_msgs++;
	else
		n_bad++;
}

static void
on_sum(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r == NULL)
		return;
	n_sum++;
	if (strcmp(r->message, "total=10") != 0)
		n_bad++;
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { NULL };
	Example__Greeter__AsyncSvc greeter =
		EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	pthread_t th[N_WORKERS];
	unsigned port = test_free_port();
	int i;

	main_thread = pthread_self();
	services[0] = &greeter.base;
	loop = test_loop_new();
	test_assert(loop != NULL);

	/* a system that cannot post cannot serve a thread safe server */
	{
		ProtobufCGrpcServerOptions bad = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
		ProtobufCGrpcIoSystem *real = test_loop_new_io(loop);
		ProtobufCGrpcIoSystem fake = *real;

		fake.post = NULL;
		bad.io = &fake;
		bad.thread_safe = true;
		test_assert(protobuf_c_grpc_server_try_new(&bad, NULL) == NULL);
		real->ref(real);
		real->destroy(real);
	}

	so.io = test_loop_new_io(loop);
	so.thread_safe = true;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.on_call_done = on_done;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client,
						  &example__greeter__svc_descriptor);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	finish_timer = timer_io->timer_new(timer_io, finish_cb, NULL);
	watchdog = timer_io->timer_new(timer_io, watchdog_cb, NULL);
	pump_timer = timer_io->timer_new(timer_io, pump_cb, NULL);
	timer_io->timer_start(timer_io, watchdog, 30000);

	for (i = 0; i < N_WORKERS; i++)
		test_assert(pthread_create(&th[i], NULL, worker, NULL) == 0);

	timer_io->timer_start(timer_io, pump_timer, 0);
	{
		Example__HelloRequest late = EXAMPLE__HELLO_REQUEST__INIT;

		late.name = "late";
		example__greeter__async_svc__say_hello(svc, &late, on_hello, NULL);
	}
	test_loop_run(loop);
	test_assert(late_job != NULL);	/* the handler holds its closure */
	enqueue(late_job);		/* answered by a worker, after the server is freed */

	pthread_mutex_lock(&qmu);
	stopping = 1;
	pthread_cond_broadcast(&qcv);
	pthread_mutex_unlock(&qmu);
	for (i = 0; i < N_WORKERS; i++)
		test_assert(pthread_join(th[i], NULL) == 0);

	/* the late response is posted to a loop that has finished: running the
	 * loop again delivers it, which releases the call and the I/O system */
	{
		ProtobufCGrpcIoSystem *io = test_loop_new_io(loop);

		io->ref(io);
		keepalive_io = io;
		keepalive = io->timer_new(io, keepalive_cb, NULL);
		io->timer_start(io, keepalive, 100);
		test_loop_run(loop);
	}

	test_assert(n_done == total_calls);
	test_assert(n_failed == 0 && n_bad == 0 && n_handler_wrong_thread == 0);
	test_assert(n_hello == N_ROUNDS && n_many_end == N_ROUNDS &&
	       n_many_msgs == 3 * N_ROUNDS && n_sum == N_ROUNDS);
	/* each hello: its request's header reached the handler, a worker set its
	 * trailers once (and could not set them again, or after the answer), and
	 * the client's callback heard them, and its `status` freed the call's data */
	test_assert(atomic_load(&n_trailers_ok) == N_ROUNDS && atomic_load(&n_trailers_bad) == 0);
	test_assert(atomic_load(&n_echo_ok) == N_ROUNDS && atomic_load(&n_echo_bad) == 0);
	test_assert(atomic_load(&n_deadline_ok) == N_ROUNDS && atomic_load(&n_deadline_bad) == 0 &&
		    atomic_load(&n_cancel_bad) == 0);
	test_assert(atomic_load(&n_end_ok) == N_ROUNDS && atomic_load(&n_end_bad) == 0);
	test_assert(atomic_load(&n_status_freed) >= N_ROUNDS);
	test_assert(test_loop_close(loop) == 0);
	printf("threads-server (%s): ok\n", test_backend_name());
	return 0;
}
