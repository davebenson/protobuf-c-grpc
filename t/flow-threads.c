/*
 * pause() and cancel() with producers on threads of their own: a handler of a
 * thread_safe server writing responses, and a caller of a thread_safe client
 * writing requests, while the loop runs on the main thread.
 */
#include "test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "loop-backend.h"
#include "free-port.h"

#define N_MESSAGES 600
#define GIVE_UP_AT 50		/* responses, for the cancelled call */

static char padding[16000];

/* what pause() and cancel(), on the loop thread, tell a producing thread */
typedef struct {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	int paused, cancelled, pauses;
	int count;
	ProtobufCPushStream *stream;
	pthread_t thread;
} Producer;

static void
producer_pause(ProtobufCPushStream *s, protobuf_c_boolean paused)
{
	Producer *p = s->producer_data;

	pthread_mutex_lock(&p->mu);
	p->paused = paused;
	p->pauses += paused != 0;
	pthread_cond_signal(&p->cond);
	pthread_mutex_unlock(&p->mu);
}

static void
producer_cancel(ProtobufCPushStream *s)
{
	Producer *p = s->producer_data;

	pthread_mutex_lock(&p->mu);
	p->cancelled = 1;
	pthread_cond_signal(&p->cond);
	pthread_mutex_unlock(&p->mu);
}

static void
producer_init(Producer *p, ProtobufCPushStream *stream, int count)
{
	pthread_mutex_init(&p->mu, NULL);
	pthread_cond_init(&p->cond, NULL);
	p->stream = stream;
	p->count = count;
	stream->pause = producer_pause;
	stream->cancel = producer_cancel;
	stream->producer_data = p;
}

/* wait while paused; true unless there is no more to be done */
static int
producer_may(Producer *p, int i)
{
	int cancelled;

	/* let the loop keep up, or all would be written before it looked */
	if (i % 8 == 7)
		usleep(200);
	pthread_mutex_lock(&p->mu);
	while (p->paused && !p->cancelled)
		pthread_cond_wait(&p->cond, &p->mu);
	cancelled = p->cancelled;
	pthread_mutex_unlock(&p->mu);
	return !cancelled;
}

/* ---- the server ---- */

static Producer responders[2];
static int n_responders;
static atomic_int responders_done;

static void *
respond(void *arg)
{
	Producer *p = arg;
	int i;

	for (i = 0; i < p->count && producer_may(p, i); i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = padding;
		protobuf_c_push_stream_message(p->stream, &reply.base);
	}
	protobuf_c_push_stream_end(p->stream);
	atomic_fetch_add(&responders_done, 1);	/* after what it posted */
	return NULL;
}

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s; (void) req;
	cl(NULL, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s,
		       const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	Producer *p = &responders[n_responders++];
	(void) s;

	producer_init(p, responses, req->count);
	test_assert(pthread_create(&p->thread, NULL, respond, p) == 0);
}

static int collected;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) st; (void) m;
	collected++;
}

static void
collect_end(ProtobufCPushStream *st)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	void **closure = st->consumer_data;

	reply.message = "done";
	((Example__HelloReply__AsyncSvcClosure) closure[0])(&reply, NULL, closure[1]);
}

static void
collect_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	void **closure = st->consumer_data;

	((Example__HelloReply__AsyncSvcClosure) closure[0])(NULL, error, closure[1]);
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
	void **closure = malloc(2 * sizeof(*closure));
	(void) s;

	closure[0] = (void *) cl;
	closure[1] = d;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = closure;
	requests->consumer_destroy = collect_destroy;
}

/* ---- the client ---- */

static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCGrpcIoSystem *timer_io;
static ProtobufCAsyncSvc *svc;
static int outcomes;
static int whole_got, whole_ended, part_got, part_failed, uploaded;
static ProtobufCPushStream *part_stream;
static Producer uploader;

static void
finished_one(void)
{
	outcomes++;
}

/*
 * Free it all once the calls are over and the handlers' threads are done: what
 * they post does not by itself keep the loop running.
 */
static void *tick;
static int ticks;

static void
tick_cb(void *unused)
{
	(void) unused;
	if (++ticks > 8000) {
		fprintf(stderr, "flow-threads: timed out (%d, %d, %d, %d)\n",
			whole_got, part_got, collected, outcomes);
		abort();
	}
	if (outcomes < 3 || atomic_load(&responders_done) < 2) {
		timer_io->timer_start(timer_io, tick, 5);
		return;
	}
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_server_free(server);
	timer_io->timer_free(timer_io, tick);
	timer_io->destroy(timer_io);
}

static void
reply_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	(void) m;
	if (s->consumer_data == &whole_got) {
		whole_got++;
	} else if (++part_got == GIVE_UP_AT) {
		protobuf_c_push_stream_cancel(s);
	}
}

static void
reply_end(ProtobufCPushStream *s)
{
	test_assert(s->consumer_data == &whole_got);
	whole_ended = 1;
	finished_one();
}

static void
reply_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	test_assert(s->consumer_data == &part_got);
	test_assert(error->code == PROTOBUF_C_ERROR_CANCELLED);
	part_failed = 1;
	finished_one();
}

static void
call_many(int count, int *got)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCPushStream *r = protobuf_c_push_stream_alloc(
		&example__hello_reply__descriptor, NULL);

	r->message = reply_message;
	r->end = reply_end;
	r->error = reply_error;
	r->consumer_data = got;
	req.count = count;
	example__greeter__async_svc__say_hello_many(svc, &req, r);
}

static void
on_collected(const Example__HelloReply *r, const ProtobufCError *error,
	     void *d)
{
	(void) d;
	test_assert(r != NULL && error == NULL);
	uploaded = 1;
	finished_one();
}

static void *
upload(void *arg)
{
	Producer *p = &uploader;
	int i;
	(void) arg;

	producer_init(p, protobuf_c_push_stream_alloc(
			&example__hello_request__descriptor, NULL),
		      N_MESSAGES);
	example__greeter__async_svc__collect(svc, p->stream, on_collected, NULL);
	for (i = 0; i < p->count && producer_may(p, i); i++) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

		req.name = padding;
		protobuf_c_push_stream_message(p->stream, &req.base);
	}
	protobuf_c_push_stream_end(p->stream);
	return NULL;
}

int
main(void)
{
	Example__Greeter__AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	TestLoop *loop = test_loop_new();
	unsigned port = test_free_port();
	pthread_t uploading;
	int i;

	memset(padding, 'x', sizeof padding - 1);
	test_assert(loop != NULL);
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
	co.thread_safe = true;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client,
					&example__greeter__svc_descriptor);
	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	tick = timer_io->timer_new(timer_io, tick_cb, NULL);
	timer_io->timer_start(timer_io, tick, 5);

	call_many(N_MESSAGES, &whole_got);
	call_many(1000000, &part_got);
	test_assert(pthread_create(&uploading, NULL, upload, NULL) == 0);
	test_loop_run(loop);

	test_assert(pthread_join(uploading, NULL) == 0);
	for (i = 0; i < n_responders; i++)
		test_assert(pthread_join(responders[i].thread, NULL) == 0);
	test_assert(n_responders == 2);
	test_assert(whole_got == N_MESSAGES && whole_ended);
	test_assert(part_failed && part_got == GIVE_UP_AT);
	test_assert(responders[0].cancelled + responders[1].cancelled == 1);
	test_assert(uploaded && collected == N_MESSAGES);
	test_assert(uploader.pauses > 0);
	test_assert(responders[0].pauses + responders[1].pauses > 0);
	test_assert(test_loop_close(loop) == 0);
	printf("flow-threads (%s): ok, paused %d, %d, %d times\n",
	       test_backend_name(), responders[0].pauses, responders[1].pauses,
	       uploader.pauses);
	return 0;
}
