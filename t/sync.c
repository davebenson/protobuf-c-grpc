/*
 * ProtobufCGrpcClientCaller, ProtobufCGrpcSyncCaller and sync wakeups: the
 * loop and the server run in the main thread, and a worker thread makes the
 * waiting calls. A status callback must run exactly once for every call, on
 * the loop thread, after the last invocation of the response closure.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

enum { M_SAY_HELLO, M_SAY_HELLO_MANY, M_COLLECT };

static pthread_t main_thread;
static TestLoop *loop;
static Example__Greeter__AsyncSvc greeter;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client, *dead_client;
static ProtobufCGrpcSyncClient *sclient, *dead_sclient;
static ProtobufCGrpcIoSystem *timer_io;
static void *tick_timer, *watchdog;
static ProtobufCAsyncSvc *svc, *dead_svc;
static ProtobufCSyncSvc *ssvc, *dead_ssvc;
static atomic_int worker_done;
static atomic_int refused_in_callback;	/* what a call from a callback got */

/* ---- the service ---- */

/* calls of "park" are answered only at the end */
#define MAX_PARKED 8
static struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} parked[MAX_PARKED];
static int n_parked;

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];
	(void) s;

	if (strncmp(req->name, "park", 4) == 0) {
		test_assert(n_parked < MAX_PARKED);
		parked[n_parked].cl = cl;
		parked[n_parked++].d = d;
		return;
	}
	if (strcmp(req->name, "none") == 0) {
		cl(NULL, NULL, d);		/* no response: an error */
		return;
	}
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
	for (i = 0; i < req->count; i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = "again";
		protobuf_c_push_stream_message(responses, &reply.base);
	}
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} Stream;

static void
collect_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) st; (void) m;
}

static void
collect_end(ProtobufCPushStream *st)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	Stream *ss = st->consumer_data;

	reply.message = "collected";
	ss->cl(&reply, NULL, ss->d);
}

static void
collect_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	Stream *ss = st->consumer_data;

	ss->cl(NULL, error, ss->d);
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
	Stream *ss = calloc(1, sizeof(*ss));
	(void) s;
	test_assert(ss != NULL);
	ss->cl = cl;
	ss->d = d;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = collect_destroy;
}

static ProtobufCPushStream *
replies_to(ProtobufCAsyncSvcClosure func, void *data)
{
	return test_responses(&example__hello_reply__descriptor, func, data);
}

/* ---- asynchronous calls through a caller ---- */

typedef struct {
	int replies, ends;	/* closure calls with a message, and NULL */
	int statuses;
	ProtobufCErrorCode status;
	int replies_at_status, ends_at_status;
} Record;

static void
rec_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	Record *rec = d;

	test_assert(r == NULL || error == NULL);
	test_assert(pthread_equal(pthread_self(), main_thread));
	test_assert(rec->statuses == 0);	/* the status is last */
	if (r != NULL)
		rec->replies++;
	else
		rec->ends++;
}

static void
rec_status(const ProtobufCGrpcCallStatus *status, void *d)
{
	Record *rec = d;

	test_assert(pthread_equal(pthread_self(), main_thread));
	rec->statuses++;
	test_assert(status->struct_size >= sizeof *status);
	rec->status = status->code;
	rec->replies_at_status = rec->replies;
	rec->ends_at_status = rec->ends;
}

static Record r_unary, r_many, r_collect, r_none, r_timeout, r_dead, r_backoff,
	r_foreign, r_sync;

static void
check(const Record *r, ProtobufCErrorCode status, int replies, int ends)
{
	test_assert(r->statuses == 1);
	test_assert(r->status == status);
	test_assert(r->replies == replies && r->ends == ends);
	test_assert(r->replies_at_status == replies && r->ends_at_status == ends);
}

static void
caller_for(ProtobufCGrpcClientCaller *caller, ProtobufCAsyncSvc *handle,
	   Record *rec)
{
	test_assert(protobuf_c_grpc_client_caller_init(caller, handle) == 0);
	caller->status = rec_status;
	caller->data = rec;
}

/* each call's caller is gone (and scribbled on) before the call is over */
static void
start_async_calls(void)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;
	TestUp *in;

	req.name = "a";
	caller_for(&caller, svc, &r_unary);
	example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply, &r_unary);

	req.count = 3;
	caller_for(&caller, svc, &r_many);
	example__greeter__async_svc__say_hello_many(&caller.service, &req,
		replies_to((ProtobufCAsyncSvcClosure) rec_reply, &r_many));

	caller_for(&caller, svc, &r_collect);
	in = test_up(&example__hello_request__descriptor);
	example__greeter__async_svc__collect(&caller.service, in->stream, rec_reply,
				  &r_collect);
	test_send(in, &req.base);
	test_end(in);

	req.name = "none";
	caller_for(&caller, svc, &r_none);
	example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply, &r_none);

	req.name = "park";
	caller_for(&caller, svc, &r_timeout);
	caller.timeout_ms = 50;
	example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply,
				    &r_timeout);

	/* nothing listens there */
	caller_for(&caller, dead_svc, &r_dead);
	example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply, &r_dead);

	memset(&caller, 0xaa, sizeof caller);
}

/* ---- the waiting calls ---- */

static Example__HelloReply *
say(ProtobufCSyncSvc *service, const char *name, ProtobufCError *error)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = (char *) name;
	return example__greeter__sync_svc__say_hello(service, &req, error);
}

static void
expect(ProtobufCSyncSvc *service, const char *name, ProtobufCErrorCode status)
{
	ProtobufCError error;
	Example__HelloReply *r = say(service, name, &error);

	if (error.code != status)
		fprintf(stderr, "sync: status %s (%s), want %s\n",
			protobuf_c_grpc_status_name(error.code),
			error.message ? error.message : "",
			protobuf_c_grpc_status_name(status));
	test_assert(error.code == status);
	test_assert((r != NULL) == (status == PROTOBUF_C_ERROR_OK));
	protobuf_c_sync_svc_free_message(service, r);
	protobuf_c_error_clear(&error);
	test_assert(error.code == PROTOBUF_C_ERROR_OK && error.message == NULL);
}

/* the status callback of a waiting call runs on the thread that waits */
static void
sync_status(const ProtobufCGrpcCallStatus *status, void *d)
{
	Record *rec = d;

	rec->statuses++;
	test_assert(status->struct_size >= sizeof *status);
	rec->status = status->code;
}

/* an async call made to wait, with a wakeup */
static ProtobufCGrpcSyncWakeup *wakeup;

static void
wake_status(const ProtobufCGrpcCallStatus *status, void *d)
{
	rec_status(status, d);
	protobuf_c_grpc_sync_wakeup(wakeup);
}

static void *
worker(void *unused)
{
	ProtobufCGrpcSyncCaller caller;
	ProtobufCGrpcClientCaller acaller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCError error;
	Example__HelloReply *r;
	int i;
	(void) unused;

	for (i = 0; i < 20; i++) {
		char name[16], want[32];

		snprintf(name, sizeof name, "w%d", i);
		snprintf(want, sizeof want, "Hello, w%d!", i);
		r = say(ssvc, name, &error);
		test_assert(error.code == PROTOBUF_C_ERROR_OK);
		test_assert(r->base.descriptor == &example__hello_reply__descriptor);
		test_assert(strcmp(r->message, want) == 0);
		protobuf_c_sync_svc_free_message(ssvc, r);
	}

	r = say(ssvc, "none", &error);
	test_assert(error.code != PROTOBUF_C_ERROR_OK && r == NULL);
	protobuf_c_error_clear(&error);

	/* a caller's timeout applies, and its status has run on return */
	test_assert(protobuf_c_grpc_sync_caller_init(&caller, ssvc) == 0);
	caller.timeout_ms = 50;
	caller.status = sync_status;
	caller.data = &r_sync;
	expect(&caller.service, "park", PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	test_assert(r_sync.statuses == 1);
	test_assert(r_sync.status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);

	/* an async call, made to wait for by a wakeup */
	req.name = "f";
	wakeup = protobuf_c_grpc_sync_wakeup_new();
	test_assert(wakeup != NULL);
	caller_for(&acaller, svc, &r_foreign);
	acaller.status = wake_status;
	example__greeter__async_svc__say_hello(&acaller.service, &req, rec_reply,
				    &r_foreign);
	protobuf_c_grpc_wait_sync(wakeup);
	test_assert(r_foreign.statuses == 1);
	protobuf_c_grpc_sync_wakeup_free(wakeup);

	expect(dead_ssvc, "x", PROTOBUF_C_ERROR_UNAVAILABLE);

	/* only a sync client's handle can be wrapped */
	{
		Example__Greeter__SyncSvc mine;

		example__greeter__sync_svc_init(&mine, NULL);
		test_assert(protobuf_c_grpc_sync_caller_init(&caller,
							      &mine.base) == -1);
	}

	/* the handle is found again, and the service cannot be added twice */
	test_assert(protobuf_c_grpc_sync_client_get_service(sclient,
			&example__greeter__svc_descriptor) == ssvc);
	test_assert(protobuf_c_grpc_sync_client_try_add_service(sclient,
			&example__greeter__svc_descriptor, NULL, NULL) == NULL);

	atomic_store(&worker_done, 1);
	return NULL;
}

/* A call from a callback of the loop would wait for itself: refused. */
static void
call_done(const ProtobufCSvcMethodDescriptor *method,
	  const ProtobufCGrpcCallStatus *status, void *d)
{
	ProtobufCError error;
	Example__HelloReply *r;
	(void) method; (void) status; (void) d;

	r = say(ssvc, "inside", &error);
	if (r == NULL && error.code == PROTOBUF_C_ERROR_FAILED_PRECONDITION)
		atomic_store(&refused_in_callback, 1);
	protobuf_c_sync_svc_free_message(ssvc, r);
	protobuf_c_error_clear(&error);
}

/* ---- running it ---- */

static void
finish(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	int i;

	reply.message = "late";
	for (i = 0; i < n_parked; i++)
		parked[i].cl(&reply, NULL, parked[i].d);
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_client_free(dead_client);
	protobuf_c_grpc_server_free(server);
	timer_io->timer_free(timer_io, watchdog);
	timer_io->timer_free(timer_io, tick_timer);
	timer_io->destroy(timer_io);
}

static void
tick_cb(void *unused)
{
	static int backoff_tried;
	(void) unused;

	/* once the first attempt has failed, the next call fails at once */
	if (!backoff_tried && r_dead.statuses == 1) {
		Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
		ProtobufCGrpcClientCaller caller;

		backoff_tried = 1;
		req.name = "x";
		caller_for(&caller, dead_svc, &r_backoff);
		example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply,
					    &r_backoff);
		test_assert(r_backoff.statuses == 1);	/* before returning */
	}
	if (backoff_tried && atomic_load(&worker_done) && r_unary.statuses &&
	    r_many.statuses && r_collect.statuses && r_none.statuses &&
	    r_timeout.statuses && r_foreign.statuses)
		finish();
	else
		timer_io->timer_start(timer_io, tick_timer, 10);
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "sync: timed out\n");
	abort();
}

static ProtobufCGrpcClient *
new_client(unsigned port, ProtobufCAsyncSvc **service)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *c;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.thread_safe = true;
	co.initial_backoff_ms = 60000;
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	*service = protobuf_c_grpc_client_add_service(c,
					&example__greeter__svc_descriptor, NULL);
	test_assert(*service != NULL);
	return c;
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientCaller caller;
	pthread_t th;
	unsigned port = test_free_port();

	main_thread = pthread_self();
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);

	loop = test_loop_new();
	test_assert(loop != NULL);
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	client = new_client(port, &svc);
	dead_client = new_client(test_free_port(), &dead_svc);
	{
		ProtobufCGrpcSyncClientOptions sco =
			PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;

		sco.host = "127.0.0.1";
		sco.port = port;
		sco.on_call_done = call_done;
		sclient = protobuf_c_grpc_sync_client_new(&sco);
		test_assert(sclient != NULL);
		ssvc = protobuf_c_grpc_sync_client_add_service(sclient,
					&example__greeter__svc_descriptor, NULL);
		test_assert(ssvc != NULL);
		sco.on_call_done = NULL;
		sco.port = test_free_port();
		sco.initial_backoff_ms = 60000;
		dead_sclient = protobuf_c_grpc_sync_client_new(&sco);
		test_assert(dead_sclient != NULL);
		dead_ssvc = protobuf_c_grpc_sync_client_add_service(
			dead_sclient, &example__greeter__svc_descriptor, NULL);
		test_assert(dead_ssvc != NULL);
	}

	/* only a client's handle can be wrapped */
	test_assert(protobuf_c_grpc_client_caller_init(&caller, &greeter.base) == -1);
	test_assert(protobuf_c_grpc_client_service_set_timeout_ms(svc, 20000) == 0);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	test_assert(caller.timeout_ms == 20000);

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	tick_timer = timer_io->timer_new(timer_io, tick_cb, NULL);
	watchdog = timer_io->timer_new(timer_io, watchdog_cb, NULL);
	timer_io->timer_start(timer_io, watchdog, 30000);
	timer_io->timer_start(timer_io, tick_timer, 10);

	start_async_calls();
	test_assert(pthread_create(&th, NULL, worker, NULL) == 0);
	test_loop_run(loop);
	test_assert(pthread_join(th, NULL) == 0);
	protobuf_c_grpc_sync_client_free(dead_sclient);
	protobuf_c_grpc_sync_client_free(sclient);
	test_assert(atomic_load(&refused_in_callback));

	check(&r_unary, PROTOBUF_C_ERROR_OK, 1, 0);
	check(&r_many, PROTOBUF_C_ERROR_OK, 3, 1);
	check(&r_collect, PROTOBUF_C_ERROR_OK, 1, 0);
	test_assert(r_none.status != PROTOBUF_C_ERROR_OK);
	check(&r_none, r_none.status, 0, 1);
	check(&r_timeout, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, 0, 1);
	check(&r_dead, PROTOBUF_C_ERROR_UNAVAILABLE, 0, 1);
	check(&r_backoff, PROTOBUF_C_ERROR_UNAVAILABLE, 0, 1);
	check(&r_foreign, PROTOBUF_C_ERROR_OK, 1, 0);
	test_assert(test_loop_close(loop) == 0);
	printf("sync (%s): ok\n", test_backend_name());
	return 0;
}
