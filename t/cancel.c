/*
 * protobuf_c_grpc_client_call_cancel() on calls in every state, and what
 * begin_call promises. Also: a call's deadline passes while the client is
 * still connecting.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

enum { M_SAY_HELLO };

static pthread_t main_thread;
static TestLoop *loop;
static Example__Greeter__AsyncSvc greeter;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client, *stuck, *slow_creds, *dead;
static ProtobufCGrpcIoSystem *timer_io;
static void *tick_timer, *free_timer, *watchdog;
static ProtobufCAsyncSvc *svc, *stuck_svc, *creds_svc, *dead_svc;
static atomic_int worker_done;
static int hellos_seen;		/* requests that reached SayHello */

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

	if (strcmp(req->name, "park-w") != 0)	/* these may be sent */
		hellos_seen++;
	if (strncmp(req->name, "park", 4) == 0) {
		test_assert(n_parked < MAX_PARKED);
		parked[n_parked].cl = cl;
		parked[n_parked++].d = d;
		/* the client goes while a thread is waiting for this one */
		if (strcmp(req->name, "park-free") == 0)
			timer_io->timer_start(timer_io, free_timer, 10);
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

/* ---- one call's record ---- */

enum { CANCEL_NEVER, CANCEL_AT_BEGIN, CANCEL_AT_REPLY, CANCEL_LATER };

typedef struct {
	int when;
	int begins, replies, ends, statuses;
	int in_cancel;		/* no callback may happen meanwhile */
	ProtobufCErrorCode code;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcSyncClient *sclient;	/* instead, for waiting calls */
	atomic_llong id;
} Record;

static void
cancel(Record *r)
{
	/* a waiting call's callbacks run on the waiting thread, which may well
	 * be busy with them as another cancels it */
	if (r->sclient == NULL)
		r->in_cancel = 1;
	if (r->sclient != NULL) {
		protobuf_c_grpc_sync_client_cancel(r->sclient,
						    atomic_load(&r->id));
		protobuf_c_grpc_sync_client_cancel(r->sclient,
						    atomic_load(&r->id));
		protobuf_c_grpc_sync_client_cancel(r->sclient, 0);
		protobuf_c_grpc_sync_client_cancel(r->sclient, 123456);
	} else {
		protobuf_c_grpc_client_call_cancel(r->client, atomic_load(&r->id));
		/* again, and for calls there are none of: harmless */
		protobuf_c_grpc_client_call_cancel(r->client, atomic_load(&r->id));
		protobuf_c_grpc_client_call_cancel(r->client, 0);
		protobuf_c_grpc_client_call_cancel(r->client, 123456);
		r->in_cancel = 0;
	}
}

static void
rec_begin(const ProtobufCGrpcBeginCallInfo *info, void *d)
{
	Record *r = d;
	int64_t call_id = info->call_id;

	test_assert(info->struct_size >= sizeof *info);
	test_assert(info->auth != NULL && info->auth->call_id == call_id);
	test_assert(info->auth->service == &example__greeter__svc_descriptor);
	test_assert(info->auth->method != NULL && info->auth->peer == NULL);
	/* on the thread making the call */
	test_assert(r->begins == 0 && r->replies == 0 && r->ends == 0 &&
		    r->statuses == 0);	/* it comes first */
	r->begins++;
	test_assert(call_id > 0);
	atomic_store(&r->id, call_id);
	if (r->when == CANCEL_AT_BEGIN)
		cancel(r);
}

static void
rec_reply(const Example__HelloReply *m, const ProtobufCError *error, void *d)
{
	Record *r = d;

	test_assert(m == NULL || error == NULL);

	test_assert(!r->in_cancel && r->begins == 1 && r->statuses == 0);
	if (m == NULL) {
		r->ends++;
		cancel(r);	/* too late to matter */
		return;
	}
	r->replies++;
	if (r->when == CANCEL_AT_REPLY && r->replies == 2)
		cancel(r);
}

static void
rec_status(const ProtobufCGrpcCallStatus *status, void *d)
{
	Record *r = d;

	test_assert(!r->in_cancel && r->begins == 1);
	r->statuses++;
	r->code = status->code;
	cancel(r);		/* too late */
}

static ProtobufCGrpcClient *
client_of(const ProtobufCAsyncSvc *handle);

static void
caller_for(ProtobufCGrpcClientCaller *caller, ProtobufCAsyncSvc *handle,
	   Record *r)
{
	test_assert(protobuf_c_grpc_client_caller_init(caller, handle) == 0);
	caller->begin_call = rec_begin;
	caller->status = rec_status;
	caller->data = r;
	r->client = client_of(handle);
}

static void
check(const Record *r, ProtobufCErrorCode code, int replies, int ends)
{
	if (r->code != code || r->replies != replies || r->ends != ends)
		fprintf(stderr, "cancel: %s, %d replies, %d ends\n",
			protobuf_c_grpc_status_name(r->code), r->replies,
			r->ends);
	test_assert(r->begins == 1 && r->statuses == 1);
	test_assert(r->code == code);
	test_assert(r->replies == replies && r->ends == ends);
}

static Record r_ok = { .when = CANCEL_NEVER },
	r_begin = { .when = CANCEL_AT_BEGIN },
	r_later = { .when = CANCEL_LATER },
	r_many = { .when = CANCEL_AT_REPLY },
	r_collect = { .when = CANCEL_LATER },
	r_stuck = { .when = CANCEL_LATER },
	r_stuck_deadline = { .when = CANCEL_NEVER },
	r_creds = { .when = CANCEL_LATER },
	r_dead = { .when = CANCEL_NEVER },
	r_backoff = { .when = CANCEL_AT_BEGIN },
	r_foreign = { .when = CANCEL_AT_BEGIN },
	r_sync = { .when = CANCEL_AT_BEGIN },
	r_worker = { .when = CANCEL_LATER },
	r_blocked = { .when = CANCEL_LATER };

static TestUp *collect_in;
static ProtobufCGrpcSyncClient *sclient;
static ProtobufCSyncSvc *ssvc;

static int64_t
creds_call_id(void)
{
	return atomic_load(&r_creds.id);
}

static ProtobufCGrpcClient *
client_of(const ProtobufCAsyncSvc *handle)
{
	return handle == svc ? client : handle == stuck_svc ? stuck :
	       handle == creds_svc ? slow_creds : dead;
}

static void
scaller_for(ProtobufCGrpcSyncCaller *caller, Record *r)
{
	test_assert(protobuf_c_grpc_sync_caller_init(caller, ssvc) == 0);
	caller->begin_call = rec_begin;
	caller->status = rec_status;
	caller->data = r;
	r->sclient = sclient;
}

static void
say_hello(ProtobufCAsyncSvc *handle, const char *name, Record *r,
	  uint64_t timeout_ms)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;

	req.name = (char *) name;
	caller_for(&caller, handle, r);
	caller.timeout_ms = timeout_ms;
	example__greeter__async_svc__say_hello(&caller.service, &req, rec_reply, r);
}

/* ---- an I/O system that never connects, and credentials that never come */

/* Connections to `stuck_port` never complete; the rest are the system's.  The
 * clients share the system, so it is the port that tells them apart. */
static unsigned stuck_port;
static int never_handle;
static int (*real_connect)(ProtobufCGrpcIoSystem *io, const char *host,
			   unsigned port,
			   void (*connected)(void *, void *, int), void *data,
			   void **handle);
static void (*real_cancel_connect)(ProtobufCGrpcIoSystem *io, void *handle);

static int
never_connect(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	      void (*connected)(void *, void *, int), void *data, void **handle)
{
	if (port != stuck_port)
		return real_connect(io, host, port, connected, data, handle);
	*handle = &never_handle;
	return 0;
}

static void
never_cancel_connect(ProtobufCGrpcIoSystem *io, void *handle)
{
	if (handle != &never_handle)
		real_cancel_connect(io, handle);
}

static int64_t creds_call_id(void);
static ProtobufCGrpcCredentialsDone held_done;
static void *held_done_data;

static void
held_creds_get(ProtobufCGrpcCallCredentials *self, ProtobufCGrpcIoSystem *io,
	       const ProtobufCGrpcAuthCallInfo *info,
	       ProtobufCGrpcCredentialsDone done, void *done_data)
{
	(void) self; (void) io;
	/* credentials learn which call this is */
	test_assert(info->call_id == creds_call_id());
	held_done = done;
	held_done_data = done_data;
}

static ProtobufCGrpcCallCredentials held_creds = { .get = held_creds_get };

/* ---- a waiting thread ---- */

static void *
worker(void *unused)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcSyncCaller caller;
	ProtobufCError error;
	Example__HelloReply *reply;
	(void) unused;

	say_hello(svc, "f", &r_foreign, 0);

	req.name = "s";
	scaller_for(&caller, &r_sync);
	reply = example__greeter__sync_svc__say_hello(&caller.service, &req,
						  &error);
	test_assert(error.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(reply == NULL);
	protobuf_c_error_clear(&error);

	/* cancel from this thread a call the loop may or may not have */
	say_hello(svc, "park-w", &r_worker, 0);
	usleep(20 * 1000);
	protobuf_c_grpc_client_call_cancel(client, atomic_load(&r_worker.id));

	/* and a call this thread is waiting for, from the loop thread */
	req.name = "park-w";
	scaller_for(&caller, &r_blocked);
	reply = example__greeter__sync_svc__say_hello(&caller.service, &req,
						  &error);
	test_assert(error.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(reply == NULL);
	protobuf_c_error_clear(&error);
	atomic_store(&worker_done, 1);
	return NULL;
}

/* ---- running it ---- */

static void
free_cb(void *unused)
{
	(void) unused;
}

static void
finish(void)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	int i;

	reply.message = "late";
	for (i = 0; i < n_parked; i++)
		parked[i].cl(&reply, NULL, parked[i].d);
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_client_free(stuck);
	protobuf_c_grpc_client_free(slow_creds);
	protobuf_c_grpc_client_free(dead);
	protobuf_c_grpc_server_free(server);
	timer_io->timer_free(timer_io, watchdog);
	timer_io->timer_free(timer_io, free_timer);
	timer_io->timer_free(timer_io, tick_timer);
	timer_io->destroy(timer_io);
}

static void
tick_cb(void *unused)
{
	static int ticks, backoff_tried;
	(void) unused;

	/* once things are under way, cancel from outside any call's callbacks */
	if (++ticks == 5) {
		cancel(&r_later);
		cancel(&r_collect);
		{
			Example__HelloRequest late = EXAMPLE__HELLO_REQUEST__INIT;

			/* dropped, and the end is no half-close */
			test_send(collect_in, &late.base);
		}
		test_end(collect_in);
		cancel(&r_stuck);
		cancel(&r_creds);
		test_assert(r_later.statuses == 0 && r_stuck.statuses == 0 &&
			    r_creds.statuses == 0);
	}
	if (ticks % 10 == 0 && atomic_load(&r_blocked.id) != 0)
		cancel(&r_blocked);
	if (!backoff_tried && r_dead.statuses == 1) {
		backoff_tried = 1;
		say_hello(dead_svc, "x", &r_backoff, 0);
		check(&r_backoff, PROTOBUF_C_ERROR_UNAVAILABLE, 0, 1);
	}
	if (ticks > 20 && backoff_tried && atomic_load(&worker_done) &&
	    r_ok.statuses && r_begin.statuses && r_later.statuses &&
	    r_many.statuses && r_collect.statuses && r_stuck.statuses &&
	    r_stuck_deadline.statuses && r_creds.statuses &&
	    r_foreign.statuses) {
		/* the credentials arrive after all: nothing must come of it */
		ProtobufCGrpcHeader h = { "authorization", "Bearer x" };

		held_done(held_done_data, PROTOBUF_C_ERROR_OK, NULL, 1, &h);
		finish();
	} else {
		timer_io->timer_start(timer_io, tick_timer, 10);
	}
}

static void
watchdog_cb(void *unused)
{
	(void) unused;
	fprintf(stderr, "cancel: timed out\n");
	abort();
}

static ProtobufCGrpcClient *
new_client(unsigned port, ProtobufCGrpcIoSystem *io,
	   ProtobufCGrpcCallCredentials *creds, ProtobufCAsyncSvc **service)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *c;

	co.host = "127.0.0.1";
	co.port = port;
	co.io = io;
	co.thread_safe = true;
	co.initial_backoff_ms = 60000;
	co.credentials = creds;
	co.allow_insecure_credentials = true;
	c = protobuf_c_grpc_client_new(&co);
	test_assert(c != NULL);
	*service = protobuf_c_grpc_client_get_service_or_die(c,
					&example__greeter__svc_descriptor);
	test_assert(*service != NULL);
	return c;
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpcClientCaller caller;
	ProtobufCGrpcIoSystem *stuck_io;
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

	client = new_client(port, test_loop_new_io(loop), NULL, &svc);
	stuck_port = test_free_port();
	stuck_io = test_loop_new_io(loop);
	real_connect = stuck_io->connect;
	real_cancel_connect = stuck_io->cancel_connect;
	stuck_io->connect = never_connect;
	stuck_io->cancel_connect = never_cancel_connect;
	stuck = new_client(stuck_port, stuck_io, NULL, &stuck_svc);
	slow_creds = new_client(port, test_loop_new_io(loop), &held_creds,
				&creds_svc);
	dead = new_client(test_free_port(), test_loop_new_io(loop), NULL,
			  &dead_svc);
	{
		ProtobufCGrpcSyncClientOptions sco =
			PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;

		sco.host = "127.0.0.1";
		sco.port = port;
		sclient = protobuf_c_grpc_sync_client_new(&sco);
		test_assert(sclient != NULL);
		ssvc = protobuf_c_grpc_sync_client_get_service_or_die(sclient,
					&example__greeter__svc_descriptor);
		test_assert(ssvc != NULL);
	}

	timer_io = test_loop_new_io(loop);
	timer_io->ref(timer_io);
	tick_timer = timer_io->timer_new(timer_io, tick_cb, NULL);
	free_timer = timer_io->timer_new(timer_io, free_cb, NULL);
	watchdog = timer_io->timer_new(timer_io, watchdog_cb, NULL);
	timer_io->timer_start(timer_io, watchdog, 30000);
	timer_io->timer_start(timer_io, tick_timer, 10);

	test_assert(protobuf_c_grpc_client_call_next_id(client) == 0);
	say_hello(svc, "ok", &r_ok, 0);
	say_hello(svc, "park-never-sent", &r_begin, 0);
	test_assert(r_begin.begins == 1 && r_begin.statuses == 0);
	say_hello(svc, "park", &r_later, 0);
	req.count = 5;
	caller_for(&caller, svc, &r_many);
	example__greeter__async_svc__say_hello_many(&caller.service, &req,
		replies_to((ProtobufCAsyncSvcClosure) rec_reply, &r_many));
	caller_for(&caller, svc, &r_collect);
	collect_in = test_up(&example__hello_request__descriptor);
	example__greeter__async_svc__collect(&caller.service, collect_in->stream,
				  rec_reply, &r_collect);
	say_hello(stuck_svc, "x", &r_stuck, 0);
	say_hello(stuck_svc, "x", &r_stuck_deadline, 30);
	say_hello(creds_svc, "x", &r_creds, 0);
	say_hello(dead_svc, "x", &r_dead, 0);

	test_assert(pthread_create(&th, NULL, worker, NULL) == 0);
	test_loop_run(loop);
	test_assert(pthread_join(th, NULL) == 0);
	protobuf_c_grpc_sync_client_free(sclient);

	check(&r_ok, PROTOBUF_C_ERROR_OK, 1, 0);
	check(&r_begin, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_later, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_many, PROTOBUF_C_ERROR_CANCELLED, 2, 1);
	check(&r_collect, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_stuck, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_stuck_deadline, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, 0, 1);
	check(&r_creds, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_dead, PROTOBUF_C_ERROR_UNAVAILABLE, 0, 1);
	check(&r_foreign, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	/* the waiting call has a closure of its own */
	check(&r_sync, PROTOBUF_C_ERROR_CANCELLED, 0, 0);
	check(&r_worker, PROTOBUF_C_ERROR_CANCELLED, 0, 1);
	check(&r_blocked, PROTOBUF_C_ERROR_CANCELLED, 0, 0);
	/* an ID kept after its call is over is harmless */
	test_assert(atomic_load(&r_ok.id) > 0 &&
		    atomic_load(&r_ok.id) != atomic_load(&r_later.id));
	test_assert(protobuf_c_grpc_client_call_next_id(NULL) == 0);
	/* only "ok" and "park": cancelled at the start means never sent */
	test_assert(hellos_seen == 2);
	test_assert(test_loop_close(loop) == 0);
	printf("cancel (%s): ok\n", test_backend_name());
	return 0;
}
