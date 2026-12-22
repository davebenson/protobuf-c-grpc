/*
 * Clients whose calls wait, and the loop they share (see
 * protobuf-c-grpc-synchronous.h).
 *
 * There is one event loop in the process, which belongs to no thread: a thread
 * that waits for something runs one iteration of it if no other thread is
 * doing so, and sleeps otherwise. All waiting is under the one mutex `mu`:
 * whatever changes what a thread may be waiting for does so under it and
 * broadcasts (waiter_changed()).
 */
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-poll.h"

typedef struct ProtobufCGrpc__Waiter ProtobufCGrpc__Waiter;
struct ProtobufCGrpc__Waiter {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	ProtobufCGrpcIoSystem *io;	/* set once, by shared_init() */
	bool driving;			/* some thread has the loop */
	size_t wanted;			/* threads that want it to themselves */
	bool kicked;			/* a wake-up of the loop is posted */
};

static ProtobufCGrpc__Waiter shared = {
	.mu = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER
};
static pthread_once_t shared_once = PTHREAD_ONCE_INIT;

/* so that the loop always has something to wait for */
#define IDLE_TIMER_MS (60 * 60 * 1000)

static void *idle_timer;

static void
idle_timeout(void *data)
{
	(void) data;
	shared.io->timer_start(shared.io, idle_timer, IDLE_TIMER_MS);
}

static void
shared_init(void)
{
	ProtobufCGrpcIoSystem *io =
		protobuf_c_grpc_io_system_try_new_poll(NULL, NULL);

	if (io == NULL)
		return;
	io->ref(io);		/* claims the creation reference: the loop's own */
	idle_timer = io->timer_new(io, idle_timeout, NULL);
	if (idle_timer == NULL)
		return;
	io->timer_start(io, idle_timer, IDLE_TIMER_MS);
	shared.io = io;
}

/* NULL if there is no loop (out of memory) */
static ProtobufCGrpc__Waiter *
shared_waiter(void)
{
	pthread_once(&shared_once, shared_init);
	return shared.io != NULL ? &shared : NULL;
}

static void
nothing(void *data)
{
	(void) data;
}

/*
 * With `mu` held: something that a thread may be waiting for has changed.
 * Sleeping threads are woken; and so is the loop, since the change may have
 * come from a timer or a posted function, after which the thread running it
 * would otherwise go on to wait for I/O.
 */
static void
waiter_changed(ProtobufCGrpc__Waiter *w)
{
	pthread_cond_broadcast(&w->cond);
	if (w->driving && !w->kicked) {
		w->kicked = true;
		if (w->io->post(w->io, nothing, NULL) != 0)
			w->kicked = false;
	}
}

/*
 * With `mu` held, wait for something to change: by running one iteration of
 * the loop, if that is up to us, or else by sleeping. The caller then looks
 * again at what it is waiting for.
 */
static void
waiter_step(ProtobufCGrpc__Waiter *w)
{
	if (w->driving || w->wanted > 0) {
		pthread_cond_wait(&w->cond, &w->mu);
		return;
	}
	w->driving = true;
	w->kicked = false;	/* one posted before ends this wait */
	pthread_mutex_unlock(&w->mu);
	protobuf_c_grpc__set_driving(true);
	w->io->run_once(w->io, -1);
	protobuf_c_grpc__set_driving(false);
	pthread_mutex_lock(&w->mu);
	w->driving = false;
	pthread_cond_broadcast(&w->cond);
}

/* Do what has been queued, such as a cancellation, if nobody else will. */
static void
waiter_flush(ProtobufCGrpc__Waiter *w)
{
	int i;

	pthread_mutex_lock(&w->mu);
	if (w->driving || w->wanted > 0) {
		pthread_mutex_unlock(&w->mu);
		return;
	}
	w->driving = true;
	pthread_mutex_unlock(&w->mu);
	protobuf_c_grpc__set_driving(true);
	for (i = 0; i < 3; i++)		/* post, then what that timed */
		w->io->run_once(w->io, 0);
	protobuf_c_grpc__set_driving(false);
	pthread_mutex_lock(&w->mu);
	w->driving = false;
	pthread_cond_broadcast(&w->cond);
	pthread_mutex_unlock(&w->mu);
}

/* Take the loop, to call what only the loop thread may. */
static void
waiter_enter(ProtobufCGrpc__Waiter *w)
{
	pthread_mutex_lock(&w->mu);
	w->wanted++;
	while (w->driving) {
		w->io->post(w->io, nothing, NULL);	/* end its wait */
		pthread_cond_wait(&w->cond, &w->mu);
	}
	w->wanted--;
	w->driving = true;
	pthread_mutex_unlock(&w->mu);
	protobuf_c_grpc__set_driving(true);
}

static void
waiter_leave(ProtobufCGrpc__Waiter *w)
{
	protobuf_c_grpc__set_driving(false);
	pthread_mutex_lock(&w->mu);
	w->driving = false;
	pthread_cond_broadcast(&w->cond);
	pthread_mutex_unlock(&w->mu);
}

/* ------------------------------------------------------------------ */
/* wakeups */

struct ProtobufCGrpcSyncWakeup {
	bool fired;			/* under shared.mu */
};

ProtobufCGrpcSyncWakeup *
protobuf_c_grpc_sync_wakeup_new(void)
{
	if (shared_waiter() == NULL)
		return NULL;
	return calloc(1, sizeof(ProtobufCGrpcSyncWakeup));
}

void
protobuf_c_grpc_sync_wakeup_free(ProtobufCGrpcSyncWakeup *wakeup)
{
	if (wakeup == NULL)
		return;
	/* a wakeup() may still be leaving its critical section */
	pthread_mutex_lock(&shared.mu);
	pthread_mutex_unlock(&shared.mu);
	free(wakeup);
}

void
protobuf_c_grpc_sync_wakeup(ProtobufCGrpcSyncWakeup *wakeup)
{
	pthread_mutex_lock(&shared.mu);
	wakeup->fired = true;
	waiter_changed(&shared);
	pthread_mutex_unlock(&shared.mu);
	/* `wakeup` is the waiting thread's, and may be gone now */
}

void
protobuf_c_grpc_wait_sync(ProtobufCGrpcSyncWakeup *wakeup)
{
	pthread_mutex_lock(&shared.mu);
	while (!wakeup->fired)
		waiter_step(&shared);
	wakeup->fired = false;
	pthread_mutex_unlock(&shared.mu);
}

/* ------------------------------------------------------------------ */
/* results */

static char out_of_memory[] = "out of memory";

/* The error that a call ended with, if the status says (see ProtobufCGrpcCallStatus). */
static const ProtobufCError *
status_error(const ProtobufCGrpcCallStatus *status)
{
	if (status->struct_size < offsetof(ProtobufCGrpcCallStatus, error) + sizeof status->error)
		return NULL;
	return status->error;
}

/* An error whose text is copied with malloc(), as the result's users free it;
 * left out if there is no memory for it. */
static ProtobufCSyncCallResult
result_error(ProtobufCErrorCode code, const char *message)
{
	ProtobufCSyncCallResult r;

	memset(&r, 0, sizeof r);
	r.error.code = code;
	if (message != NULL) {
		size_t n = strlen(message) + 1;
		char *copy = malloc(n);

		if (copy != NULL) {
			r.error.message = memcpy(copy, message, n);
			r.error.flags = PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED;
		}
	}
	return r;
}

/* ------------------------------------------------------------------ */
/* sync clients, and the service handles that call through them */

typedef struct SyncFace SyncFace;
struct SyncFace {
	ProtobufCSyncSvc base;	/* first */
	ProtobufCAsyncSvc *handle;	/* of the client, which owns it */
	SyncFace *next;
};

struct ProtobufCGrpcSyncClient {
	ProtobufCGrpcClient *client;
	SyncFace *faces;
};

static void face_invoke(ProtobufCSyncSvc *service,
			const ProtobufCSyncInvokeData *data);
static void caller_invoke(ProtobufCSyncSvc *service,
			  const ProtobufCSyncInvokeData *data);

ProtobufCGrpcSyncClient *
protobuf_c_grpc_sync_client_try_new(const ProtobufCGrpcSyncClientOptions *options,
				ProtobufCError *error)
{
	ProtobufCGrpcSyncClientOptions so;
	ProtobufCGrpcClientOptions o;
	ProtobufCGrpc__Waiter *w = shared_waiter();
	ProtobufCGrpcSyncClient *s;

	if (w == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot make the I/O system of the sync clients");
		return NULL;
	}
	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&so, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	memset(&o, 0, sizeof o);
	o.struct_size = sizeof o;
	o.host = so.host;
	o.port = so.port;
	o.server_name = so.server_name;
	o.authority = so.authority;
	o.secure_transport = so.secure_transport;
	o.max_message_size = so.max_message_size;
	o.default_timeout_ms = so.default_timeout_ms;
	o.initial_backoff_ms = so.initial_backoff_ms;
	o.max_backoff_ms = so.max_backoff_ms;
	o.connect_timeout_ms = so.connect_timeout_ms;
	o.on_call_done = so.on_call_done;
	o.user_data = so.user_data;
	o.credentials = so.credentials;
	o.allow_insecure_credentials = so.allow_insecure_credentials;
	o.observers = so.observers;
	o.n_observers = so.n_observers;
	o.max_buffered_bytes = so.max_buffered_bytes;
	o.max_connection_buffered_bytes = so.max_connection_buffered_bytes;
	o.keepalive_time_ms = so.keepalive_time_ms;
	o.keepalive_timeout_ms = so.keepalive_timeout_ms;
	o.keepalive_without_calls = so.keepalive_without_calls;
	o.user_agent = so.user_agent;
	o.compressors = so.compressors;
	o.n_compressors = so.n_compressors;
	o.compression = so.compression;
	o.compression_min_size = so.compression_min_size;
	o.status_registry = so.status_registry;
	o.io = w->io;
	o.thread_safe = true;
	s = calloc(1, sizeof(*s));
	if (s == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	waiter_enter(w);	/* taking a reference to the system is for the loop thread */
	s->client = protobuf_c_grpc_client_try_new(&o, error);
	if (s->client != NULL) {
		protobuf_c_grpc__client_set_sync(s->client);
		protobuf_c_grpc__client_set_max_pending(
			s->client, so.max_pending_streaming_responses);
	}
	waiter_leave(w);
	if (s->client == NULL) {
		free(s);
		return NULL;
	}
	return s;
}

ProtobufCGrpcSyncClient *
protobuf_c_grpc_sync_client_new(const ProtobufCGrpcSyncClientOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcSyncClient *client =
		protobuf_c_grpc_sync_client_try_new(options, &error);

	if (client == NULL)
		protobuf_c_grpc__fatal("sync_client_new", &error);
	return client;
}

static void
face_free_message(ProtobufCSyncSvc *service, ProtobufCMessage *message)
{
	(void) service;
	protobuf_c_grpc_message_copy_free(message, NULL);
}

/* a handle belongs to its client */
static void
face_destroy(ProtobufCSyncSvc *service)
{
	(void) service;
}

static SyncFace *
find_face(ProtobufCGrpcSyncClient *s, const ProtobufCSvcDescriptor *descriptor)
{
	SyncFace *face;

	for (face = s->faces; face != NULL; face = face->next)
		if (strcmp(face->base.descriptor->name, descriptor->name) == 0)
			break;
	return face;
}

ProtobufCSyncSvc *
protobuf_c_grpc_sync_client_try_add_service(
	ProtobufCGrpcSyncClient *s,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options,
	ProtobufCError *error)
{
	ProtobufCGrpc__Waiter *w = &shared;
	ProtobufCAsyncSvc *handle;
	SyncFace *face = NULL;

	if (s == NULL || descriptor == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"no client, or no descriptor");
		return NULL;
	}
	waiter_enter(w);
	/* the client refuses a service that conflicts with one it has */
	handle = protobuf_c_grpc_client_try_add_service(s->client, descriptor,
							 options, error);
	if (handle != NULL) {
		face = calloc(1, sizeof(*face));
		if (face == NULL) {
			protobuf_c_grpc__error_set(error,
				PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		} else {
			face->base.descriptor = descriptor;
			face->base.invoke = face_invoke;
			face->base.free_message = face_free_message;
			face->base.destroy = face_destroy;
			face->handle = handle;
			face->next = s->faces;
			s->faces = face;
		}
	}
	waiter_leave(w);
	return face != NULL ? &face->base : NULL;
}

ProtobufCSyncSvc *
protobuf_c_grpc_sync_client_add_service(
	ProtobufCGrpcSyncClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCSyncSvc *service =
		protobuf_c_grpc_sync_client_try_add_service(client, descriptor,
							     options, &error);

	if (service == NULL)
		protobuf_c_grpc__fatal("sync_client_add_service", &error);
	return service;
}

ProtobufCSyncSvc *
protobuf_c_grpc_sync_client_get_service(
	ProtobufCGrpcSyncClient *s,
	const ProtobufCSvcDescriptor *descriptor)
{
	ProtobufCGrpc__Waiter *w = &shared;
	SyncFace *face;

	if (s == NULL || descriptor == NULL || descriptor->name == NULL)
		return NULL;
	waiter_enter(w);
	face = find_face(s, descriptor);
	waiter_leave(w);
	return face != NULL ? &face->base : NULL;
}

void
protobuf_c_grpc_sync_client_free(ProtobufCGrpcSyncClient *s)
{
	ProtobufCGrpc__Waiter *w = &shared;
	bool finalized = false;

	if (s == NULL)
		return;
	waiter_enter(w);
	protobuf_c_grpc__client_set_finalized_flag(s->client, &finalized);
	protobuf_c_grpc_client_free(s->client);
	while (!finalized)
		w->io->run_once(w->io, 10);
	w->io->run_once(w->io, 0);	/* what freeing put off */
	waiter_leave(w);
	while (s->faces != NULL) {
		SyncFace *face = s->faces;

		s->faces = face->next;
		free(face);
	}
	free(s);
}

void
protobuf_c_grpc_sync_client_cancel(ProtobufCGrpcSyncClient *s,
				    int64_t call_id)
{
	protobuf_c_grpc_client_call_cancel(s->client, call_id);
	waiter_flush(&shared);
}

int
protobuf_c_grpc_sync_caller_init_sized(ProtobufCGrpcSyncCaller *caller,
					size_t struct_size,
					ProtobufCSyncSvc *handle)
{
	ProtobufCGrpc__Target t;

	if (caller == NULL || struct_size < sizeof(ProtobufCGrpcSyncCaller))
		return -1;
	memset(caller, 0, struct_size);
	if (handle == NULL || handle->invoke != face_invoke ||
	    protobuf_c_grpc__resolve(((SyncFace *) handle)->handle, &t) != 0)
		return -1;
	caller->service.descriptor = handle->descriptor;
	caller->service.invoke = caller_invoke;
	caller->service.free_message = face_free_message;
	caller->service.destroy = face_destroy;
	caller->struct_size = struct_size;
	caller->timeout_ms = t.timeout_ms;
	caller->handle = handle;
	return 0;
}

/* The client behind a handle or a caller, and the settings of the call. */
static int
sync_target(ProtobufCSyncSvc *service, ProtobufCGrpc__Target *t)
{
	if (service->invoke == face_invoke)
		return protobuf_c_grpc__resolve(((SyncFace *) service)->handle, t);
	if (service->invoke == caller_invoke) {
		ProtobufCGrpcSyncCaller caller;
		const ProtobufCGrpcSyncCaller *given =
			(const ProtobufCGrpcSyncCaller *) service;

		/* the program may have been built with a shorter struct */
		memset(&caller, 0, sizeof caller);
		memcpy(&caller, given, given->struct_size < sizeof caller
			? given->struct_size : sizeof caller);
		if (protobuf_c_grpc__resolve(
			    ((SyncFace *) caller.handle)->handle, t) != 0)
			return -1;
		t->timeout_ms = caller.timeout_ms;
		t->begin_call = caller.begin_call;
		t->begin_data = caller.data;
		t->status_func = caller.status;
		t->status_data = caller.data;
		t->request_headers = caller.request_headers;
		t->n_request_headers = caller.n_request_headers;
		t->headers_func = caller.headers;
		t->headers_data = caller.data;
		t->compression = caller.compression;
		t->retry = caller.retry;
		t->wait_for_ready = caller.wait_for_ready;
		return 0;
	}
	return -1;
}

/* ------------------------------------------------------------------ */
/* a unary call */

typedef struct {
	bool done;			/* under the waiter's mu */
	ProtobufCSyncCallResult result;
	ProtobufCGrpcStatusFunc status_func;	/* the caller's own */
	void *status_data;
} Unary;

static void
unary_response(const ProtobufCMessage *msg, const ProtobufCError *error,
	       void *data)
{
	Unary *u = data;

	(void) error;		/* the status says the same */
	if (msg != NULL)
		u->result.response =
			protobuf_c_grpc_message_copy(msg, NULL);
}

static void
unary_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	Unary *u = data;
	ProtobufCMessage *response = u->result.response;
	ProtobufCErrorCode code = status->code;
	const char *message = status->message;

	if (u->status_func != NULL)
		u->status_func(status, u->status_data);
	if (code == PROTOBUF_C_ERROR_OK && response == NULL) {
		code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		message = out_of_memory;
	}
	if (code == PROTOBUF_C_ERROR_OK) {
		u->result.error.code = code;
	} else {
		protobuf_c_grpc_message_copy_free(response, NULL);
		u->result = result_error(code, message);
		/* what the server said of the failure (a status, say), as far as it can be copied */
		if (status_error(status) != NULL)
			(void) protobuf_c_error_copy_details(&u->result.error, status_error(status));
	}
	pthread_mutex_lock(&shared.mu);
	u->done = true;
	waiter_changed(&shared);
	pthread_mutex_unlock(&shared.mu);
	/* `u` is the waiting thread's, and may be gone now */
}

static ProtobufCSyncCallResult
call_unary(ProtobufCGrpc__Target *t, unsigned method_index,
	   const ProtobufCMessage *input)
{
	ProtobufCAsyncInvokeData data;
	Unary u;

	memset(&u, 0, sizeof u);
	u.status_func = t->status_func;
	u.status_data = t->status_data;
	t->status_func = unary_status;
	t->status_data = &u;
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = method_index;
	data.input = input;
	data.closure = unary_response;
	data.closure_data = &u;
	protobuf_c_grpc__invoke(t, &data);
	pthread_mutex_lock(&shared.mu);
	while (!u.done)
		waiter_step(&shared);
	pthread_mutex_unlock(&shared.mu);
	return u.result;
}

/* ------------------------------------------------------------------ */
/* streaming calls */

/* how much of a stream of requests to queue before waiting for it to go */
#define SEND_AHEAD ((size_t) 64 * 1024)

typedef struct Pending Pending;
struct Pending {
	Pending *next;
	ProtobufCMessage *message;
};

/*
 * A streaming call.
 *
 * A stream of responses is written by the loop, into a queue that the caller
 * reads through a pull stream.
 *
 * A stream of requests is the caller's pull stream, `requests`, which the
 * library reads only on the caller's thread, writing what it gets to `up`, a
 * stream of the call's. The caller's thread alone touches those two pointers.
 *
 * All but the first few members are under the waiter's mu.
 */
typedef struct {
	ProtobufCGrpc__Waiter *waiter;
	ProtobufCGrpcClient *client;	/* not to be used once `finished` */
	size_t max_pending;
	ProtobufCGrpcBeginCallFunc begin_func;	/* the caller's own */
	void *begin_data;
	ProtobufCGrpcStatusFunc status_func;
	void *status_data;
	ProtobufCPullStream *requests;	/* NULL once closed */
	ProtobufCPushStream *up;	/* NULL once finished */
	unsigned refs;

	int64_t call_id;
	bool finished;			/* the outcome is in: */
	ProtobufCErrorCode code;
	char *text;
	ProtobufCError final;		/* its details only: the call's, copied (a status, say) */
	ProtobufCErrorCode failed;	/* or this went wrong here first */
	const char *failed_text;
	char *failed_copy;

	/* the responses */
	Pending *first, *last;
	size_t n_pending;
	bool paused;			/* the producer has been told so */
	bool closed;			/* nobody will read any more */
	ProtobufCMessage *response;	/* of a call with one */

	/* the requests */
	bool over;			/* the call wants no more */
	bool blocked;			/* get_message() said so */
	bool ready;			/* ready() since then */
	bool draining;			/* waiting for what is queued to go */
	size_t unsent;			/* the caller's thread's */
} Stream;

static void
stream_unref(Stream *s)
{
	ProtobufCGrpc__Waiter *w = s->waiter;
	bool last;

	pthread_mutex_lock(&w->mu);
	last = --s->refs == 0;
	pthread_mutex_unlock(&w->mu);
	if (!last)
		return;
	free(s->text);
	protobuf_c_error_clear(&s->final);
	free(s->failed_copy);
	protobuf_c_grpc_message_copy_free(s->response, NULL);
	free(s);
}

/* with mu held */
static void
stream_drop_pending(Stream *s)
{
	while (s->first != NULL) {
		Pending *p = s->first;

		s->first = p->next;
		protobuf_c_grpc_message_copy_free(p->message, NULL);
		free(p);
	}
	s->last = NULL;
	s->n_pending = 0;
}

static void
stream_begin(const ProtobufCGrpcBeginCallInfo *info, void *data)
{
	Stream *s = data;

	pthread_mutex_lock(&s->waiter->mu);
	s->call_id = info->call_id;
	pthread_mutex_unlock(&s->waiter->mu);
	if (s->begin_func != NULL)
		s->begin_func(info, s->begin_data);
}

/* ---- the loop's side ---- */

static void
queue_message(ProtobufCPushStream *push, const ProtobufCMessage *message)
{
	Stream *s = push->consumer_data;
	Pending *p = malloc(sizeof(*p));
	bool pause = false, fail = false;
	int64_t id;

	if (p != NULL) {
		p->next = NULL;
		p->message = protobuf_c_grpc_message_copy(message, NULL);
	}
	pthread_mutex_lock(&s->waiter->mu);
	id = s->call_id;
	if (s->closed || s->failed != PROTOBUF_C_ERROR_OK) {
		if (p != NULL) {
			protobuf_c_grpc_message_copy_free(p->message, NULL);
			free(p);
		}
	} else if (p == NULL || p->message == NULL) {
		/* a response left out would look like a whole answer */
		free(p);
		s->failed = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		s->failed_text = out_of_memory;
		fail = true;
	} else {
		if (s->last != NULL)
			s->last->next = p;
		else
			s->first = p;
		s->last = p;
		if (++s->n_pending >= s->max_pending && !s->paused)
			pause = s->paused = true;
	}
	waiter_changed(s->waiter);
	pthread_mutex_unlock(&s->waiter->mu);
	if (pause)
		protobuf_c_push_stream_pause(push, 1);
	if (fail)
		protobuf_c_grpc_client_call_cancel(s->client, id);
}

/* The call is over: how it ended, and what its error said (`error` may be NULL), of which what
 * can be copied is kept, as the reader of the stream is given it. */
static void
queue_finish(Stream *s, ProtobufCErrorCode code, const char *message, const ProtobufCError *error)
{
	char *text = message != NULL ? strdup(message) : NULL;
	ProtobufCError copy;

	protobuf_c_error_init(&copy);
	if (error != NULL)
		(void) protobuf_c_error_copy_details(&copy, error);	/* what does not fit is left out */
	pthread_mutex_lock(&s->waiter->mu);
	s->finished = true;
	s->code = code;
	s->text = text;
	s->final.details = copy.details;
	waiter_changed(s->waiter);
	pthread_mutex_unlock(&s->waiter->mu);
}

static void
queue_end(ProtobufCPushStream *push)
{
	queue_finish(push->consumer_data, PROTOBUF_C_ERROR_OK, NULL, NULL);
}

static void
queue_error(ProtobufCPushStream *push, const ProtobufCError *error)
{
	queue_finish(push->consumer_data, error->code, error->message, error);
}

static void
queue_destroy(ProtobufCPushStream *push)
{
	stream_unref(push->consumer_data);
}

/* ---- the requests ---- */

/* The cancel() of `up`: the call wants no more of them. */
static void
up_cancel(ProtobufCPushStream *up)
{
	Stream *s = up->producer_data;

	pthread_mutex_lock(&s->waiter->mu);
	s->over = true;
	waiter_changed(s->waiter);
	pthread_mutex_unlock(&s->waiter->mu);
}

/* The ready() of the caller's stream, from any thread. */
static void
requests_ready(ProtobufCPullStream *requests)
{
	Stream *s = requests->consumer_data;
	ProtobufCGrpc__Waiter *w = s->waiter;

	pthread_mutex_lock(&w->mu);
	s->ready = true;
	waiter_changed(w);
	pthread_mutex_unlock(&w->mu);
}

static void
requests_drained(void *data)
{
	Stream *s = data;

	pthread_mutex_lock(&s->waiter->mu);
	s->draining = false;
	waiter_changed(s->waiter);
	pthread_mutex_unlock(&s->waiter->mu);
	stream_unref(s);
}

/* Finish `up` (with end() only if all was sent), and close the caller's. */
static void
requests_close(Stream *s, bool complete)
{
	static const ProtobufCError cancelled =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
				      "cancelled");

	if (s->up != NULL) {
		if (complete)
			protobuf_c_push_stream_end(s->up);
		else
			protobuf_c_push_stream_error(s->up, &cancelled);
		s->up = NULL;
	}
	if (s->requests != NULL) {
		ProtobufCPullStream *requests = s->requests;

		s->requests = NULL;
		protobuf_c_pull_stream_close(requests);
	}
}

/* Something is wrong on this side: the call is cancelled, and says this. */
static void
requests_fail(Stream *s, ProtobufCErrorCode code, const char *message)
{
	pthread_mutex_lock(&s->waiter->mu);
	s->failed_copy = message != NULL ? strdup(message) : NULL;
	s->failed_text = s->failed_copy;
	s->failed = code != PROTOBUF_C_ERROR_OK ? code
						: PROTOBUF_C_ERROR_UNKNOWN;
	pthread_mutex_unlock(&s->waiter->mu);
	requests_close(s, false);
}

/* Take one request, if there is one and room for it, and send it. */
static void
requests_take(Stream *s)
{
	ProtobufCMessage *m;
	ProtobufCError error;
	size_t size;
	bool sent;

	switch (protobuf_c_pull_stream_get_message(s->requests, &m, &error)) {
	case PROTOBUF_C_PULL_MESSAGE:
		size = protobuf_c_message_get_packed_size(m);
		sent = protobuf_c_push_stream_message(s->up, m);
		protobuf_c_pull_stream_free_message(s->requests, m);
		if (!sent) {
			requests_fail(s, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				      "wrong request type");
			return;
		}
		s->unsent += size + 5;
		if (s->unsent < SEND_AHEAD)
			return;
		s->unsent = 0;
		pthread_mutex_lock(&s->waiter->mu);
		s->draining = true;
		s->refs++;
		pthread_mutex_unlock(&s->waiter->mu);
		if (protobuf_c_grpc__client_on_drained(
			    s->client, s->call_id, requests_drained, s) != 0)
			requests_drained(s);
		return;
	case PROTOBUF_C_PULL_BLOCKED:
		pthread_mutex_lock(&s->waiter->mu);
		s->blocked = true;
		pthread_mutex_unlock(&s->waiter->mu);
		return;
	case PROTOBUF_C_PULL_END:
		requests_close(s, true);
		return;
	case PROTOBUF_C_PULL_ERROR:
		requests_fail(s, error.code, error.message);
		return;
	}
}

/*
 * With mu held (and held again on return): move the requests along, if there
 * is anything to do about them now, which the result says.
 */
static bool
requests_pump(Stream *s)
{
	bool over;

	if (s->requests == NULL)
		return false;
	over = s->over || s->finished;
	if (!over && (s->draining || (s->blocked && !s->ready)))
		return false;
	s->blocked = false;
	s->ready = false;	/* a ready() from here on counts */
	pthread_mutex_unlock(&s->waiter->mu);
	if (over)
		requests_close(s, false);
	else
		requests_take(s);
	pthread_mutex_lock(&s->waiter->mu);
	return true;
}

/* ---- the caller's side of the responses ---- */

static ProtobufCPullResult
pull_get_message(ProtobufCPullStream *pull, ProtobufCMessage **message_out,
		 ProtobufCError *error_out)
{
	Stream *s = pull->producer_data;
	ProtobufCPullResult result;

	pthread_mutex_lock(&s->waiter->mu);
	/* one request each time, so that a flood of responses cannot keep
	 * them from being sent */
	requests_pump(s);
	for (;;) {
		if (s->first != NULL && s->failed == PROTOBUF_C_ERROR_OK) {
			Pending *p = s->first;
			bool resume = false;
			int64_t id = s->call_id;

			s->first = p->next;
			if (s->first == NULL)
				s->last = NULL;
			if (--s->n_pending <= s->max_pending / 2 && s->paused) {
				s->paused = false;
				resume = !s->finished;
			}
			pthread_mutex_unlock(&s->waiter->mu);
			if (resume)
				protobuf_c_grpc__client_set_paused(s->client,
								    id, false);
			*message_out = p->message;
			free(p);
			return PROTOBUF_C_PULL_MESSAGE;
		}
		if (s->finished && s->requests == NULL) {
			if (s->failed != PROTOBUF_C_ERROR_OK) {
				error_out->code = s->failed;
				error_out->message = s->failed_text;
			} else {
				error_out->code = s->code;
				error_out->message = s->text;
				error_out->details = s->final.details;	/* the stream's: released with it */
			}
			result = error_out->code == PROTOBUF_C_ERROR_OK
				? PROTOBUF_C_PULL_END : PROTOBUF_C_PULL_ERROR;
			break;
		}
		if (requests_pump(s))
			continue;
		if (!protobuf_c_grpc__client_is_foreign(s->client)) {
			/* waiting here would be waiting for ourselves */
			error_out->code = PROTOBUF_C_ERROR_FAILED_PRECONDITION;
			error_out->message = "cannot wait on the loop thread";
			result = PROTOBUF_C_PULL_ERROR;
			break;
		}
		waiter_step(s->waiter);
	}
	pthread_mutex_unlock(&s->waiter->mu);
	return result;
}

static void
pull_free_message(ProtobufCPullStream *pull, ProtobufCMessage *message)
{
	(void) pull;
	protobuf_c_grpc_message_copy_free(message, NULL);
}

/* The caller closes the stream. */
static void
pull_destroy(ProtobufCPullStream *pull)
{
	Stream *s = pull->producer_data;
	bool cancel;
	int64_t id;

	pthread_mutex_lock(&s->waiter->mu);
	s->closed = true;
	stream_drop_pending(s);
	cancel = !s->finished;
	id = s->call_id;
	pthread_mutex_unlock(&s->waiter->mu);
	if (cancel)
		protobuf_c_grpc_client_call_cancel(s->client, id);
	requests_close(s, false);
	if (cancel)
		waiter_flush(s->waiter);
	stream_unref(s);
}

/* A Stream with one reference, the caller's. NULL if out of memory. */
static Stream *
stream_new(ProtobufCGrpc__Waiter *waiter)
{
	Stream *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	s->waiter = waiter;
	s->refs = 1;
	return s;
}

/* The pull stream by which the caller reads `s`; closing it drops a
 * reference. NULL if out of memory. */
static ProtobufCPullStream *
stream_pull(Stream *s, const ProtobufCMessageDescriptor *output)
{
	ProtobufCPullStream *pull = protobuf_c_pull_stream_alloc(output, NULL);

	if (pull == NULL)
		return NULL;
	pull->get_message = pull_get_message;
	pull->free_message = pull_free_message;
	pull->producer_data = s;
	pull->producer_destroy = pull_destroy;
	return pull;
}

/* A stream that has nothing to say but why. */
static ProtobufCPullStream *
stream_refused(const ProtobufCMessageDescriptor *output,
	       ProtobufCErrorCode code, const char *message)
{
	ProtobufCPullStream *pull = NULL;
	Stream *s = stream_new(&shared);

	if (s == NULL)
		return NULL;
	pull = stream_pull(s, output);
	if (pull == NULL) {
		stream_unref(s);
		return NULL;
	}
	queue_finish(s, code, message, NULL);
	return pull;
}

/*
 * A Stream for a call of `m` that `t` describes: `t` is made to tell us the
 * call's ID, and, for a method with a stream of requests, `data` gets one to
 * be fed from `requests`. NULL if out of memory.
 */
static Stream *
stream_start(ProtobufCGrpc__Target *t, const ProtobufCSvcMethodDescriptor *m,
	     ProtobufCAsyncInvokeData *data, ProtobufCPullStream *requests)
{
	ProtobufCPushStream *up = NULL;
	Stream *s;

	if (requests != NULL) {
		up = protobuf_c_push_stream_alloc(m->input, NULL);
		if (up == NULL)
			return NULL;
	}
	s = stream_new(&shared);
	if (s == NULL) {
		if (up != NULL)
			protobuf_c_push_stream_free(up);
		return NULL;
	}
	s->client = t->client;
	s->max_pending = protobuf_c_grpc__client_max_pending(t->client);
	s->begin_func = t->begin_call;
	s->begin_data = t->begin_data;
	t->begin_call = stream_begin;
	t->begin_data = s;
	if (up != NULL) {
		up->cancel = up_cancel;
		up->producer_data = s;
		s->up = up;
		s->requests = requests;
		requests->ready = requests_ready;
		requests->consumer_data = s;
		data->requests = up;
	}
	return s;
}

/* A stream of responses for `s`: the caller's end, and the call's in `data`.
 * NULL if out of memory, and then nothing has changed. */
static ProtobufCPullStream *
stream_responses(Stream *s, const ProtobufCSvcMethodDescriptor *m,
		 ProtobufCAsyncInvokeData *data)
{
	ProtobufCPushStream *push = protobuf_c_push_stream_alloc(m->output,
								 NULL);
	ProtobufCPullStream *pull = push != NULL
		? stream_pull(s, m->output) : NULL;

	if (pull == NULL) {
		if (push != NULL)
			protobuf_c_push_stream_free(push);
		return NULL;
	}
	s->refs++;			/* the push stream's */
	push->message = queue_message;
	push->end = queue_end;
	push->error = queue_error;
	push->consumer_data = s;
	push->consumer_destroy = queue_destroy;
	data->responses = push;
	return pull;
}

/* A stream_start() whose call is not to be made after all. */
static void
stream_abandon(Stream *s)
{
	if (s->up != NULL) {
		protobuf_c_push_stream_free(s->up);
		s->up = NULL;
	}
	requests_close(s, false);
	stream_unref(s);
}

/*
 * A call with a stream of responses: with `input`, or with `requests`, which is
 * closed whatever happens.
 */
static ProtobufCPullStream *
call_for_stream(ProtobufCGrpc__Target *t, unsigned method_index,
		const ProtobufCMessage *input, ProtobufCPullStream *requests)
{
	const ProtobufCSvcMethodDescriptor *m =
		&t->handle->descriptor->methods[method_index];
	ProtobufCAsyncInvokeData data;
	ProtobufCPullStream *pull;
	Stream *s;

	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = method_index;
	data.input = input;
	s = stream_start(t, m, &data, requests);
	if (s == NULL) {
		if (requests != NULL)
			protobuf_c_pull_stream_close(requests);
		return NULL;
	}
	pull = stream_responses(s, m, &data);
	if (pull == NULL) {
		stream_abandon(s);
		return NULL;
	}
	protobuf_c_grpc__invoke(t, &data);
	return pull;
}

/* ---- a stream of requests and one response ---- */

static void
upload_response(const ProtobufCMessage *msg, const ProtobufCError *error,
		void *data)
{
	Stream *s = data;

	(void) error;		/* the status says the same */
	if (msg != NULL)
		s->response = protobuf_c_grpc_message_copy(msg, NULL);
}

static void
upload_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	Stream *s = data;

	if (s->status_func != NULL)
		s->status_func(status, s->status_data);
	if (status->code == PROTOBUF_C_ERROR_OK && s->response == NULL)
		queue_finish(s, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			     out_of_memory, NULL);
	else
		queue_finish(s, status->code, status->message, status_error(status));
}

static ProtobufCSyncCallResult
call_streaming_input(ProtobufCGrpc__Target *t, unsigned method_index,
		     ProtobufCPullStream *requests)
{
	const ProtobufCSvcMethodDescriptor *m =
		&t->handle->descriptor->methods[method_index];
	ProtobufCAsyncInvokeData data;
	ProtobufCSyncCallResult result;
	Stream *s;

	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = method_index;
	s = stream_start(t, m, &data, requests);
	if (s == NULL) {
		protobuf_c_pull_stream_close(requests);
		return result_error(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				    out_of_memory);
	}
	s->status_func = t->status_func;
	s->status_data = t->status_data;
	t->status_func = upload_status;
	t->status_data = s;
	data.closure = upload_response;
	data.closure_data = s;
	protobuf_c_grpc__invoke(t, &data);

	pthread_mutex_lock(&s->waiter->mu);
	while (!s->finished || s->requests != NULL)
		if (!requests_pump(s))
			waiter_step(s->waiter);
	pthread_mutex_unlock(&s->waiter->mu);

	if (s->failed != PROTOBUF_C_ERROR_OK) {
		result = result_error(s->failed, s->failed_text);
	} else if (s->code != PROTOBUF_C_ERROR_OK) {
		result = result_error(s->code, s->text);
		/* its details move to the result, which the caller clears */
		result.error.details = s->final.details;
		s->final.details = NULL;
	} else {
		memset(&result, 0, sizeof result);
		result.response = s->response;
		s->response = NULL;
	}
	stream_unref(s);
	return result;
}

/* ---- ProtobufCSyncSvc::invoke ---- */

static void
sync_invoke(ProtobufCSyncSvc *service, const ProtobufCSyncInvokeData *data)
{
	ProtobufCGrpc__Target t;
	const ProtobufCSvcMethodDescriptor *m;
	bool in, out;

	/* protobuf_c_sync_svc_invoke() has checked `data` against the
	 * method, and the service is one of ours */
	sync_target(service, &t);
	m = &t.handle->descriptor->methods[data->method_index];
	in = (t.handle->descriptor->methods[data->method_index].flags &
	      PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) != 0;
	out = (t.handle->descriptor->methods[data->method_index].flags &
	       PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) != 0;
	if (!protobuf_c_grpc__client_is_foreign(t.client)) {
		/* waiting here would be waiting for ourselves */
		static const char why[] = "cannot wait on the loop thread";

		if (in)
			protobuf_c_pull_stream_close(data->requests);
		if (out)
			*data->responses = stream_refused(m->output,
				PROTOBUF_C_ERROR_FAILED_PRECONDITION, why);
		else
			*data->result = result_error(
				PROTOBUF_C_ERROR_FAILED_PRECONDITION, why);
		return;
	}
	if (out)
		*data->responses = call_for_stream(&t, data->method_index,
						   data->input, data->requests);
	else if (in)
		*data->result = call_streaming_input(&t, data->method_index,
						     data->requests);
	else
		*data->result = call_unary(&t, data->method_index, data->input);
}

static void
face_invoke(ProtobufCSyncSvc *service, const ProtobufCSyncInvokeData *data)
{
	sync_invoke(service, data);
}

static void
caller_invoke(ProtobufCSyncSvc *service,
	      const ProtobufCSyncInvokeData *data)
{
	sync_invoke(service, data);
}
