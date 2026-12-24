/*
 * The gRPC health service as a table (protobuf-c-grpc-health.h, docs/HEALTH.md).
 */
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-health.h"
#include "health.pb-c.h"
#include "health.svc.pb-c.h"

typedef struct Watcher Watcher;
typedef struct Entry Entry;

/* The service that the server has: it is the server's, and is there until the server is destroyed, which is some time after
 * the program frees the server; so it is not the table's, which the program may free at once. `health` is NULL once it has. */
typedef struct HealthSvc {
	Grpc__Health__V1__Health__AsyncSvc svc;	/* first */
	ProtobufCGrpcHealth *health;
	int refs;			/* the table's, and the server's */
} HealthSvc;

/* A service that is in the table, or that someone watches that is not (`present` false: it says SERVICE_UNKNOWN). */
struct Entry {
	char *name;
	bool present;
	ProtobufCGrpcHealthStatus status;
	Watcher *watchers;
	Entry *next;
};

/* One call of Watch. It outlives the table (it is the server's until its connection is closed), so it keeps its I/O system, and
 * the table lets go of it (`health` NULL) when it is freed. */
struct Watcher {
	ProtobufCGrpcHealth *health;
	Entry *entry;
	ProtobufCPushStream *responses;
	ProtobufCGrpcIoSystem *io;
	void *timer;			/* only to finish a cancelled stream from the loop, and not from inside the cancel */
	int last_sent;			/* the status that the client was last told; -1: none yet */
	bool cancelled;
	Watcher *next, **pprev;		/* those of the entry */
};

struct ProtobufCGrpcHealth {
	ProtobufCGrpcHealthOptions options;
	HealthSvc *hs;				/* registered with the server, if it is attached */
	ProtobufCGrpcServer *server;		/* NULL until attached */
	Entry *entries;
	bool shutting_down;
	size_t n_watchers;
};

static ProtobufCGrpcHealthStatus
effective(const ProtobufCGrpcHealth *h, const Entry *e)
{
	if (!e->present)
		return PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN;
	return h->shutting_down ? PROTOBUF_C_GRPC_HEALTH_NOT_SERVING : e->status;
}

static Entry *
find(const ProtobufCGrpcHealth *h, const char *name)
{
	Entry *e;

	for (e = h->entries; e != NULL; e = e->next)
		if (strcmp(e->name, name) == 0)
			return e;
	return NULL;
}

static Entry *
find_or_make(ProtobufCGrpcHealth *h, const char *name)
{
	Entry *e = find(h, name);

	if (e != NULL)
		return e;
	e = calloc(1, sizeof *e);
	if (e == NULL)
		return NULL;
	e->name = strdup(name);
	if (e->name == NULL) {
		free(e);
		return NULL;
	}
	e->next = h->entries;
	h->entries = e;
	return e;
}

/* A name that is not in the table and that nobody watches is not kept. */
static void
entry_maybe_free(ProtobufCGrpcHealth *h, Entry *e)
{
	Entry **p;

	if (e->present || e->watchers != NULL || e->name[0] == '\0')
		return;
	for (p = &h->entries; *p != NULL; p = &(*p)->next)
		if (*p == e) {
			*p = e->next;
			free(e->name);
			free(e);
			return;
		}
}

/* ---- Watch ---- */

static void
watcher_send(Watcher *w, ProtobufCGrpcHealthStatus status)
{
	Grpc__Health__V1__HealthCheckResponse r = GRPC__HEALTH__V1__HEALTH_CHECK_RESPONSE__INIT;

	if ((int) status == w->last_sent)
		return;			/* nothing to tell: it is what the client has */
	w->last_sent = (int) status;
	r.status = (Grpc__Health__V1__HealthCheckResponse__ServingStatus) status;
	protobuf_c_push_stream_message(w->responses, &r.base);
}

static void
watchers_tell(ProtobufCGrpcHealth *h, Entry *e)
{
	Watcher *w;
	ProtobufCGrpcHealthStatus now = effective(h, e);

	for (w = e->watchers; w != NULL; w = w->next)
		if (!w->cancelled)
			watcher_send(w, now);
}

static void
watcher_tick(void *arg)
{
	Watcher *w = arg;
	ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED, NULL);

	if (w->cancelled)
		protobuf_c_push_stream_error(w->responses, &error);	/* finishes the stream, which destroys the watcher */
}

static void
watcher_cancel(ProtobufCPushStream *responses)
{
	Watcher *w = responses->producer_data;

	/* the stream is to be finished, but not from in here: at once, from the loop */
	w->cancelled = true;
	w->io->timer_start(w->io, w->timer, 0);
}

static void
watcher_destroy(ProtobufCPushStream *responses)
{
	Watcher *w = responses->producer_data;
	ProtobufCGrpcIoSystem *io = w->io;

	if (w->health != NULL) {		/* the table is still there to forget it */
		*w->pprev = w->next;
		if (w->next != NULL)
			w->next->pprev = w->pprev;
		w->health->n_watchers--;
		entry_maybe_free(w->health, w->entry);
	}
	if (w->timer != NULL)
		io->timer_free(io, w->timer);
	free(w);
	if (io->ref != NULL && io->destroy != NULL)
		io->destroy(io);		/* our reference */
}

static void
health_watch(Grpc__Health__V1__Health__AsyncSvc *svc, const Grpc__Health__V1__HealthCheckRequest *req,
	     ProtobufCPushStream *responses)
{
	ProtobufCGrpcHealth *h = ((HealthSvc *) svc)->health;
	ProtobufCGrpcIoSystem *io;
	Entry *e;
	Watcher *w;
	ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");

	if (h == NULL) {			/* the table was freed: the server still has the service */
		ProtobufCError gone = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE, "the health table is gone");

		protobuf_c_push_stream_error(responses, &gone);
		return;
	}
	io = protobuf_c_grpc_server_io(h->server);
	e = find_or_make(h, req->service != NULL ? req->service : "");
	w = calloc(1, sizeof *w);
	if (e == NULL || w == NULL || io == NULL) {
		free(w);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	w->timer = io->timer_new(io, watcher_tick, w);
	if (w->timer == NULL) {
		free(w);
		protobuf_c_push_stream_error(responses, &error);
		return;
	}
	w->health = h;
	w->entry = e;
	w->responses = responses;
	w->io = io;
	w->last_sent = -1;
	if (io->ref != NULL)
		io->ref(io);			/* the stream may outlive the server */
	w->next = e->watchers;
	w->pprev = &e->watchers;
	if (e->watchers != NULL)
		e->watchers->pprev = &w->next;
	e->watchers = w;
	h->n_watchers++;
	responses->producer_data = w;
	responses->cancel = watcher_cancel;
	responses->producer_destroy = watcher_destroy;
	watcher_send(w, effective(h, e));	/* at once, and then at every change */
}

/* ---- Check ---- */

static void
health_check(Grpc__Health__V1__Health__AsyncSvc *svc, const Grpc__Health__V1__HealthCheckRequest *req,
	     Grpc__Health__V1__HealthCheckResponse__AsyncSvcClosure closure, void *closure_data)
{
	ProtobufCGrpcHealth *h = ((HealthSvc *) svc)->health;
	const Entry *e = h != NULL ? find(h, req->service != NULL ? req->service : "") : NULL;

	if (h == NULL) {
		ProtobufCError gone = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE, "the health table is gone");

		closure(NULL, &gone, closure_data);
	} else if (e == NULL || !e->present) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "unknown service");

		closure(NULL, &error, closure_data);
	} else {
		Grpc__Health__V1__HealthCheckResponse r = GRPC__HEALTH__V1__HEALTH_CHECK_RESPONSE__INIT;

		r.status = (Grpc__Health__V1__HealthCheckResponse__ServingStatus) effective(h, e);
		closure(&r, NULL, closure_data);
	}
}

/* ---- the table ---- */

static void
changed(ProtobufCGrpcHealth *h, const Entry *e, ProtobufCGrpcHealthStatus old_status, const char *reason)
{
	ProtobufCGrpcHealthStatus now = effective(h, e);

	if (now != old_status && h->options.changed != NULL)
		h->options.changed(h, e->name, old_status, now, reason, h->options.changed_data);
}

ProtobufCErrorCode
protobuf_c_grpc_health_set_status(ProtobufCGrpcHealth *health, const char *service, ProtobufCGrpcHealthStatus status)
{
	Entry *e;
	ProtobufCGrpcHealthStatus old_status;

	if (health == NULL || service == NULL)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	if (status != PROTOBUF_C_GRPC_HEALTH_SERVING && status != PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	e = find_or_make(health, service);
	if (e == NULL)
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	old_status = effective(health, e);
	e->present = true;
	e->status = status;
	changed(health, e, old_status, "set by the program");
	watchers_tell(health, e);
	return PROTOBUF_C_ERROR_OK;
}

void
protobuf_c_grpc_health_remove(ProtobufCGrpcHealth *health, const char *service)
{
	Entry *e;
	ProtobufCGrpcHealthStatus old_status;

	if (health == NULL || service == NULL || service[0] == '\0')
		return;
	e = find(health, service);
	if (e == NULL || !e->present)
		return;
	old_status = effective(health, e);
	e->present = false;
	changed(health, e, old_status, "removed");
	watchers_tell(health, e);
	entry_maybe_free(health, e);
}

ProtobufCGrpcHealthStatus
protobuf_c_grpc_health_get_status(const ProtobufCGrpcHealth *health, const char *service)
{
	const Entry *e = health != NULL && service != NULL ? find(health, service) : NULL;

	return e != NULL ? effective(health, e) : PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN;
}

void
protobuf_c_grpc_health_shutdown(ProtobufCGrpcHealth *health)
{
	Entry *e;

	if (health == NULL || health->shutting_down)
		return;
	health->shutting_down = true;
	/* every service says NOT_SERVING from here on: those that said SERVING are told of it, and so are their watchers */
	for (e = health->entries; e != NULL; e = e->next) {
		if (e->present)
			changed(health, e, e->status, "shutting down");
		watchers_tell(health, e);
	}
}

size_t
protobuf_c_grpc_health_n_watchers(const ProtobufCGrpcHealth *health)
{
	return health != NULL ? health->n_watchers : 0;
}

static void
hs_unref(HealthSvc *hs)
{
	if (--hs->refs == 0)
		free(hs);
}

/* the server destroys the service it took over */
static void
hs_destroy(ProtobufCAsyncSvc *svc)
{
	hs_unref((HealthSvc *) svc);
}

static void
server_shutdown_hook(ProtobufCGrpcServer *server, void *data)
{
	HealthSvc *hs = data;

	(void) server;
	protobuf_c_grpc_health_shutdown(hs->health);	/* (NULL if the table is gone) */
}

int
protobuf_c_grpc_health_attach(ProtobufCGrpcHealth *health, ProtobufCGrpcServer *server, ProtobufCError *error)
{
	HealthSvc *hs;

	if (health == NULL || server == NULL || health->server != NULL || protobuf_c_grpc_server_io(server) == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"a health table is attached once, to a server that has an I/O system");
		return -1;
	}
	hs = calloc(1, sizeof *hs);
	if (hs == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return -1;
	}
	hs->svc = (Grpc__Health__V1__Health__AsyncSvc) GRPC__HEALTH__V1__HEALTH__ASYNC_SVC_INIT(health_);
	hs->health = health;
	hs->svc.base.destroy = hs_destroy;
	hs->refs = 2;			/* the table's, and the server's: it is destroyed when the server is */
	{
		ProtobufCGrpcAddServiceOptions ao = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;

		ao.take_ownership = true;
		if (protobuf_c_grpc_server_try_add_service(server, &hs->svc.base, &ao, error) != 0) {
			free(hs);		/* the server did not take it */
			return -1;
		}
	}
	health->hs = hs;
	health->server = server;
	if (protobuf_c_grpc_server_add_shutdown_hook(server, server_shutdown_hook, hs) != 0) {
		/* (the service is there, and the table is attached; only the shutdown is not told of by itself) */
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory: the shutdown of the server will not be told to the health table");
		return -1;
	}
	return 0;
}

ProtobufCGrpcHealth *
protobuf_c_grpc_health_try_new(const ProtobufCGrpcHealthOptions *options, ProtobufCError *error)
{
	ProtobufCGrpcHealthOptions defaults = PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT;
	ProtobufCGrpcHealth *h;
	Entry *e;

	if (options == NULL)
		options = &defaults;
	if (options->struct_size < sizeof *options ||
	    (options->initial_status != PROTOBUF_C_GRPC_HEALTH_SERVING &&
	     options->initial_status != PROTOBUF_C_GRPC_HEALTH_NOT_SERVING)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad health options: they need struct_size and an initial status of SERVING or NOT_SERVING");
		return NULL;
	}
	h = calloc(1, sizeof *h);
	if (h == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	h->options = *options;
	e = find_or_make(h, "");
	if (e == NULL) {
		free(h);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	e->present = true;
	e->status = options->initial_status;
	return h;
}

ProtobufCGrpcHealth *
protobuf_c_grpc_health_new(const ProtobufCGrpcHealthOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcHealth *h = protobuf_c_grpc_health_try_new(options, &error);

	if (h == NULL)
		protobuf_c_grpc__fatal("health_new", &error);
	return h;
}

void
protobuf_c_grpc_health_free(ProtobufCGrpcHealth *health)
{
	Entry *e;

	if (health == NULL)
		return;
	/* the streams that are left finish themselves, from the loop (their consumers are the server's) */
	for (e = health->entries; e != NULL; e = e->next) {
		Watcher *w;

		for (w = e->watchers; w != NULL; w = w->next) {
			w->health = NULL;
			w->entry = NULL;
			w->cancelled = true;
			w->io->timer_start(w->io, w->timer, 0);
		}
	}
	while (health->entries != NULL) {
		e = health->entries;
		health->entries = e->next;
		free(e->name);
		free(e);
	}
	if (health->hs != NULL) {		/* the server's service stays, answering that the table is gone */
		health->hs->health = NULL;
		hs_unref(health->hs);
	}
	free(health);
}
