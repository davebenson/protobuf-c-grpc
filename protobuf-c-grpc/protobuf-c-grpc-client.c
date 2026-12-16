/*
 * The client "channel": creation, lazy connect, queued calls,
 * reconnect and backoff on top of the pluggable I/O and TLS interfaces.
 */
#include <stdbool.h>
#include <pthread.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

#define DEFAULT_MAX_PENDING 16

#define DEFAULT_BACKOFF_INITIAL_MS 1000u
#define DEFAULT_BACKOFF_MAX_MS 120000u
#define DEFAULT_CONNECT_TIMEOUT_MS 20000u

/* ------------------------------------------------------------------ */
/* creation */

static char *
dup_or_null(const char *s)
{
	size_t n;
	char *r;

	if (s == NULL)
		return NULL;
	n = strlen(s) + 1;
	r = malloc(n);
	if (r != NULL)
		memcpy(r, s, n);
	return r;
}

/* ------------------------------------------------------------------ */
/* the client */

enum { C_IDLE, C_CONNECTING, C_READY, C_BACKOFF };

struct Op;

struct ProtobufCGrpcClient {
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	ProtobufCGrpcCallCredentials *credentials;
	char *host;
	unsigned port;
	char *server_name;
	char *authority;
	char *scheme;
	char *user_agent;			/* as sent */
	const ProtobufCGrpcCompressor **compressors;	/* a copy */
	ProtobufCGrpc__AcceptState accept;	/* what the server accepts, learned */
	ProtobufCGrpcConnOptions options;	/* authority/scheme filled in */
	uint64_t backoff_initial_ms, backoff_max_ms, connect_timeout_ms;
	uint64_t backoff_ms;			/* the current backoff delay */
	ProtobufCGrpc__Failure last_failure;	/* what the last attempt died of */

	int state;
	ProtobufCGrpcConn *conn;		/* while CONNECTING or READY */
	ConnPump *pump;
	void *connect_handle;
	void *connect_timer, *backoff_timer, *hook;
	void *call_timer;	/* call deadlines while there is no stream */
	size_t pending_closes;			/* pumps still closing */
	ConnPump *draining;	/* connections finishing their last calls */
	atomic_int_least64_t last_call_id;
	ProtobufCGrpc__IdMap calls;	/* under way, whatever connection */

	ProtobufCAsyncSvc **handles;
	size_t n_handles;
	ProtobufCGrpcObservers obs;	/* statistics and the program's observers */
	ProtobufCGrpcValidatorFactory **vfactories;	/* the options' (copied) */
	size_t n_vfactories;
	bool shutting_down;

	/* thread_safe clients: calls from other threads are posted to the
	 * loop. `mu` guards the two fields below, the only state that other
	 * threads touch. */
	bool thread_safe;
	/* calls posted and not yet run, by ID: their Ops; under `mu` */
	ProtobufCGrpc__IdMap queued;
	pthread_t home;			/* the thread that created the client */
	/* a ProtobufCGrpcSyncClient's: the loop thread is whichever one is
	 * running the loop just now, not `home` */
	bool sync;
	bool *finalized;		/* set as the client goes, if asked */
	size_t max_pending;		/* responses a waiting call queues */
	pthread_mutex_t mu;
	size_t pending_posts;		/* posted, not yet run */
	bool accepting;			/* 0 once client_free() has begun */
};

ProtobufCGrpcObservers *
protobuf_c_grpc__client_obs(ProtobufCGrpcClient *client)
{
	return &client->obs;
}

ProtobufCGrpcStats *
protobuf_c_grpc_client_get_stats(ProtobufCGrpcClient *client)
{
	if (client == NULL || client->obs.stats == NULL)
		return NULL;
	return client->obs.stats->get_stats(client->obs.stats);
}

void
protobuf_c_grpc_client_free_stats(ProtobufCGrpcClient *client,
				   ProtobufCGrpcStats *stats)
{
	if (client != NULL && client->obs.stats != NULL && stats != NULL)
		client->obs.stats->free_stats(client->obs.stats, stats);
}

const ProtobufCGrpcConnOptions *
protobuf_c_grpc__client_options(const ProtobufCGrpcClient *client)
{
	return &client->options;
}

ProtobufCGrpcCallCredentials *
protobuf_c_grpc__client_credentials(const ProtobufCGrpcClient *client)
{
	return client->credentials;
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc__client_io(const ProtobufCGrpcClient *client)
{
	return client->io;
}

ProtobufCGrpcClient *
protobuf_c_grpc_client_new(const ProtobufCGrpcClientOptions *options)
{
	ProtobufCGrpcClientOptions o;
	ProtobufCGrpcClient *c;
	char text[300];

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0)
		return NULL;
	if (o.io == NULL || o.host == NULL)
		return NULL;
	if (o.thread_safe && o.io->post == NULL)
		return NULL;
	/* credentials would travel in the clear */
	if (o.credentials != NULL && o.credentials->get == NULL)
		return NULL;
	if (o.credentials != NULL && o.secure_transport == NULL &&
	    !o.allow_insecure_credentials)
		return NULL;
	c = calloc(1, sizeof(*c));
	if (c == NULL)
		return NULL;
	if (o.thread_safe && pthread_mutex_init(&c->mu, NULL) != 0) {
		free(c);
		return NULL;
	}
	c->thread_safe = o.thread_safe != 0;
	{
		/* the target of gRPC's naming: dns:///host:port, or unix:path */
		const char *unix_path = protobuf_c_grpc_io_unix_path(o.host);

		if (unix_path != NULL)
			snprintf(text, sizeof text, "unix:%s", unix_path);
		else if (strchr(o.host, ':') != NULL)	/* an IPv6 literal */
			snprintf(text, sizeof text, "dns:///[%s]:%u", o.host, o.port);
		else
			snprintf(text, sizeof text, "dns:///%s:%u", o.host, o.port);
	}
	if (protobuf_c_grpc__obs_init(&c->obs, false, o.stats_factory, o.stats_factories,
				      o.n_stats_factories, o.observers, o.n_observers,
				      text) != 0) {
		if (c->thread_safe)
			pthread_mutex_destroy(&c->mu);
		free(c);
		return NULL;
	}
	c->obs.get_tracer = o.get_optional_tracer;
	c->obs.release_tracer = o.release_tracer;
	c->obs.tracer_data = o.tracer_data;
	c->home = pthread_self();
	c->accepting = true;
	c->host = dup_or_null(o.host);
	c->port = o.port;
	/* a socket has no name to verify or to say: "localhost", as gRPC does */
	c->server_name = dup_or_null(o.server_name != NULL ? o.server_name
				     : protobuf_c_grpc_io_unix_path(o.host) != NULL
				       ? "localhost" : o.host);
	c->scheme = dup_or_null(o.secure_transport != NULL ? "https" : "http");
	if (o.authority != NULL) {
		c->authority = dup_or_null(o.authority);
	} else if (protobuf_c_grpc_io_unix_path(o.host) != NULL) {
		c->authority = dup_or_null("localhost");
	} else {
		snprintf(text, sizeof text, "%s:%u", o.host, o.port);
		c->authority = dup_or_null(text);
	}
	if (o.user_agent != NULL && o.user_agent[0] != '\0') {
		size_t n = strlen(o.user_agent) + sizeof " protobuf-c-grpc";

		c->user_agent = malloc(n);
		if (c->user_agent != NULL)
			snprintf(c->user_agent, n, "%s protobuf-c-grpc", o.user_agent);
	} else {
		c->user_agent = dup_or_null("protobuf-c-grpc");
	}
	if (o.n_compressors > 0) {
		c->compressors = malloc(o.n_compressors * sizeof *c->compressors);
		if (c->compressors != NULL)
			memcpy(c->compressors, o.compressors,
			       o.n_compressors * sizeof *c->compressors);
	}
	if (o.n_validator_factories > 0 && o.validator_factories != NULL) {
		c->vfactories = malloc(o.n_validator_factories * sizeof *c->vfactories);
		if (c->vfactories != NULL) {
			memcpy(c->vfactories, o.validator_factories,
			       o.n_validator_factories * sizeof *c->vfactories);
			c->n_vfactories = o.n_validator_factories;
		}
	}
	if (c->host == NULL || c->server_name == NULL || c->scheme == NULL ||
	    c->authority == NULL || c->user_agent == NULL ||
	    (o.n_compressors > 0 && c->compressors == NULL) ||
	    (o.n_validator_factories > 0 && (o.validator_factories == NULL || c->vfactories == NULL))) {
		/* io and secure_transport stay with the caller */
		free(c->vfactories);
		free(c->compressors);
		free(c->user_agent);
		free(c->host);
		free(c->server_name);
		free(c->scheme);
		free(c->authority);
		protobuf_c_grpc__obs_free(&c->obs);
		if (c->thread_safe)
			pthread_mutex_destroy(&c->mu);
		free(c);
		return NULL;
	}
	c->options.struct_size = sizeof c->options;
	c->options.max_message_size = o.max_message_size;
	c->options.default_timeout_ms = o.default_timeout_ms;
	c->options.on_call_done = o.on_call_done;
	c->options.keepalive_time_ms = o.keepalive_time_ms;
	c->options.keepalive_timeout_ms = o.keepalive_timeout_ms;
	c->options.keepalive_without_calls = o.keepalive_without_calls;
	c->options.user_data = o.user_data;
	c->options.authority = c->authority;
	c->options.scheme = c->scheme;
	c->options.user_agent = c->user_agent;
	c->options.compressors = c->compressors;
	c->options.n_compressors = o.n_compressors;
	c->options.compression = o.compression;
	c->options.compression_min_size = o.compression_min_size;
	c->backoff_initial_ms = o.initial_backoff_ms ? o.initial_backoff_ms
		: DEFAULT_BACKOFF_INITIAL_MS;
	c->backoff_max_ms = o.max_backoff_ms ? o.max_backoff_ms
		: DEFAULT_BACKOFF_MAX_MS;
	if (c->backoff_max_ms < c->backoff_initial_ms)
		c->backoff_max_ms = c->backoff_initial_ms;
	c->connect_timeout_ms = o.connect_timeout_ms ? o.connect_timeout_ms
		: DEFAULT_CONNECT_TIMEOUT_MS;
	c->max_pending = DEFAULT_MAX_PENDING;
	c->io = o.io;
	if (c->io->ref != NULL)
		c->io->ref(c->io);	/* else ownership is transferred */
	c->sts = o.secure_transport;
	if (c->sts != NULL && c->sts->ref != NULL)
		c->sts->ref(c->sts);	/* else ownership is transferred */
	c->credentials = o.credentials;
	if (c->credentials != NULL && c->credentials->ref != NULL)
		c->credentials->ref(c->credentials);	/* else transferred */
	c->state = C_IDLE;
	return c;
}

/* timers and the flush hook are created when first needed */

static void client_connect_timeout(void *arg);
static void client_backoff_done(void *arg);
static void client_hook(void *arg);
static void client_call_timeout(void *arg);

static int
client_setup(ProtobufCGrpcClient *c)
{
	if (c->hook != NULL)
		return 0;
	c->connect_timer = c->io->timer_new(c->io, client_connect_timeout, c);
	c->backoff_timer = c->io->timer_new(c->io, client_backoff_done, c);
	c->call_timer = c->io->timer_new(c->io, client_call_timeout, c);
	c->hook = c->io->add_iteration_hook(c->io, client_hook, c);
	return (c->connect_timer && c->backoff_timer && c->call_timer &&
		c->hook) ? 0 : -1;
}

static void
client_hook(void *arg)
{
	ProtobufCGrpcClient *c = arg;
	int64_t t = -1;
	ConnPump *p, *next;

	for (p = c->draining; p != NULL; p = next) {
		next = p->next;
		protobuf_c_grpc__pump_flush(p);
	}
	if (c->pump != NULL)		/* its timer sees to the calls too */
		protobuf_c_grpc__pump_flush(c->pump);
	else if (c->conn != NULL)	/* still connecting */
		t = protobuf_c_grpc__conn_calls_timeout_ns(c->conn);
	if (c->call_timer == NULL)
		return;
	if (t < 0)
		c->io->timer_stop(c->io, c->call_timer);
	else
		c->io->timer_start(c->io, c->call_timer,
				   t > 0 ? (uint64_t) t / 1000000u + 1 : 0);
}

static void
client_call_timeout(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	if (c->pump == NULL && c->conn != NULL && !c->shutting_down)
		protobuf_c_grpc__conn_expire_calls(c->conn);
}

static void
client_finalize_if_done(ProtobufCGrpcClient *c)
{
	size_t i;

	if (!c->shutting_down || c->pending_closes > 0 || c->connect_handle != NULL)
		return;
	if (c->thread_safe) {
		size_t pending;

		pthread_mutex_lock(&c->mu);
		pending = c->pending_posts;
		pthread_mutex_unlock(&c->mu);
		if (pending > 0)
			return;		/* the last posted function finalizes */
		pthread_mutex_destroy(&c->mu);
	}
	protobuf_c_grpc__idmap_clear(&c->calls);
	protobuf_c_grpc__idmap_clear(&c->queued);
	if (c->hook != NULL)
		c->io->remove_iteration_hook(c->io, c->hook);
	if (c->connect_timer != NULL)
		c->io->timer_free(c->io, c->connect_timer);
	if (c->backoff_timer != NULL)
		c->io->timer_free(c->io, c->backoff_timer);
	if (c->call_timer != NULL)
		c->io->timer_free(c->io, c->call_timer);
	if (c->io->destroy != NULL)
		c->io->destroy(c->io);
	if (c->sts != NULL && c->sts->destroy != NULL)
		c->sts->destroy(c->sts);
	if (c->credentials != NULL && c->credentials->destroy != NULL)
		c->credentials->destroy(c->credentials);
	for (i = 0; i < c->n_handles; i++)
		protobuf_c_grpc__client_service_free(c->handles[i]);
	free(c->handles);
	protobuf_c_grpc__obs_free(&c->obs);
	free(c->vfactories);
	free(c->host);
	free(c->server_name);
	free(c->authority);
	free(c->scheme);
	free(c->user_agent);
	free(c->compressors);
	if (c->finalized != NULL)
		*c->finalized = true;
	free(c);
}

/* The next backoff delay: initial, then x1.6 up to the maximum. */
static uint64_t
client_next_backoff(ProtobufCGrpcClient *c)
{
	if (c->backoff_ms == 0)
		c->backoff_ms = c->backoff_initial_ms;
	else
		c->backoff_ms = c->backoff_ms * 16 / 10;
	if (c->backoff_ms > c->backoff_max_ms)
		c->backoff_ms = c->backoff_max_ms;
	if (c->backoff_ms == 0)
		c->backoff_ms = 1;
	return c->backoff_ms;
}

static void
client_enter_backoff(ProtobufCGrpcClient *c)
{
	c->state = C_BACKOFF;
	if (c->backoff_timer != NULL)
		c->io->timer_start(c->io, c->backoff_timer, client_next_backoff(c));
}

static void
client_backoff_done(void *arg)
{
	ProtobufCGrpcClient *c = arg;
	if (c->state == C_BACKOFF)
		c->state = C_IDLE;
}

const ProtobufCGrpc__Failure *
protobuf_c_grpc__client_last_failure(const ProtobufCGrpcClient *c)
{
	return c->last_failure.has_tls || c->last_failure.has_io ? &c->last_failure : NULL;
}

/* A connection attempt failed before a pump existed. */
static void
client_attempt_failed(ProtobufCGrpcClient *c)
{
	ProtobufCGrpcConn *conn = c->conn;

	/* the calls queued behind it, and those made while backing off, are told
	 * why (what the adapter said was set on the connection) */
	if (conn != NULL)
		protobuf_c_grpc__failure_copy(&c->last_failure,
					       protobuf_c_grpc__conn_failure(conn));
	if (!c->shutting_down && OBS_WANTS(&c->obs, PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED)) {
		ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED,
						   PROTOBUF_C_GRPC_LOG_WARN);

		ev.message = c->last_failure.has_tls || c->last_failure.has_io
			? c->last_failure.text : "connection failed";
		protobuf_c_grpc__obs_emit(&c->obs, &ev, NULL);
	}
	c->conn = NULL;
	if (!c->shutting_down)
		client_enter_backoff(c);
	else
		c->state = C_IDLE;
	/* completes the queued calls with UNAVAILABLE */
	if (conn != NULL)
		protobuf_c_grpc_conn_free(conn);
}

static void
client_connect_timeout(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	if (c->state != C_CONNECTING || c->connect_handle == NULL)
		return;
	c->io->cancel_connect(c->io, c->connect_handle);
	c->connect_handle = NULL;
	if (c->conn != NULL)
		protobuf_c_grpc__conn_set_connect_timeout(c->conn, c->host, c->port);
	client_attempt_failed(c);
	client_finalize_if_done(c);
}

static void
client_pump_closing(ConnPump *p, void *arg)
{
	ProtobufCGrpcClient *c = arg;

	/* Stop using the connection before it is freed (freeing completes the
	 * calls in flight, whose callbacks may start new calls). */
	if (p != c->pump) {		/* one that was draining */
		*p->pprev = p->next;
		if (p->next != NULL)
			p->next->pprev = p->pprev;
		return;
	}
	c->pump = NULL;
	if (p->conn != NULL)		/* kept for the calls made from now on */
		protobuf_c_grpc__failure_copy(&c->last_failure,
					       protobuf_c_grpc__conn_failure(p->conn));
	c->conn = NULL;
	if (c->shutting_down) {
		c->state = C_IDLE;
	} else if (p->established) {
		c->state = C_IDLE;	/* a working connection was lost */
		c->backoff_ms = 0;
	} else {
		client_enter_backoff(c);	/* never got an answer */
	}
}

static void
client_pump_closed(void *arg, bool established)
{
	ProtobufCGrpcClient *c = arg;
	(void) established;
	c->pending_closes--;
	client_finalize_if_done(c);
}

/* The server wants no more calls on this connection: new ones get a new
 * connection, while those under way finish on this one. */
static void
client_goaway(void *arg)
{
	ProtobufCGrpcClient *c = arg;
	ConnPump *p = c->pump;

	if (p == NULL || c->shutting_down)
		return;
	p->next = c->draining;
	p->pprev = &c->draining;
	if (c->draining != NULL)
		c->draining->pprev = &p->next;
	c->draining = p;
	c->pump = NULL;
	c->conn = NULL;
	c->state = C_IDLE;
	c->backoff_ms = 0;
}

static void
client_connected(void *arg, void *stream, int error)
{
	ProtobufCGrpcClient *c = arg;
	ProtobufCGrpcSecureTransport *tls = NULL;
	ConnPump *p;

	c->connect_handle = NULL;
	if (c->connect_timer != NULL)
		c->io->timer_stop(c->io, c->connect_timer);
	if (c->shutting_down) {
		if (stream != NULL)
			c->io->stream_close(c->io, stream);
		client_attempt_failed(c);
		client_finalize_if_done(c);
		return;
	}
	if (error != 0 || stream == NULL) {
		if (c->conn != NULL)
			protobuf_c_grpc__conn_describe_io_failure(
				c->conn, c->io, error != 0 ? error : EIO,
				PROTOBUF_C_GRPC_IO_CONNECT, c->host, c->port);
		client_attempt_failed(c);
		return;
	}
	if (c->sts != NULL) {
		tls = c->sts->new_client(c->sts, c->server_name);
		if (tls == NULL) {
			c->io->stream_close(c->io, stream);
			client_attempt_failed(c);
			return;
		}
	}
	p = protobuf_c_grpc__pump_new(c->io, stream, c->conn, tls,
				       client_pump_closing, client_pump_closed, c);
	if (p == NULL) {
		if (tls != NULL)
			tls->vtable->destroy(tls);
		client_attempt_failed(c);
		return;
	}
	c->pump = p;
	memset(&c->last_failure, 0, sizeof c->last_failure);
	protobuf_c_grpc__conn_set_goaway(c->conn, client_goaway, c);
	c->pending_closes++;
	protobuf_c_grpc__conn_opened(c->conn);
	c->state = C_READY;
}

static int
client_start_connect(ProtobufCGrpcClient *c)
{
	ProtobufCGrpcConn *conn;

	if (client_setup(c) != 0)
		return -1;
	conn = protobuf_c_grpc_conn_client_new(&c->options);
	if (conn == NULL)
		return -1;
	protobuf_c_grpc__conn_set_ids(conn, &c->calls);
	protobuf_c_grpc__conn_set_obs(conn, &c->obs);
	protobuf_c_grpc__conn_set_accept_state(conn, &c->accept);	/* kept from one to the next */
	if (c->io->connect(c->io, c->host, c->port, client_connected, c,
			   &c->connect_handle) != 0) {
		protobuf_c_grpc_conn_free(conn);
		return -1;
	}
	c->conn = conn;
	c->state = C_CONNECTING;
	if (c->connect_timeout_ms > 0)
		c->io->timer_start(c->io, c->connect_timer, c->connect_timeout_ms);
	return 0;
}

ProtobufCGrpcConn *
protobuf_c_grpc__client_acquire_conn(ProtobufCGrpcClient *c)
{
	if (c->shutting_down)
		return NULL;
	switch (c->state) {
	case C_CONNECTING:
	case C_READY:
		return c->conn;
	case C_BACKOFF:
		return NULL;
	default:
		break;
	}
	if (client_start_connect(c) != 0) {
		client_enter_backoff(c);
		return NULL;
	}
	return c->conn;
}

ProtobufCAsyncSvc *
protobuf_c_grpc_client_get_service(ProtobufCGrpcClient *c,
				    const ProtobufCSvcDescriptor *descriptor)
{
	ProtobufCAsyncSvc *svc;
	ProtobufCAsyncSvc **h;

	if (c->shutting_down)
		return NULL;
	svc = protobuf_c_grpc__client_service_new(c, descriptor,
						   c->options.default_timeout_ms);
	if (svc == NULL)
		return NULL;
	if (protobuf_c_grpc__obs_service_added(&c->obs, descriptor) != 0) {
		protobuf_c_grpc__client_service_free(svc);
		return NULL;
	}
	{
		ProtobufCGrpcMethodValidators *mv;

		if (protobuf_c_grpc__validators_new(c->vfactories, c->n_vfactories, false, descriptor, &mv) != 0) {
			protobuf_c_grpc__client_service_free(svc);
			return NULL;
		}
		protobuf_c_grpc__client_service_set_validators(svc, mv);
	}
	h = realloc(c->handles, (c->n_handles + 1) * sizeof(*h));
	if (h == NULL) {
		protobuf_c_grpc__client_service_free(svc);
		return NULL;
	}
	c->handles = h;
	h[c->n_handles++] = svc;
	return svc;
}

void
protobuf_c_grpc_client_free(ProtobufCGrpcClient *c)
{
	if (c == NULL || c->shutting_down)
		return;
	if (c->thread_safe) {
		pthread_mutex_lock(&c->mu);
		c->accepting = false;
		pthread_mutex_unlock(&c->mu);
	}
	c->shutting_down = true;
	if (c->connect_handle != NULL) {
		c->io->cancel_connect(c->io, c->connect_handle);
		c->connect_handle = NULL;
	}
	if (c->connect_timer != NULL)
		c->io->timer_stop(c->io, c->connect_timer);
	if (c->backoff_timer != NULL)
		c->io->timer_stop(c->io, c->backoff_timer);
	if (c->call_timer != NULL)
		c->io->timer_stop(c->io, c->call_timer);
	{
		ConnPump *p;

		for (p = c->draining; p != NULL; p = p->next)
			protobuf_c_grpc__pump_close(p);
	}
	if (c->pump != NULL)
		protobuf_c_grpc__pump_close(c->pump);
	else if (c->conn != NULL)
		client_attempt_failed(c);	/* queued calls, never connected */
	client_finalize_if_done(c);
}

/* ------------------------------------------------------------------ */
/* calls from other threads */

/* this thread is running the loop that the sync clients share */
static _Thread_local bool driving;

void
protobuf_c_grpc__set_driving(bool is_driving)
{
	driving = is_driving;
}

int
protobuf_c_grpc__client_is_foreign(const ProtobufCGrpcClient *c)
{
	if (c->sync)
		return !driving;
	return c->thread_safe && !pthread_equal(pthread_self(), c->home);
}

void
protobuf_c_grpc__client_set_max_pending(ProtobufCGrpcClient *c, size_t n)
{
	if (n != 0)
		c->max_pending = n;
}

void
protobuf_c_grpc__client_set_sync(ProtobufCGrpcClient *c)
{
	c->sync = true;
}

void
protobuf_c_grpc__client_set_finalized_flag(ProtobufCGrpcClient *c,
					    bool *flag)
{
	c->finalized = flag;
}

/*
 * The request stream of a call started from another thread. The application
 * writes its stream on its own thread; what it writes is queued behind the
 * call itself, and the loop passes it on to `real`, a stream of the loop
 * thread's own which the call reads. `mu` guards `user`: the loop holds it
 * while passing a cancel() on, so that the application's thread cannot finish
 * (and free) its stream meanwhile.
 */
typedef struct {
	ProtobufCGrpcClient *client;
	pthread_mutex_t mu;
	ProtobufCPushStream *user;	/* NULL once finished */
	bool lost;			/* a message could not be queued */
	ProtobufCPushStream *real;	/* loop thread only */
} ForeignSink;

enum { OP_CALL, OP_SEND, OP_END, OP_ABORT, OP_CANCEL, OP_PAUSE, OP_RESUME, OP_DRAIN };

typedef struct Op {
	int64_t cancel_id;		/* the call, but for OP_CALL */
	void (*drained)(void *);	/* OP_DRAIN */
	void *drained_data;
	ProtobufCErrorCode abort_code;	/* OP_ABORT: the producer's error */
	char *abort_text;
	ProtobufCGrpcClient *client;
	int kind;
	ProtobufCGrpc__Target target;	/* OP_CALL */
	ProtobufCGrpcHeader *request_headers;	/* OP_CALL: owned */
	ProtobufCAsyncInvokeData data;	/* OP_CALL */
	ForeignSink *sink;		/* not OP_CANCEL, if requests stream */
	const ProtobufCMessageDescriptor *desc;	/* of the packed message */
	uint8_t *data_packed;
	size_t len;
	bool has_message;
	unsigned write_flags;		/* OP_SEND: ProtobufCGrpcWriteFlags */
} Op;

static void
op_free(Op *op)
{
	free(op->request_headers);
	free(op);
}

/* What the cancel() of a stream of responses needs, on whatever thread. */
typedef struct {
	ProtobufCGrpcClient *client;
	int64_t call_id;
} ResponsesProducer;

static void
foreign_responses_cancel(ProtobufCPushStream *s)
{
	ResponsesProducer *w = s->producer_data;

	protobuf_c_grpc_client_cancel(w->client, w->call_id);
}

static void
foreign_responses_pause(ProtobufCPushStream *s, protobuf_c_boolean paused)
{
	ResponsesProducer *w = s->producer_data;

	protobuf_c_grpc__client_set_paused(w->client, w->call_id,
					    paused != 0);
}

static void
foreign_responses_destroy(ProtobufCPushStream *s)
{
	free(s->producer_data);
}

/* The pause() of `real`, passed on likewise. */
static void
foreign_real_pause(ProtobufCPushStream *real, protobuf_c_boolean paused)
{
	ForeignSink *fs = real->producer_data;

	pthread_mutex_lock(&fs->mu);
	if (fs->user != NULL)
		protobuf_c_push_stream_pause(fs->user, paused);
	pthread_mutex_unlock(&fs->mu);
}

static void
foreign_sink_free(ForeignSink *fs)
{
	pthread_mutex_destroy(&fs->mu);
	free(fs);
}

/* The cancel() of `real`: the call wants no more requests. */
static void
foreign_real_cancel(ProtobufCPushStream *real)
{
	ForeignSink *fs = real->producer_data;

	pthread_mutex_lock(&fs->mu);
	if (fs->user != NULL)
		protobuf_c_push_stream_cancel(fs->user);
	pthread_mutex_unlock(&fs->mu);
}

int64_t
protobuf_c_grpc__client_new_call_id(ProtobufCGrpcClient *c)
{
	return atomic_fetch_add(&c->last_call_id, 1) + 1;
}

int64_t
protobuf_c_grpc_client_next_call_id(const ProtobufCGrpcClient *c)
{
	if (c == NULL || c->thread_safe)
		return 0;
	return atomic_load(&c->last_call_id) + 1;
}

/* On the loop thread: the call is on a connection, or over. */
static void
client_cancel_started(ProtobufCGrpcClient *c, int64_t call_id)
{
	struct Call *call = protobuf_c_grpc__idmap_get(&c->calls, call_id);

	if (call != NULL)
		protobuf_c_grpc__call_cancel(call);
}

static void
client_pause_started(ProtobufCGrpcClient *c, int64_t call_id, bool paused)
{
	struct Call *call = protobuf_c_grpc__idmap_get(&c->calls, call_id);

	if (call != NULL)
		protobuf_c_grpc__call_set_paused(call, paused);
}

static void
op_run(void *arg)
{
	Op *op = arg;
	ProtobufCGrpcClient *c = op->client;
	ForeignSink *fs = op->sink;
	ProtobufCMessage *m = NULL;

	if (op->kind == OP_CALL) {
		/* from here on it is found among the calls */
		pthread_mutex_lock(&c->mu);
		protobuf_c_grpc__idmap_remove(&c->queued, op->target.call_id);
		pthread_mutex_unlock(&c->mu);
	}
	if (op->has_message)
		m = protobuf_c_message_unpack(op->desc, NULL, op->len,
					      op->data_packed);
	switch (op->kind) {
	case OP_CALL:
		if (op->has_message && m == NULL) {
			protobuf_c_grpc__fail_unstarted(
				&op->target, NULL, NULL, NULL, &op->data,
				PROTOBUF_C_ERROR_INTERNAL,
				"cannot send request");
			break;
		}
		op->data.input = m;
		op->data.requests = fs != NULL ? fs->real : NULL;
		protobuf_c_grpc__client_invoke_local(&op->target, &op->data,
						      true);
		break;
	case OP_SEND:
		if (m != NULL)
			protobuf_c_grpc_stream_write(fs->real, m, op->write_flags);
		else {			/* out of memory: not a whole upload */
			ProtobufCError error =
				PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
						      "out of memory");

			protobuf_c_push_stream_error(fs->real, &error);
			fs->real = protobuf_c_push_stream_alloc(op->desc, NULL);
			if (fs->real == NULL)
				abort();
			protobuf_c_push_stream_discard(fs->real);
		}
		break;
	case OP_END:
		protobuf_c_push_stream_end(fs->real);
		foreign_sink_free(fs);
		break;
	case OP_ABORT: {
		ProtobufCError error =
			PROTOBUF_C_ERROR_MAKE(op->abort_code,
					      op->abort_text);

		protobuf_c_push_stream_error(fs->real, &error);
		foreign_sink_free(fs);
		break;
	}
	case OP_CANCEL:
		client_cancel_started(c, op->cancel_id);
		break;
	case OP_DRAIN: {
		struct Call *call = protobuf_c_grpc__idmap_get(&c->calls,
							op->cancel_id);

		if (call != NULL)
			protobuf_c_grpc__call_on_drained(call, op->drained,
							  op->drained_data);
		else
			op->drained(op->drained_data);
		break;
	}
	case OP_PAUSE:
	case OP_RESUME:
		client_pause_started(c, op->cancel_id, op->kind == OP_PAUSE);
		break;
	}
	if (m != NULL)
		protobuf_c_message_free_unpacked(m, NULL);
	free(op->data_packed);
	free(op->abort_text);
	op_free(op);

	/* the client may only go once nothing posted is left to run */
	pthread_mutex_lock(&c->mu);
	c->pending_posts--;
	pthread_mutex_unlock(&c->mu);
	client_finalize_if_done(c);
}

/* Takes `op` on success; on failure the caller still owns it. */
static int
op_post(ProtobufCGrpcClient *c, Op *op)
{
	pthread_mutex_lock(&c->mu);
	if (!c->accepting) {
		pthread_mutex_unlock(&c->mu);
		return -1;
	}
	c->pending_posts++;
	pthread_mutex_unlock(&c->mu);
	if (c->io->post(c->io, op_run, op) != 0) {
		pthread_mutex_lock(&c->mu);
		c->pending_posts--;
		pthread_mutex_unlock(&c->mu);
		return -1;
	}
	return 0;
}

static Op *
op_new(ProtobufCGrpcClient *c, int kind, const ProtobufCMessageDescriptor *desc,
       const ProtobufCMessage *msg)
{
	Op *op = calloc(1, sizeof(*op));

	if (op == NULL)
		return NULL;
	op->client = c;
	op->kind = kind;
	if (msg != NULL) {
		size_t n = protobuf_c_message_get_packed_size(msg);

		op->data_packed = malloc(n ? n : 1);
		if (op->data_packed == NULL) {
			op_free(op);
			return NULL;
		}
		protobuf_c_message_pack(msg, op->data_packed);
		op->len = n;
		op->desc = desc;
		op->has_message = true;
	}
	return op;
}

/* The consumer's methods of the application's own request stream. */

static void
foreign_sink_message(ProtobufCPushStream *s, const ProtobufCMessage *msg)
{
	ForeignSink *fs = s->consumer_data;
	unsigned write_flags = protobuf_c_grpc__take_write_flags();
	Op *op;

	if (fs->lost)
		return;
	op = op_new(fs->client, OP_SEND, s->descriptor, msg);
	if (op != NULL) {
		op->sink = fs;
		op->write_flags = write_flags;
		if (op_post(fs->client, op) == 0)
			return;
		free(op->data_packed);
		op_free(op);
	}
	fs->lost = true;	/* so the upload must not look complete */
}

static void
foreign_sink_finish(ProtobufCPushStream *s, int kind,
		    const ProtobufCError *error)
{
	ForeignSink *fs = s->consumer_data;
	Op *op;

	pthread_mutex_lock(&fs->mu);
	fs->user = NULL;
	pthread_mutex_unlock(&fs->mu);
	if (fs->lost)
		kind = OP_ABORT;
	op = op_new(fs->client, kind, NULL, NULL);
	if (op == NULL)
		return;			/* the call is left to its deadline */
	op->sink = fs;
	if (kind == OP_ABORT) {
		if (fs->lost) {
			op->abort_code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		} else if (error != NULL) {
			op->abort_code = error->code;
			if (error->message != NULL)
				op->abort_text = strdup(error->message);
		} else {
			op->abort_code = PROTOBUF_C_ERROR_CANCELLED;
		}
	}
	if (op_post(fs->client, op) != 0) {
		free(op->abort_text);
		op_free(op);		/* the client is closing */
	}
}

static void
foreign_sink_end(ProtobufCPushStream *s)
{
	foreign_sink_finish(s, OP_END, NULL);
}

static void
foreign_sink_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	foreign_sink_finish(s, OP_ABORT, error);
}

/* The two streams of a ForeignSink, wired to each other. */
static ForeignSink *
foreign_sink_new(ProtobufCGrpcClient *c, ProtobufCPushStream *user)
{
	ForeignSink *fs = calloc(1, sizeof(*fs));

	if (fs == NULL)
		return NULL;
	fs->client = c;
	fs->user = user;
	if (pthread_mutex_init(&fs->mu, NULL) != 0) {
		free(fs);
		return NULL;
	}
	fs->real = protobuf_c_push_stream_alloc(user->descriptor, NULL);
	if (fs->real == NULL) {
		foreign_sink_free(fs);
		return NULL;
	}
	fs->real->cancel = foreign_real_cancel;
	fs->real->pause = foreign_real_pause;
	fs->real->producer_data = fs;
	return fs;
}

void
protobuf_c_grpc__client_set_paused(ProtobufCGrpcClient *c, int64_t call_id,
				    bool paused)
{
	Op *op;

	if (!protobuf_c_grpc__client_is_foreign(c)) {
		client_pause_started(c, call_id, paused);
		return;
	}
	op = op_new(c, paused ? OP_PAUSE : OP_RESUME, NULL, NULL);
	if (op == NULL)
		return;
	op->cancel_id = call_id;
	if (op_post(c, op) != 0)
		op_free(op);
}

int
protobuf_c_grpc__client_on_drained(ProtobufCGrpcClient *c, int64_t call_id,
				    void (*fn)(void *), void *data)
{
	Op *op = op_new(c, OP_DRAIN, NULL, NULL);

	if (op == NULL)
		return -1;
	op->cancel_id = call_id;
	op->drained = fn;
	op->drained_data = data;
	if (op_post(c, op) != 0) {
		op_free(op);
		return -1;
	}
	return 0;
}

size_t
protobuf_c_grpc__client_max_pending(const ProtobufCGrpcClient *c)
{
	return c->max_pending;
}

void
protobuf_c_grpc_client_cancel(ProtobufCGrpcClient *c, int64_t call_id)
{
	Op *op;

	if (c == NULL || call_id <= 0)
		return;
	if (c->thread_safe) {
		/* a call the loop has yet to take up is marked where it is */
		pthread_mutex_lock(&c->mu);
		op = protobuf_c_grpc__idmap_get(&c->queued, call_id);
		if (op != NULL)
			op->target.cancelled = true;
		pthread_mutex_unlock(&c->mu);
		if (op != NULL)
			return;
		if (protobuf_c_grpc__client_is_foreign(c)) {
			op = op_new(c, OP_CANCEL, NULL, NULL);
			if (op == NULL)
				return;
			op->cancel_id = call_id;
			if (op_post(c, op) != 0)
				op_free(op);
			return;
		}
	}
	client_cancel_started(c, call_id);
}

void
protobuf_c_grpc__client_invoke_foreign(const ProtobufCGrpc__Target *t,
					const ProtobufCAsyncInvokeData *data)
{
	ProtobufCGrpcClient *c = t->client;
	ProtobufCAsyncSvc *service = t->handle;
	int status = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	const char *why = "out of memory";
	const ProtobufCSvcMethodDescriptor *m =
		&service->descriptor->methods[data->method_index];
	ForeignSink *sink = NULL;
	ResponsesProducer *producer = NULL;
	ProtobufCGrpc__Target failed = *t;
	Op *op = op_new(c, OP_CALL, m->input, data->input);

	if (op == NULL)
		goto fail;
	op->target = *t;
	op->data = *data;
	if (t->n_request_headers > 0) {
		/* the program's array may be gone by the time the loop looks */
		bool nomem;

		op->request_headers = protobuf_c_grpc__headers_copy(
			t->request_headers, t->n_request_headers, &nomem);
		if (nomem)
			goto fail;
		op->target.request_headers = op->request_headers;
	}
	if (data->requests != NULL) {
		sink = foreign_sink_new(c, data->requests);
		if (sink == NULL)
			goto fail;
		op->sink = sink;
	}
	/* The ID is given out here, before the loop has the call, if it is
	 * needed here: it is listed first, so that a cancellation finds it. */
	if (op->target.begin_call != NULL || data->responses != NULL) {
		int listed;

		op->target.call_id = protobuf_c_grpc__client_new_call_id(c);
		if (data->responses != NULL) {
			producer = malloc(sizeof(*producer));
			if (producer == NULL) {
				failed.call_id = 0;
				goto fail;
			}
			producer->client = c;
			producer->call_id = op->target.call_id;
			data->responses->cancel = foreign_responses_cancel;
			data->responses->pause = foreign_responses_pause;
			data->responses->producer_data = producer;
			data->responses->producer_destroy =
				foreign_responses_destroy;
		}
		pthread_mutex_lock(&c->mu);
		listed = protobuf_c_grpc__idmap_insert(&c->queued,
							op->target.call_id, op);
		pthread_mutex_unlock(&c->mu);
		if (op->target.begin_call != NULL)
			protobuf_c_grpc__tell_begin(&op->target,
						     op->target.call_id, m);
		if (listed != 0) {
			failed = op->target;
			goto fail;
		}
	}
	/* the consumer's part of the requests, before invoke() returns */
	if (sink != NULL) {
		ProtobufCPushStream *s = data->requests;

		s->message = foreign_sink_message;
		s->end = foreign_sink_end;
		s->error = foreign_sink_error;
		s->consumer_data = sink;
	}
	if (op_post(c, op) != 0) {
		status = PROTOBUF_C_ERROR_UNAVAILABLE;
		why = "the client is closing";
		pthread_mutex_lock(&c->mu);
		protobuf_c_grpc__idmap_remove(&c->queued, op->target.call_id);
		pthread_mutex_unlock(&c->mu);
		failed = op->target;	/* begin_call is not to run again */
		goto fail;
	}
	return;
fail:
	if (op != NULL) {
		free(op->data_packed);
		op_free(op);
	}
	if (sink != NULL) {
		protobuf_c_push_stream_free(sink->real);
		foreign_sink_free(sink);
	}
	/* the client is closing, or out of memory: reported here, on the
	 * calling thread, as the loop cannot be asked */
	protobuf_c_grpc__refuse_requests(data->requests);
	protobuf_c_grpc__fail_unstarted(&failed, NULL, NULL, m, data, status,
					 why);
}

