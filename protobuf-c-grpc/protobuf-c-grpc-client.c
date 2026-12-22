/*
 * The client "channel": creation, lazy connect, queued calls,
 * reconnect and backoff on top of the pluggable I/O and TLS interfaces.
 */
#include <assert.h>
#include <stdbool.h>
#include <pthread.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-retry.h"
#include "protobuf-c-grpc-main.h"
#include "protobuf-c-grpc-subchannel.h"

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

struct Op;

struct ProtobufCGrpcClient {
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	ProtobufCGrpcCallCredentials *credentials;
	char *server_name;
	char *authority;
	char *scheme;
	char *user_agent;			/* as sent */
	ProtobufCGrpcCompressor **compressors;	/* a copy of the list: the compressors are the client's */
	bool owns_compressors;			/* set once it is made: they are destroyed with it */
	ProtobufCGrpc__AcceptState accept;	/* what the server accepts, learned */
	ProtobufCGrpcConnOptions options;	/* authority/scheme filled in */

	/* the connection: the client's own subchannel, its address, which gives calls their connection;
	 * `prov` is what does that, and is the subchannel unless something else (a load balancer's
	 * subchannels) was given when the client was made */
	Subchannel sub;
	SubchannelEnv env;
	ClientProvider prov;
	void *hook;
	atomic_int_least64_t last_call_id;
	ProtobufCGrpc__IdMap calls;	/* under way, whatever connection */
	double retry_max_tokens;	/* the options': 0: no throttling */
	double retry_token_ratio;
	double retry_tokens;		/* what is left */

	size_t n_handles;
	ProtobufCAsyncSvc **handles;
	ProtobufCGrpcObservers obs;	/* statistics and the program's observers */
	ProtobufCGrpcValidatorFactory *vfactory;	/* the options' */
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
	/* ready_connections_changed */
	void (*on_ready)(ProtobufCGrpcClient *, size_t, size_t, void *);
	void *on_ready_data;
	size_t told_ready, told_total;	/* what it was last told */
	bool notify_posted;		/* a notification is posted, or running: the client is not freed under it */
	/* calls that wait for a connection (wait for ready): the first and the last, oldest first */
	struct ClientCall *parked[2];
	bool wake_posted;		/* a wake of them is posted, or running: likewise */
};

struct ClientCall **
protobuf_c_grpc__client_parked(ProtobufCGrpcClient *client)
{
	return client->parked;
}

ProtobufCGrpc__IdMap *
protobuf_c_grpc__client_ids(ProtobufCGrpcClient *client)
{
	return &client->calls;
}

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

/* the subchannel of the client, as a provider */
static ProtobufCGrpcConn *
default_acquire(void *self)
{
	return protobuf_c_grpc__subchannel_acquire(self);
}

static void
default_flush(void *self)
{
	protobuf_c_grpc__subchannel_flush(self);
}

static void
default_shutdown(void *self)
{
	protobuf_c_grpc__subchannel_shutdown(self);
}

static bool
default_busy(const void *self)
{
	return protobuf_c_grpc__subchannel_busy(self);
}

static const ProtobufCGrpc__Failure *
default_last_failure(const void *self)
{
	return protobuf_c_grpc__subchannel_last_failure(self);
}

static int client_setup(void *arg);
static void client_subchannel_changed(void *arg);
static void client_state_changed(void *arg);

static ProtobufCGrpcClient *
client_create(const ProtobufCGrpcClientOptions *options, const char *target, const ClientProvider *provider,
	      SubchannelEnv **env_out, ProtobufCError *error)
{
	ProtobufCGrpcClientOptions o;
	ProtobufCGrpcClient *c;
	char text[300];
	char *host;
	uint64_t backoff_initial_ms, backoff_max_ms, connect_timeout_ms;

	if (options == NULL ||
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	if (o.host == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"no host");
		return NULL;
	}
	if (o.retry_max_tokens > 0 && !(o.retry_token_ratio > 0.0)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"retry_token_ratio must be positive when retry_max_tokens is");
		return NULL;
	}
	if (o.io == NULL && (o.io = protobuf_c_grpc_main_get_io()) == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot make the default I/O system");
		return NULL;
	}
	if (o.thread_safe && o.io->post == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"thread_safe needs an I/O system with post()");
		return NULL;
	}
	if (protobuf_c_grpc__compressors_check(o.n_compressors, o.compressors) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad compressor list: each needs a name of its own, compress and decompress");
		return NULL;
	}
	/* credentials would travel in the clear */
	if (o.credentials != NULL && o.credentials->get == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the credentials have no get function");
		return NULL;
	}
	if (o.credentials != NULL && o.secure_transport == NULL &&
	    !o.allow_insecure_credentials) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_FAILED_PRECONDITION,
			"credentials would be sent without TLS: give secure_transport, or set allow_insecure_credentials");
		return NULL;
	}
	c = calloc(1, sizeof(*c));
	if (c == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (o.thread_safe && pthread_mutex_init(&c->mu, NULL) != 0) {
		free(c);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	c->thread_safe = o.thread_safe != 0;
	{
		/* the target of gRPC's naming: dns:///host:port, or unix:path */
		const char *unix_path = protobuf_c_grpc_io_unix_path(o.host);

		if (target != NULL)
			snprintf(text, sizeof text, "%s", target);
		else if (unix_path != NULL)
			snprintf(text, sizeof text, "unix:%s", unix_path);
		else if (strchr(o.host, ':') != NULL)	/* an IPv6 literal */
			snprintf(text, sizeof text, "dns:///[%s]:%u", o.host, o.port);
		else
			snprintf(text, sizeof text, "dns:///%s:%u", o.host, o.port);
	}
	if (protobuf_c_grpc__obs_init(&c->obs, false, o.n_observers, o.observers, text) != 0) {
		if (c->thread_safe)
			pthread_mutex_destroy(&c->mu);
		free(c);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"an observer was refused");
		return NULL;
	}
	c->obs.get_tracer = o.get_optional_tracer;
	c->obs.release_tracer = o.release_tracer;
	c->obs.tracer_data = o.tracer_data;
	c->home = pthread_self();
	c->accepting = true;
	host = dup_or_null(o.host);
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
	c->vfactory = o.validator_factory;
	if (host == NULL || c->server_name == NULL || c->scheme == NULL ||
	    c->authority == NULL || c->user_agent == NULL ||
	    (o.n_compressors > 0 && c->compressors == NULL)) {
		/* io and secure_transport stay with the caller */
		free(c->compressors);
		free(c->user_agent);
		free(host);
		free(c->server_name);
		free(c->scheme);
		free(c->authority);
		protobuf_c_grpc__obs_free(&c->obs);
		if (c->thread_safe)
			pthread_mutex_destroy(&c->mu);
		free(c);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	c->retry_max_tokens = o.retry_max_tokens;
	c->retry_token_ratio = o.retry_token_ratio;
	c->retry_tokens = o.retry_max_tokens;
	c->options.struct_size = sizeof c->options;
	c->options.max_message_size = o.max_message_size;
	c->options.default_timeout_ms = o.default_timeout_ms;
	c->options.on_call_done = o.on_call_done;
	c->options.max_buffered_bytes = o.max_buffered_bytes;
	c->options.max_connection_buffered_bytes = o.max_connection_buffered_bytes;
	c->options.keepalive_time_ms = o.keepalive_time_ms;
	c->options.keepalive_timeout_ms = o.keepalive_timeout_ms;
	c->options.keepalive_without_calls = o.keepalive_without_calls;
	c->options.user_data = o.user_data;
	c->options.authority = c->authority;
	c->options.scheme = c->scheme;
	c->options.user_agent = c->user_agent;
	c->options.compressors = c->compressors;
	c->options.status_registry = o.status_registry;
	c->options.n_compressors = o.n_compressors;
	c->options.compression = o.compression;
	c->options.compression_min_size = o.compression_min_size;
	backoff_initial_ms = o.initial_backoff_ms ? o.initial_backoff_ms
		: DEFAULT_BACKOFF_INITIAL_MS;
	backoff_max_ms = o.max_backoff_ms ? o.max_backoff_ms
		: DEFAULT_BACKOFF_MAX_MS;
	if (backoff_max_ms < backoff_initial_ms)
		backoff_max_ms = backoff_initial_ms;
	connect_timeout_ms = o.connect_timeout_ms ? o.connect_timeout_ms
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
	c->owns_compressors = true;	/* nothing can fail now: they are ours */
	/* the connection: a subchannel for the address, which gives the calls theirs */
	c->env.io = c->io;
	c->env.sts = c->sts;
	c->env.server_name = c->server_name;
	c->env.conn_options = &c->options;
	c->env.calls = &c->calls;
	c->env.obs = &c->obs;
	c->env.accept = &c->accept;
	c->env.backoff_initial_ms = backoff_initial_ms;
	c->env.backoff_max_ms = backoff_max_ms;
	c->env.connect_timeout_ms = connect_timeout_ms;
	c->env.shutting_down = &c->shutting_down;
	c->env.setup = client_setup;
	c->env.changed = client_subchannel_changed;
	c->env.state_changed = client_state_changed;
	c->env.keep_connected = o.keep_connected;
	c->on_ready = o.ready_connections_changed;
	c->on_ready_data = o.ready_connections_data;
	c->env.owner = c;
	protobuf_c_grpc__subchannel_init(&c->sub, &c->env, host, o.port);
	if (provider == NULL)
		protobuf_c_grpc__subchannel_announce(&c->sub);
	if (provider != NULL) {
		c->prov = *provider;
	} else {
		c->prov.self = &c->sub;
		c->prov.acquire = default_acquire;
		c->prov.flush = default_flush;
		c->prov.shutdown = default_shutdown;
		c->prov.busy = default_busy;
		c->prov.last_failure = default_last_failure;
	}
	if (env_out != NULL)
		*env_out = &c->env;
	return c;
}

ProtobufCGrpcClient *
protobuf_c_grpc_client_try_new(const ProtobufCGrpcClientOptions *options,
				ProtobufCError *error)
{
	return client_create(options, NULL, NULL, NULL, error);
}

ProtobufCGrpcClient *
protobuf_c_grpc_client_new(const ProtobufCGrpcClientOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcClient *client =
		protobuf_c_grpc_client_try_new(options, &error);

	if (client == NULL)
		protobuf_c_grpc__fatal("client_new", &error);
	return client;
}

const ClientProvider *
protobuf_c_grpc__client_provider(const ProtobufCGrpcClient *client)
{
	return &client->prov;
}

ProtobufCGrpcClient *
protobuf_c_grpc__client_new_with_provider(const ProtobufCGrpcClientOptions *options, const char *target,
					  const ClientProvider *provider, SubchannelEnv **env,
					  ProtobufCError *error)
{
	if (provider == NULL || provider->acquire == NULL || provider->flush == NULL ||
	    provider->shutdown == NULL || provider->busy == NULL || provider->last_failure == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the connection provider is incomplete");
		return NULL;
	}
	return client_create(options, target, provider, env, error);
}

/* the hook of the loop is made when first needed (by the first connection attempt) */

static void client_hook(void *arg);

static int
client_setup(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	if (c->hook != NULL)
		return 0;
	c->hook = c->io->add_iteration_hook(c->io, client_hook, c);
	return c->hook != NULL ? 0 : -1;
}

static void
client_hook(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	c->prov.flush(c->prov.self);
}

static void
client_finalize_if_done(ProtobufCGrpcClient *c)
{
	size_t i;

	if (!c->shutting_down || c->prov.busy(c->prov.self) || c->notify_posted || c->wake_posted)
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
	if (c->prov.destroy != NULL)
		c->prov.destroy(c->prov.self);	/* a provider's subchannels and what it is made of */
	protobuf_c_grpc__subchannel_release(&c->sub);	/* its timers, before the I/O system goes */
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
	free(c->server_name);
	free(c->authority);
	free(c->scheme);
	free(c->user_agent);
	if (c->owns_compressors)
		protobuf_c_grpc__compressors_destroy(c->options.n_compressors, c->compressors);
	free(c->compressors);
	if (c->finalized != NULL)
		*c->finalized = true;
	free(c);
}

/* a connection or an attempt is over (what the subchannel says) */
static void
client_subchannel_changed(void *arg)
{
	client_finalize_if_done(arg);
}

static bool
client_counts_are_news(const ProtobufCGrpcClient *c)
{
	return c->env.n_ready != c->told_ready || c->env.n_connections != c->told_total;
}

static void client_notify_schedule(ProtobufCGrpcClient *c);

/* on the loop: tell the program what the counts are now, if they are not what it knows */
static void
client_notify_run(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	if (!c->shutting_down && client_counts_are_news(c)) {
		c->told_ready = c->env.n_ready;
		c->told_total = c->env.n_connections;
		/* `notify_posted` stays set, so that the program can free the client in here */
		c->on_ready(c, c->told_ready, c->told_total, c->on_ready_data);
	}
	c->notify_posted = false;
	if (!c->shutting_down && client_counts_are_news(c))
		client_notify_schedule(c);	/* it changed again while the program was told */
	else
		client_finalize_if_done(c);
}

static void
client_notify_schedule(ProtobufCGrpcClient *c)
{
	if (c->notify_posted)
		return;
	c->notify_posted = true;
	if (c->io->post == NULL || c->io->post(c->io, client_notify_run, c) != 0)
		client_notify_run(c);		/* no way to defer: from where the change is made */
}

/* on the loop: the connections changed, and calls are waiting for one */
static void
client_wake_run(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	/* `wake_posted` stays set, so that a call's callback can free the client in here */
	if (!c->shutting_down && c->parked[0] != NULL)
		protobuf_c_grpc__client_wake_parked(c);
	c->wake_posted = false;
	if (!c->shutting_down && c->parked[0] != NULL && c->env.n_ready > 0 &&
	    c->io->post != NULL) {
		/* a connection is ready and some are still held: one that was made for them
		 * was lost, or they were parked as it came up: look again */
		c->wake_posted = true;
		if (c->io->post(c->io, client_wake_run, c) != 0)
			c->wake_posted = false;
	}
	client_finalize_if_done(c);
}

void
protobuf_c_grpc__client_schedule_wake(ProtobufCGrpcClient *c)
{
	if (c->shutting_down || c->parked[0] == NULL || c->wake_posted)
		return;
	c->wake_posted = true;
	if (c->io->post == NULL || c->io->post(c->io, client_wake_run, c) != 0)
		client_wake_run(c);	/* no way to defer: from where the change is made */
}

/* a subchannel was added or retired or changed state */
static void
client_state_changed(void *arg)
{
	ProtobufCGrpcClient *c = arg;

	if (c->shutting_down)
		return;
	if (c->on_ready != NULL && client_counts_are_news(c))
		client_notify_schedule(c);
	protobuf_c_grpc__client_schedule_wake(c);
}

size_t
protobuf_c_grpc_client_n_connections(const ProtobufCGrpcClient *client)
{
	return client->env.n_connections;
}

size_t
protobuf_c_grpc_client_n_ready_connections(const ProtobufCGrpcClient *client)
{
	return client->env.n_ready;
}

const char *
protobuf_c_grpc__client_unavailable_reason(const ProtobufCGrpcClient *c)
{
	return c->prov.unavailable_reason != NULL ? c->prov.unavailable_reason(c->prov.self) : NULL;
}

const ProtobufCGrpc__Failure *
protobuf_c_grpc__client_last_failure(const ProtobufCGrpcClient *c)
{
	return c->prov.last_failure(c->prov.self);
}

ProtobufCGrpcConn *
protobuf_c_grpc__client_acquire_conn(ProtobufCGrpcClient *c)
{
	if (c->shutting_down)
		return NULL;
	return c->prov.acquire(c->prov.self);
}

ProtobufCAsyncSvc *
protobuf_c_grpc_client_try_add_service(ProtobufCGrpcClient *c,
				    const ProtobufCSvcDescriptor *descriptor,
				const ProtobufCGrpcClientAddServiceOptions *options,
				ProtobufCError *error)
{
	ProtobufCAsyncSvc *svc;
	ProtobufCAsyncSvc **h;
	char *path;
	size_t i;
	ProtobufCGrpcRetryPolicy *retry = NULL;
	size_t n_method_retries = 0;
	ProtobufCGrpcRetryPolicy *const *method_retries = NULL;
	size_t n_method_timeouts = 0;
	const uint64_t *method_timeouts = NULL;
	ProtobufCGrpcWaitForReady wfr_all = PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT;
	size_t n_wfr = 0;
	const ProtobufCGrpcWaitForReady *wfr = NULL;

	if (c->shutting_down) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_FAILED_PRECONDITION,
			"the client is being freed");
		return NULL;
	}
	if (descriptor->name == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the descriptor of the service has no name");
		return NULL;
	}
	if (options != NULL && options->struct_size <
	    offsetof(ProtobufCGrpcClientAddServiceOptions, path) + sizeof options->path)
		options = NULL;
	if (options != NULL && options->struct_size >=
	    offsetof(ProtobufCGrpcClientAddServiceOptions, method_retries) +
	    sizeof options->method_retries) {
		retry = options->retry;
		n_method_retries = options->n_method_retries;
		method_retries = options->method_retries;
	}
	if (options != NULL && options->struct_size >=
	    offsetof(ProtobufCGrpcClientAddServiceOptions, method_timeouts_ms) +
	    sizeof options->method_timeouts_ms) {
		n_method_timeouts = options->n_method_timeouts_ms;
		method_timeouts = options->method_timeouts_ms;
	}
	if (method_timeouts != NULL && n_method_timeouts != descriptor->n_methods) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"%s: %zu timeouts for %u methods", descriptor->name,
			n_method_timeouts, (unsigned) descriptor->n_methods);
		return NULL;
	}
	if (options != NULL && options->struct_size >=
	    offsetof(ProtobufCGrpcClientAddServiceOptions, method_wait_for_ready) +
	    sizeof options->method_wait_for_ready) {
		wfr_all = options->wait_for_ready;
		n_wfr = options->n_method_wait_for_ready;
		wfr = options->method_wait_for_ready;
	}
	if (wfr != NULL && n_wfr != descriptor->n_methods) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"%s: %zu wait-for-ready settings for %u methods", descriptor->name,
			n_wfr, (unsigned) descriptor->n_methods);
		return NULL;
	}
	if ((unsigned) wfr_all > PROTOBUF_C_GRPC_WAIT_FOR_READY_NO) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"%s: wait_for_ready is not a ProtobufCGrpcWaitForReady", descriptor->name);
		return NULL;
	}
	for (i = 0; wfr != NULL && i < n_wfr; i++)
		if ((unsigned) wfr[i] > PROTOBUF_C_GRPC_WAIT_FOR_READY_NO) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"%s: wait-for-ready setting %zu is not a ProtobufCGrpcWaitForReady",
				descriptor->name, i);
			return NULL;
		}
	if (retry != NULL && method_retries != NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"%s: give a retry policy for every method or for each, not both",
			descriptor->name);
		return NULL;
	}
	if (method_retries != NULL && n_method_retries != descriptor->n_methods) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"%s: %zu retry policies for %u methods", descriptor->name,
			n_method_retries, (unsigned) descriptor->n_methods);
		return NULL;
	}
	if (options != NULL && options->path != NULL) {
		if (!protobuf_c_grpc__service_path_ok(options->path)) {
			protobuf_c_grpc__error_set(error,
				PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"bad path \"%s\"", options->path);
			return NULL;
		}
		path = strdup(options->path);
	} else {
		size_t n = strlen(descriptor->name) + 2;

		path = malloc(n);
		if (path != NULL)
			snprintf(path, n, "/%s", descriptor->name);
	}
	if (path == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	for (i = 0; i < c->n_handles; i++)
		if (strcmp(c->handles[i]->descriptor->name, descriptor->name) == 0 ||
		    strcmp(protobuf_c_grpc__client_service_path(c->handles[i]),
			   path) == 0) {
			protobuf_c_grpc__error_set(error,
				PROTOBUF_C_ERROR_ALREADY_EXISTS,
				"%s: the service or its path %s is already added",
				descriptor->name, path);
			free(path);
			return NULL;
		}
	svc = protobuf_c_grpc__client_service_new(c, descriptor,
						   c->options.default_timeout_ms);
	if (svc == NULL) {
		free(path);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	protobuf_c_grpc__client_service_set_path(svc, path);	/* now its own */
	if (protobuf_c_grpc__client_service_set_retry(svc, retry, n_method_retries,
						      method_retries) != 0) {
		protobuf_c_grpc__client_service_free(svc);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (protobuf_c_grpc__client_service_set_method_timeouts(svc, n_method_timeouts,
								method_timeouts) != 0) {
		protobuf_c_grpc__client_service_free(svc);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (protobuf_c_grpc__client_service_set_wait_for_ready(svc, wfr_all, n_wfr, wfr) != 0) {
		protobuf_c_grpc__client_service_free(svc);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (protobuf_c_grpc__obs_service_added(&c->obs, descriptor) != 0) {
		protobuf_c_grpc__client_service_free(svc);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	{
		ProtobufCGrpcMethodValidators *mv;

		if (protobuf_c_grpc__validators_new(c->vfactory, false, descriptor, &mv) != 0) {
			protobuf_c_grpc__client_service_free(svc);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
				"cannot make the validators of the service");
			return NULL;
		}
		protobuf_c_grpc__client_service_set_validators(svc, mv);
	}
	h = realloc(c->handles, (c->n_handles + 1) * sizeof(*h));
	if (h == NULL) {
		protobuf_c_grpc__client_service_free(svc);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	c->handles = h;
	h[c->n_handles++] = svc;
	return svc;
}

ProtobufCAsyncSvc *
protobuf_c_grpc_client_add_service(ProtobufCGrpcClient *client,
				    const ProtobufCSvcDescriptor *descriptor,
				    const ProtobufCGrpcClientAddServiceOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *service =
		protobuf_c_grpc_client_try_add_service(client, descriptor,
							options, &error);

	if (service == NULL)
		protobuf_c_grpc__fatal("client_add_service", &error);
	return service;
}

ProtobufCAsyncSvc *
protobuf_c_grpc_client_get_service(ProtobufCGrpcClient *client,
				    const ProtobufCSvcDescriptor *descriptor)
{
	size_t i;

	if (client->shutting_down || descriptor->name == NULL)
		return NULL;
	for (i = 0; i < client->n_handles; i++)
		if (strcmp(client->handles[i]->descriptor->name,
			   descriptor->name) == 0)
			return client->handles[i];
	return NULL;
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
	c->prov.shutdown(c->prov.self);
	/* a call that waits to try again, with no connection, ends too */
	for (;;) {
		size_t i;
		struct ClientCall *waiting = NULL;

		for (i = 0; i < c->calls.n_slots && waiting == NULL; i++)
			if (c->calls.slots[i].id != 0 &&
			    protobuf_c_grpc__call_is_waiting(c->calls.slots[i].value))
				waiting = c->calls.slots[i].value;
		if (waiting == NULL)
			break;
		protobuf_c_grpc__call_abandon_wait(waiting);
	}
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
	size_t len;
	uint8_t *data_packed;
	bool has_message;
	unsigned write_flags;		/* OP_SEND: ProtobufCGrpcWriteFlags */
} Op;

static void
op_free(Op *op)
{
	if (op->kind == OP_CALL)
		protobuf_c_grpc_retry_policy_unref(op->target.retry);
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

	protobuf_c_grpc_client_call_cancel(w->client, w->call_id);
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
protobuf_c_grpc_client_call_next_id(const ProtobufCGrpcClient *c)
{
	if (c == NULL || c->thread_safe)
		return 0;
	return atomic_load(&c->last_call_id) + 1;
}

/* Retry throttling: an attempt that a policy lists the status of took a token, an
 * OK one gives some back, and a wait before another is made only if enough are left. */
void
protobuf_c_grpc__client_throttle_failure(ProtobufCGrpcClient *c)
{
	if (c->retry_max_tokens > 0 && (c->retry_tokens -= 1.0) < 0.0)
		c->retry_tokens = 0.0;
}

void
protobuf_c_grpc__client_throttle_success(ProtobufCGrpcClient *c)
{
	if (c->retry_max_tokens > 0 &&
	    (c->retry_tokens += c->retry_token_ratio) > c->retry_max_tokens)
		c->retry_tokens = c->retry_max_tokens;
}

bool
protobuf_c_grpc__client_throttle_allows(const ProtobufCGrpcClient *c)
{
	return c->retry_max_tokens <= 0 || c->retry_tokens > c->retry_max_tokens / 2;
}

bool
protobuf_c_grpc__client_throttle_would_allow_after_failure(const ProtobufCGrpcClient *c)
{
	double t = c->retry_tokens - 1.0;

	return c->retry_max_tokens <= 0 || (t > 0.0 ? t : 0.0) > c->retry_max_tokens / 2;
}

/* On the loop thread: the call is on a connection, or over. */
static void
client_cancel_started(ProtobufCGrpcClient *c, int64_t call_id)
{
	struct ClientCall *call = protobuf_c_grpc__idmap_get(&c->calls, call_id);

	if (call != NULL)
		protobuf_c_grpc__call_cancel(call);
}

static void
client_pause_started(ProtobufCGrpcClient *c, int64_t call_id, bool paused)
{
	struct ClientCall *call = protobuf_c_grpc__idmap_get(&c->calls, call_id);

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
		struct ClientCall *call = protobuf_c_grpc__idmap_get(&c->calls,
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
				    void (*func)(void *), void *data)
{
	Op *op = op_new(c, OP_DRAIN, NULL, NULL);

	if (op == NULL)
		return -1;
	op->cancel_id = call_id;
	op->drained = func;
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
protobuf_c_grpc_client_call_cancel(ProtobufCGrpcClient *c, int64_t call_id)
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
	Op *op;

	assert(t->request_bytes == NULL);	/* the bytes would be gone by the time the loop looks */
	op = op_new(c, OP_CALL, m->input, data->input);

	if (op == NULL)
		goto fail;
	op->target = *t;
	op->target.retry = protobuf_c_grpc_retry_policy_ref(t->retry);	/* the caller may drop its own */
	op->data = *data;
	if (t->n_request_headers > 0) {
		/* the program's array may be gone by the time the loop looks */
		bool nomem;

		op->request_headers = protobuf_c_grpc__headers_copy(
			t->n_request_headers, t->request_headers, &nomem);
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

