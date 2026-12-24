/*
 * Servers that run their own connections: creation, the listeners and the
 * list of connections. The per-connection work (moving bytes between the I/O
 * stream, the optional TLS session and the HTTP/2 connection) is in pump.c.
 */
#include <stdbool.h>
#include <pthread.h>
#include <stdint.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-main.h"
#include "protobuf-c-grpc-features.h"
#include "protobuf-c-grpc-orca.h"

#define IO_CHUNK 16384

/* ------------------------------------------------------------------ */
/* the authenticator */

void
protobuf_c_grpc__server_release_auth(ProtobufCGrpcServer *server)
{
	size_t i;

	for (i = 0; i < server->n_auth_names; i++)
		free(server->auth_names[i]);
	free(server->auth_names);
	server->auth_names = NULL;
	server->n_auth_names = 0;
	if (server->auth != NULL && server->auth->destroy != NULL)
		server->auth->destroy(server->auth);
	server->auth = NULL;
}

/* Copy the header names the authenticator wants, lower-cased. */
static int
server_setup_auth(ProtobufCGrpcServer *server, ProtobufCGrpcServerAuth *auth)
{
	static const char *const dflt[] = { "authorization" };
	const char *const *names = auth->n_header_names > 0 ? auth->header_names
							     : dflt;
	size_t n = auth->n_header_names > 0 ? auth->n_header_names : 1;
	size_t i, j;

	if (auth->check == NULL)
		return -1;
	server->auth_names = calloc(n, sizeof(char *));
	if (server->auth_names == NULL)
		return -1;
	for (i = 0; i < n; i++) {
		char *s = names[i] != NULL ? strdup(names[i]) : NULL;

		if (s == NULL) {
			server->n_auth_names = i;
			return -1;
		}
		for (j = 0; s[j] != 0; j++)
			if (s[j] >= 'A' && s[j] <= 'Z')
				s[j] = (char) (s[j] - 'A' + 'a');
		server->auth_names[i] = s;
	}
	server->n_auth_names = n;
	return 0;
}

/* ------------------------------------------------------------------ */
/* responses from other threads (thread_safe servers) */

void
protobuf_c_grpc__server_shared_unref(ServerShared *shared)
{
	if (--shared->refs > 0)
		return;
	if (shared->io->destroy != NULL)
		shared->io->destroy(shared->io);
	free(shared);
}

/* What a handler of a thread_safe server calls instead of the call's own
 * closure. One per call, alive until the response has been given, and holding
 * a reference to `shared` so that it works even if the server is freed first.
 * (The call itself is kept alive by the reference the closure holds, as for
 * any closure.) */
typedef struct {
	ServerShared *shared;
	struct Invocation *call;
	const ProtobufCMessageDescriptor *output;	/* of the response */
} SafeClosure;

/* A message and an error, copied so as to cross to the loop thread. */
typedef struct {
	uint8_t *data;			/* the packed message, if any */
	unsigned write_flags;		/* ProtobufCGrpcWriteFlags of the message */
	size_t len;
	bool has_message;
	bool has_error;
	ProtobufCErrorCode code;
	char *text;
	char *details;			/* the base64 of the error's status, if it has one */
} Parcel;

static void
parcel_clear(Parcel *p)
{
	free(p->data);
	free(p->text);
	free(p->details);
}

static int
parcel_fill(Parcel *p, const ProtobufCMessage *msg, const ProtobufCError *error)
{
	if (msg != NULL) {
		size_t n = protobuf_c_message_get_packed_size(msg);

		p->data = malloc(n ? n : 1);
		if (p->data == NULL)
			return -1;
		protobuf_c_message_pack(msg, p->data);
		p->len = n;
		p->has_message = true;
	}
	if (error != NULL) {
		p->has_error = true;
		p->code = error->code;
		if (error->message != NULL &&
		    (p->text = strdup(error->message)) == NULL)
			return -1;
		p->details = protobuf_c_grpc__error_status_b64(error);
	}
	return 0;
}

typedef struct {
	SafeClosure *sc;
	Parcel parcel;
} Response;

static void
safe_closure_free(SafeClosure *sc)
{
	protobuf_c_grpc__server_shared_unref(sc->shared);
	free(sc);
}

void *
protobuf_c_grpc__safe_closure_new(ServerShared *shared, struct Invocation *call,
				   const ProtobufCMessageDescriptor *output)
{
	SafeClosure *sc = calloc(1, sizeof(*sc));

	if (sc == NULL)
		return NULL;
	sc->shared = shared;
	shared->refs++;
	sc->call = call;
	sc->output = output;
	return sc;
}

static void
response_run(void *arg)
{
	Response *r = arg;
	SafeClosure *sc = r->sc;
	ProtobufCMessage *m = NULL;
	ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(r->parcel.code,
				      r->parcel.text);

	/* a response that cannot be unpacked (it was packed from a valid
	 * message, so only out of memory) ends the call as a failure */
	if (r->parcel.has_message)
		m = protobuf_c_message_unpack(sc->output, NULL, r->parcel.len,
					      r->parcel.data);
	protobuf_c_grpc__server_respond_details(sc->call, m,
						 r->parcel.has_error ? &error : NULL,
						 r->parcel.details);
	if (m != NULL)
		protobuf_c_message_free_unpacked(m, NULL);
	parcel_clear(&r->parcel);
	free(r);
	safe_closure_free(sc);
}

void
protobuf_c_grpc__safe_closure(const ProtobufCMessage *msg,
			       const ProtobufCError *error, void *data)
{
	SafeClosure *sc = data;
	Response *r;

	if (pthread_equal(pthread_self(), sc->shared->home)) {
		protobuf_c_grpc__server_respond(sc->call, msg, error);
		safe_closure_free(sc);
		return;
	}
	r = calloc(1, sizeof(*r));
	/* nowhere to report a failure to: the response would be lost and the
	 * call would never end */
	if (r == NULL || parcel_fill(&r->parcel, msg, error) != 0)
		abort();
	r->sc = sc;
	if (sc->shared->io->post(sc->shared->io, response_run, r) != 0)
		abort();
}

/* ------------------------------------------------------------------ */
/* streams of responses */

/* Freed on the loop thread, once the handler has finished the stream. With a
 * thread_safe server `mu` guards `stream`: the loop holds it while calling the
 * stream's cancel(), so that the handler's thread cannot finish (and free) the
 * stream meanwhile. */
struct ResponseStream {
	ServerShared *shared;		/* NULL unless thread_safe */
	struct Invocation *call;
	const ProtobufCMessageDescriptor *output;
	pthread_mutex_t mu;
	ProtobufCPushStream *stream;	/* NULL once finished */
};

typedef struct {
	ResponseStream *rs;
	bool last;			/* end() or error() */
	Parcel parcel;
} StreamOp;

static void
responses_free(ResponseStream *rs)
{
	if (rs->shared != NULL) {
		pthread_mutex_destroy(&rs->mu);
		protobuf_c_grpc__server_shared_unref(rs->shared);
	}
	free(rs);
}

static void
stream_op_run(void *arg)
{
	StreamOp *op = arg;
	ResponseStream *rs = op->rs;
	ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(op->parcel.code,
				      op->parcel.text);
	ProtobufCMessage *m;

	if (op->last) {
		protobuf_c_grpc__server_stream_done_details(
			rs->call, op->parcel.has_error ? &error : NULL, op->parcel.details);
		responses_free(rs);
	} else {
		m = protobuf_c_message_unpack(rs->output, NULL, op->parcel.len,
					      op->parcel.data);
		if (m != NULL) {
			protobuf_c_grpc__server_stream_message(rs->call, m,
							       op->parcel.write_flags);
			protobuf_c_message_free_unpacked(m, NULL);
		} else {
			abort();	/* as below */
		}
	}
	parcel_clear(&op->parcel);
	free(op);
}

static int
responses_foreign(const ResponseStream *rs)
{
	return rs->shared != NULL &&
	       !pthread_equal(pthread_self(), rs->shared->home);
}

static void
stream_op_post(ResponseStream *rs, bool last, const ProtobufCMessage *msg,
	       const ProtobufCError *error, unsigned write_flags)
{
	StreamOp *op = calloc(1, sizeof(*op));

	/* a response lost in silence would look like success */
	if (op == NULL || parcel_fill(&op->parcel, msg, error) != 0)
		abort();
	op->rs = rs;
	op->last = last;
	op->parcel.write_flags = write_flags;
	if (rs->shared->io->post(rs->shared->io, stream_op_run, op) != 0)
		abort();
}

static void
responses_message(ProtobufCPushStream *stream, const ProtobufCMessage *msg)
{
	ResponseStream *rs = stream->consumer_data;
	unsigned write_flags = protobuf_c_grpc__take_write_flags();

	if (responses_foreign(rs))
		stream_op_post(rs, false, msg, NULL, write_flags);
	else
		protobuf_c_grpc__server_stream_message(rs->call, msg, write_flags);
}

static void
responses_finish(ProtobufCPushStream *stream, const ProtobufCError *error)
{
	ResponseStream *rs = stream->consumer_data;

	if (rs->shared != NULL) {
		pthread_mutex_lock(&rs->mu);
		rs->stream = NULL;
		pthread_mutex_unlock(&rs->mu);
	} else {
		rs->stream = NULL;
	}
	if (responses_foreign(rs)) {
		stream_op_post(rs, true, NULL, error, 0);
		return;
	}
	protobuf_c_grpc__server_stream_done(rs->call, error);
	responses_free(rs);
}

static void
responses_end(ProtobufCPushStream *stream)
{
	responses_finish(stream, NULL);
}

static void
responses_error(ProtobufCPushStream *stream, const ProtobufCError *error)
{
	static const ProtobufCError unknown =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNKNOWN,
				      "method failed");

	/* a failure must never look like success */
	responses_finish(stream, error != NULL ? error : &unknown);
}

ResponseStream *
protobuf_c_grpc__responses_new(ServerShared *shared, struct Invocation *call,
				const ProtobufCMessageDescriptor *output,
				ProtobufCPushStream **stream)
{
	ResponseStream *rs = calloc(1, sizeof(*rs));
	ProtobufCPushStream *s;

	if (rs == NULL)
		return NULL;
	s = protobuf_c_push_stream_alloc(output, NULL);
	if (s == NULL || (shared != NULL &&
			  pthread_mutex_init(&rs->mu, NULL) != 0)) {
		if (s != NULL)
			protobuf_c_push_stream_free(s);
		free(rs);
		return NULL;
	}
	rs->shared = shared;
	if (shared != NULL)
		shared->refs++;
	rs->call = call;
	rs->output = output;
	rs->stream = s;
	s->message = responses_message;
	s->end = responses_end;
	s->error = responses_error;
	s->consumer_data = rs;
	*stream = s;
	return rs;
}

bool
protobuf_c_grpc__responses_pause(ResponseStream *rs, bool paused)
{
	bool told = false;

	if (rs->shared != NULL)
		pthread_mutex_lock(&rs->mu);
	if (rs->stream != NULL && rs->stream->pause != NULL) {
		protobuf_c_push_stream_pause(rs->stream, paused);
		told = true;
	}
	if (rs->shared != NULL)
		pthread_mutex_unlock(&rs->mu);
	return told;
}

void
protobuf_c_grpc__responses_cancel(ResponseStream *rs)
{
	if (rs->shared == NULL) {
		if (rs->stream != NULL)
			protobuf_c_push_stream_cancel(rs->stream);
		return;
	}
	pthread_mutex_lock(&rs->mu);
	if (rs->stream != NULL)
		protobuf_c_push_stream_cancel(rs->stream);
	pthread_mutex_unlock(&rs->mu);
}

/* ------------------------------------------------------------------ */
/* connections (the per-connection work is in pump.c) */

static void
server_maybe_finish(ProtobufCGrpcServer *server)
{
	if (!server->shutting_down || server->n_conns > 0 || server->notify_posted)
		return;
	if (server->grace_timer != NULL && server->io != NULL)
		server->io->timer_free(server->io, server->grace_timer);
	server->grace_timer = NULL;
	if (server->hook != NULL)
		server->io->remove_iteration_hook(server->io, server->hook);
	if (server->shared != NULL)
		protobuf_c_grpc__server_shared_unref(server->shared);
	else if (server->io->destroy != NULL)
		server->io->destroy(server->io);
	if (server->sts != NULL && server->sts->destroy != NULL)
		server->sts->destroy(server->sts);
	protobuf_c_grpc__server_release_auth(server);
	free(server->listeners);
	protobuf_c_grpc__server_free_registry(server);
	free(server);
}

/* on the loop: the number of connections has changed, or is none and the shutdown waits for that */
static void
server_notify_run(void *arg)
{
	ProtobufCGrpcServer *server = arg;

	/* `notify_posted` stays set, so that the program can free the server in a notice */
	if (!server->shutting_down && server->on_conns != NULL && server->n_conns != server->told_conns) {
		server->told_conns = server->n_conns;
		server->on_conns(server, server->told_conns, server->on_conns_data);
	}
	if (!server->shutting_down && server->shutdown_pending && server->n_conns == 0) {
		server->shutdown_pending = false;
		if (server->grace_timer != NULL) {
			server->io->timer_free(server->io, server->grace_timer);
			server->grace_timer = NULL;
		}
		if (server->shutdown_done != NULL)
			server->shutdown_done(server, server->shutdown_data);
	}
	server->notify_posted = false;
	if (!server->shutting_down &&
	    ((server->on_conns != NULL && server->n_conns != server->told_conns) ||
	     (server->shutdown_pending && server->n_conns == 0))) {
		/* it changed again while the program was told */
		server->notify_posted = true;
		if (server->io->post == NULL || server->io->post(server->io, server_notify_run, server) != 0)
			server->notify_posted = false;
	} else {
		server_maybe_finish(server);
	}
}

static void
server_notify_schedule(ProtobufCGrpcServer *server)
{
	if (server->notify_posted || server->shutting_down || server->io == NULL)
		return;
	if (server->on_conns == NULL && !server->shutdown_pending)
		return;
	server->notify_posted = true;
	if (server->io->post == NULL || server->io->post(server->io, server_notify_run, server) != 0)
		server_notify_run(server);	/* no way to defer: from where the change is made */
}

static void
server_conn_closing(ConnPump *p, void *arg)
{
	ProtobufCGrpcServer *server = arg;
	(void) server;
	*p->pprev = p->next;
	if (p->next != NULL)
		p->next->pprev = p->pprev;
}

static void
server_conn_closed(void *arg, bool established)
{
	ProtobufCGrpcServer *server = arg;
	(void) established;
	server->n_conns--;
	server_notify_schedule(server);
	server_maybe_finish(server);
}

static void
server_iteration_hook(void *data)
{
	ProtobufCGrpcServer *server = data;

	/* Only the connections that were marked. One that is marked again
	 * while it, or another, is being flushed is flushed again before the
	 * loop waits. */
	while (server->dirty != NULL) {
		ConnPump *p = server->dirty;

		protobuf_c_grpc__pump_unmark(p);
		protobuf_c_grpc__pump_flush(p);
	}
}

static void
server_conn_wake(void *data)
{
	protobuf_c_grpc__pump_mark(data);
}

static void
server_accepted(void *data, void *stream)
{
	ProtobufCGrpcServer *server = data;
	ProtobufCGrpcIoSystem *io = server->io;
	ProtobufCGrpcConn *conn;
	ProtobufCGrpcSecureTransport *tls = NULL;
	ConnPump *p;

	if (server->shutting_down || server->draining) {
		io->stream_close(io, stream);	/* it is going away: the client goes to another */
		return;
	}
	conn = protobuf_c_grpc_conn_server_new(server, &server->conn_options);
	if (server->sts != NULL)
		tls = server->sts->new_server(server->sts);
	if (conn == NULL || (server->sts != NULL && tls == NULL)) {
		if (conn != NULL)
			protobuf_c_grpc_conn_free(conn);
		if (tls != NULL)
			tls->vtable->destroy(tls);
		io->stream_close(io, stream);
		return;
	}
	if (io->stream_peer_address != NULL) {
		struct sockaddr_storage addr;
		socklen_t len = 0;

		if (io->stream_peer_address(io, stream, &addr, &len) == 0)
			protobuf_c_grpc__conn_set_remote(conn, &addr, len);
	}
	p = protobuf_c_grpc__pump_new(io, stream, conn, tls, server_conn_closing,
				       server_conn_closed, server);
	if (p == NULL) {
		protobuf_c_grpc_conn_free(conn);
		if (tls != NULL)
			tls->vtable->destroy(tls);
		return;
	}
	p->next = server->conns;
	p->pprev = &server->conns;
	if (server->conns != NULL)
		server->conns->pprev = &p->next;
	server->conns = p;
	server->n_conns++;
	server_notify_schedule(server);
	p->dirty_list = &server->dirty;
	p->http1 = server->http1;
	protobuf_c_grpc__conn_set_wake(conn, server_conn_wake, p);
	protobuf_c_grpc__pump_mark(p);		/* our SETTINGS */
	protobuf_c_grpc__conn_opened(conn);
}

/* ------------------------------------------------------------------ */
/* server */

/* The services and their statistics (not the server itself). */
void
protobuf_c_grpc__server_free_registry(ProtobufCGrpcServer *server)
{
	{
		size_t k;

		for (k = 0; k < server->n_services; k++)
			if (server->validators != NULL)
				protobuf_c_grpc__validators_free(server->services[k]->descriptor->n_methods,
								 server->validators[k]);
	}
	{
		size_t k;

		for (k = 0; k < server->n_services; k++)
			free(server->service_paths[k]);
	}
	free(server->service_paths);
	free(server->validators);
	free(server->services);
	free(server->reflection);
	free(server->server_header);
	if (server->owns_compressors)
		protobuf_c_grpc__compressors_destroy(server->n_compressors, server->compressors);
	free(server->compressors);
	protobuf_c_grpc__obs_free(&server->obs);
	protobuf_c_grpc__load_free(server->load);
	server->load = NULL;
	/* the services that the server took over (their last use was above) */
	for (size_t k = 0; k < server->n_owned_services; k++)
		if (server->owned_services[k]->destroy != NULL)
			server->owned_services[k]->destroy(server->owned_services[k]);
	free(server->owned_services);
	server->owned_services = NULL;
	server->n_owned_services = 0;
	free(server->shutdown_hooks);
	server->shutdown_hooks = NULL;
	server->n_shutdown_hooks = 0;
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	protobuf_c_grpc__server_free_orca(server);
#endif
}

int
protobuf_c_grpc_server_get_load(ProtobufCGrpcServer *server, ProtobufCGrpcLoad *out)
{
	if (server == NULL || server->load == NULL)
		return -1;
	return protobuf_c_grpc__load_get(server->load, out);
}

ProtobufCGrpcServer *
protobuf_c_grpc_server_try_new(const ProtobufCGrpcServerOptions *options,
				ProtobufCError *error)
{
	ProtobufCGrpcServerOptions o;
	ProtobufCGrpcServer *server;

	memset(&o, 0, sizeof o);
	if (options != NULL &&
	    PROTOBUF_C_GRPC__COPY_OPTIONS(&o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: struct_size is not set");
		return NULL;
	}
	/* TLS and thread safety are set up with the I/O system, so it is needed now;
	 * otherwise the default is taken only by listen(), as a server may be fed
	 * its bytes by the program and have none */
	if (o.io == NULL && (o.secure_transport != NULL || o.thread_safe)) {
		o.io = protobuf_c_grpc_main_get_io();
		if (o.io == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
				"cannot make the default I/O system");
			return NULL;
		}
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
	server = calloc(1, sizeof(*server));
	if (server == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	{
		/* the program's observers, and the load tracker's if it was asked for (one more than the most,
		 * so that obs_init is the one to refuse too many) */
		ProtobufCGrpcObserver *obs[PROTOBUF_C_GRPC_MAX_OBSERVERS + 1];
		ProtobufCGrpcObserver *const *list = o.observers;
		size_t n_obs = o.n_observers;

		if (o.orca != NULL)
			o.track_load = true;	/* it reports what is measured */
		if (o.track_load) {
			server->load = protobuf_c_grpc__load_new(server, o.load_window_s, o.max_pending_calls);
			if (server->load == NULL) {
				free(server);
				protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					"out of memory");
				return NULL;
			}
			if (n_obs <= PROTOBUF_C_GRPC_MAX_OBSERVERS) {
				if (n_obs > 0)
					memcpy(obs, o.observers, n_obs * sizeof *obs);
				obs[n_obs++] = protobuf_c_grpc__load_observer(server->load);
				list = obs;
			}
		}
		if (protobuf_c_grpc__obs_init(&server->obs, true, n_obs, list, NULL) != 0) {
			protobuf_c_grpc__load_free(server->load);
			free(server);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"an observer was refused");
			return NULL;
		}
	}
	server->obs.get_tracer = o.get_optional_tracer;
	server->obs.release_tracer = o.release_tracer;
	server->obs.tracer_data = o.tracer_data;
	server->vfactory = o.validator_factory;
	server->http1 = o.http1;
	server->page = o.page;
	server->page_data = o.page_data;
	if (o.reflection &&
	    protobuf_c_grpc__server_add_reflection(server, error) != 0) {
		protobuf_c_grpc__server_free_registry(server);
		free(server);
		return NULL;
	}
	if (o.orca != NULL) {
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		if (protobuf_c_grpc__server_add_orca(server, o.orca, error) != 0) {
			protobuf_c_grpc__server_free_registry(server);
			free(server);
			return NULL;
		}
#else
		protobuf_c_grpc__server_free_registry(server);
		free(server);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNIMPLEMENTED,
			"ORCA needs protobuf-c 1.5.3 or newer");
		return NULL;
#endif
	}
	if (o.auth != NULL) {
		if (server_setup_auth(server, o.auth) != 0) {
			size_t k;

			if (o.auth->check == NULL)
				protobuf_c_grpc__error_set(error,
					PROTOBUF_C_ERROR_INVALID_ARGUMENT,
					"the authenticator has no check function");
			else
				protobuf_c_grpc__error_set(error,
					PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					"out of memory");

			for (k = 0; k < server->n_auth_names; k++)
				free(server->auth_names[k]);
			free(server->auth_names);
			protobuf_c_grpc__server_free_registry(server);
			free(server);
			return NULL;
		}
	}
	server->conn_options.struct_size = sizeof server->conn_options;
	if (o.server_header != NULL) {
		server->server_header = strdup(o.server_header);
		if (server->server_header == NULL) {
			size_t k;

			for (k = 0; k < server->n_auth_names; k++)
				free(server->auth_names[k]);
			free(server->auth_names);
			protobuf_c_grpc__server_free_registry(server);
			free(server);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				"out of memory");
			return NULL;
		}
		server->conn_options.server_header = server->server_header;
	}
	if (o.n_compressors > 0) {
		size_t k;

		server->compressors = malloc(o.n_compressors * sizeof *server->compressors);
		if (server->compressors == NULL) {
			for (k = 0; k < server->n_auth_names; k++)
				free(server->auth_names[k]);
			free(server->auth_names);
			protobuf_c_grpc__server_free_registry(server);
			free(server);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				"out of memory");
			return NULL;
		}
		memcpy(server->compressors, o.compressors,
		       o.n_compressors * sizeof *server->compressors);
		server->conn_options.compressors = server->compressors;
		server->conn_options.n_compressors = o.n_compressors;
		server->n_compressors = o.n_compressors;
	}
	server->conn_options.max_request_header_bytes = o.max_request_header_bytes;
	server->conn_options.compression = o.compression;
	server->conn_options.compression_min_size = o.compression_min_size;
	server->conn_options.max_message_size = o.max_message_size;
	server->conn_options.default_timeout_ms = o.default_timeout_ms;
	server->conn_options.max_timeout_ms = o.max_timeout_ms;
	server->conn_options.on_call_done = o.on_call_done;
	server->conn_options.user_data = o.user_data;
	server->conn_options.max_concurrent_streams = o.max_concurrent_streams;
	server->on_conns = o.connections_changed;
	server->on_conns_data = o.connections_data;
	server->conn_options.max_buffered_bytes = o.max_buffered_bytes;
	server->conn_options.max_connection_buffered_bytes = o.max_connection_buffered_bytes;
	server->conn_options.glitch_ratelim_burst = o.glitch_ratelim_burst;
	server->conn_options.glitch_ratelim_rate = o.glitch_ratelim_rate;
	server->conn_options.keepalive_time_ms = o.keepalive_time_ms;
	server->conn_options.keepalive_timeout_ms = o.keepalive_timeout_ms;
	server->conn_options.keepalive_without_calls = o.keepalive_without_calls;
	server->conn_options.max_connection_idle_ms = o.max_connection_idle_ms;
	server->conn_options.max_connection_age_ms = o.max_connection_age_ms;
	server->conn_options.max_connection_age_grace_ms =
		o.max_connection_age_grace_ms;
	if (o.io != NULL) {
		server->hook = o.io->add_iteration_hook(o.io, server_iteration_hook,
							server);
		if (server->hook == NULL) {
			/* io and secure_transport stay with the caller */
			protobuf_c_grpc__server_release_auth(server);
			protobuf_c_grpc__server_free_registry(server);
			free(server);
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
				"the I/O system cannot add an iteration hook");
			return NULL;
		}
		if (o.thread_safe) {
			server->shared = calloc(1, sizeof(*server->shared));
			if (server->shared == NULL) {
				o.io->remove_iteration_hook(o.io, server->hook);
				protobuf_c_grpc__server_release_auth(server);
				protobuf_c_grpc__server_free_registry(server);
				free(server);
				protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					"out of memory");
				return NULL;
			}
			server->shared->refs = 1;	/* the server's */
			server->shared->io = o.io;
			server->shared->home = pthread_self();
		}
		server->io = o.io;
		if (o.io->ref != NULL)
			o.io->ref(o.io);	/* else ownership is transferred */
		server->sts = o.secure_transport;
		if (o.secure_transport != NULL && o.secure_transport->ref != NULL)
			o.secure_transport->ref(o.secure_transport);
	}
	if (o.auth != NULL) {
		server->auth = o.auth;
		if (o.auth->ref != NULL)
			o.auth->ref(o.auth);	/* else ownership is transferred */
	}
	server->owns_compressors = true;	/* nothing can fail now: they are ours */
	return server;
}

ProtobufCGrpcServer *
protobuf_c_grpc_server_new(const ProtobufCGrpcServerOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcServer *server =
		protobuf_c_grpc_server_try_new(options, &error);

	if (server == NULL)
		protobuf_c_grpc__fatal("server_new", &error);
	return server;
}

int
protobuf_c_grpc_server_try_listen(ProtobufCGrpcServer *server, const char *host,
			       unsigned port,
				ProtobufCError *error)
{
	void **l;
	void *listener = NULL;

	if (server->shutting_down) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_FAILED_PRECONDITION,
			"the server is shutting down");
		return -1;
	}
	if (server->io == NULL) {
		ProtobufCGrpcIoSystem *io = protobuf_c_grpc_main_get_io();

		if (io == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
				"cannot make the default I/O system");
			return -1;
		}
		server->hook = io->add_iteration_hook(io, server_iteration_hook, server);
		if (server->hook == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
				"the I/O system cannot add an iteration hook");
			return -1;
		}
		server->io = io;
		io->ref(io);
	}
	l = realloc(server->listeners, (server->n_listeners + 1) * sizeof(*l));
	if (l == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return -1;
	}
	server->listeners = l;
	errno = 0;
	if (server->io->listen(server->io, host, port, server_accepted, server,
			       &listener) != 0) {
		int e = errno;

		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot listen on %s:%u%s%s", host, port,
			e != 0 ? ": " : "", e != 0 ? strerror(e) : "");
		return -1;
	}
	l[server->n_listeners++] = listener;
	return 0;
}

void
protobuf_c_grpc_server_listen(ProtobufCGrpcServer *server, const char *host,
			       unsigned port)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	if (protobuf_c_grpc_server_try_listen(server, host, port, &error) != 0)
		protobuf_c_grpc__fatal("server_listen", &error);
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_server_io(const ProtobufCGrpcServer *server)
{
	return server != NULL ? server->io : NULL;
}

int
protobuf_c_grpc_server_add_shutdown_hook(ProtobufCGrpcServer *server,
					 void (*func)(ProtobufCGrpcServer *server, void *data), void *data)
{
	struct ServerShutdownHook *p;

	if (server == NULL || func == NULL)
		return -1;
	p = realloc(server->shutdown_hooks, (server->n_shutdown_hooks + 1) * sizeof *p);
	if (p == NULL)
		return -1;
	server->shutdown_hooks = p;
	p[server->n_shutdown_hooks].func = func;
	p[server->n_shutdown_hooks].data = data;
	server->n_shutdown_hooks++;
	return 0;
}

size_t
protobuf_c_grpc_server_n_connections(const ProtobufCGrpcServer *server)
{
	return server->n_conns;
}

bool
protobuf_c_grpc_server_is_shutting_down(const ProtobufCGrpcServer *server)
{
	return server->draining || server->shutting_down;
}

/* the grace period is over: what is still open is closed, and its calls fail */
static void
server_grace_over(void *arg)
{
	ProtobufCGrpcServer *server = arg;
	ConnPump *p;

	for (p = server->conns; p != NULL; p = p->next)
		protobuf_c_grpc__pump_close(p);
}

void
protobuf_c_grpc_server_shutdown(ProtobufCGrpcServer *server, uint64_t grace_ms,
				ProtobufCGrpcServerShutdownFunc done, void *data)
{
	ConnPump *p;
	size_t i;

	if (server == NULL || server->io == NULL || server->shutting_down || server->draining)
		return;
	server->draining = true;
	server->shutdown_pending = true;
	for (size_t k = 0; k < server->n_shutdown_hooks; k++)	/* before the first GOAWAY: what says that it is going away goes first */
		server->shutdown_hooks[k].func(server, server->shutdown_hooks[k].data);
	server->shutdown_done = done;
	server->shutdown_data = data;
	for (i = 0; i < server->n_listeners; i++)
		server->io->unlisten(server->io, server->listeners[i]);
	server->n_listeners = 0;
	for (p = server->conns; p != NULL; p = p->next)
		if (p->gw == NULL)		/* (an HTTP/1.1 connection has no HTTP/2 to say it in) */
			protobuf_c_grpc__conn_begin_drain(p->conn, "shutdown");
	if (grace_ms > 0 && server->n_conns > 0) {
		server->grace_timer = server->io->timer_new(server->io, server_grace_over, server);
		if (server->grace_timer != NULL)
			server->io->timer_start(server->io, server->grace_timer, grace_ms);
	}
	server_notify_schedule(server);		/* with none open, it is over now */
}

void
protobuf_c_grpc__server_io_free(ProtobufCGrpcServer *server)
{
	ConnPump *p;
	size_t i;

	if (server->shutting_down)
		return;
	server->shutting_down = 1;
	for (i = 0; i < server->n_listeners; i++)
		server->io->unlisten(server->io, server->listeners[i]);
	server->n_listeners = 0;
	for (p = server->conns; p != NULL; p = p->next)
		protobuf_c_grpc__pump_close(p);
	server_maybe_finish(server);
}
