/* A subchannel: see protobuf-c-grpc-subchannel.h. (Moved out of the client, which had one connection.) */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-subchannel.h"

#define SHUTTING_DOWN(s) (*(s)->env->shutting_down)

static void subchannel_connect_timeout(void *arg);
static void subchannel_backoff_done(void *arg);
static void subchannel_call_timeout(void *arg);
static void subchannel_set_state(Subchannel *s, SubchannelState state);

void
protobuf_c_grpc__subchannel_init(Subchannel *s, SubchannelEnv *env, char *host, unsigned port)
{
	memset(s, 0, sizeof *s);
	s->env = env;
	s->host = host;
	s->port = port;
	s->state = SUBCHANNEL_GONE;	/* the one that the event says it was: there was none */
	if (host != NULL) {
		size_t n = strlen(host) + 16;

		s->address = malloc(n);
		if (s->address != NULL)
			snprintf(s->address, n, strchr(host, ':') != NULL ? "[%s]:%u" : "%s:%u", host, port);
	}
}

void
protobuf_c_grpc__subchannel_announce(Subchannel *s)
{
	s->announced = true;
	subchannel_set_state(s, SUBCHANNEL_IDLE);	/* from GONE: the observers hear of the new subchannel */
}

/* The state changes, and the observers are told. */
/* keep_connected: IDLE is not to last. The connect is made from a timer, not from here, which is in the middle of
 * whatever changed the state. */
static void
subchannel_want_connect(Subchannel *s)
{
	ProtobufCGrpcIoSystem *io = s->env->io;

	if (s->env->keep_connected && s->announced && !s->retired && !SHUTTING_DOWN(s) &&
	    protobuf_c_grpc__subchannel_setup(s) == 0)
		io->timer_start(io, s->backoff_timer, 1);
}

static void
subchannel_set_state(Subchannel *s, SubchannelState state)
{
	SubchannelState old = s->state;

	if (old == state)
		return;
	s->state = state;
	if (s->announced && !s->retired) {	/* the counts of the clients that ask */
		SubchannelEnv *env = s->env;

		if (old == SUBCHANNEL_GONE)
			env->n_connections++;
		else if (state == SUBCHANNEL_GONE)
			env->n_connections--;
		if (old == SUBCHANNEL_READY)
			env->n_ready--;
		if (state == SUBCHANNEL_READY)
			env->n_ready++;
	}
	if (state == SUBCHANNEL_IDLE)
		subchannel_want_connect(s);
	if (s->announced && OBS_WANTS(s->env->obs, PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE)) {
		ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE,
						   state == SUBCHANNEL_BACKOFF ? PROTOBUF_C_GRPC_LOG_WARN
						   : state == SUBCHANNEL_READY ? PROTOBUF_C_GRPC_LOG_INFO
						   : PROTOBUF_C_GRPC_LOG_DEBUG);

		ev.conn_id = s->attempt_id;
		ev.address = s->address;
		ev.subchannel_state = (int) state;
		ev.subchannel_old_state = (int) old;
		if (state == SUBCHANNEL_BACKOFF && (s->last_failure.has_tls || s->last_failure.has_io))
			ev.message = s->last_failure.text;
		protobuf_c_grpc__obs_emit(s->env->obs, &ev, NULL);
	}
	if (s->env->state_changed != NULL)
		s->env->state_changed(s->env->owner);
}

int
protobuf_c_grpc__subchannel_setup(Subchannel *s)
{
	ProtobufCGrpcIoSystem *io = s->env->io;

	if (s->call_timer != NULL)
		return 0;
	s->connect_timer = io->timer_new(io, subchannel_connect_timeout, s);
	s->backoff_timer = io->timer_new(io, subchannel_backoff_done, s);
	s->call_timer = io->timer_new(io, subchannel_call_timeout, s);
	return (s->connect_timer && s->backoff_timer && s->call_timer) ? 0 : -1;
}

void
protobuf_c_grpc__subchannel_flush(Subchannel *s)
{
	int64_t t = -1;
	ConnPump *p, *next;

	for (p = s->draining; p != NULL; p = next) {
		next = p->next;
		protobuf_c_grpc__pump_flush(p);
	}
	if (s->pump != NULL && s->retired && protobuf_c_grpc__conn_is_idle(s->conn))
		protobuf_c_grpc__pump_close(s->pump);	/* its calls are done */
	if (s->pump != NULL)		/* its timer sees to the calls too */
		protobuf_c_grpc__pump_flush(s->pump);
	else if (s->conn != NULL)	/* still connecting */
		t = protobuf_c_grpc__conn_calls_timeout_ns(s->conn);
	if (s->call_timer == NULL)
		return;
	if (t < 0)
		s->env->io->timer_stop(s->env->io, s->call_timer);
	else
		s->env->io->timer_start(s->env->io, s->call_timer,
					t > 0 ? (uint64_t) t / 1000000u + 1 : 0);
}

static void
subchannel_call_timeout(void *arg)
{
	Subchannel *s = arg;

	if (s->pump == NULL && s->conn != NULL && !SHUTTING_DOWN(s))
		protobuf_c_grpc__conn_expire_calls(s->conn);
}

bool
protobuf_c_grpc__subchannel_busy(const Subchannel *s)
{
	return s->pending_closes > 0 || s->connect_handle != NULL;
}

void
protobuf_c_grpc__subchannel_release(Subchannel *s)
{
	ProtobufCGrpcIoSystem *io = s->env->io;

	if (s->connect_timer != NULL)
		io->timer_free(io, s->connect_timer);
	if (s->backoff_timer != NULL)
		io->timer_free(io, s->backoff_timer);
	if (s->call_timer != NULL)
		io->timer_free(io, s->call_timer);
	subchannel_set_state(s, SUBCHANNEL_GONE);
	free(s->host);
	free(s->address);
	s->host = s->address = NULL;
}

/* The next backoff delay: initial, then x1.6 up to the maximum. */
static uint64_t
subchannel_next_backoff(Subchannel *s)
{
	if (s->backoff_ms == 0)
		s->backoff_ms = s->env->backoff_initial_ms;
	else
		s->backoff_ms = s->backoff_ms * 16 / 10;
	if (s->backoff_ms > s->env->backoff_max_ms)
		s->backoff_ms = s->env->backoff_max_ms;
	if (s->backoff_ms == 0)
		s->backoff_ms = 1;
	return s->backoff_ms;
}

static void
subchannel_trouble(Subchannel *s)
{
	if (s->trouble != NULL && !s->retired && !SHUTTING_DOWN(s))
		s->trouble(s->trouble_arg);
}

static void
subchannel_enter_backoff(Subchannel *s)
{
	subchannel_set_state(s, SUBCHANNEL_BACKOFF);
	if (s->backoff_timer != NULL)
		s->env->io->timer_start(s->env->io, s->backoff_timer, subchannel_next_backoff(s));
	subchannel_trouble(s);
}

static void
subchannel_backoff_done(void *arg)
{
	Subchannel *s = arg;

	if (s->state == SUBCHANNEL_BACKOFF) {
		subchannel_set_state(s, SUBCHANNEL_IDLE);	/* keep_connected: a timer for the connect */
	} else if (s->state == SUBCHANNEL_IDLE && s->env->keep_connected && s->announced && !s->retired &&
		   !SHUTTING_DOWN(s)) {
		(void) protobuf_c_grpc__subchannel_acquire(s);	/* connects (or backs off) */
	}
}

const ProtobufCGrpc__Failure *
protobuf_c_grpc__subchannel_last_failure(const Subchannel *s)
{
	return s->last_failure.has_tls || s->last_failure.has_io ? &s->last_failure : NULL;
}

/* A connection attempt failed before a pump existed. */
static void
subchannel_attempt_failed(Subchannel *s)
{
	ProtobufCGrpcConn *conn = s->conn;

	/* the calls queued behind it, and those made while backing off, are told
	 * why (what the adapter said was set on the connection) */
	if (conn != NULL)
		protobuf_c_grpc__failure_copy(&s->last_failure,
					       protobuf_c_grpc__conn_failure(conn));
	if (!SHUTTING_DOWN(s) && !s->retired && OBS_WANTS(s->env->obs, PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED)) {
		ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED,
						   PROTOBUF_C_GRPC_LOG_WARN);

		ev.message = s->last_failure.has_tls || s->last_failure.has_io
			? s->last_failure.text : "connection failed";
		protobuf_c_grpc__obs_emit(s->env->obs, &ev, NULL);
	}
	s->conn = NULL;
	if (!SHUTTING_DOWN(s) && !s->retired)
		subchannel_enter_backoff(s);
	else
		subchannel_set_state(s, SUBCHANNEL_IDLE);
	/* completes the queued calls with UNAVAILABLE */
	if (conn != NULL)
		protobuf_c_grpc_conn_free(conn);
}

static void
subchannel_connect_timeout(void *arg)
{
	Subchannel *s = arg;

	if (s->state != SUBCHANNEL_CONNECTING || s->connect_handle == NULL)
		return;
	s->env->io->cancel_connect(s->env->io, s->connect_handle);
	s->connect_handle = NULL;
	if (s->conn != NULL)
		protobuf_c_grpc__conn_set_connect_timeout(s->conn, s->host, s->port);
	subchannel_attempt_failed(s);
	s->env->changed(s->env->owner);
}

static void
subchannel_pump_closing(ConnPump *p, void *arg)
{
	Subchannel *s = arg;

	/* Stop using the connection before it is freed (freeing completes the
	 * calls in flight, whose callbacks may start new calls). */
	if (p != s->pump) {		/* one that was draining */
		*p->pprev = p->next;
		if (p->next != NULL)
			p->next->pprev = p->pprev;
		return;
	}
	s->pump = NULL;
	if (p->conn != NULL)		/* kept for the calls made from now on */
		protobuf_c_grpc__failure_copy(&s->last_failure,
					       protobuf_c_grpc__conn_failure(p->conn));
	s->conn = NULL;
	if (SHUTTING_DOWN(s)) {
		subchannel_set_state(s, SUBCHANNEL_IDLE);
	} else if (p->established) {
		subchannel_set_state(s, SUBCHANNEL_IDLE);	/* a working connection was lost */
		s->backoff_ms = 0;
		subchannel_trouble(s);
	} else {
		subchannel_enter_backoff(s);	/* never got an answer */
	}
}

static void
subchannel_pump_closed(void *arg, bool established)
{
	Subchannel *s = arg;

	(void) established;
	s->pending_closes--;
	s->env->changed(s->env->owner);
}

/* The server wants no more calls on this connection: new ones get a new
 * connection, while those under way finish on this one. */
static void
subchannel_goaway(void *arg)
{
	Subchannel *s = arg;
	ConnPump *p = s->pump;

	if (p == NULL || SHUTTING_DOWN(s))
		return;
	p->next = s->draining;
	p->pprev = &s->draining;
	if (s->draining != NULL)
		s->draining->pprev = &p->next;
	s->draining = p;
	s->pump = NULL;
	s->conn = NULL;
	subchannel_set_state(s, SUBCHANNEL_IDLE);
	s->backoff_ms = 0;
}

static void
subchannel_connected(void *arg, void *stream, int error)
{
	Subchannel *s = arg;
	ProtobufCGrpcIoSystem *io = s->env->io;
	ProtobufCGrpcSecureTransport *tls = NULL;
	ConnPump *p;

	s->connect_handle = NULL;
	if (s->connect_timer != NULL)
		io->timer_stop(io, s->connect_timer);
	if (SHUTTING_DOWN(s)) {
		if (stream != NULL)
			io->stream_close(io, stream);
		subchannel_attempt_failed(s);
		s->env->changed(s->env->owner);
		return;
	}
	if (error != 0 || stream == NULL) {
		if (s->conn != NULL)
			protobuf_c_grpc__conn_describe_io_failure(
				s->conn, io, error != 0 ? error : EIO,
				PROTOBUF_C_GRPC_IO_CONNECT, s->host, s->port);
		subchannel_attempt_failed(s);
		return;
	}
	if (s->env->sts != NULL) {
		tls = s->env->sts->new_client(s->env->sts, s->server_name != NULL ? s->server_name
								    : s->env->server_name);
		if (tls == NULL) {
			io->stream_close(io, stream);
			subchannel_attempt_failed(s);
			return;
		}
	}
	if (io->stream_peer_address != NULL) {
		struct sockaddr_storage addr;
		socklen_t len = 0;

		if (io->stream_peer_address(io, stream, &addr, &len) == 0)
			protobuf_c_grpc__conn_set_remote(s->conn, &addr, len);
	}
	p = protobuf_c_grpc__pump_new(io, stream, s->conn, tls,
				       subchannel_pump_closing, subchannel_pump_closed, s);
	if (p == NULL) {
		if (tls != NULL)
			tls->vtable->destroy(tls);
		subchannel_attempt_failed(s);
		return;
	}
	s->pump = p;
	memset(&s->last_failure, 0, sizeof s->last_failure);
	protobuf_c_grpc__conn_set_goaway(s->conn, subchannel_goaway, s);
	s->pending_closes++;
	protobuf_c_grpc__conn_opened(s->conn);
	subchannel_set_state(s, SUBCHANNEL_READY);
}

static void
subchannel_call_started(void *arg, const ProtobufCSvcDescriptor *service)
{
	Subchannel *s = arg;

	if (s->call_started != NULL)
		s->call_started(s->call_arg, s, service);
}

static void
subchannel_call_ended(void *arg, const ProtobufCSvcDescriptor *service, ProtobufCErrorCode status,
		      const char *orca_b64)
{
	Subchannel *s = arg;

	if (s->call_ended != NULL)
		s->call_ended(s->call_arg, s, service, status, orca_b64);
}

static int
subchannel_start_connect(Subchannel *s)
{
	ProtobufCGrpcConn *conn;
	SubchannelEnv *env = s->env;

	if (env->setup(env->owner) != 0 || protobuf_c_grpc__subchannel_setup(s) != 0)
		return -1;
	conn = protobuf_c_grpc_conn_client_new(env->conn_options);
	if (conn == NULL)
		return -1;
	protobuf_c_grpc__conn_set_ids(conn, env->calls);
	protobuf_c_grpc__conn_set_obs(conn, env->obs);
	protobuf_c_grpc__conn_set_address(conn, s->address);
	s->attempt_id = protobuf_c_grpc__conn_id(conn);
	protobuf_c_grpc__conn_set_accept_state(conn, env->accept);	/* kept from one to the next */
	if (s->call_started != NULL)	/* only for an owner that counts them (a load balancer): else no cost */
		protobuf_c_grpc__conn_set_call_hooks(conn, subchannel_call_started, subchannel_call_ended, s);
	if (env->io->connect(env->io, s->host, s->port, subchannel_connected, s,
			     &s->connect_handle) != 0) {
		protobuf_c_grpc_conn_free(conn);
		return -1;
	}
	s->conn = conn;
	subchannel_set_state(s, SUBCHANNEL_CONNECTING);
	if (env->connect_timeout_ms > 0)
		env->io->timer_start(env->io, s->connect_timer, env->connect_timeout_ms);
	return 0;
}

ProtobufCGrpcConn *
protobuf_c_grpc__subchannel_acquire(Subchannel *s)
{
	if (SHUTTING_DOWN(s) || s->retired)
		return NULL;
	switch (s->state) {
	case SUBCHANNEL_CONNECTING:
	case SUBCHANNEL_READY:
		return s->conn;
	case SUBCHANNEL_BACKOFF:
		return NULL;
	default:
		break;
	}
	if (subchannel_start_connect(s) != 0) {
		subchannel_enter_backoff(s);
		return NULL;
	}
	return s->conn;
}

void
protobuf_c_grpc__subchannel_shutdown(Subchannel *s)
{
	ProtobufCGrpcIoSystem *io = s->env->io;

	if (s->connect_handle != NULL) {
		io->cancel_connect(io, s->connect_handle);
		s->connect_handle = NULL;
	}
	if (s->connect_timer != NULL)
		io->timer_stop(io, s->connect_timer);
	if (s->backoff_timer != NULL)
		io->timer_stop(io, s->backoff_timer);
	if (s->call_timer != NULL)
		io->timer_stop(io, s->call_timer);
	{
		ConnPump *p;

		for (p = s->draining; p != NULL; p = p->next)
			protobuf_c_grpc__pump_close(p);
	}
	if (s->pump != NULL)
		protobuf_c_grpc__pump_close(s->pump);
	else if (s->conn != NULL)
		subchannel_attempt_failed(s);	/* queued calls, never connected */
}

void
protobuf_c_grpc__subchannel_retire(Subchannel *s)
{
	ProtobufCGrpcIoSystem *io = s->env->io;

	if (s->retired)
		return;
	if (s->announced) {		/* not counted any more, though it is not gone yet */
		s->env->n_connections--;
		if (s->state == SUBCHANNEL_READY)
			s->env->n_ready--;
	}
	s->retired = true;
	if (s->env->state_changed != NULL)
		s->env->state_changed(s->env->owner);
	if (s->backoff_timer != NULL)
		io->timer_stop(io, s->backoff_timer);
	if (s->pump == NULL && s->conn != NULL && s->connect_handle != NULL) {
		/* an attempt that nobody wants any more: the calls queued on it fail */
		io->cancel_connect(io, s->connect_handle);
		s->connect_handle = NULL;
		if (s->connect_timer != NULL)
			io->timer_stop(io, s->connect_timer);
		subchannel_attempt_failed(s);
	}
	if (s->pump != NULL && protobuf_c_grpc__conn_is_idle(s->conn))
		protobuf_c_grpc__pump_close(s->pump);
	subchannel_set_state(s, SUBCHANNEL_IDLE);
}

bool
protobuf_c_grpc__subchannel_gone(const Subchannel *s)
{
	return s->retired && s->pump == NULL && s->conn == NULL && s->draining == NULL &&
	       !protobuf_c_grpc__subchannel_busy(s);
}
