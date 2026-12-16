/*
 * Observers: the set of them that a server, client or connection has, the
 * delivery of events to those that want them, and the statistics, which are
 * observers (an adapter in front of each updater).
 */
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

/* ---- names ---- */

const char *
protobuf_c_grpc_event_kind_name(ProtobufCGrpcEventKind kind)
{
	static const char *const names[PROTOBUF_C_GRPC_EVENT_N_KINDS] = {
		"conn_opened", "conn_closed", "connect_failed", "goaway", "keepalive",
		"drain", "protocol_error", "call_started", "call_ended", "call_rejected",
		"stream_reset", "message_received", "message_sent", "message_error",
		"call_headers"
	};

	return (unsigned) kind < PROTOBUF_C_GRPC_EVENT_N_KINDS ? names[kind] : "?";
}

const char *
protobuf_c_grpc_log_level_name(ProtobufCGrpcLogLevel level)
{
	switch (level) {
	case PROTOBUF_C_GRPC_LOG_DEBUG: return "DEBUG";
	case PROTOBUF_C_GRPC_LOG_INFO: return "INFO";
	case PROTOBUF_C_GRPC_LOG_WARN: return "WARN";
	case PROTOBUF_C_GRPC_LOG_ERROR: return "ERROR";
	}
	return "?";
}

/* As go-grpc-middleware's logging does: what is the program's own doing is
 * information, what is unusual for a healthy service is a warning, and what is
 * a bug or a breakage is an error. */
ProtobufCGrpcLogLevel
protobuf_c_grpc__status_level(ProtobufCErrorCode status)
{
	switch (status) {
	case PROTOBUF_C_ERROR_OK:
	case PROTOBUF_C_ERROR_CANCELLED:
	case PROTOBUF_C_ERROR_INVALID_ARGUMENT:
	case PROTOBUF_C_ERROR_NOT_FOUND:
	case PROTOBUF_C_ERROR_ALREADY_EXISTS:
	case PROTOBUF_C_ERROR_UNAUTHENTICATED:
		return PROTOBUF_C_GRPC_LOG_INFO;
	case PROTOBUF_C_ERROR_UNKNOWN:
	case PROTOBUF_C_ERROR_UNIMPLEMENTED:
	case PROTOBUF_C_ERROR_INTERNAL:
	case PROTOBUF_C_ERROR_DATA_LOSS:
		return PROTOBUF_C_GRPC_LOG_ERROR;
	default:
		return PROTOBUF_C_GRPC_LOG_WARN;
	}
}

/* ---- the statistics, as observers ---- */

typedef struct {
	ProtobufCGrpcObserver base;		/* must be first */
	ProtobufCGrpcStatsUpdater *u;
	ProtobufCGrpcServerStatsUpdater *server;	/* the one of the two that it is */
	ProtobufCGrpcClientStatsUpdater *client;
} StatsObserver;

static void
stats_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	StatsObserver *s = (StatsObserver *) self;
	ProtobufCGrpcStatsUpdater *u = s->u;

	switch (ev->kind) {
	case PROTOBUF_C_GRPC_EVENT_CALL_STARTED:
		*ev->state = u->method_start(u, ev->service, ev->method_index);
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED:
		u->method_input(u, *ev->state);
		if (u->method_input_size != NULL)
			u->method_input_size(u, *ev->state, ev->message_bytes, ev->wire_bytes);
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT:
		u->method_output(u, *ev->state);
		if (u->method_output_size != NULL)
			u->method_output_size(u, *ev->state, ev->message_bytes, ev->wire_bytes);
		break;
	case PROTOBUF_C_GRPC_EVENT_CALL_ENDED:
		u->method_end(u, *ev->state, ev->status);
		if (u->method_finished_duration != NULL)
			u->method_finished_duration(u, *ev->state, ev->status, ev->duration_ns);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_OPENED:
		if (s->server != NULL)
			s->server->connection_opened(s->server);
		else
			s->client->connection_opened(s->client);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_CLOSED:
		if (s->server != NULL)
			s->server->connection_closed(s->server);
		else
			s->client->connection_closed(s->client);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED:
		if (s->client != NULL)
			s->client->connect_failed(s->client);
		break;
	default:
		break;
	}
}

static int
stats_service_added(ProtobufCGrpcObserver *self, const ProtobufCSvcDescriptor *service)
{
	StatsObserver *s = (StatsObserver *) self;

	return s->u->service_added(s->u, service);
}

static void
stats_destroy(ProtobufCGrpcObserver *self)
{
	StatsObserver *s = (StatsObserver *) self;

	if (s->u->destroy != NULL)
		s->u->destroy(s->u);
	free(s);
}

/* An observer for an updater (which it owns from now on); NULL if memory is short. */
static ProtobufCGrpcObserver *
stats_observer_new(ProtobufCGrpcServerStatsUpdater *server,
		   ProtobufCGrpcClientStatsUpdater *client)
{
	StatsObserver *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	s->server = server;
	s->client = client;
	s->u = server != NULL ? &server->base : &client->base;
	s->base.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONN_OPENED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED) |
		(client != NULL ? PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED) : 0);
	s->base.wants_duration = s->u->method_finished_duration != NULL;
	s->base.event = stats_event;
	s->base.service_added = stats_service_added;
	s->base.destroy = stats_destroy;
	return &s->base;
}

/* ---- the set ---- */

/* The kinds whose events are always at DEBUG: an observer that wants more than
 * that has no use for them. */
#define ALWAYS_DEBUG \
	(PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) | \
	 PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) | \
	 PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT))

static void
set_add(ProtobufCGrpcObservers *set, ProtobufCGrpcObserver *o, int owned)
{
	unsigned k = set->n++, kind;
	uint32_t interest = o->interest;

	if (o->min_level > PROTOBUF_C_GRPC_LOG_DEBUG)
		interest &= ~(uint32_t) ALWAYS_DEBUG;
	set->obs[k] = o;
	set->owned[k] = (unsigned char) owned;
	if (o->wants_duration && (interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED)))
		set->wants_duration = 1;
	for (kind = 0; kind < PROTOBUF_C_GRPC_EVENT_N_KINDS; kind++)
		if (interest & PROTOBUF_C_GRPC_EVENT_BIT(kind)) {
			set->kind_idx[kind][set->kind_n[kind]++] = (unsigned char) k;
			if (!(set->interest & PROTOBUF_C_GRPC_EVENT_BIT(kind)) ||
			    o->min_level < set->kind_min_level[kind])
				set->kind_min_level[kind] = (unsigned char) o->min_level;
			set->interest |= PROTOBUF_C_GRPC_EVENT_BIT(kind);
		}
}

void
protobuf_c_grpc__obs_free(ProtobufCGrpcObservers *set)
{
	unsigned k;

	for (k = 0; k < set->n; k++)
		if (set->owned[k] && set->obs[k]->destroy != NULL)
			set->obs[k]->destroy(set->obs[k]);
	memset(set, 0, sizeof *set);
}

int
protobuf_c_grpc__obs_init(ProtobufCGrpcObservers *set, bool is_server,
			   ProtobufCGrpcStatsUpdaterFactory *factory,
			   ProtobufCGrpcStatsUpdaterFactory *const *factories,
			   size_t n_factories,
			   ProtobufCGrpcObserver *const *observers, size_t n_observers,
			   const char *client_target)
{
	ProtobufCGrpcStatsUpdaterFactory *one[1];
	size_t i;

	memset(set, 0, sizeof *set);
	if (n_factories == 0 && factory != NULL) {
		one[0] = factory;
		factories = one;
		n_factories = 1;
	}		/* else none: statistics are only kept if asked for */
	if (n_factories + n_observers > MAX_OBSERVERS ||
	    (n_observers > 0 && observers == NULL))
		return -1;
	for (i = 0; i < n_factories; i++) {
		ProtobufCGrpcStatsUpdaterFactory *f = factories[i];
		ProtobufCGrpcServerStatsUpdater *su = NULL;
		ProtobufCGrpcClientStatsUpdater *cu = NULL;
		ProtobufCGrpcObserver *o;

		if (f == NULL)
			goto fail;
		if (is_server)
			su = f->new_server(f);
		else if (f->new_client_target != NULL)
			cu = f->new_client_target(f, client_target != NULL ? client_target : "");
		else
			cu = f->new_client(f);
		if (su == NULL && cu == NULL)
			goto fail;
		o = stats_observer_new(su, cu);
		if (o == NULL) {
			if (su != NULL && su->base.destroy != NULL)
				su->base.destroy(&su->base);
			if (cu != NULL && cu->base.destroy != NULL)
				cu->base.destroy(&cu->base);
			goto fail;
		}
		if (set->stats == NULL)
			set->stats = ((StatsObserver *) o)->u;
		set_add(set, o, 1);
	}
	for (i = 0; i < n_observers; i++) {
		if (observers[i] == NULL || observers[i]->event == NULL)
			goto fail;
		set_add(set, observers[i], 0);
	}
	return 0;
fail:
	protobuf_c_grpc__obs_free(set);
	return -1;
}

/* A set of observers that are the program's only (a lone connection). */
int
protobuf_c_grpc__obs_init_plain(ProtobufCGrpcObservers *set,
				 ProtobufCGrpcObserver *const *observers, size_t n_observers)
{
	size_t i;

	memset(set, 0, sizeof *set);
	if (n_observers > MAX_OBSERVERS || observers == NULL)
		return -1;
	for (i = 0; i < n_observers; i++) {
		if (observers[i] == NULL || observers[i]->event == NULL) {
			memset(set, 0, sizeof *set);
			return -1;
		}
		set_add(set, observers[i], 0);
	}
	return 0;
}

int
protobuf_c_grpc__obs_service_added(ProtobufCGrpcObservers *set,
				    const ProtobufCSvcDescriptor *service)
{
	unsigned k;

	for (k = 0; k < set->n; k++)
		if (set->obs[k]->service_added != NULL &&
		    set->obs[k]->service_added(set->obs[k], service) != 0)
			return -1;
	return 0;
}

void
protobuf_c_grpc__obs_emit(ProtobufCGrpcObservers *set, ProtobufCGrpcEvent *ev,
			   void **states)
{
	unsigned n = set->kind_n[ev->kind], i;

	for (i = 0; i < n; i++) {
		unsigned k = set->kind_idx[ev->kind][i];

		if (ev->level < set->obs[k]->min_level)
			continue;
		ev->state = states != NULL ? &states[k] : NULL;
		set->obs[k]->event(set->obs[k], ev);
	}
}
