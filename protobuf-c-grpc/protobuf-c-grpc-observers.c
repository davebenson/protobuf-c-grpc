/*
 * Observers: the set of them that a server, client or connection has, and the
 * delivery of events to those that want them. (The statistics are observers
 * too: see protobuf-c-grpc-stats.c.)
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
		"call_headers", "validation_failed", "subchannel_state", "lb_addresses", "lb_resolve_failed",
		"call_finished", "call_retry", "health_changed", "health_probe"
	};

	return (unsigned) kind < PROTOBUF_C_GRPC_EVENT_N_KINDS ? names[kind] : "?";
}

const char *
protobuf_c_grpc_retry_reason_name(ProtobufCGrpcRetryReason reason)
{
	switch (reason) {
	case PROTOBUF_C_GRPC_RETRY_REASON_RETRY: return "retry";
	case PROTOBUF_C_GRPC_RETRY_REASON_TRANSPARENT: return "transparent";
	case PROTOBUF_C_GRPC_RETRY_REASON_HEDGE: return "hedge";
	case PROTOBUF_C_GRPC_RETRY_REASON_WAIT_FOR_READY: return "wait_for_ready";
	}
	return "?";
}

const char *
protobuf_c_grpc_subchannel_state_name(ProtobufCGrpcSubchannelState state)
{
	switch (state) {
	case PROTOBUF_C_GRPC_SUBCHANNEL_IDLE: return "idle";
	case PROTOBUF_C_GRPC_SUBCHANNEL_CONNECTING: return "connecting";
	case PROTOBUF_C_GRPC_SUBCHANNEL_READY: return "ready";
	case PROTOBUF_C_GRPC_SUBCHANNEL_BACKOFF: return "backoff";
	case PROTOBUF_C_GRPC_SUBCHANNEL_GONE: return "gone";
	}
	return "?";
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

/* ---- the set ---- */

/* The kinds whose events are always at DEBUG: an observer that wants more than
 * that has no use for them. */
#define ALWAYS_DEBUG \
	(PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) | \
	 PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) | \
	 PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT))

static void
set_add(ProtobufCGrpcObservers *set, ProtobufCGrpcObserver *o)
{
	unsigned k = set->n++, kind;
	uint32_t interest = o->interest;

	if (o->min_level > PROTOBUF_C_GRPC_LOG_DEBUG)
		interest &= ~(uint32_t) ALWAYS_DEBUG;
	set->obs[k] = o;
	if (set->stats == NULL && o->get_stats != NULL)
		set->stats = o;
	if (o->wants_duration && (interest & (PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) |
					      PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED))))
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

/* The observers are the program's: there is nothing to free but the set. */
void
protobuf_c_grpc__obs_free(ProtobufCGrpcObservers *set)
{
	memset(set, 0, sizeof *set);
}

int
protobuf_c_grpc__obs_init(ProtobufCGrpcObservers *set, bool is_server,
			   size_t n_observers, ProtobufCGrpcObserver *const *observers,
			   const char *client_target)
{
	size_t i;

	memset(set, 0, sizeof *set);
	if (n_observers > MAX_OBSERVERS || (n_observers > 0 && observers == NULL))
		return -1;
	for (i = 0; i < n_observers; i++) {
		ProtobufCGrpcObserver *o = observers[i];

		if (o == NULL || o->event == NULL)
			goto fail;
		if (o->attached != NULL && o->attached(o, is_server, is_server ? NULL : client_target) != 0)
			goto fail;
		set_add(set, o);
	}
	return 0;
fail:
	memset(set, 0, sizeof *set);
	return -1;
}

/* A set of observers that are the program's only (a lone connection). */
int
protobuf_c_grpc__obs_init_plain(ProtobufCGrpcObservers *set,
				 size_t n_observers, ProtobufCGrpcObserver *const *observers)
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
		set_add(set, observers[i]);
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
