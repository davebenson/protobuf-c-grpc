/**
 * @file
 * Events and observers: how a server, a client or a connection tells a program
 * what happens to its connections and calls, for logs, metrics and anything
 * else that wants to know.
 *
 * An *observer* names the kinds of events it wants (`interest`), and the
 * library builds and delivers an event only if some observer wants its kind: a
 * program that has no observers for it pays one test of a bit per event site.
 * The statistics (protobuf-c-grpc-stats.h) are observers too, made before the
 * server or client with protobuf_c_grpc_stats_observer_new_server_small() and
 * its siblings, and given in the same `observers` as a log sink
 * (protobuf-c-grpc-log.h) is: they are the ones that have `get_stats`.
 *
 * Events are delivered on the loop thread, as the things happen, and must not
 * call back into the server, client or connection that delivers them. The
 * event and its strings are valid only during the call.
 */
#ifndef PROTOBUF_C_GRPC_EVENTS_H
#define PROTOBUF_C_GRPC_EVENTS_H

#include <stddef.h>
#include <stdint.h>

#include "protobuf-c-grpc-auth.h"
#include "protobuf-c-grpc-error.h"
#include "protobuf-c-grpc-svc.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The most observers (stats and yours together) of a server, client or connection. */
#define PROTOBUF_C_GRPC_MAX_OBSERVERS 8

/** The states of a subchannel (SUBCHANNEL_STATE). */
typedef enum ProtobufCGrpcSubchannelState {
	PROTOBUF_C_GRPC_SUBCHANNEL_IDLE,	/**< no connection, and none being made */
	PROTOBUF_C_GRPC_SUBCHANNEL_CONNECTING,
	PROTOBUF_C_GRPC_SUBCHANNEL_READY,
	PROTOBUF_C_GRPC_SUBCHANNEL_BACKOFF,	/**< the last attempt failed: waiting to try again */
	PROTOBUF_C_GRPC_SUBCHANNEL_GONE		/**< the subchannel is no more (the address left the list, or the client was freed) */
} ProtobufCGrpcSubchannelState;

/** Why a call has another attempt (CALL_RETRY). */
typedef enum ProtobufCGrpcRetryReason {
	/** An attempt ended with a status that the retry policy lists: the next is made after a wait. */
	PROTOBUF_C_GRPC_RETRY_REASON_RETRY = 1,
	/** The server refused the stream (or sent a GOAWAY that names it): the next is made at once. */
	PROTOBUF_C_GRPC_RETRY_REASON_TRANSPARENT,
	/** A hedged call starts another attempt while the others are under way. */
	PROTOBUF_C_GRPC_RETRY_REASON_HEDGE,
	/** There is no connection, or the request was queued on one that failed before it was sent: the call waits
	 *  for one (wait for ready); no attempt is made, or counted. */
	PROTOBUF_C_GRPC_RETRY_REASON_WAIT_FOR_READY
} ProtobufCGrpcRetryReason;

/** The lower case name of a reason ("retry", "transparent", "hedge", "wait_for_ready"), or "?". */
const char *protobuf_c_grpc_retry_reason_name(ProtobufCGrpcRetryReason reason);

/** The lower case name of a state ("backoff"), or "?". */
const char *protobuf_c_grpc_subchannel_state_name(ProtobufCGrpcSubchannelState state);

/** What happened. The bit of a kind, in `interest`, is PROTOBUF_C_GRPC_EVENT_BIT(kind). */
typedef enum ProtobufCGrpcEventKind {
	/** A connection was made (the TCP connection; TLS may still be under way).
	 *  `conn_id`; `is_server` says which end. Not for connections of the
	 *  sans-I/O API, which the program makes itself. */
	PROTOBUF_C_GRPC_EVENT_CONN_OPENED,
	/** A connection is over: `duration_ns`, `bytes_in` and `bytes_out` (what
	 *  was read and written, framing and all), `n_calls` (made on it), and
	 *  `message` (why, if it failed: the I/O or TLS error). `peer`, the TLS
	 *  identity of the peer, if there was one. */
	PROTOBUF_C_GRPC_EVENT_CONN_CLOSED,
	/** A client's attempt to connect failed or timed out: `message` says why.
	 *  No `conn_id`. */
	PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED,
	/** GOAWAY: `remote` (the peer sent it, or we did), `http2_error`, and
	 *  `message`, the HTTP/2 name of the code. */
	PROTOBUF_C_GRPC_EVENT_GOAWAY,
	/** Keepalive: a PING was sent (`message` "ping") or went unanswered, and the
	 *  connection is being closed ("timeout"). */
	PROTOBUF_C_GRPC_EVENT_KEEPALIVE,
	/** A server connection starts to wind down because it is idle or too old:
	 *  `message` is "idle" or "age". */
	PROTOBUF_C_GRPC_EVENT_DRAIN,
	/** An HTTP/2 error that ends the connection (a protocol violation, a flood,
	 *  a bad frame): `message` is nghttp2's text. */
	PROTOBUF_C_GRPC_EVENT_PROTOCOL_ERROR,
	/** A call begins: on a server, when its method is known; on a client, when
	 *  an attempt of it is made (its first, when it is invoked: see `attempt`).
	 *  `service`, `method_index`, `stream_id` (-1 until the client has one). Every
	 *  call that begins ends, with CALL_ENDED. `state`: this observer's pointer
	 *  for the call (see ProtobufCGrpcEvent). */
	PROTOBUF_C_GRPC_EVENT_CALL_STARTED,
	/** A call (on a client: an attempt) is over: `status`, `message` (the status message), `duration_ns`
	 *  (if some observer asked for durations: `wants_duration`), and the totals
	 *  of the call: `n_messages_in`/`_out` and `bytes_in`/`bytes_out` (the bytes of
	 *  its messages as they travelled: compressed if they were, without the 5 of
	 *  framing). */
	PROTOBUF_C_GRPC_EVENT_CALL_ENDED,
	/** A request that a server turned away before it was a call of a method:
	 *  a bad path or content type, an unknown service or method, an encoding it
	 *  does not read. `path`, `status`, `message`. (A call that an authenticator
	 *  turns down begins and ends as any other, with its status.) */
	PROTOBUF_C_GRPC_EVENT_CALL_REJECTED,
	/** An HTTP/2 stream was reset: `remote` (the peer's RST_STREAM, or ours),
	 *  `http2_error`, `message` its name; for the call's `stream_id`. */
	PROTOBUF_C_GRPC_EVENT_STREAM_RESET,
	/** A call received a message (a request on a server, a response on a client):
	 *  `message_bytes` (as protobuf, after decompression), `wire_bytes`. */
	PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED,
	/** A call sent a message: `message_bytes` (before compression), `wire_bytes`. */
	PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT,
	/** A message could not be taken: too large, would not decompress, would not
	 *  parse, in an encoding that is not known. `status` and `message` are what
	 *  the call fails with. */
	PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR,
	/** The headers of a call's response arrived (a client) or are being sent (a
	 *  server): `message` is "initial" or "trailers", `headers` the metadata of
	 *  them (not the `:status`, `grpc-status` or `grpc-message`, which are
	 *  `call_ended`'s). A server tells only those that its handler set. */
	PROTOBUF_C_GRPC_EVENT_CALL_HEADERS,
	/** A validator (protobuf-c-grpc-validator.h) refused a message: `response` says if it
	 *  was a response (else a request), `status` is the validator's and `message` its
	 *  words. A request that a server or a client is to send is a WARN (the caller got it
	 *  wrong), a response that a server is to send is an ERROR (its own bug), and a
	 *  response that a client received is an ERROR too (the server's); on a server, a
	 *  request that fails here is the caller's, so also a WARN. The call then ends with
	 *  the status, in its CALL_ENDED. (A client's request that is refused before its call
	 *  has begun is told after CALL_STARTED, as the call fails at once.) */
	PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED,
	/** A client's connection to one address (a subchannel: a plain client has one, a load-balancing client one for
	 *  each address) changed state: `subchannel_state`, from `subchannel_old_state`, and `address`. `conn_id` is that
	 *  of the connection attempt it is about (the one that is under way or was lost: it is the `conn_id` of
	 *  that connection's events), 0 if there has been none. `message`: for BACKOFF, why the attempt failed. WARN for
	 *  BACKOFF, INFO for READY, DEBUG for the others. */
	PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE,
	/** A load-balancing client has a new list of addresses (protobuf-c-grpc-lb.h): `n_addresses` in all, of which
	 *  `n_added` are new and `n_removed` were dropped (those that stay keep their connections). INFO. */
	PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES,
	/** The resolver of a load-balancing client could not find the addresses (the ones that there were stay in use):
	 *  `message`. WARN. */
	PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED,
	/** A client's call is over: the program has been told how it ended, after
	 *  however many attempts (CALL_STARTED and CALL_ENDED are of the attempts, and
	 *  with no retry policy there is one). `status`, `message`, `duration_ns` (from
	 *  the start of the first attempt: the time the application waited, retry waits
	 *  included), `call_id`, `service` and `method_index` are set, and `attempt` is
	 *  the number of attempts that were made. There is no `state`, and a client's
	 *  `get_optional_tracer` observer does not hear it. */
	PROTOBUF_C_GRPC_EVENT_CALL_FINISHED,
	/** A client's call will have another attempt, or is waiting for a connection to make one:
	 *  `retry_reason` says which (ProtobufCGrpcRetryReason), `attempt` is the number of the attempt that
	 *  follows, `retry_delay_ns` how long the call waits before it (a retry's backoff; 0 for the others),
	 *  and `call_id`, `service` and `method_index` say which call. For a retry and a transparent retry,
	 *  `status` and `message` are those of the attempt that ended; for waiting for a connection, `message`
	 *  says why there is none. INFO. */
	PROTOBUF_C_GRPC_EVENT_CALL_RETRY,
	/** What the health service (protobuf-c-grpc-health.h, docs/HEALTH.md) says of a service has changed, or it was first said (when the
	 *  table is attached to the server, for each service that it has): `health_service`, from `health_old_status` to
	 *  `health_new_status` (the numbers of the protocol: 1 SERVING, 2 NOT_SERVING, 3 SERVICE_UNKNOWN: it is not in the table), and `message`
	 *  says why (for NOT_SERVING the first source that says so: "set by the program", "shutting down", what its probe said). A server's.
	 *  INFO; WARN for a change to NOT_SERVING. */
	PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED,
	/** A run of a service's health probe is over: `health_service`, `probe_result` (0 it passed, 1 it failed, 2 it took too long and
	 *  was given up), `duration_ns` (how long it took, or the time it was given), and `message` (the probe's reason for failing). A
	 *  server's. DEBUG for a pass, WARN for the others. */
	PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE,

	PROTOBUF_C_GRPC_EVENT_N_KINDS
} ProtobufCGrpcEventKind;

#define PROTOBUF_C_GRPC_EVENT_BIT(kind) ((uint32_t) 1 << (kind))
/** All kinds. */
#define PROTOBUF_C_GRPC_EVENT_ALL \
	(PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_N_KINDS) - 1)
/** All but the events of each message, which are many. */
#define PROTOBUF_C_GRPC_EVENT_ALL_BUT_MESSAGES \
	(PROTOBUF_C_GRPC_EVENT_ALL & \
	 ~(PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) | \
	   PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT)))

/** How much an event matters, for filtering logs. */
typedef enum ProtobufCGrpcLogLevel {
	PROTOBUF_C_GRPC_LOG_DEBUG,	/**< each message; a PING; a reset by the peer */
	PROTOBUF_C_GRPC_LOG_INFO,	/**< connections, calls that end well */
	PROTOBUF_C_GRPC_LOG_WARN,	/**< calls that end badly, a GOAWAY, a rejected request */
	PROTOBUF_C_GRPC_LOG_ERROR	/**< protocol errors, internal failures, a dead peer */
} ProtobufCGrpcLogLevel;

/** The lower case name of a kind ("conn_opened"), or "?". */
const char *protobuf_c_grpc_event_kind_name(ProtobufCGrpcEventKind kind);
/** The upper case name of a level ("INFO"). */
const char *protobuf_c_grpc_log_level_name(ProtobufCGrpcLogLevel level);

/**
 * An event. Only the members that the kind says are filled in; the others are 0
 * or NULL (`stream_id` is -1 when there is none).
 */
typedef struct ProtobufCGrpcEvent {
	/** sizeof(ProtobufCGrpcEvent) as the library has it. */
	size_t struct_size;
	ProtobufCGrpcEventKind kind;
	ProtobufCGrpcLogLevel level;
	/** The end of the connection that the event is of. */
	int is_server;
	/** Tells connections apart in a log (a number counted per server or
	 *  client, from 1); 0 if there is none. */
	uint64_t conn_id;
	int64_t stream_id;
	/** The TLS identity of the peer (a certificate's name), if known. */
	const char *peer;
	/** For CALL_STARTED, the request's headers (a server's: as received, those of
	 *  gRPC's own included; a client's: those that the caller gave), and for
	 *  CALL_HEADERS the response's. Only if there is a `get_optional_tracer` or an
	 *  observer of CALL_STARTED, or of CALL_HEADERS, for them; else NULL. */
	size_t n_headers;
	const ProtobufCGrpcHeader *headers;
	/** The method of a call: `service->methods[method_index]`. */
	const ProtobufCSvcDescriptor *service;
	unsigned method_index;
	/** The path of a request that was turned away. */
	const char *path;
	ProtobufCErrorCode status;
	/** Text: the status message, the reason, the error. May be NULL. */
	const char *message;
	/** An HTTP/2 error code (GOAWAY, STREAM_RESET), and whether the peer sent it. */
	uint32_t http2_error;
	int remote;
	uint64_t duration_ns;
	uint64_t n_calls;
	uint64_t n_messages_in, n_messages_out;
	uint64_t bytes_in, bytes_out;
	size_t message_bytes, wire_bytes;
	/**
	 * For the events of a call (CALL_STARTED, MESSAGE_*, CALL_ENDED, MESSAGE_ERROR, VALIDATION_FAILED,
	 * STREAM_RESET): a pointer to a pointer of this observer's, which lives as long
	 * as the call and starts out NULL. It is how the statistics keep their cookie
	 * of a call. NULL for the other events.
	 */
	void **state;
	/** VALIDATION_FAILED: the message that was refused was a response, not a request.
	 *  (Added after the members above: 0 for the events of other kinds.) */
	int response;
	/** The address ("host:port") that a client's connection is to: on the events of its connections and calls, and
	 *  on SUBCHANNEL_STATE. NULL for a server's, and when it is not known. (Added with the three kinds above.) */
	const char *address;
	/** SUBCHANNEL_STATE: the new state and the old (ProtobufCGrpcSubchannelState). */
	int subchannel_state, subchannel_old_state;
	/** LB_ADDRESSES: the addresses now, and how many of them are new and how many were dropped. */
	uint64_t n_addresses, n_added, n_removed;
	/** The events of a call: its ID, a client's as `begin_call` is told it, a
	 *  server's as ProtobufCGrpcInvocation has it. 0 for other events. */
	int64_t call_id;
	/** A client's call events (CALL_STARTED, MESSAGE_*, CALL_HEADERS, STREAM_RESET, CALL_ENDED
	 *  and VALIDATION_FAILED): which attempt of its call it is of, from 1 (a call without a retry
	 *  policy has the one). CALL_FINISHED: how many there were. 0 for the others, and for a server's. */
	int attempt;
	/** CALL_RETRY: why (ProtobufCGrpcRetryReason), and the wait before the attempt (a retry's backoff). */
	int retry_reason;
	/** CALL_RETRY: as above. CALL_FINISHED: the time the call spent waiting between attempts, with no attempt
	 *  under way (the backoffs of its retries; not the wait for a connection, nor the delays of hedging). */
	uint64_t retry_delay_ns;
	/** CALL_FINISHED: how many of the attempts were retries (made after a wait: not the first, and not
	 *  the following), transparent retries (of a refused stream), and hedges. The attempts that never
	 *  left the client (see wait for ready) are none of them. 0 for the other events. */
	unsigned n_retries, n_transparent_retries, n_hedges;
	/** HEALTH_CHANGED and HEALTH_PROBE: the service (full name; "" is the server as a whole), valid during the call only. NULL for the others. */
	const char *health_service;
	/** HEALTH_CHANGED: what it said, and says (1 SERVING, 2 NOT_SERVING, 3 SERVICE_UNKNOWN). 0 for the other events. */
	int health_old_status, health_new_status;
	/** HEALTH_PROBE: 0 it passed, 1 it failed, 2 it took too long. */
	int probe_result;
} ProtobufCGrpcEvent;

typedef struct ProtobufCGrpcObserver ProtobufCGrpcObserver;
struct ProtobufCGrpcStats;

/**
 * What a call is, when `get_optional_tracer` is asked whether to trace it.
 */
typedef struct ProtobufCGrpcCallInfo {
	/** sizeof(ProtobufCGrpcCallInfo) as the library has it. */
	size_t struct_size;
	int is_server;
	uint64_t conn_id;
	/** The HTTP/2 stream (-1 on a client: it has none yet). */
	int64_t stream_id;
	/** The method: `service->methods[method_index]`. */
	const ProtobufCSvcDescriptor *service;
	unsigned method_index;
	/**
	 * The request's HTTP headers (names in lower case; for a server, as they
	 * arrived, without the pseudo-headers (`:path` and the like), at most
	 * ProtobufCGrpcServerOptions::max_request_header_bytes of them; for a client,
	 * those that the caller gave). Valid during the callback only.
	 */
	size_t n_request_headers;
	const ProtobufCGrpcHeader *request_headers;
	/** The TLS identity of the peer, if there is one. */
	const char *peer;
	/** As in ProtobufCGrpcEvent. */
	int64_t call_id;
} ProtobufCGrpcCallInfo;

/**
 * Whether to trace a call, and with what: asked once for every call (see
 * ProtobufCGrpcServerOptions::get_optional_tracer). Returns the observer that is
 * to hear of this call and of no other, or NULL not to trace it.
 */
typedef ProtobufCGrpcObserver *(*ProtobufCGrpcGetTracerFunc)(
	void *data, const ProtobufCGrpcCallInfo *call);

/**
 * Something that is told of events. Fill in `interest` and `event` (and the
 * rest if you need it) before giving the observer to a server, client or
 * connection; it must not change afterwards.
 */
struct ProtobufCGrpcObserver {
	/** The kinds wanted: bits of PROTOBUF_C_GRPC_EVENT_BIT(). Events of the
	 *  other kinds are not built. */
	uint32_t interest;
	/** Set if CALL_ENDED (and CONN_CLOSED) are to say how long it took: the
	 *  library reads the clock at the start of a call only if some observer
	 *  says so. */
	int wants_duration;
	/** An event of a kind in `interest`. */
	void (*event)(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *event);
	/**
	 * Optional: a service is registered with the server, or the client hands out
	 * a handle for it. Returns 0, or -1 if out of memory (the server then refuses
	 * the service, the client the handle).
	 */
	int (*service_added)(ProtobufCGrpcObserver *self, const ProtobufCSvcDescriptor *service);
	/** Optional: how the observer is freed, for whoever made it (the library
	 *  never calls it: observers that the program gives in `observers` stay
	 *  the program's, to free after the server or client). The constructors of
	 *  the library's own observers have a function that calls it. */
	void (*destroy)(ProtobufCGrpcObserver *self);
	/**
	 * The lowest level that it wants (DEBUG, which is 0, wants all): events
	 * below it are not delivered, and, if no observer wants an event's level,
	 * not built. A log of warnings and errors on a busy server costs nothing
	 * for the calls that go well. (Added after the members above: leave it 0
	 * to want everything.)
	 */
	ProtobufCGrpcLogLevel min_level;
	/**
	 * Optional: this observer keeps statistics (protobuf-c-grpc-stats.h): a
	 * snapshot of them, NULL if out of memory, to be given back to `free_stats`.
	 * The first observer of a server or client that has it is the one that
	 * protobuf_c_grpc_server_get_stats() and its siblings ask. (Added after the
	 * members above: leave it NULL.)
	 */
	struct ProtobufCGrpcStats *(*get_stats)(ProtobufCGrpcObserver *self);
	void (*free_stats)(ProtobufCGrpcObserver *self, struct ProtobufCGrpcStats *stats);
	/**
	 * Optional: called when a server or client is made with this observer (more than
	 * once, if it is shared), before anything happens: `is_server` says which, and
	 * `target` is a client's, in the canonical form of gRPC ("dns:///host:port", a
	 * bracketed IPv6 literal, or "unix:path"), which a metric can carry as
	 * `grpc.target`; NULL for a server. It is valid only during the call. Returns
	 * 0, or -1 to refuse (an observer made for servers only, say): the server or
	 * client is then not made. (Added after the members above: leave it NULL.)
	 */
	int (*attached)(ProtobufCGrpcObserver *self, int is_server, const char *target);
};

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_EVENTS_H */
