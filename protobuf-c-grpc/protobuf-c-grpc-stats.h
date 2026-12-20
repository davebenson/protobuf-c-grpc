/**
 * @file
 * Statistics for protobuf-c-grpc: what a server or client counts.
 *
 * Statistics are kept by a *stats observer*: an observer of events
 * (protobuf-c-grpc-events.h) that counts calls beginning, ending and
 * exchanging messages, and connections coming and going, and can hand out a
 * snapshot of its counts. You make one before the server or client, give it in
 * the `observers` of its options, and free it after the server or client is
 * freed:
 *
 *     ProtobufCGrpcObserver *stats = protobuf_c_grpc_stats_observer_new_server_default();
 *     ProtobufCGrpcObserver *observers[] = { stats };
 *     so.observers = observers;
 *     so.n_observers = 1;
 *     ...
 *     ProtobufCGrpcStats *s = protobuf_c_grpc_server_get_stats(server);
 *     ...
 *     protobuf_c_grpc_server_free_stats(server, s);
 *     protobuf_c_grpc_server_free(server);
 *     protobuf_c_grpc_stats_observer_free(stats);
 *
 * Servers and clients count different things (a server accepted connections, a
 * client made connection attempts), so an observer is made for one or the other,
 * and a server or client refuses one that is for the other. An observer counts
 * for one server or client. Like every observer, it is called on the thread that runs
 * the event loop: it needs no locking, and neither do the snapshots, which are asked
 * for on that thread too (post to it from elsewhere).
 *
 * Four come with the library: "default" counts calls and messages in total and
 * for every method, "small" only in total, which costs a few numbers instead of
 * a table, and each can be "timed", which also measures the duration of every
 * call. For anything else (exporting to a metrics system as the events happen,
 * say), write an observer: one that has `get_stats` answers the calls of
 * protobuf_c_grpc_server_get_stats() and its siblings; see also
 * protobuf-c-grpc-prometheus.h.
 */
#ifndef PROTOBUF_C_GRPC_STATS_H
#define PROTOBUF_C_GRPC_STATS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-events.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Counters for one method of a service, as seen by one server or client.
 * "Inbound" and "outbound" are from the point of view of the server or client
 * that is asked: a server's inbound messages are requests and its outbound
 * ones responses; a client's are the other way round.
 */
typedef struct ProtobufCGrpcMethodStats {
	/** sizeof(ProtobufCGrpcMethodStats) in the library that made it:
	 *  fields are only ever added at the end, so read a field only if
	 *  struct_size covers it. */
	size_t struct_size;
	const ProtobufCSvcDescriptor *service;
	const ProtobufCSvcMethodDescriptor *method;
	/** Calls that have begun and are not over. */
	uint64_t pending;
	/** Calls that are over, however they ended. */
	uint64_t completed;
	/** Of the `completed`, those that ended with a status other than OK
	 *  (including calls cancelled, timed out or cut off). */
	uint64_t failed;
	/** Messages received (requests on a server, responses on a client). */
	uint64_t inbound;
	/** Messages sent (responses on a server, requests on a client). */
	uint64_t outbound;
	/** The time the calls took, in nanoseconds (see
	 *  a timed stats observer): the sum over
	 *  the `completed` calls, which with their number makes the mean, and
	 *  the longest. Both 0 unless the snapshot's `has_timings` is true. */
	uint64_t total_duration_ns, max_duration_ns;
	/** Messages that a validator refused (protobuf-c-grpc-validator.h): those received
	 *  (a server's requests, a client's responses) and those that were to be sent (a server's
	 *  responses, a client's requests). A call fails with the validator's status, so it is
	 *  also one of the `failed` ones. */
	uint64_t invalid_inbound, invalid_outbound;
} ProtobufCGrpcMethodStats;

/**
 * A snapshot of the statistics of a server or client, from
 * protobuf_c_grpc_server_get_stats() or protobuf_c_grpc_client_get_stats();
 * give it back with the matching _free_stats() function. For a unary method on
 * a server, `inbound` is about `completed + pending` and `outbound` about
 * `completed - failed`; streaming methods count every message.
 */
typedef struct ProtobufCGrpcStats {
	/** sizeof(ProtobufCGrpcStats) in the library that made it: read a
	 *  field only if struct_size covers it. */
	size_t struct_size;
	bool is_server;
	/** Whether the observer measures call durations. If not, all the
	 *  duration fields below are 0 and not worth printing. */
	bool has_timings;

	/* Calls and messages, over all methods; see ProtobufCGrpcMethodStats. */
	uint64_t pending, completed, failed, inbound, outbound;
	uint64_t total_duration_ns, max_duration_ns;
	/** Messages that a validator refused, in total: see ProtobufCGrpcMethodStats. */
	uint64_t invalid_inbound, invalid_outbound;

	/**
	 * Connections, as the I/O system delivers them: for a server those it
	 * accepted, for a client those it made, and how many of them have
	 * ended since.
	 */
	uint64_t connections_opened, connections_closed;
	/** Clients: connection attempts that failed (including timeouts).
	 *  Always 0 for servers. */
	uint64_t connect_failures;

	/** The methods that have had a call, if the observer keeps track of
	 *  them (the "small" observers do not: 0 and NULL then); a method
	 *  that was never called is left out. Services are in the order of
	 *  their names, and the methods of a service in the order of the
	 *  descriptor. */
	size_t n_methods;
	ProtobufCGrpcMethodStats *methods;

	/**
	 * Clients: the subchannels (the connections to one address each: a plain client has one) in each state now, as
	 * SUBCHANNEL_STATE events say. Always 0 for servers. (Added after `methods`: read these only if
	 * struct_size covers them.)
	 */
	uint64_t subchannels_idle, subchannels_connecting, subchannels_ready, subchannels_backoff;
	/** Load-balancing clients: the addresses that the last list had, the lists that the resolver gave, and the times that it could
	 *  not. */
	uint64_t lb_addresses, lb_updates, lb_resolve_failures;
} ProtobufCGrpcStats;

/**
 * The snapshot as text for a log or a console, one line for the totals and
 * one for every method, each ending in a newline:
 *
 *   server: 7 calls (0 pending, 7 completed, 1 failed), 9 in, 8 out; 1 connections opened, 0 closed
 *     example.Greeter/SayHello: 0 pending, 5 completed (1 failed), 5 in, 4 out, total 1.2 ms, mean 240.0 us, max 600.0 us
 *
 * Durations appear only if `has_timings` is set. The format is meant for
 * people, and may change. Returns a string to give to free(), or NULL if
 * `stats` is NULL or memory is short.
 */
char *protobuf_c_grpc_stats_to_string(const ProtobufCGrpcStats *stats);

/* ------------------------------------------------------------------ */
/* The stats observers that come with the library */

/*
 * A new stats observer, for a server (_server_) or a client (_client_). It is yours, to give in the `observers` of the options of one server or
 * client, and to free with protobuf_c_grpc_stats_observer_free() after that
 * server or client is freed (a snapshot taken then is still good).
 *
 * "default": totals and a breakdown for every method.
 * "small": totals only, without the per-method breakdown (`n_methods` is 0 in the
 * snapshots): a handful of counters. "timed": also measures the duration of
 * every call, reading the clock twice per call (the snapshots have `has_timings`
 * set, and the total and longest duration, of all calls, and, for "default",
 * of every method).
 */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_server_default(void);
/** protobuf_c_grpc_stats_observer_new_server_default(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_server_default(ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_server_default_timed(void);
/** protobuf_c_grpc_stats_observer_new_server_default_timed(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_server_default_timed(
	ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_server_small(void);
/** protobuf_c_grpc_stats_observer_new_server_small(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_server_small(ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_server_small_timed(void);
/** protobuf_c_grpc_stats_observer_new_server_small_timed(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_server_small_timed(
	ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_client_default(void);
/** protobuf_c_grpc_stats_observer_new_client_default(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_client_default(ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_client_default_timed(void);
/** protobuf_c_grpc_stats_observer_new_client_default_timed(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_client_default_timed(
	ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_client_small(void);
/** protobuf_c_grpc_stats_observer_new_client_small(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_client_small(ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_new_client_small_timed(void);
/** protobuf_c_grpc_stats_observer_new_client_small_timed(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_stats_observer_try_new_client_small_timed(
	ProtobufCError *error);

/** A snapshot from the observer itself (so, after its server or client is gone too),
 *  and giving it back; the same as protobuf_c_grpc_server_get_stats() and the like. */
ProtobufCGrpcStats *protobuf_c_grpc_stats_observer_get_stats(ProtobufCGrpcObserver *observer);
void protobuf_c_grpc_stats_observer_free_stats(ProtobufCGrpcObserver *observer,
					       ProtobufCGrpcStats *stats);

/** Free an observer made by one of those (or by protobuf_c_grpc_prometheus_observer_new_server()
 *  and its sibling): NULL is fine. */
void protobuf_c_grpc_stats_observer_free(ProtobufCGrpcObserver *observer);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_STATS_H */
