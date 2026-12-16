/*
 * Statistics for protobuf-c-grpc: what a server or client counts, and the
 * plugin interface that does the counting.
 *
 * A server or client that is given a *factory* in its options (`stats_factory`,
 * or several as `stats_factories`) owns a *stats updater* made by it, and tells
 * it what happens: calls beginning, ending
 * and exchanging messages, connections coming and going. The updater only
 * counts, so its methods are meant to be very cheap, and they are all called
 * from the thread that runs the event loop, like every other callback of this
 * library: updaters need no locking, and neither do the snapshots they hand
 * out, which are asked for on that thread too (post to it from elsewhere).
 *
 * Servers and clients have different kinds of updater (a server counts
 * accepted connections, a client connection attempts, and so on), so that an
 * implementation can keep exactly what it needs and nothing else. Both embed
 * the common ProtobufCGrpcStatsUpdater as their first member.
 *
 * Two factories come with the library: protobuf_c_grpc_stats_factory_default()
 * counts calls and messages in total and for every method, and
 * protobuf_c_grpc_stats_factory_small() only in total, which costs a few
 * numbers instead of a table. For anything else (exporting to a metrics
 * system as the events happen, say), write your own.
 */
#ifndef PROTOBUF_C_GRPC_STATS_H
#define PROTOBUF_C_GRPC_STATS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c/protobuf-c.h>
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
	 *  ProtobufCGrpcStatsUpdater::method_finished_duration): the sum over
	 *  the `completed` calls, which with their number makes the mean, and
	 *  the longest. Both 0 unless the snapshot's `has_timings` is true. */
	uint64_t total_duration_ns, max_duration_ns;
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
	/** Whether the updater measures call durations. If not, all the
	 *  duration fields below are 0 and not worth printing. */
	bool has_timings;

	/* Calls and messages, over all methods; see ProtobufCGrpcMethodStats. */
	uint64_t pending, completed, failed, inbound, outbound;
	uint64_t total_duration_ns, max_duration_ns;

	/**
	 * Connections, as the I/O system delivers them: for a server those it
	 * accepted, for a client those it made, and how many of them have
	 * ended since.
	 */
	uint64_t connections_opened, connections_closed;
	/** Clients: connection attempts that failed (including timeouts).
	 *  Always 0 for servers. */
	uint64_t connect_failures;

	/** The methods that have had a call, if the updater keeps track of
	 *  them (the "small" factory does not: 0 and NULL then); a method
	 *  that was never called is left out. Services are in the order of
	 *  their names, and the methods of a service in the order of the
	 *  descriptor. */
	size_t n_methods;
	ProtobufCGrpcMethodStats *methods;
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
/* The plugin interface */

typedef struct ProtobufCGrpcStatsUpdater ProtobufCGrpcStatsUpdater;

/**
 * What every updater does. The server or client calls these as calls happen
 * (all of them required, except `destroy`; they are called on the loop
 * thread, and must not call back into the server or client).
 */
struct ProtobufCGrpcStatsUpdater {
	/**
	 * A call to method number `method_index` of `service` begins: on a
	 * server, when the method has been found (so calls an authenticator
	 * turns down count too); on a client, when the call is invoked, even
	 * if it then fails at once. Returns a cookie that is handed back to the
	 * other methods for this call: whatever lets them find their counters
	 * quickly, or NULL if there is no need (the library does not look at
	 * it). Every call that starts ends, exactly once, with `method_end`.
	 */
	void *(*method_start)(ProtobufCGrpcStatsUpdater *self,
			      const ProtobufCSvcDescriptor *service,
			      unsigned method_index);
	/** The call received a message (a request on a server, a response on
	 *  a client). */
	void (*method_input)(ProtobufCGrpcStatsUpdater *self, void *method);
	/** The call sent a message. */
	void (*method_output)(ProtobufCGrpcStatsUpdater *self, void *method);
	/** The call is over, with a gRPC status (PROTOBUF_C_ERROR_OK, ...). */
	void (*method_end)(ProtobufCGrpcStatsUpdater *self, void *method,
			   ProtobufCErrorCode status);
	/**
	 * A service is registered with the server, or the client hands out a
	 * handle for it: a chance to set up for its methods before the first
	 * call.
	 * Returns 0, or -1 if out of memory (a server then refuses the
	 * service, a client the handle).
	 */
	int (*service_added)(ProtobufCGrpcStatsUpdater *self,
			     const ProtobufCSvcDescriptor *service);
	/** A snapshot of the numbers; NULL if out of memory. It stays valid
	 *  until it is given to `free_stats`, or until the updater is
	 *  destroyed. */
	ProtobufCGrpcStats *(*get_stats)(ProtobufCGrpcStatsUpdater *self);
	void (*free_stats)(ProtobufCGrpcStatsUpdater *self,
			   ProtobufCGrpcStats *stats);
	/** Optional. Frees the updater, when its server or client is freed. */
	void (*destroy)(ProtobufCGrpcStatsUpdater *self);
	/**
	 * Optional, and the way to ask for timing: if this is set, the library
	 * reads the (monotonic) clock when each call starts and when it ends,
	 * and calls this right after `method_end` with the time between them,
	 * in nanoseconds: for a server, from the moment the method is found
	 * to the call's end; for a client, from the invocation to the end
	 * (including any wait for credentials or a connection, and for the
	 * deadline of a call that times out). A call that fails at once, before
	 * it is really under way, reports 0. If it is NULL, the clock is not
	 * read and a call costs nothing for it (the state is one 64-bit
	 * number in the call). `method` and `status` are as for `method_end`.
	 */
	void (*method_finished_duration)(ProtobufCGrpcStatsUpdater *self,
					 void *method, ProtobufCErrorCode status,
					 uint64_t duration_ns);
	/**
	 * Optional: the sizes of the message that `method_input` has just been
	 * told of (this is called right after it): `bytes` is the message as
	 * protobuf, after any decompression, and `wire_bytes` what came for it
	 * in the stream (the compressed size if it was compressed, else the same
	 * number). Neither counts the 5 bytes of gRPC framing. NULL: not called.
	 * (Added after the members above: an updater that predates it must have
	 * it zeroed, as calloc() does.)
	 */
	void (*method_input_size)(ProtobufCGrpcStatsUpdater *self, void *method,
				  size_t bytes, size_t wire_bytes);
	/** Optional: as `method_input_size`, for the message that `method_output`
	 *  has just been told of: what the call sent. */
	void (*method_output_size)(ProtobufCGrpcStatsUpdater *self, void *method,
				   size_t bytes, size_t wire_bytes);
};

/** The updater of a server. */
typedef struct ProtobufCGrpcServerStatsUpdater ProtobufCGrpcServerStatsUpdater;
struct ProtobufCGrpcServerStatsUpdater {
	ProtobufCGrpcStatsUpdater base;	/* must be first */
	/** A connection was accepted. */
	void (*connection_opened)(ProtobufCGrpcServerStatsUpdater *self);
	/** A connection that was counted by `connection_opened` is over. */
	void (*connection_closed)(ProtobufCGrpcServerStatsUpdater *self);
};

/** The updater of a client. */
typedef struct ProtobufCGrpcClientStatsUpdater ProtobufCGrpcClientStatsUpdater;
struct ProtobufCGrpcClientStatsUpdater {
	ProtobufCGrpcStatsUpdater base;	/* must be first */
	/** A connection to the server was made. */
	void (*connection_opened)(ProtobufCGrpcClientStatsUpdater *self);
	/** A connection that was counted by `connection_opened` is over. */
	void (*connection_closed)(ProtobufCGrpcClientStatsUpdater *self);
	/** A connection attempt failed or timed out. */
	void (*connect_failed)(ProtobufCGrpcClientStatsUpdater *self);
};

/**
 * Makes the updaters. A server or client asks its factory once, when it is
 * created, and does not keep it: the factory stays the caller's, to be freed
 * (if it needs that) once the server or client is created; the updater it
 * made belongs to the server or client from then on.
 */
typedef struct ProtobufCGrpcStatsUpdaterFactory ProtobufCGrpcStatsUpdaterFactory;
struct ProtobufCGrpcStatsUpdaterFactory {
	/** Optional: what it counts with, for logs ("default", "small"...). */
	const char *name;
	/** A new updater for a client; NULL if out of memory. */
	ProtobufCGrpcClientStatsUpdater *(*new_client)(
		ProtobufCGrpcStatsUpdaterFactory *self);
	/** A new updater for a server; NULL if out of memory. */
	ProtobufCGrpcServerStatsUpdater *(*new_server)(
		ProtobufCGrpcStatsUpdaterFactory *self);
	/**
	 * Optional. If set, a client calls this instead of `new_client`, and says
	 * its target in the canonical form of gRPC ("dns:///host:port", with a
	 * bracketed IPv6 literal, or "unix:path"), which a metric can carry as
	 * `grpc.target`. The string is valid only during the call. (Added after the
	 * members above: a factory that predates it must have it zeroed.)
	 */
	ProtobufCGrpcClientStatsUpdater *(*new_client_target)(
		ProtobufCGrpcStatsUpdaterFactory *self, const char *target);
};

/**
 * What to give as the `stats_factory` for the usual statistics (there are none
 * unless one is given): totals and
 * a breakdown for every method, without timing. A static object, valid
 * forever.
 */
ProtobufCGrpcStatsUpdaterFactory *protobuf_c_grpc_stats_factory_default(void);

/**
 * Totals only, without the per-method breakdown (`n_methods` is 0 in the
 * snapshots) and without timing: a handful of counters per server or client.
 * A static object.
 */
ProtobufCGrpcStatsUpdaterFactory *protobuf_c_grpc_stats_factory_small(void);

/**
 * As the default factory, and measuring the duration of every call: the
 * snapshots have `has_timings` set and the total and longest duration, of all
 * calls and of every method. Reads the clock twice per call.
 */
ProtobufCGrpcStatsUpdaterFactory *protobuf_c_grpc_stats_factory_default_timed(void);

/** As the small factory, with the totals of durations. */
ProtobufCGrpcStatsUpdaterFactory *protobuf_c_grpc_stats_factory_small_timed(void);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_STATS_H */
