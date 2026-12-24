/**
 * @file
 * The gRPC health service (`grpc.health.v1.Health`: `Check`, and `Watch` for the changes), as a table of service names and
 * their statuses that the program keeps (docs/HEALTH.md). Link protobuf-c-grpc-health.
 *
 *     ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);      // "" (the whole server): NOT_SERVING
 *     protobuf_c_grpc_health_attach(health, server);                        // the server answers Health now
 *     ...
 *     protobuf_c_grpc_health_set_status(health, "", PROTOBUF_C_GRPC_HEALTH_SERVING);     // when it can do its job
 *     protobuf_c_grpc_health_set_status(health, "example.Greeter", PROTOBUF_C_GRPC_HEALTH_NOT_SERVING);   // one part of it
 *
 * Health only reports: it never refuses calls. A program that has ways of knowing that it works (a database it can reach, a
 * cache that is warm) says so with set_status() when they change, or gives a *probe*, a check that the library runs every few
 * seconds (protobuf_c_grpc_health_set_probe()); a graceful shutdown of the server
 * (protobuf_c_grpc_server_shutdown()) says NOT_SERVING for everything by itself, before the first GOAWAY, so that a balancer takes
 * the server out of rotation while it can still finish its calls. Everything here is for the loop's thread.
 */
#ifndef PROTOBUF_C_GRPC_HEALTH_H
#define PROTOBUF_C_GRPC_HEALTH_H

#include <stddef.h>

#include <protobuf-c-grpc/protobuf-c-grpc-server.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The statuses of `grpc.health.v1.HealthCheckResponse.ServingStatus` (the numbers are the protocol's). */
typedef enum ProtobufCGrpcHealthStatus {
	/** What a service says when it has not said anything (a program does not set it). */
	PROTOBUF_C_GRPC_HEALTH_UNKNOWN = 0,
	PROTOBUF_C_GRPC_HEALTH_SERVING = 1,
	PROTOBUF_C_GRPC_HEALTH_NOT_SERVING = 2,
	/** A name that the table does not have (only `Watch` says so: `Check` fails with `NOT_FOUND`). Not for set_status(). */
	PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN = 3
} ProtobufCGrpcHealthStatus;

typedef struct ProtobufCGrpcHealth ProtobufCGrpcHealth;

/**
 * Told, on the loop, when what a service says changes (what a `Check` would answer now): `old_status` is what it said, or
 * `PROTOBUF_C_GRPC_HEALTH_SERVICE_UNKNOWN` if it was not in the table, and `reason` says why: "set by the program",
 * "removed", "shutting down". For a log. It may not change the table.
 */
typedef void (*ProtobufCGrpcHealthChangedFunc)(ProtobufCGrpcHealth *health, const char *service,
					       ProtobufCGrpcHealthStatus old_status, ProtobufCGrpcHealthStatus new_status,
					       const char *reason, void *data);

typedef struct ProtobufCGrpcHealthOptions {
	/** sizeof(ProtobufCGrpcHealthOptions): the INIT sets it. */
	size_t struct_size;
	/** What the server as a whole (the service name "") says until the program says otherwise. NOT_SERVING in the INIT: a
	 *  server that has not shown that it works is not given traffic. SERVING for one that is ready when it listens. */
	ProtobufCGrpcHealthStatus initial_status;
	ProtobufCGrpcHealthChangedFunc changed;
	void *changed_data;
} ProtobufCGrpcHealthOptions;

#define PROTOBUF_C_GRPC_HEALTH_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcHealthOptions), PROTOBUF_C_GRPC_HEALTH_NOT_SERVING, NULL, NULL }

/** A table with the service "" in it. `options` NULL: the INIT. NULL on failure, with the reason in `error` (may be NULL). */
ProtobufCGrpcHealth *protobuf_c_grpc_health_try_new(const ProtobufCGrpcHealthOptions *options, ProtobufCError *error);
/** The same; stops the program if it fails. */
ProtobufCGrpcHealth *protobuf_c_grpc_health_new(const ProtobufCGrpcHealthOptions *options);

/**
 * Free it, whenever: before or after the server that it was attached to. The server keeps its own small service until it is
 * destroyed (which is some time after protobuf_c_grpc_server_free(): when its connections are closed), and that answers
 * `UNAVAILABLE` once the table is gone; the streams of `Watch` that are left end by themselves.
 */
void protobuf_c_grpc_health_free(ProtobufCGrpcHealth *health);

/**
 * The server answers `grpc.health.v1.Health` from this table, and says NOT_SERVING for all of it when its graceful shutdown
 * begins. At most one health table for a server. 0, or -1 (with the reason in `error`, which may be NULL). The server needs an
 * I/O system.
 */
int protobuf_c_grpc_health_attach(ProtobufCGrpcHealth *health, ProtobufCGrpcServer *server, ProtobufCError *error);

/**
 * Say what a service is: `SERVING` or `NOT_SERVING` (`service` is a full name such as "example.Greeter", or "" for the server
 * as a whole). It is in the table from now on, until it is removed. Those that `Watch` it are told if what it says
 * changed. After the shutdown has begun it says `NOT_SERVING` whatever it is set to. Returns `PROTOBUF_C_ERROR_INVALID_ARGUMENT`
 * for any other status, and `PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED` if there is no memory.
 */
ProtobufCErrorCode protobuf_c_grpc_health_set_status(ProtobufCGrpcHealth *health, const char *service,
						     ProtobufCGrpcHealthStatus status);

/** Take a service out of the table: `Check` fails with `NOT_FOUND`, and those that `Watch` it are told `SERVICE_UNKNOWN`. The
 *  service "" cannot be removed. */
void protobuf_c_grpc_health_remove(ProtobufCGrpcHealth *health, const char *service);

/** What a `Check` would answer for `service` now: its status, with the shutdown applied; `SERVICE_UNKNOWN` if it is not in the table. */
ProtobufCGrpcHealthStatus protobuf_c_grpc_health_get_status(const ProtobufCGrpcHealth *health, const char *service);

/** Every service says NOT_SERVING from now on, and stays so: what happens by itself when the server's shutdown begins. */
void protobuf_c_grpc_health_shutdown(ProtobufCGrpcHealth *health);

/* ---- probes ---- */

/** One run of a probe: the probe is given it, and tells the outcome with protobuf_c_grpc_health_probe_done(). */
typedef struct ProtobufCGrpcHealthProbeRun ProtobufCGrpcHealthProbeRun;

/**
 * Check that the service works, and say so with protobuf_c_grpc_health_probe_done(run, ok, reason), once, whenever it knows: before
 * this returns, or later, from the loop's thread. It does not return the answer, because a check that waits for a socket must
 * not block the loop. It is not called again until the outcome of this run is known (or `timeout_ms` has passed: then it counts
 * as a failure, and `done` is ignored when it comes). It must not free the table or change the probes.
 */
typedef void (*ProtobufCGrpcHealthProbeFunc)(ProtobufCGrpcHealth *health, const char *service,
					     ProtobufCGrpcHealthProbeRun *run, void *probe_data);

/** Tell what a probe found: `ok`, or not, with `reason` (copied; for the log, and for `changed`; NULL: "probe failed"). Call it once for
 *  every run, even after `abandoned` (it is then ignored, and frees the run). */
void protobuf_c_grpc_health_probe_done(ProtobufCGrpcHealthProbeRun *run, bool ok, const char *reason);

typedef struct ProtobufCGrpcHealthProbeOptions {
	/** sizeof(ProtobufCGrpcHealthProbeOptions): the INIT sets it. */
	size_t struct_size;
	/** Required. */
	ProtobufCGrpcHealthProbeFunc probe;
	void *probe_data;
	/** Called when a run took longer than `timeout_ms`, and is given up: what `probe_data` held for it can be freed once
	 *  its protobuf_c_grpc_health_probe_done() has come (that call is still to be made). Optional. */
	void (*abandoned)(ProtobufCGrpcHealth *health, const char *service, void *probe_data);
	/** The time from the end of one run (its outcome, or its timeout) to the start of the next: so runs never pile up behind
	 *  a slow check. 5000 in the INIT. */
	uint64_t interval_ms;
	/** How long a run may take: after it, it is a failure ("probe timed out"). Keep it under the timeout of whoever asks for the
	 *  health (a balancer's own), or they give up first. 2000 in the INIT. */
	uint64_t timeout_ms;
	/** Failures in a row that make the service NOT_SERVING (so one dropped packet changes nothing), and successes in a row that
	 *  make it SERVING again. (Until it has worked once the first success is enough.) 2 and 2 in the INIT. */
	unsigned failures_to_unhealthy, successes_to_healthy;
} ProtobufCGrpcHealthProbeOptions;

#define PROTOBUF_C_GRPC_HEALTH_PROBE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcHealthProbeOptions), NULL, NULL, NULL, 5000, 2000, 2, 2 }

/**
 * Give a service a probe (or replace its probe; `options` NULL takes it away). From then on the service is SERVING only while
 * its probe says it works, as well as what the program set: until the first run has succeeded it is NOT_SERVING ("waiting for the
 * first probe"). A name that was not in the table is now (its status is SERVING until the program sets it, so the probe decides);
 * for "" set `initial_status` to SERVING, or the program's NOT_SERVING keeps it down. The first run is at once (from the loop), and the
 * probes run once the table is attached to a server, until the server's shutdown begins. protobuf_c_grpc_health_remove() takes the probe
 * away with the name. Returns `PROTOBUF_C_ERROR_INVALID_ARGUMENT` for options that are not usable.
 */
ProtobufCErrorCode protobuf_c_grpc_health_set_probe(ProtobufCGrpcHealth *health, const char *service,
						    const ProtobufCGrpcHealthProbeOptions *options);

/* ---- the recent calls ---- */

/**
 * What the calls that the server has served lately say (docs/HEALTH.md): it looks at the load figures of the server
 * (protobuf_c_grpc_server_get_load(): the server needs `track_load`) every `interval_ms`, and the service is NOT_SERVING when
 *  - the share of the calls that ended in the window with a status that is the server's fault (`INTERNAL`, `UNKNOWN`,
 *    `UNAVAILABLE`, `DATA_LOSS`, `DEADLINE_EXCEEDED`: not the caller's mistakes) is `max_error_percent` or more, once there are
 *    `min_calls` of them (an idle server is not an unhealthy one); or
 *  - a call that is not a stream has been running for more than `max_call_age_ms` (to the second), or none ended in the window while
 *    `min_pending` or more are running: calls come in and do not go out, which no error rate can see. (Streams are left out: they run
 *    as long as they like.)
 * It goes unhealthy at once, and comes back only when the calls have been fine, with the error share under half of the limit,
 * for `recover_ms`: without that the answer would change with every window. A server that is NOT_SERVING gets less traffic,
 * which makes the window empty and the server fine again, which brings the traffic back; for a server that is slow rather than
 * broken, `recover_needs_probe` also asks that the service's probe has passed since it tripped.
 */
typedef struct ProtobufCGrpcHealthStatsOptions {
	/** sizeof(ProtobufCGrpcHealthStatsOptions): the INIT sets it. */
	size_t struct_size;
	/** 1 to 100. 50 in the INIT. */
	unsigned max_error_percent;
	/** 20 in the INIT. */
	unsigned min_calls;
	/** 0: the age of calls is not looked at. 30000 in the INIT. */
	uint64_t max_call_age_ms;
	/** 0: not looked at. 10 in the INIT. */
	unsigned min_pending;
	/** 10000 in the INIT. */
	uint64_t recover_ms;
	bool recover_needs_probe;
	/** How often the figures are looked at. 1000 in the INIT. */
	uint64_t interval_ms;
} ProtobufCGrpcHealthStatsOptions;

#define PROTOBUF_C_GRPC_HEALTH_STATS_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcHealthStatsOptions), 50, 20, 30000, 10, 10000, false, 1000 }

/**
 * Make a service depend on the recent calls of the server, as well as on what the program says and on its probe (`options` NULL
 * takes it away). The figures are the server's as a whole, whichever service it is; for "" that is what it means. The table
 * must be attached to a server that has `track_load` (else `PROTOBUF_C_ERROR_FAILED_PRECONDITION`), and nothing is looked
 * at once the server's shutdown has begun. `PROTOBUF_C_ERROR_INVALID_ARGUMENT` for options that are not usable.
 */
ProtobufCErrorCode protobuf_c_grpc_health_set_stats(ProtobufCGrpcHealth *health, const char *service,
						    const ProtobufCGrpcHealthStatsOptions *options);

/** Why a service is NOT_SERVING (the first source that says so: "shutting down", "set by the program", what its probe said, "waiting
 *  for the first probe"), or "" if it is SERVING or not in the table. Valid until the next call that changes the table. */
const char *protobuf_c_grpc_health_get_reason(const ProtobufCGrpcHealth *health, const char *service);

/** How many `Watch` calls are under way. */
size_t protobuf_c_grpc_health_n_watchers(const ProtobufCGrpcHealth *health);

#ifdef __cplusplus
}
#endif

#endif
