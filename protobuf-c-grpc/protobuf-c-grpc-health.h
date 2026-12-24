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
 * cache that is warm) says so with set_status() when they change; a graceful shutdown of the server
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

/** How many `Watch` calls are under way. */
size_t protobuf_c_grpc_health_n_watchers(const ProtobufCGrpcHealth *health);

#ifdef __cplusplus
}
#endif

#endif
