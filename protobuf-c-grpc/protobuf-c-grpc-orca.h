/**
 * @file
 * ORCA, Open Request Cost Aggregation (gRFC A51): a server tells its clients how loaded it is, so that a
 * balancer can send it a share of the calls that follows its spare capacity (see docs/ORCA.md).
 *
 * A server that is given `orca` in its options, which are these:
 *
 *     ProtobufCGrpcOrcaOptions orca = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
 *     orca.per_call_reports = true;            // the report goes with the trailers of every call
 *     orca.oob_service = true;                 // and can be had as a stream, from OpenRcaService
 *     so.orca = &orca;
 *
 * reports what it knows: with `builtin_utilization` (on), its `rps_fractional` and `eps` over the load window, and as
 * `application_utilization` how full the fullest connection is (streams, queued bytes, calls under way over
 * ProtobufCGrpcServerOptions::max_pending_calls: see protobuf_c_grpc_server_get_load()). The program adds what only it
 * knows, for the whole server with protobuf_c_grpc_server_orca(), and for a call with protobuf_c_grpc_invocation_orca_set().
 * A value of the call overrides the server's, which overrides what the library measured.
 *
 * Needs protobuf-c 1.5.3 (as the registry does: PROTOBUF_C_GRPC_HAVE_REGISTRY).
 */
#ifndef PROTOBUF_C_GRPC_ORCA_H
#define PROTOBUF_C_GRPC_ORCA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>
#include <protobuf-c-grpc/protobuf-c-grpc-invocation.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The default shortest interval of the out-of-band stream (what the spec has). */
#define PROTOBUF_C_GRPC_ORCA_DEFAULT_OOB_MIN_INTERVAL_MS 30000

/** What `ProtobufCGrpcServerOptions::orca` points to; copied. */
typedef struct ProtobufCGrpcOrcaOptions {
	/** sizeof(ProtobufCGrpcOrcaOptions): PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT sets it. */
	size_t struct_size;
	/** Send the report in the trailers of each call, as `endpoint-load-metrics-bin`. */
	bool per_call_reports;
	/** Serve `xds.service.orca.v3.OpenRcaService/StreamCoreMetrics`: a snapshot of the server's figures at the start of
	 *  the call and every interval after it. (Request costs are not in these.) */
	bool oob_service;
	/** The shortest interval of that stream: a client that asks for less (or for none) gets this. 0 means
	 *  PROTOBUF_C_GRPC_ORCA_DEFAULT_OOB_MIN_INTERVAL_MS. */
	uint64_t oob_min_interval_ms;
	/** Fill in what the library measures (on in INIT): `rps_fractional`, `eps` and `application_utilization`. */
	bool builtin_utilization;
} ProtobufCGrpcOrcaOptions;

#define PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcOrcaOptions), false, false, 0, true }

/** The figures with a field of their own in the report. */
typedef enum ProtobufCGrpcOrcaMetric {
	/** Fraction of the CPU in use; may exceed 1. */
	PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION,
	/** Fraction of memory in use: 0 to 1. */
	PROTOBUF_C_GRPC_ORCA_MEM_UTILIZATION,
	/** The application's own measure of how full it is, as a fraction; may exceed 1. */
	PROTOBUF_C_GRPC_ORCA_APPLICATION_UTILIZATION,
	/** Requests a second (`rps_fractional`). */
	PROTOBUF_C_GRPC_ORCA_RPS,
	/** Errors a second. */
	PROTOBUF_C_GRPC_ORCA_EPS
} ProtobufCGrpcOrcaMetric;

/** The maps of the report, by name. */
typedef enum ProtobufCGrpcOrcaMap {
	/** `utilization`: other resources, each a fraction of the whole (0 to 1). */
	PROTOBUF_C_GRPC_ORCA_UTILIZATION,
	/** `request_cost`: what a request costs, in a unit of the program's (bytes read...). Of a call only: not
	 *  in the server's figures, nor in the out-of-band stream. */
	PROTOBUF_C_GRPC_ORCA_REQUEST_COST,
	/** `named_metrics`: anything else that the program wants to tell its clients. */
	PROTOBUF_C_GRPC_ORCA_NAMED
} ProtobufCGrpcOrcaMap;

/** The server's recorder: what is true of the whole server. Opaque. */
typedef struct ProtobufCGrpcOrca ProtobufCGrpcOrca;

/** The recorder of a server that has `orca` options (else NULL; it belongs to the server). */
ProtobufCGrpcOrca *protobuf_c_grpc_server_orca(ProtobufCGrpcServer *server);

/** The out-of-band streams that the server has under way (those of clients that have not gone). On the loop's thread. */
size_t protobuf_c_grpc_orca_n_streams(const ProtobufCGrpcOrca *orca);

/**
 * Say a figure of the server, until it is changed or cleared. Any thread. `PROTOBUF_C_ERROR_INVALID_ARGUMENT` for
 * a value that is not allowed (negative, not a number; above 1 for the memory and named utilizations); the figure is
 * then as it was.
 */
ProtobufCErrorCode protobuf_c_grpc_orca_set(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMetric metric, double value);
/** Unset a figure: what the library measures (or nothing) is reported again. */
ProtobufCErrorCode protobuf_c_grpc_orca_clear(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMetric metric);
/** Set an entry of a map (`PROTOBUF_C_ERROR_INVALID_ARGUMENT` for `PROTOBUF_C_GRPC_ORCA_REQUEST_COST`, which a server does
 *  not have). Setting a name again replaces it. */
ProtobufCErrorCode protobuf_c_grpc_orca_set_in(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMap map, const char *name,
					       double value);
/** Remove an entry (nothing happens if there is none). */
ProtobufCErrorCode protobuf_c_grpc_orca_remove(ProtobufCGrpcOrca *orca, ProtobufCGrpcOrcaMap map, const char *name);

/**
 * Say a figure of this call, to go with its trailers (when the server's options say `per_call_reports`): costs and figures
 * that only the handler knows. Until the handler's closure is called or its stream of responses ended; any thread; a
 * figure said again is replaced. Errors as above, and `PROTOBUF_C_ERROR_FAILED_PRECONDITION` if the call has ended.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_orca_set(ProtobufCGrpcInvocation *call, ProtobufCGrpcOrcaMetric metric,
						       double value);
ProtobufCErrorCode protobuf_c_grpc_invocation_orca_set_in(ProtobufCGrpcInvocation *call, ProtobufCGrpcOrcaMap map,
							  const char *name, double value);

#ifdef __cplusplus
}
#endif

#endif
