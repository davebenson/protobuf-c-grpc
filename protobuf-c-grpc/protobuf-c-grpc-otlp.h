/**
 * @file
 * An OTLP/gRPC metrics exporter: pushes the metrics of a Prometheus registry
 * (protobuf-c-grpc-prometheus.h) with the GRPC_OTEL style, which are gRPC's own
 * OpenTelemetry metrics (gRFC A66), to an OpenTelemetry collector or any
 * other OTLP endpoint (Grafana Alloy, Tempo/Mimir/Prometheus with OTLP
 * ingestion, vendors), every `interval_ms`:
 *
 *     ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
 *     po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
 *     ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(&po);
 *     ... so.observers = { protobuf_c_grpc_prometheus_observer_new_server(prom) }; ...
 *
 *     ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
 *     co.host = "collector.example.com";  co.io = io;     // port 4317 if 0
 *     ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;
 *     oo.registry = prom;  oo.client = &co;  oo.service_name = "my-service";
 *     ProtobufCGrpcOtlpExporter *ex = protobuf_c_grpc_otlp_exporter_new(&oo);
 *
 * Temporality is cumulative, which makes a lost export harmless: the next one
 * has everything. The exporter runs on the event loop of the client's I/O
 * system. Built only with protobuf-c 1.5.3 or newer (the OTLP protos need
 * `optional` fields of proto3).
 */
#ifndef PROTOBUF_C_GRPC_OTLP_H
#define PROTOBUF_C_GRPC_OTLP_H

#include <protobuf-c-grpc/protobuf-c-grpc-client.h>
#include "protobuf-c-grpc-prometheus.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProtobufCGrpcOtlpExporter ProtobufCGrpcOtlpExporter;

/** A string attribute of the resource (what the metrics are of). */
typedef struct ProtobufCGrpcOtlpAttribute {
	const char *key;
	const char *value;
} ProtobufCGrpcOtlpAttribute;

/** Told of the outcome of an export (see ProtobufCGrpcOtlpOptions::on_export). */
typedef void (*ProtobufCGrpcOtlpResultFunc)(void *data, ProtobufCErrorCode status,
					    int64_t rejected_data_points, const char *message);

/** Options; see the note about options structs in protobuf-c-grpc.h. */
typedef struct ProtobufCGrpcOtlpOptions {
	/** sizeof(ProtobufCGrpcOtlpOptions). */
	size_t struct_size;
	/** The metrics: a registry that has the GRPC_OTEL style. It must outlive
	 *  the exporter. */
	ProtobufCGrpcPrometheus *registry;
	/**
	 * The collector: the options of the client that talks to it (copied; its
	 * `io` is shared as for any client: see ProtobufCGrpcClientOptions).
	 * `host` defaults to "localhost" and `port` (when 0) to 4317, OTLP's gRPC
	 * port. Give it `secure_transport` for TLS, `credentials` for tokens, and
	 * compressors (collectors read gzip).
	 */
	const ProtobufCGrpcClientOptions *client;
	/** Between exports, in ms; 0: 60000, the OpenTelemetry default. */
	uint64_t interval_ms;
	/** The deadline of an export, in ms; 0: 10000. */
	uint64_t timeout_ms;
	/** `service.name` of the resource; NULL: "unknown_service", as the
	 *  specification says. */
	const char *service_name;
	/** More attributes of the resource (`service.version`, `deployment.environment`,
	 *  `host.name`...); copied. */
	size_t n_resource_attributes;
	const ProtobufCGrpcOtlpAttribute *resource_attributes;
	/** Request headers of every export (an API key, say); copied. */
	size_t n_headers;
	const ProtobufCGrpcHeader *headers;
	/** Optional: called when an export ends, with its status, the number of
	 *  data points that the collector rejected (a partial success) and the
	 *  collector's message, if any. */
	ProtobufCGrpcOtlpResultFunc on_export;
	void *data;
	/**
	 * The standard attributes of a service, `service.namespace`, `service.instance.id` and
	 * `service.version`, of the resource (copied; NULL: not sent). The instance id is what tells
	 * the replicas of one service apart (a host name, a pod name, a UUID): replicas that share a
	 * `service_name` and have none can be taken for one by the backend. A `resource_attributes` that
	 * has the key of one of these that is set makes protobuf_c_grpc_otlp_exporter_new() fail.
	 */
	const char *service_namespace;
	const char *service_instance_id;
	const char *service_version;
} ProtobufCGrpcOtlpOptions;

#define PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcOtlpOptions) }

/** Start exporting (the first export is one interval from now). Stops the program if
 * the registry has no GRPC_OTEL style, an option is wrong or memory is short. */
ProtobufCGrpcOtlpExporter *protobuf_c_grpc_otlp_exporter_new(
	const ProtobufCGrpcOtlpOptions *options);
/** protobuf_c_grpc_otlp_exporter_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcOtlpExporter *protobuf_c_grpc_otlp_exporter_try_new(
	const ProtobufCGrpcOtlpOptions *options, ProtobufCError *error);

/**
 * Export now, apart from the timer; `done`, if not NULL, is called with what
 * `on_export` would be, once the collector has answered (or the call has
 * failed). For a last export at shutdown, call this and free the exporter in
 * `done`. Returns 0, or -1 if an export is going on already (or the exporter is
 * freed).
 */
int protobuf_c_grpc_otlp_exporter_flush(ProtobufCGrpcOtlpExporter *exporter,
					ProtobufCGrpcOtlpResultFunc done, void *data);

/** How the exports went so far. */
typedef struct ProtobufCGrpcOtlpExporterStats {
	uint64_t succeeded;		/**< exports that the collector accepted */
	uint64_t failed;		/**< exports that failed (status other than OK) */
	uint64_t skipped;		/**< interval ticks with an export still going on */
	uint64_t rejected_data_points;	/**< summed over partial successes */
	ProtobufCErrorCode last_status;	/**< of the last export that ended */
} ProtobufCGrpcOtlpExporterStats;

ProtobufCGrpcOtlpExporterStats protobuf_c_grpc_otlp_exporter_get_stats(
	const ProtobufCGrpcOtlpExporter *exporter);

/** Stop, and free; an export that is going on is abandoned. On the loop's thread. */
void protobuf_c_grpc_otlp_exporter_free(ProtobufCGrpcOtlpExporter *exporter);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_OTLP_H */
