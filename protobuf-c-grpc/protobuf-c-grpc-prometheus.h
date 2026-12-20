/**
 * @file
 * Prometheus metrics for servers and clients: counters per method and per
 * status code, and a histogram of call durations, in the names of
 * go-grpc-prometheus (grpc_server_handled_total, grpc_server_handling_seconds,
 * ...), so that the usual dashboards work; and, if wanted, a small HTTP
 * endpoint that serves them (`GET /metrics`).
 *
 *     ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(NULL);
 *
 *     ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
 *     ProtobufCGrpcObserver *observers[] = { protobuf_c_grpc_prometheus_observer_new_server(prom) };
 *     so.observers = observers;
 *     so.n_observers = 1;
 *     ...
 *     // on the loop that the server runs on, the same I/O system:
 *     protobuf_c_grpc_prometheus_listen(prom, io, "127.0.0.1", 9100, NULL);
 *
 * The registry `prom` must outlive every server and client that has one of its
 * observers, and the observers (which are yours to free, with
 * protobuf_c_grpc_stats_observer_free(), after the server or client) must outlive
 * those. Servers and clients that share it add up (a server's calls are
 * "grpc_server_*", a client's "grpc_client_*"). The ordinary snapshots
 * (protobuf_c_grpc_server_get_stats() and the like) go on working, with
 * timings.
 *
 * Threads: counting happens on the thread of the loop that runs the server or
 * client, with atomic counters, so protobuf_c_grpc_prometheus_render() may be
 * called from any thread.
 */
#ifndef PROTOBUF_C_GRPC_PROMETHEUS_H
#define PROTOBUF_C_GRPC_PROMETHEUS_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The counters of all the servers and clients that were given its observers. */
typedef struct ProtobufCGrpcPrometheus ProtobufCGrpcPrometheus;

/**
 * Which names the metrics have (bits of the `styles` option; both may be set,
 * which is the way to migrate dashboards).
 */
typedef enum {
	/**
	 * The default (what 0 means): those of go-grpc-prometheus,
	 * grpc_server_handled_total{grpc_code} and the like: counters and
	 * histograms per method, with the messages counted one by one.
	 */
	PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GO_GRPC = 1,
	/**
	 * Those of gRPC's own OpenTelemetry metrics (gRFC A66), as OpenTelemetry's
	 * Prometheus exporter writes them: grpc_server_call_started_total,
	 * grpc_server_call_duration_seconds{grpc_method,grpc_status},
	 * grpc_server_call_{sent,rcvd}_total_compressed_message_size_bytes,
	 * and for a client grpc_client_attempt_started_total,
	 * grpc_client_attempt_duration_seconds, the same two sizes and
	 * grpc_client_call_duration_seconds, with `grpc_target` (see below). A
	 * client's attempt is its call: there are no retries.
	 */
	PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL = 2
} ProtobufCGrpcPrometheusStyle;

/** A label: a name and a value (the attributes of OpenTelemetry's data points are the same). */
typedef struct ProtobufCGrpcMetricLabel {
	const char *name;
	const char *value;
} ProtobufCGrpcMetricLabel;

/** Options; see the note about options structs in protobuf-c-grpc.h. */
typedef struct ProtobufCGrpcPrometheusOptions {
	/** sizeof(ProtobufCGrpcPrometheusOptions). */
	size_t struct_size;
	/**
	 * The upper bounds, in seconds, of the buckets of the histogram of call
	 * durations (`grpc_*_handling_seconds`), ascending; `+Inf` is added.
	 * NULL (and 0): 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10.
	 */
	size_t n_buckets;
	const double *buckets;
	/**
	 * The upper bounds, in bytes, of the buckets of the histograms of message
	 * sizes (`grpc_*_msg_received_bytes`, `grpc_*_msg_sent_bytes`), ascending;
	 * `+Inf` is added. NULL (and 0): 64, 256, 1024, 4096, 16384, 65536,
	 * 262144, 1048576, 4194304.
	 */
	size_t n_size_buckets;
	const double *size_buckets;
	/** Bits of ProtobufCGrpcPrometheusStyle; 0 is the go-grpc-prometheus names. */
	unsigned styles;
	/**
	 * The buckets of the latency (seconds) and the size (bytes) histograms of
	 * the GRPC_OTEL style, ascending. NULL (and 0): those that gRFC A66 lists
	 * (0, 10 us ... 100 s; 0, 1 KiB ... 4 GiB).
	 */
	size_t n_otel_buckets;
	const double *otel_buckets;
	size_t n_otel_size_buckets;
	const double *otel_size_buckets;
	/**
	 * Labels that every series has, whatever the method: `env`, `region`, the name of a replica...
	 * They are written on every sample of the text format (after the labels of gRPC), and are
	 * attributes of every data point of what the OTLP exporter sends. Copied. Not what Prometheus
	 * adds itself when it scrapes (`instance`, `job`). At most 16; a name is a Prometheus label
	 * name (letters, digits and `_`, not starting with a digit or `__`), is not one of
	 * the labels of gRPC (`grpc_type`, `grpc_service`, `grpc_method`, `grpc_code`, `grpc_target`,
	 * `grpc_status`) or `le`, and appears once: `protobuf_c_grpc_prometheus_new()` returns NULL otherwise.
	 */
	size_t n_const_labels;
	const ProtobufCGrpcMetricLabel *const_labels;
} ProtobufCGrpcPrometheusOptions;

#define PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcPrometheusOptions) }

/** A registry. `options` may be NULL. Stops the program if the
 * buckets are not ascending numbers. */
ProtobufCGrpcPrometheus *protobuf_c_grpc_prometheus_new(
	const ProtobufCGrpcPrometheusOptions *options);
/** protobuf_c_grpc_prometheus_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcPrometheus *protobuf_c_grpc_prometheus_try_new(
	const ProtobufCGrpcPrometheusOptions *options, ProtobufCError *error);

/** Free the registry, after the servers and clients that count into it, and
 *  its endpoints (NULL is fine). */
void protobuf_c_grpc_prometheus_free(ProtobufCGrpcPrometheus *prom);

/**
 * An observer that counts into the registry, for the options of one server or one
 * client (`observers`). It is a stats observer too: it wraps a
 * "default" timed one, so the usual statistics are also kept, and
 * protobuf_c_grpc_server_get_stats() and the like answer from it (as the first observer
 * that keeps statistics, which is the one they ask). A server or client that is not the kind
 * it was made for refuses it.
 */
ProtobufCGrpcObserver *protobuf_c_grpc_prometheus_observer_new_server(
	ProtobufCGrpcPrometheus *prom);
/** protobuf_c_grpc_prometheus_observer_new_server(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_prometheus_observer_try_new_server(
	ProtobufCGrpcPrometheus *prom, ProtobufCError *error);
ProtobufCGrpcObserver *protobuf_c_grpc_prometheus_observer_new_client(
	ProtobufCGrpcPrometheus *prom);
/** protobuf_c_grpc_prometheus_observer_new_client(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcObserver *protobuf_c_grpc_prometheus_observer_try_new_client(
	ProtobufCGrpcPrometheus *prom, ProtobufCError *error);

/**
 * The metrics in the Prometheus text format (version 0.0.4): for each of
 * server and client that has had a service, per method,
 *
 *   grpc_{server,client}_started_total{grpc_type,grpc_service,grpc_method}
 *   grpc_{server,client}_handled_total{...,grpc_code}   (codes with calls, and OK)
 *   grpc_{server,client}_msg_received_total, grpc_{server,client}_msg_sent_total
 *   grpc_{server,client}_msg_received_invalid_total, grpc_{server,client}_msg_sent_invalid_total
 *       (messages that a validator refused: protobuf-c-grpc-validator.h)
 *   grpc_{server,client}_handling_seconds_{bucket,sum,count}   (histogram)
 *   grpc_{server,client}_msg_{received,sent}_bytes_{bucket,sum,count}   (histograms of
 *       message sizes: the protobuf, after decompression)
 *   grpc_{server,client}_msg_{received,sent}_wire_bytes_total   (what came or went
 *       in the stream: smaller if compressed; without the 5 bytes of framing)
 *
 * and grpc_server_connections_{opened,closed}_total,
 * grpc_client_connections_{opened,closed}_total and
 * grpc_client_connect_failures_total. (That is the GO_GRPC style, the
 * default; with the GRPC_OTEL style the families of gRFC A66 are written
 * instead, or as well if both are asked for, and the connection ones are
 * always there.) `grpc_type` is unary, client_stream,
 * server_stream or bidi_stream. A server's received messages are requests, a
 * client's are responses. Returns a string to give to free(), or NULL if
 * memory is short.
 */
char *protobuf_c_grpc_prometheus_render(ProtobufCGrpcPrometheus *prom);

/* ------------------------------------------------------------------ */
/* The metrics as values, for other exporters (see protobuf-c-grpc-otlp.h) */

/**
 * Receives the metrics of the GRPC_OTEL style (gRFC A66; the registry must
 * have that style) as OpenTelemetry has them: dotted names, units, and the
 * data points of each metric together, after its `begin`. The strings are valid
 * during the call only, and the functions must not call the registry.
 */
typedef struct ProtobufCGrpcMetricVisitor {
	void *data;
	/**
	 * A metric begins: `name` ("grpc.server.call.duration"), its `unit` ("s",
	 * "By", "{call}", "{attempt}") and `description`; `histogram` says which
	 * of `counter` and `histogram` follow, until the next `begin`.
	 */
	void (*begin)(void *data, const char *name, const char *unit,
		      const char *description, int histogram);
	/** A data point of a monotonic counter (cumulative). */
	void (*counter)(void *data, size_t n_labels,
			const ProtobufCGrpcMetricLabel *labels, uint64_t value);
	/**
	 * A data point of a histogram (cumulative): `counts[i]` is the number of
	 * observations that are over `bounds[i - 1]` and at most `bounds[i]`, for
	 * `i` up to `n_bounds`, the last being what is over the last bound.
	 */
	void (*histogram)(void *data, size_t n_labels,
			  const ProtobufCGrpcMetricLabel *labels, size_t n_bounds, const double *bounds,
			  const uint64_t *counts, uint64_t count, double sum);
} ProtobufCGrpcMetricVisitor;

/** Walk the metrics of the GRPC_OTEL style (server's, then client's). Returns
 *  0, or -1 if the registry does not have that style or memory is short. */
int protobuf_c_grpc_prometheus_visit_otel(ProtobufCGrpcPrometheus *prom,
					  const ProtobufCGrpcMetricVisitor *visitor);

/** The styles that the registry was made with (bits of ProtobufCGrpcPrometheusStyle). */
unsigned protobuf_c_grpc_prometheus_styles(const ProtobufCGrpcPrometheus *prom);

/** When the registry was made, in nanoseconds since 1970: the start of its
 *  cumulative counters. */
uint64_t protobuf_c_grpc_prometheus_start_time_unix_nano(const ProtobufCGrpcPrometheus *prom);

/** The HTTP endpoint that serves the metrics. */
typedef struct ProtobufCGrpcPrometheusEndpoint ProtobufCGrpcPrometheusEndpoint;

/**
 * Serve protobuf_c_grpc_prometheus_render() as `GET path` ("/metrics" if
 * `path` is NULL; HEAD too; other paths get 404) on host:port, on the event
 * loop of `io`, which is the I/O system of the server or client (or one on the
 * same loop). HTTP/1.1, one request per connection. A query string is ignored.
 * There is no authentication or TLS: bind to a local address, or put it behind
 * what you use for that. If `io` has a `ref` member the endpoint takes a
 * reference, released by protobuf_c_grpc_prometheus_endpoint_free().
 * Stops the program if it cannot (the address in use, say).
 */
ProtobufCGrpcPrometheusEndpoint *protobuf_c_grpc_prometheus_listen(
	ProtobufCGrpcPrometheus *prom, ProtobufCGrpcIoSystem *io,
	const char *host, unsigned port, const char *path);
/** protobuf_c_grpc_prometheus_listen(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcPrometheusEndpoint *protobuf_c_grpc_prometheus_try_listen(
	ProtobufCGrpcPrometheus *prom, ProtobufCGrpcIoSystem *io, const char *host, unsigned port, const char *path, ProtobufCError *error);

/** Stop serving and close the connections of the endpoint; on the loop's
 *  thread. NULL is fine. */
void protobuf_c_grpc_prometheus_endpoint_free(
	ProtobufCGrpcPrometheusEndpoint *endpoint);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_PROMETHEUS_H */
