/*
 * The OTLP exporter against a mock collector (a server of the OTLP
 * MetricsService): what a flush sends (the resource, the scope, the metrics of
 * gRFC A66 with their data points and attributes, cumulative); the headers; a
 * partial success; the timer; and a collector that is not there.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-otlp.h"
#include "opentelemetry/proto/collector/metrics/v1/metrics_service.svc.pb-c.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

typedef Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest Request;
typedef Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceResponse Response;
typedef Opentelemetry__Proto__Metrics__V1__Metric Metric;
typedef Opentelemetry__Proto__Metrics__V1__HistogramDataPoint HistPoint;
typedef Opentelemetry__Proto__Metrics__V1__NumberDataPoint NumPoint;
typedef Opentelemetry__Proto__Common__V1__KeyValue KeyValue;

/* ---- the application: SayHello, one of which fails ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	static const ProtobufCError nope =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "no such person");

	(void) s;
	if (strcmp(req->name, "fail") == 0) {
		cl(NULL, &nope, d);
		return;
	}
	reply.message = (char *) req->name;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(responses);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s; (void) cl; (void) d;
	protobuf_c_push_stream_discard(requests);
}

static Example__Greeter__AsyncSvc greeter;

/* ---- the mock collector ---- */

static uint8_t *saved;				/* the last request, packed */
static size_t saved_len;
static int n_requests;
static char saw_api_key[64];
static int reject_next;				/* answer with a partial success */

static void
coll_export(Opentelemetry__Proto__Collector__Metrics__V1__MetricsService__AsyncSvc *s,
	    const Request *req,
	    Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceResponse__AsyncSvcClosure cl,
	    void *d)
{
	Response rsp = OPENTELEMETRY__PROTO__COLLECTOR__METRICS__V1__EXPORT_METRICS_SERVICE_RESPONSE__INIT;
	Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsPartialSuccess ps =
		OPENTELEMETRY__PROTO__COLLECTOR__METRICS__V1__EXPORT_METRICS_PARTIAL_SUCCESS__INIT;
	ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();
	size_t n_headers = 0, i;
	const ProtobufCGrpcHeader *h = protobuf_c_grpc_invocation_request_headers(call, &n_headers);

	(void) s;
	for (i = 0; i < n_headers; i++)
		if (strcmp(h[i].name, "x-api-key") == 0)
			snprintf(saw_api_key, sizeof saw_api_key, "%s", h[i].value);
	free(saved);
	saved_len = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__get_packed_size(req);
	saved = malloc(saved_len ? saved_len : 1);
	opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__pack(req, saved);
	n_requests++;
	if (reject_next) {
		reject_next = 0;
		ps.rejected_data_points = 3;
		ps.error_message = "slow down";
		rsp.partial_success = &ps;
	}
	cl(&rsp, NULL, d);
}

static Opentelemetry__Proto__Collector__Metrics__V1__MetricsService__AsyncSvc collector;

/* ---- the program ---- */

static TestLoop *loop;
static ProtobufCGrpcPrometheus *prom;
static ProtobufCGrpcServer *app_server, *coll_server;
static ProtobufCGrpcClient *app_client;
static ProtobufCGrpcObserver *app_sobs, *app_cobs;
static ProtobufCGrpcOtlpExporter *ex, *ex_fast, *ex_dead;
static ProtobufCGrpcIoSystem *tio;
static void *step_timer;
static unsigned app_port, coll_port;
static int n_done, phase;
static int result_n;				/* results seen by on_export */
static ProtobufCErrorCode result_status = (ProtobufCErrorCode) -1;
static int64_t result_rejected;
static char result_message[128];
static int flush_done_n;
static int base_requests;

static void step(void *unused);

static void
on_result(void *data, ProtobufCErrorCode status, int64_t rejected, const char *message)
{
	(void) data;
	result_n++;
	result_status = status;
	result_rejected = rejected;
	snprintf(result_message, sizeof result_message, "%s", message != NULL ? message : "");
}

static void
on_flush_done(void *data, ProtobufCErrorCode status, int64_t rejected, const char *message)
{
	(void) data; (void) status; (void) rejected; (void) message;
	flush_done_n++;
	tio->timer_start(tio, step_timer, 0);
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *d)
{
	(void) reply; (void) error; (void) d;
	if (++n_done == 3)
		tio->timer_start(tio, step_timer, 0);
}

/* ---- looking into the request that the collector got ---- */

static Metric *
find_metric(Request *req, const char *name)
{
	size_t i;
	Metric **ms = req->resource_metrics[0]->scope_metrics[0]->metrics;

	for (i = 0; i < req->resource_metrics[0]->scope_metrics[0]->n_metrics; i++)
		if (strcmp(ms[i]->name, name) == 0)
			return ms[i];
	return NULL;
}

static const char *
attr(size_t n, KeyValue **attrs, const char *key)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(attrs[i]->key, key) == 0)
			return attrs[i]->value->string_value;
	return NULL;
}

static void
check_request(void)
{
	Request *req = opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__unpack(
		NULL, saved_len, saved);
	Opentelemetry__Proto__Resource__V1__Resource *res;
	Metric *m;
	size_t i;
	char target[64];
	int seen_ok = 0, seen_nf = 0;

	test_assert(req != NULL && req->n_resource_metrics == 1);
	res = req->resource_metrics[0]->resource;
	test_assert(strcmp(attr(res->n_attributes, res->attributes, "service.name"), "otlp-test") == 0);
	test_assert(strcmp(attr(res->n_attributes, res->attributes, "deployment.environment"), "test") == 0);
	test_assert(strcmp(attr(res->n_attributes, res->attributes, "service.namespace"), "test-ns") == 0);
	test_assert(strcmp(attr(res->n_attributes, res->attributes, "service.instance.id"), "replica-7") == 0);
	test_assert(strcmp(attr(res->n_attributes, res->attributes, "service.version"), "1.2.3") == 0);
	test_assert(req->resource_metrics[0]->n_scope_metrics == 1);
	test_assert(strcmp(req->resource_metrics[0]->scope_metrics[0]->scope->name, "protobuf-c-grpc") == 0);

	/* a counter: cumulative, monotonic, an integer per method */
	m = find_metric(req, "grpc.server.call.started");
	test_assert(m != NULL && m->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM);
	test_assert(strcmp(m->unit, "{call}") == 0 && m->sum->is_monotonic);
	test_assert(m->sum->aggregation_temporality ==
		    OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE);
	test_assert(m->sum->n_data_points == 3);	/* the three methods of the service */
	for (i = 0; i < m->sum->n_data_points; i++) {
		NumPoint *pt = m->sum->data_points[i];
		const char *method = attr(pt->n_attributes, pt->attributes, "grpc.method");

		test_assert(method != NULL && pt->value_case ==
			    OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT);
		/* the registry's constant label is an attribute of every data point */
		test_assert(attr(pt->n_attributes, pt->attributes, "env") != NULL &&
			    strcmp(attr(pt->n_attributes, pt->attributes, "env"), "staging") == 0);
		test_assert(pt->start_time_unix_nano != 0 && pt->start_time_unix_nano <= pt->time_unix_nano);
		if (strcmp(method, "example.Greeter/SayHello") == 0)
			test_assert(pt->as_int == 3);
		else
			test_assert(pt->as_int == 0);
	}

	/* a histogram, by status: the OK calls and the failed one */
	m = find_metric(req, "grpc.server.call.duration");
	test_assert(m != NULL && m->data_case == OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM);
	test_assert(strcmp(m->unit, "s") == 0 && m->histogram->n_data_points == 2);
	for (i = 0; i < m->histogram->n_data_points; i++) {
		HistPoint *pt = m->histogram->data_points[i];
		const char *status = attr(pt->n_attributes, pt->attributes, "grpc.status");
		uint64_t total = 0;
		size_t k;

		test_assert(status != NULL && pt->n_explicit_bounds == 41 && pt->n_bucket_counts == 42);
		test_assert(attr(pt->n_attributes, pt->attributes, "env") != NULL &&
			    strcmp(attr(pt->n_attributes, pt->attributes, "env"), "staging") == 0);
		for (k = 0; k < pt->n_bucket_counts; k++)
			total += pt->bucket_counts[k];
		test_assert(total == pt->count && pt->_sum_case ==
			    OPENTELEMETRY__PROTO__METRICS__V1__HISTOGRAM_DATA_POINT___SUM_SUM && pt->sum >= 0);
		test_assert(pt->explicit_bounds[0] == 0 && pt->explicit_bounds[40] == 100);
		if (strcmp(status, "OK") == 0) {
			test_assert(pt->count == 2);
			seen_ok = 1;
		} else if (strcmp(status, "NOT_FOUND") == 0) {
			test_assert(pt->count == 1);
			seen_nf = 1;
		}
	}
	test_assert(seen_ok && seen_nf);

	/* the sizes of a call: bytes, by status */
	m = find_metric(req, "grpc.server.call.rcvd_total_compressed_message_size");
	test_assert(m != NULL && strcmp(m->unit, "By") == 0 && m->histogram->n_data_points == 2);
	test_assert(m->histogram->data_points[0]->n_explicit_bounds == 14);

	/* the client of the application: its target is an attribute */
	m = find_metric(req, "grpc.client.attempt.started");
	test_assert(m != NULL && strcmp(m->unit, "{attempt}") == 0);
	snprintf(target, sizeof target, "dns:///127.0.0.1:%u", app_port);
	test_assert(strcmp(attr(m->sum->data_points[0]->n_attributes,
				m->sum->data_points[0]->attributes, "grpc.target"), target) == 0);
	test_assert(find_metric(req, "grpc.client.call.duration") != NULL);
	test_assert(find_metric(req, "grpc.client.attempt.duration") != NULL);
	opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__free_unpacked(req, NULL);
}

/* ---- the sequence ---- */

static void
step(void *unused)
{
	(void) unused;
	switch (phase) {
	case 0:				/* the calls are done: export */
		phase = 1;
		test_assert(protobuf_c_grpc_otlp_exporter_flush(ex, on_flush_done, NULL) == 0);
		/* one at a time */
		test_assert(protobuf_c_grpc_otlp_exporter_flush(ex, NULL, NULL) == -1);
		return;
	case 1: {			/* the collector has it */
		ProtobufCGrpcOtlpExporterStats st = protobuf_c_grpc_otlp_exporter_get_stats(ex);

		test_assert(flush_done_n == 1 && n_requests == 1);
		test_assert(st.succeeded == 1 && st.failed == 0 && st.last_status == PROTOBUF_C_ERROR_OK);
		test_assert(result_n == 1 && result_status == PROTOBUF_C_ERROR_OK && result_rejected == 0);
		test_assert(strcmp(saw_api_key, "secret") == 0);
		check_request();
		puts("otlp: request ok");
		/* a partial success is reported */
		reject_next = 1;
		phase = 2;
		test_assert(protobuf_c_grpc_otlp_exporter_flush(ex, on_flush_done, NULL) == 0);
		return;
	}
	case 2: {
		ProtobufCGrpcOtlpExporterStats st = protobuf_c_grpc_otlp_exporter_get_stats(ex);

		test_assert(result_n == 2 && result_status == PROTOBUF_C_ERROR_OK);
		test_assert(result_rejected == 3 && strcmp(result_message, "slow down") == 0);
		test_assert(st.succeeded == 2 && st.rejected_data_points == 3);
		puts("otlp: partial success ok");
		/* the timer: a second exporter, every 100 ms */
		base_requests = n_requests;
		{
			ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
			ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;

			co.host = "127.0.0.1";
			co.port = coll_port;
			co.io = test_loop_new_io(loop);
			oo.registry = prom;
			oo.client = &co;
			oo.interval_ms = 100;
			ex_fast = protobuf_c_grpc_otlp_exporter_new(&oo);
			test_assert(ex_fast != NULL);
		}
		phase = 3;
		tio->timer_start(tio, step_timer, 50);
		return;
	}
	case 3:				/* wait for two exports by the timer, answered */
		if (protobuf_c_grpc_otlp_exporter_get_stats(ex_fast).succeeded < 2) {
			tio->timer_start(tio, step_timer, 50);
			return;
		}
		test_assert(n_requests >= base_requests + 2);
		puts("otlp: timer ok");
		protobuf_c_grpc_otlp_exporter_free(ex_fast);
		ex_fast = NULL;
		/* a collector that is not there */
		{
			ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
			ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;

			co.host = "127.0.0.1";
			co.port = test_free_port();
			co.io = test_loop_new_io(loop);
			oo.registry = prom;
			oo.client = &co;
			oo.timeout_ms = 2000;
			ex_dead = protobuf_c_grpc_otlp_exporter_new(&oo);
			test_assert(ex_dead != NULL);
		}
		phase = 4;
		flush_done_n = 0;
		test_assert(protobuf_c_grpc_otlp_exporter_flush(ex_dead, on_flush_done, NULL) == 0);
		return;
	case 4: {
		ProtobufCGrpcOtlpExporterStats st = protobuf_c_grpc_otlp_exporter_get_stats(ex_dead);

		test_assert(flush_done_n == 1 && st.failed == 1 && st.succeeded == 0);
		test_assert(st.last_status != PROTOBUF_C_ERROR_OK);
		puts("otlp: unreachable collector ok");
		phase = 5;
		protobuf_c_grpc_otlp_exporter_free(ex_dead);
		protobuf_c_grpc_otlp_exporter_free(ex);
		protobuf_c_grpc_client_free(app_client);
		protobuf_c_grpc_server_free(app_server);
		protobuf_c_grpc_server_free(coll_server);
		tio->timer_free(tio, step_timer);
		tio->destroy(tio);
		return;
	}
	}
}

int
main(void)
{
	ProtobufCAsyncSvc *app_services[1], *coll_services[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;
	static const ProtobufCGrpcOtlpAttribute attrs[] = { { "deployment.environment", "test" } };
	static const ProtobufCGrpcHeader headers[] = { { "x-api-key", "secret" } };
	ProtobufCAsyncSvc *svc;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	collector = (Opentelemetry__Proto__Collector__Metrics__V1__MetricsService__AsyncSvc)
		OPENTELEMETRY__PROTO__COLLECTOR__METRICS__V1__METRICS_SERVICE__ASYNC_SVC_INIT(coll_);
	app_services[0] = &greeter.base;
	coll_services[0] = &collector.base;

	/* a registry without the style cannot be exported */
	{
		ProtobufCGrpcPrometheus *plain = protobuf_c_grpc_prometheus_new(NULL);
		ProtobufCGrpcClientOptions c2 = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
		ProtobufCGrpcOtlpOptions o2 = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;
		TestLoop *l2 = test_loop_new();

		c2.host = "127.0.0.1";
		c2.io = test_loop_new_io(l2);
		c2.io->ref(c2.io);		/* nothing else takes it: ours to release */
		o2.registry = plain;
		o2.client = &c2;
		test_assert(protobuf_c_grpc_otlp_exporter_try_new(&o2, NULL) == NULL);
		c2.io->destroy(c2.io);
		test_loop_run(l2);		/* libuv closes its handles in the loop */
		test_assert(test_loop_close(l2) == 0);
		protobuf_c_grpc_prometheus_free(plain);
	}

	po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
	{
		static const ProtobufCGrpcMetricLabel consts[1] = { { "env", "staging" } };

		po.const_labels = consts;
		po.n_const_labels = 1;
	}
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	loop = test_loop_new();
	coll_port = test_free_port();
	app_port = test_free_port();

	/* the collector */
	so.io = test_loop_new_io(loop);
	coll_server = protobuf_c_grpc_server_new(&so);
	test_assert(coll_server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(coll_server,
			coll_services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(coll_server, "127.0.0.1", coll_port, NULL) == 0);

	/* the application: its server and client count into the registry */
	so = (ProtobufCGrpcServerOptions) PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	so.io = test_loop_new_io(loop);
	app_sobs = protobuf_c_grpc_prometheus_observer_new_server(prom);
	test_assert(app_sobs != NULL);
	so.observers = &app_sobs;
	so.n_observers = 1;
	app_server = protobuf_c_grpc_server_new(&so);
	test_assert(app_server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(app_server,
			app_services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(app_server, "127.0.0.1", app_port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = app_port;
	co.io = test_loop_new_io(loop);
	app_cobs = protobuf_c_grpc_prometheus_observer_new_client(prom);
	test_assert(app_cobs != NULL);
	co.observers = &app_cobs;
	co.n_observers = 1;
	app_client = protobuf_c_grpc_client_new(&co);
	test_assert(app_client != NULL);

	/* the exporter */
	co = (ProtobufCGrpcClientOptions) PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	co.host = "127.0.0.1";
	co.port = coll_port;
	co.io = test_loop_new_io(loop);
	oo.registry = prom;
	oo.client = &co;
	oo.service_name = "otlp-test";
	oo.service_namespace = "test-ns";
	oo.service_instance_id = "replica-7";
	oo.service_version = "1.2.3";
	oo.resource_attributes = attrs;
	oo.n_resource_attributes = 1;
	oo.headers = headers;
	oo.n_headers = 1;
	oo.on_export = on_result;
	ex = protobuf_c_grpc_otlp_exporter_new(&oo);
	test_assert(ex != NULL);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	step_timer = tio->timer_new(tio, step, NULL);

	svc = protobuf_c_grpc_client_add_service(app_client, &example__greeter__svc_descriptor, NULL);
	req.name = "ann";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	req.name = "fail";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);

	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	protobuf_c_grpc_stats_observer_free(app_sobs);
	protobuf_c_grpc_stats_observer_free(app_cobs);
	protobuf_c_grpc_prometheus_free(prom);
	free(saved);
	test_assert(phase == 5);
	puts("otlp: ok");
	return 0;
}
