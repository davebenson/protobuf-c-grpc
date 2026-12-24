/*
 * What the Prometheus exporter makes of the health events (HEALTH_CHANGED and HEALTH_PROBE): a gauge for what each service says, and
 * for how its probe does, with the service as a label, and nothing for a service that is gone. Driven by events made by hand, as
 * the health table would tell them.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "protobuf-c-grpc/protobuf-c-grpc-stats.h"

static void
changed(ProtobufCGrpcObserver *o, const char *service, int old_status, int new_status)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED;
	ev.is_server = 1;
	ev.health_service = service;
	ev.health_old_status = old_status;
	ev.health_new_status = new_status;
	test_assert(o->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED));
	o->event(o, &ev);
}

static void
probed(ProtobufCGrpcObserver *o, const char *service, int result, uint64_t ns)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE;
	ev.is_server = 1;
	ev.health_service = service;
	ev.probe_result = result;
	ev.duration_ns = ns;
	test_assert(o->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE));
	o->event(o, &ev);
}

static bool
has(const char *text, const char *line)
{
	return strstr(text, line) != NULL;
}

int
main(void)
{
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	ProtobufCGrpcMetricLabel consts[1] = { { "env", "prod" } };
	ProtobufCGrpcPrometheus *prom;
	ProtobufCGrpcObserver *server, *client;
	char *text;

	po.const_labels = consts;
	po.n_const_labels = 1;
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	server = protobuf_c_grpc_prometheus_observer_new_server(prom);
	client = protobuf_c_grpc_prometheus_observer_new_client(prom);
	/* a server's events: a client has no health service to hear of */
	test_assert(!(client->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED)));

	/* nothing yet: no health families */
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(text != NULL && !has(text, "grpc_server_health"));
	free(text);

	changed(server, "", 3, 2);			/* the server as a whole: not serving yet */
	changed(server, "example.Db", 3, 2);
	changed(server, "example.Db", 2, 1);		/* now serving */
	probed(server, "example.Db", 0, 3000000);	/* a probe passed in 3 ms */
	probed(server, "example.Db", 1, 12000000);	/* and one failed */
	probed(server, "example.Db", 2, 2000000000u);	/* and one took too long */
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(text != NULL);
	test_assert(has(text, "# TYPE grpc_server_health_serving gauge"));
	test_assert(has(text, "grpc_server_health_serving{service=\"\",env=\"prod\"} 0"));
	test_assert(has(text, "grpc_server_health_serving{service=\"example.Db\",env=\"prod\"} 1"));
	test_assert(has(text, "grpc_server_health_probe_up{service=\"example.Db\",env=\"prod\"} 0"));	/* the last one was given up */
	test_assert(!has(text, "grpc_server_health_probe_up{service=\"\""));		/* "" has no probe */
	test_assert(has(text, "grpc_server_health_probe_duration_seconds{service=\"example.Db\",env=\"prod\"} 2.000000"));
	test_assert(has(text, "grpc_server_health_probes_total{service=\"example.Db\",result=\"passed\",env=\"prod\"} 1"));
	test_assert(has(text, "grpc_server_health_probes_total{service=\"example.Db\",result=\"failed\",env=\"prod\"} 1"));
	test_assert(has(text, "grpc_server_health_probes_total{service=\"example.Db\",result=\"timed_out\",env=\"prod\"} 1"));
	free(text);

	/* a service that is gone has no gauge; a name with a quote in it is escaped */
	changed(server, "example.Db", 1, 3);
	changed(server, "we\"ird", 3, 1);
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(!has(text, "service=\"example.Db\""));
	test_assert(has(text, "grpc_server_health_serving{service=\"we\\\"ird\",env=\"prod\"} 1"));
	test_assert(has(text, "grpc_server_health_serving{service=\"\",env=\"prod\"} 0"));
	free(text);

	protobuf_c_grpc_stats_observer_free(server);
	protobuf_c_grpc_stats_observer_free(client);
	protobuf_c_grpc_prometheus_free(prom);
	puts("health metrics: gauges for what each service says and how its probe does, none for a service that is gone ok");
	return 0;
}
