/*
 * The constant labels of a Prometheus registry (ProtobufCGrpcPrometheusOptions::const_labels): on every
 * sample of the text format, with their values escaped, on the connection counters that have no other
 * label, and as attributes of the data points of the OpenTelemetry style; and what is refused. Driven by
 * events made by hand, as the server would tell them.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "protobuf-c-grpc/protobuf-c-grpc-stats.h"
#include "greeter.svc.pb-c.h"

static void
fire(ProtobufCGrpcObserver *o, ProtobufCGrpcEventKind kind, void **state, ProtobufCErrorCode status,
     uint64_t ns)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = kind;
	ev.is_server = 1;
	ev.state = state;
	ev.service = &example__greeter__svc_descriptor;
	ev.method_index = 0;
	ev.status = status;
	ev.duration_ns = ns;
	ev.message_bytes = ev.wire_bytes = 10;
	test_assert(o->interest & PROTOBUF_C_GRPC_EVENT_BIT(kind));
	o->event(o, &ev);
}

static int n_points, n_points_with_env;

static void v_begin(void *d, const char *n, const char *u, const char *h, int hist) { (void) d; (void) n; (void) u; (void) h; (void) hist; }

static void
note_labels(size_t n, const ProtobufCGrpcMetricLabel *l)
{
	size_t i;
	int env = 0;

	n_points++;
	for (i = 0; i < n; i++)
		if (strcmp(l[i].name, "env") == 0 && strcmp(l[i].value, "prod") == 0)
			env = 1;
	n_points_with_env += env;
}

static void
v_counter(void *d, size_t n, const ProtobufCGrpcMetricLabel *l, uint64_t v)
{
	(void) d; (void) v;
	note_labels(n, l);
}

static void
v_histogram(void *d, size_t n, const ProtobufCGrpcMetricLabel *l, size_t nb, const double *b,
	    const uint64_t *c, uint64_t count, double sum)
{
	(void) d; (void) b; (void) nb; (void) c; (void) count; (void) sum;
	note_labels(n, l);
}

#define HAS(text, what) do { \
		if (strstr((text), (what)) == NULL) { \
			fprintf(stderr, "missing: %s\nin:\n%s\n", (what), (text)); \
			test_assert(0); \
		} \
	} while (0)

/* ---- a client's attempts and its call ---- */

typedef struct {
	char name[64], status[32];
	uint64_t count;
	double sum;
	size_t nb;			/* bounds, and nb + 1 counts, of the first 8 */
	double b[8];
	uint64_t c[9];
} Row;

static Row rows[32];
static int n_rows;
static char current[64];

static void
rec_begin(void *d, const char *n, const char *u, const char *h, int hist)
{
	(void) d; (void) u; (void) h; (void) hist;
	snprintf(current, sizeof current, "%s", n);
}

static void
rec_counter(void *d, size_t n, const ProtobufCGrpcMetricLabel *l, uint64_t v)
{
	(void) d; (void) n; (void) l; (void) v;
}

static void
rec_histogram(void *d, size_t n, const ProtobufCGrpcMetricLabel *l, size_t nb, const double *b,
	      const uint64_t *c, uint64_t count, double sum)
{
	size_t i;

	(void) d;
	if (n_rows == 32)
		return;
	rows[n_rows].nb = nb < 8 ? nb : 8;
	for (i = 0; i < rows[n_rows].nb; i++)
		rows[n_rows].b[i] = b[i];
	for (i = 0; i <= rows[n_rows].nb; i++)
		rows[n_rows].c[i] = c[i];
	snprintf(rows[n_rows].name, sizeof rows[n_rows].name, "%s", current);
	rows[n_rows].status[0] = 0;
	for (i = 0; i < n; i++)
		if (strcmp(l[i].name, "grpc.status") == 0)
			snprintf(rows[n_rows].status, sizeof rows[n_rows].status, "%s", l[i].value);
	rows[n_rows].count = count;
	rows[n_rows].sum = sum;
	n_rows++;
}

static const Row *
row(const char *name, const char *status)
{
	int i;

	for (i = 0; i < n_rows; i++)
		if (strcmp(rows[i].name, name) == 0 && strcmp(rows[i].status, status) == 0)
			return &rows[i];
	return NULL;
}

static void
fire_client(ProtobufCGrpcObserver *o, ProtobufCGrpcEventKind kind, void **state, ProtobufCErrorCode status,
	    uint64_t ns, int attempt)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = kind;
	ev.state = state;
	ev.service = &example__greeter__svc_descriptor;
	ev.status = status;
	ev.duration_ns = ns;
	ev.attempt = attempt;
	test_assert(o->interest & PROTOBUF_C_GRPC_EVENT_BIT(kind));
	o->event(o, &ev);
}

static void
fire_finished(ProtobufCGrpcObserver *o, ProtobufCErrorCode status, uint64_t ns, int attempts, unsigned retries,
	      unsigned transparent, unsigned hedges, uint64_t delay_ns)
{
	ProtobufCGrpcEvent ev;

	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.kind = PROTOBUF_C_GRPC_EVENT_CALL_FINISHED;
	ev.service = &example__greeter__svc_descriptor;
	ev.status = status;
	ev.duration_ns = ns;
	ev.attempt = attempts;
	ev.n_retries = retries;
	ev.n_transparent_retries = transparent;
	ev.n_hedges = hedges;
	ev.retry_delay_ns = delay_ns;
	o->event(o, &ev);
}

/* gRFC A96: the histograms of what a call's retries came to, by method (not by status), and only what there was */
static void
check_client_retry_metrics(void)
{
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	ProtobufCGrpcMetricVisitor vis = { NULL, rec_begin, rec_counter, rec_histogram };
	ProtobufCGrpcPrometheus *prom;
	ProtobufCGrpcObserver *o;
	const Row *r;
	char *text;

	po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	o = protobuf_c_grpc_prometheus_observer_new_client(prom);
	test_assert(o != NULL && o->attached(o, 0, "dns:///x:1") == 0);
	test_assert(o->service_added(o, &example__greeter__svc_descriptor) == 0);

	/* calls that did not retry report nothing of it: no zeros */
	fire_finished(o, PROTOBUF_C_ERROR_OK, 1000000, 1, 0, 0, 0, 0);
	n_rows = 0;
	test_assert(protobuf_c_grpc_prometheus_visit_otel(prom, &vis) == 0);
	test_assert(row("grpc.client.call.retries", "") == NULL && row("grpc.client.call.hedges", "") == NULL);
	test_assert(row("grpc.client.call.transparent_retries", "") == NULL && row("grpc.client.call.retry_delay", "") == NULL);
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(strstr(text, "grpc_client_call_retries") == NULL);
	free(text);

	/* two retries and 30 ms of waiting; seven retries (more than the last bound) and 1.5 s, and a transparent retry;
	 * three hedges, and no wait */
	fire_finished(o, PROTOBUF_C_ERROR_OK, 50000000, 3, 2, 0, 0, 30000000);
	fire_finished(o, PROTOBUF_C_ERROR_UNAVAILABLE, 2000000000, 9, 7, 1, 0, UINT64_C(1500000000));
	fire_finished(o, PROTOBUF_C_ERROR_OK, 4000000, 4, 0, 0, 3, 0);
	n_rows = 0;
	test_assert(protobuf_c_grpc_prometheus_visit_otel(prom, &vis) == 0);
	r = row("grpc.client.call.retries", "");
	test_assert(r != NULL && r->count == 2 && r->sum == 9.0 && r->nb == 5);
	test_assert(r->b[0] == 1 && r->b[4] == 5);
	test_assert(r->c[1] == 1 && r->c[5] == 1 && r->c[0] == 0 && r->c[2] == 0);	/* 2 is at most 2; 7 is over 5 */
	r = row("grpc.client.call.transparent_retries", "");
	test_assert(r != NULL && r->count == 1 && r->sum == 1.0 && r->nb == 6 && r->b[5] == 10 && r->c[0] == 1);
	r = row("grpc.client.call.hedges", "");
	test_assert(r != NULL && r->count == 1 && r->sum == 3.0 && r->nb == 5 && r->c[2] == 1);
	/* the delay is of the calls that used the retry mechanism (not the first): three, 1.53 s in all */
	r = row("grpc.client.call.retry_delay", "");
	test_assert(r != NULL && r->count == 3 && r->sum > 1.529 && r->sum < 1.531);
	/* the calls are counted as before, by status */
	r = row("grpc.client.call.duration", "OK");
	test_assert(r != NULL && r->count == 3);

	text = protobuf_c_grpc_prometheus_render(prom);
	HAS(text, "grpc_client_call_retries_bucket");
	HAS(text, "grpc_client_call_transparent_retries_count");
	HAS(text, "grpc_client_call_hedges_sum");
	HAS(text, "grpc_client_call_retry_delay_seconds_bucket");
	free(text);
	protobuf_c_grpc_stats_observer_free(o);
	protobuf_c_grpc_prometheus_free(prom);
	puts("prometheus-labels: the retries of a call (gRFC A96) ok");
}

/* a call that took two attempts: the exporter's attempt histograms have both, by their
 * statuses, and the call's has the one, with how it ended and how long it all took */
static void
check_client_attempts_and_calls(void)
{
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	ProtobufCGrpcMetricVisitor vis = { NULL, rec_begin, rec_counter, rec_histogram };
	ProtobufCGrpcPrometheus *prom;
	ProtobufCGrpcObserver *o;
	void *first = NULL, *second = NULL;
	const Row *r;

	po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	o = protobuf_c_grpc_prometheus_observer_new_client(prom);
	test_assert(o != NULL && o->attached(o, 0, "dns:///x:1") == 0);
	test_assert(o->service_added(o, &example__greeter__svc_descriptor) == 0);
	fire_client(o, PROTOBUF_C_GRPC_EVENT_CALL_STARTED, &first, 0, 0, 1);
	fire_client(o, PROTOBUF_C_GRPC_EVENT_CALL_ENDED, &first, PROTOBUF_C_ERROR_UNAVAILABLE, 1000000, 1);
	fire_client(o, PROTOBUF_C_GRPC_EVENT_CALL_STARTED, &second, 0, 0, 2);
	fire_client(o, PROTOBUF_C_GRPC_EVENT_CALL_ENDED, &second, PROTOBUF_C_ERROR_OK, 2000000, 2);
	fire_client(o, PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, NULL, PROTOBUF_C_ERROR_OK, 10000000, 2);
	n_rows = 0;
	test_assert(protobuf_c_grpc_prometheus_visit_otel(prom, &vis) == 0);

	r = row("grpc.client.attempt.duration", "UNAVAILABLE");
	test_assert(r != NULL && r->count == 1 && r->sum > 0.0009 && r->sum < 0.0011);
	r = row("grpc.client.attempt.duration", "OK");
	test_assert(r != NULL && r->count == 1 && r->sum > 0.0019 && r->sum < 0.0021);
	r = row("grpc.client.call.duration", "OK");
	test_assert(r != NULL && r->count == 1 && r->sum > 0.0099 && r->sum < 0.0101);
	/* the call did not end as the first attempt did */
	test_assert(row("grpc.client.call.duration", "UNAVAILABLE") == NULL);
	protobuf_c_grpc_stats_observer_free(o);
	protobuf_c_grpc_prometheus_free(prom);
	puts("prometheus-labels: attempts and calls of a client ok");
}

int
main(void)
{
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	static const ProtobufCGrpcMetricLabel ok[2] = { { "env", "prod" }, { "note", "a\"b\\c\nd" } };
	ProtobufCGrpcPrometheus *prom;
	ProtobufCGrpcObserver *o;
	ProtobufCGrpcMetricVisitor vis = { NULL, v_begin, v_counter, v_histogram };
	void *a = NULL;
	char *text;

	/* what is refused */
	{
		static const ProtobufCGrpcMetricLabel dup[2] = { { "env", "a" }, { "env", "b" } };
		static const ProtobufCGrpcMetricLabel bad_names[][1] = {
			{ { "grpc_method", "x" } }, { { "le", "x" } }, { { "__x", "x" } }, { { "1a", "x" } },
			{ { "a-b", "x" } }, { { "", "x" } }, { { NULL, "x" } }, { { "a", NULL } }, { { "grpc_code", "x" } }
		};
		ProtobufCGrpcMetricLabel many[17];
		size_t i;

		po.const_labels = dup;
		po.n_const_labels = 2;
		test_assert(protobuf_c_grpc_prometheus_try_new(&po, NULL) == NULL);
		for (i = 0; i < sizeof bad_names / sizeof bad_names[0]; i++) {
			po.const_labels = bad_names[i];
			po.n_const_labels = 1;
			test_assert(protobuf_c_grpc_prometheus_try_new(&po, NULL) == NULL);
		}
		for (i = 0; i < 17; i++) {
			static char names[17][8];

			snprintf(names[i], sizeof names[i], "l%zu", i);
			many[i].name = names[i];
			many[i].value = "v";
		}
		po.const_labels = many;
		po.n_const_labels = 17;
		test_assert(protobuf_c_grpc_prometheus_try_new(&po, NULL) == NULL);
		po.n_const_labels = 16;
		prom = protobuf_c_grpc_prometheus_new(&po);
		test_assert(prom != NULL);			/* sixteen is the most */
		protobuf_c_grpc_prometheus_free(prom);
		po.const_labels = NULL;
		po.n_const_labels = 1;
		test_assert(protobuf_c_grpc_prometheus_try_new(&po, NULL) == NULL);
	}

	/* the text, and the OTel style, with the labels */
	po.const_labels = ok;
	po.n_const_labels = 2;
	po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GO_GRPC | PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	o = protobuf_c_grpc_prometheus_observer_new_server(prom);
	test_assert(o != NULL && o->attached(o, 1, NULL) == 0);
	test_assert(o->service_added(o, &example__greeter__svc_descriptor) == 0);
	fire(o, PROTOBUF_C_GRPC_EVENT_CONN_OPENED, NULL, 0, 0);
	fire(o, PROTOBUF_C_GRPC_EVENT_CALL_STARTED, &a, 0, 0);
	fire(o, PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, &a, 0, 0);
	fire(o, PROTOBUF_C_GRPC_EVENT_CALL_ENDED, &a, PROTOBUF_C_ERROR_OK, 3000000);
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(text != NULL);
	/* labels of gRPC, then ours, with the value escaped */
#define CONSTS ",env=\"prod\",note=\"a\\\"b\\\\c\\nd\""
#define GS "grpc_type=\"unary\",grpc_service=\"example.Greeter\",grpc_method=\"SayHello\""
	HAS(text, "grpc_server_started_total{" GS CONSTS "} 1\n");
	HAS(text, "grpc_server_msg_received_total{" GS CONSTS "} 1\n");
	HAS(text, "grpc_server_handled_total{" GS CONSTS ",grpc_code=\"OK\"} 1\n");
	HAS(text, "grpc_server_handling_seconds_bucket{" GS CONSTS ",le=\"0.005\"} 1\n");
	HAS(text, "grpc_server_handling_seconds_count{" GS CONSTS "} 1\n");
	/* the counters of connections have no other labels: ours only */
	HAS(text, "grpc_server_connections_opened_total{env=\"prod\",note=\"a\\\"b\\\\c\\nd\"} 1\n");
	HAS(text, "grpc_server_connections_closed_total{env=\"prod\",note=\"a\\\"b\\\\c\\nd\"} 0\n");
	free(text);
	test_assert(protobuf_c_grpc_prometheus_visit_otel(prom, &vis) == 0);
	test_assert(n_points > 0 && n_points == n_points_with_env);
	protobuf_c_grpc_stats_observer_free(o);
	protobuf_c_grpc_prometheus_free(prom);

	/* none: as before */
	po.const_labels = NULL;
	po.n_const_labels = 0;
	prom = protobuf_c_grpc_prometheus_new(&po);
	test_assert(prom != NULL);
	o = protobuf_c_grpc_prometheus_observer_new_server(prom);
	test_assert(o != NULL && o->attached(o, 1, NULL) == 0);
	test_assert(o->service_added(o, &example__greeter__svc_descriptor) == 0);
	fire(o, PROTOBUF_C_GRPC_EVENT_CONN_OPENED, NULL, 0, 0);
	text = protobuf_c_grpc_prometheus_render(prom);
	test_assert(text != NULL);
	HAS(text, "grpc_server_connections_opened_total 1\n");
	HAS(text, "grpc_server_started_total{" GS "} 0\n");
	free(text);
	protobuf_c_grpc_stats_observer_free(o);
	protobuf_c_grpc_prometheus_free(prom);
	check_client_attempts_and_calls();
	check_client_retry_metrics();
	puts("prometheus-labels: ok");
	return 0;
}
