/*
 * The OTLP/gRPC metrics exporter: the data points of a registry (through its
 * visitor) become an ExportMetricsServiceRequest, which the client sends to
 * the collector's MetricsService.Export every interval.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-otlp.h"
#include "opentelemetry/proto/collector/metrics/v1/metrics_service.svc.pb-c.h"

typedef Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceRequest Request;
typedef Opentelemetry__Proto__Collector__Metrics__V1__ExportMetricsServiceResponse Response;
typedef Opentelemetry__Proto__Metrics__V1__ResourceMetrics ResourceMetrics;
typedef Opentelemetry__Proto__Metrics__V1__ScopeMetrics ScopeMetrics;
typedef Opentelemetry__Proto__Metrics__V1__Metric Metric;
typedef Opentelemetry__Proto__Metrics__V1__Sum Sum;
typedef Opentelemetry__Proto__Metrics__V1__Histogram Histogram;
typedef Opentelemetry__Proto__Metrics__V1__NumberDataPoint NumberPoint;
typedef Opentelemetry__Proto__Metrics__V1__HistogramDataPoint HistogramPoint;
typedef Opentelemetry__Proto__Common__V1__KeyValue KeyValue;
typedef Opentelemetry__Proto__Common__V1__AnyValue AnyValue;

#define DEFAULT_INTERVAL_MS 60000
#define DEFAULT_TIMEOUT_MS 10000
#define DEFAULT_PORT 4317

/* ---- an arena: the request is built in it and freed whole ---- */

typedef struct Chunk {
	struct Chunk *next;
	size_t used, size;
	max_align_t pad[];
} Chunk;

typedef struct {
	Chunk *head;
	int oom;
} Arena;

static void *
aalloc(Arena *a, size_t n)
{
	void *p;

	n = (n + 15) & ~(size_t) 15;
	if (a->oom)
		return NULL;
	if (a->head == NULL || a->head->used + n > a->head->size) {
		size_t size = n > 16384 ? n : 16384;
		Chunk *c = calloc(1, sizeof(*c) + size);

		if (c == NULL) {
			a->oom = 1;
			return NULL;
		}
		c->size = size;
		c->next = a->head;
		a->head = c;
	}
	p = (char *) (a->head + 1) + a->head->used;
	a->head->used += n;
	return p;		/* calloc'd: zeros */
}

static char *
astrdup(Arena *a, const char *s)
{
	size_t n = strlen(s) + 1;
	char *p = aalloc(a, n);

	if (p != NULL)
		memcpy(p, s, n);
	return p;
}

static void
arena_free(Arena *a)
{
	while (a->head != NULL) {
		Chunk *next = a->head->next;

		free(a->head);
		a->head = next;
	}
}

/* ---- a growing list of pointers, while the data points of a metric come ---- */

typedef struct {
	size_t n, cap;
	void **p;
} Vec;

static int
vec_push(Vec *v, void *x)
{
	if (v->n == v->cap) {
		size_t cap = v->cap ? v->cap * 2 : 16;
		void **q = realloc(v->p, cap * sizeof(*q));

		if (q == NULL)
			return -1;
		v->p = q;
		v->cap = cap;
	}
	v->p[v->n++] = x;
	return 0;
}

/* a copy of the pointers, in the arena */
static void **
vec_arena(Arena *a, const Vec *v)
{
	void **p = aalloc(a, (v->n ? v->n : 1) * sizeof(void *));

	if (p != NULL && v->n > 0)
		memcpy(p, v->p, v->n * sizeof(void *));
	return p;
}

/* ---- the exporter ---- */

typedef struct Call Call;

struct ProtobufCGrpcOtlpExporter {
	ProtobufCGrpcPrometheus *registry;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	ProtobufCGrpcIoSystem *io;
	int took_ref;
	void *timer;
	uint64_t interval_ms, timeout_ms;
	char *service_name;
	char *service_namespace, *service_instance_id, *service_version;	/* or NULL */
	size_t n_attrs;
	ProtobufCGrpcOtlpAttribute *attrs;	/* deep copies */
	size_t n_headers;
	ProtobufCGrpcHeader *headers;
	ProtobufCGrpcOtlpResultFunc on_export;
	void *data;
	Call *call;			/* the export that is going on */
	ProtobufCGrpcOtlpExporterStats stats;
};

struct Call {
	ProtobufCGrpcOtlpExporter *ex;	/* NULL once the exporter is freed */
	ProtobufCGrpcOtlpResultFunc done;
	void *done_data;
	int64_t rejected;
	char message[256];
};

/* ---- the request, from the visitor ---- */

typedef struct {
	Arena *a;
	uint64_t start_ns, now_ns;
	Vec metrics;			/* of Metric * */
	Metric *cur;
	int cur_histogram;
	Vec points;
	int err;
} Build;

static KeyValue *
make_kv(Arena *a, const char *key, const char *value)
{
	KeyValue *kv = aalloc(a, sizeof(*kv));
	AnyValue *av = aalloc(a, sizeof(*av));

	if (kv == NULL || av == NULL)
		return NULL;
	opentelemetry__proto__common__v1__key_value__init(kv);
	opentelemetry__proto__common__v1__any_value__init(av);
	kv->key = astrdup(a, key);
	av->value_case = OPENTELEMETRY__PROTO__COMMON__V1__ANY_VALUE__VALUE_STRING_VALUE;
	av->string_value = astrdup(a, value);
	kv->value = av;
	return kv->key != NULL && av->string_value != NULL ? kv : NULL;
}

static int
make_attributes(Arena *a, size_t n, const ProtobufCGrpcMetricLabel *labels,
		size_t *n_out, KeyValue ***out)
{
	KeyValue **kvs = aalloc(a, (n ? n : 1) * sizeof(*kvs));
	size_t i;

	if (kvs == NULL)
		return -1;
	for (i = 0; i < n; i++)
		if ((kvs[i] = make_kv(a, labels[i].name, labels[i].value)) == NULL)
			return -1;
	*n_out = n;
	*out = kvs;
	return 0;
}

/* the data points of the metric that was open are its own now */
static void
close_metric(Build *b)
{
	Metric *m = b->cur;

	if (m == NULL)
		return;
	if (b->cur_histogram) {
		Histogram *h = m->histogram;

		h->n_data_points = b->points.n;
		h->data_points = (HistogramPoint **) vec_arena(b->a, &b->points);
		if (h->data_points == NULL)
			b->err = 1;
	} else {
		Sum *s = m->sum;

		s->n_data_points = b->points.n;
		s->data_points = (NumberPoint **) vec_arena(b->a, &b->points);
		if (s->data_points == NULL)
			b->err = 1;
	}
	b->points.n = 0;
	b->cur = NULL;
}

static void
build_begin(void *data, const char *name, const char *unit, const char *help, int histogram)
{
	Build *b = data;
	Metric *m;

	close_metric(b);
	if (b->err)
		return;
	m = aalloc(b->a, sizeof(*m));
	if (m == NULL) {
		b->err = 1;
		return;
	}
	opentelemetry__proto__metrics__v1__metric__init(m);
	m->name = astrdup(b->a, name);
	m->unit = astrdup(b->a, unit);
	m->description = astrdup(b->a, help);
	if (histogram) {
		Histogram *h = aalloc(b->a, sizeof(*h));

		if (h == NULL) {
			b->err = 1;
			return;
		}
		opentelemetry__proto__metrics__v1__histogram__init(h);
		h->aggregation_temporality =
			OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
		m->data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_HISTOGRAM;
		m->histogram = h;
	} else {
		Sum *s = aalloc(b->a, sizeof(*s));

		if (s == NULL) {
			b->err = 1;
			return;
		}
		opentelemetry__proto__metrics__v1__sum__init(s);
		s->aggregation_temporality =
			OPENTELEMETRY__PROTO__METRICS__V1__AGGREGATION_TEMPORALITY__AGGREGATION_TEMPORALITY_CUMULATIVE;
		s->is_monotonic = 1;
		m->data_case = OPENTELEMETRY__PROTO__METRICS__V1__METRIC__DATA_SUM;
		m->sum = s;
	}
	if (m->name == NULL || m->unit == NULL || m->description == NULL ||
	    vec_push(&b->metrics, m) != 0) {
		b->err = 1;
		return;
	}
	b->cur = m;
	b->cur_histogram = histogram;
}

static void
build_counter(void *data, size_t n, const ProtobufCGrpcMetricLabel *labels, uint64_t value)
{
	Build *b = data;
	NumberPoint *pt;

	if (b->err || b->cur == NULL)
		return;
	pt = aalloc(b->a, sizeof(*pt));
	if (pt == NULL || vec_push(&b->points, pt) != 0) {
		b->err = 1;
		return;
	}
	opentelemetry__proto__metrics__v1__number_data_point__init(pt);
	pt->start_time_unix_nano = b->start_ns;
	pt->time_unix_nano = b->now_ns;
	pt->value_case = OPENTELEMETRY__PROTO__METRICS__V1__NUMBER_DATA_POINT__VALUE_AS_INT;
	pt->as_int = (int64_t) value;
	if (make_attributes(b->a, n, labels, &pt->n_attributes, &pt->attributes) != 0)
		b->err = 1;
}

static void
build_histogram(void *data, size_t n, const ProtobufCGrpcMetricLabel *labels,
		size_t n_bounds, const double *bounds, const uint64_t *counts,
		uint64_t count, double sum)
{
	Build *b = data;
	HistogramPoint *pt;

	if (b->err || b->cur == NULL)
		return;
	pt = aalloc(b->a, sizeof(*pt));
	if (pt == NULL || vec_push(&b->points, pt) != 0) {
		b->err = 1;
		return;
	}
	opentelemetry__proto__metrics__v1__histogram_data_point__init(pt);
	pt->start_time_unix_nano = b->start_ns;
	pt->time_unix_nano = b->now_ns;
	pt->count = count;
	pt->_sum_case = OPENTELEMETRY__PROTO__METRICS__V1__HISTOGRAM_DATA_POINT___SUM_SUM;
	pt->sum = sum;
	pt->n_bucket_counts = n_bounds + 1;
	pt->bucket_counts = aalloc(b->a, (n_bounds + 1) * sizeof(uint64_t));
	pt->n_explicit_bounds = n_bounds;
	pt->explicit_bounds = aalloc(b->a, (n_bounds ? n_bounds : 1) * sizeof(double));
	if (pt->bucket_counts == NULL || pt->explicit_bounds == NULL ||
	    make_attributes(b->a, n, labels, &pt->n_attributes, &pt->attributes) != 0) {
		b->err = 1;
		return;
	}
	memcpy(pt->bucket_counts, counts, (n_bounds + 1) * sizeof(uint64_t));
	if (n_bounds > 0)
		memcpy(pt->explicit_bounds, bounds, n_bounds * sizeof(double));
}

static uint64_t
realtime_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
}

/* The request for the exporter's registry, in `a` (NULL if memory is short or
 * the registry cannot say). */
static Request *
build_request(ProtobufCGrpcOtlpExporter *ex, Arena *a)
{
	Build b = { .a = a };
	ProtobufCGrpcMetricVisitor v = { &b, build_begin, build_counter, build_histogram };
	Request *req = aalloc(a, sizeof(*req));
	ResourceMetrics *rm = aalloc(a, sizeof(*rm));
	ScopeMetrics *sm = aalloc(a, sizeof(*sm));
	Opentelemetry__Proto__Resource__V1__Resource *res = aalloc(a, sizeof(*res));
	Opentelemetry__Proto__Common__V1__InstrumentationScope *scope = aalloc(a, sizeof(*scope));
	size_t i, n;
	int rv;

	if (req == NULL || rm == NULL || sm == NULL || res == NULL || scope == NULL)
		return NULL;
	b.start_ns = protobuf_c_grpc_prometheus_start_time_unix_nano(ex->registry);
	b.now_ns = realtime_ns();
	rv = protobuf_c_grpc_prometheus_visit_otel(ex->registry, &v);
	close_metric(&b);
	if (rv != 0 || b.err) {
		free(b.metrics.p);
		free(b.points.p);
		return NULL;
	}
	opentelemetry__proto__collector__metrics__v1__export_metrics_service_request__init(req);
	opentelemetry__proto__metrics__v1__resource_metrics__init(rm);
	opentelemetry__proto__metrics__v1__scope_metrics__init(sm);
	opentelemetry__proto__resource__v1__resource__init(res);
	opentelemetry__proto__common__v1__instrumentation_scope__init(scope);
	scope->name = astrdup(a, "protobuf-c-grpc");
	sm->scope = scope;
	sm->n_metrics = b.metrics.n;
	sm->metrics = (Metric **) vec_arena(a, &b.metrics);
	free(b.metrics.p);
	free(b.points.p);
	/* the resource: service.name, the standard ones that are set, then the others */
	n = 1 + (ex->service_namespace != NULL) + (ex->service_instance_id != NULL) +
	    (ex->service_version != NULL) + ex->n_attrs;
	res->attributes = aalloc(a, n * sizeof(*res->attributes));
	if (scope->name == NULL || sm->metrics == NULL || res->attributes == NULL)
		return NULL;
	{
		size_t k = 0;

		res->attributes[k++] = make_kv(a, "service.name", ex->service_name);
		if (ex->service_namespace != NULL)
			res->attributes[k++] = make_kv(a, "service.namespace", ex->service_namespace);
		if (ex->service_instance_id != NULL)
			res->attributes[k++] = make_kv(a, "service.instance.id", ex->service_instance_id);
		if (ex->service_version != NULL)
			res->attributes[k++] = make_kv(a, "service.version", ex->service_version);
		for (i = 0; i < ex->n_attrs; i++)
			res->attributes[k++] = make_kv(a, ex->attrs[i].key, ex->attrs[i].value);
	}
	for (i = 0; i < n; i++)
		if (res->attributes[i] == NULL)
			return NULL;
	res->n_attributes = n;
	rm->resource = res;
	rm->n_scope_metrics = 1;
	rm->scope_metrics = aalloc(a, sizeof(*rm->scope_metrics));
	if (rm->scope_metrics == NULL)
		return NULL;
	rm->scope_metrics[0] = sm;
	req->n_resource_metrics = 1;
	req->resource_metrics = aalloc(a, sizeof(*req->resource_metrics));
	if (req->resource_metrics == NULL)
		return NULL;
	req->resource_metrics[0] = rm;
	return req;
}

/* ---- the call ---- */

static void
export_closure(const Response *rsp, const ProtobufCError *error, void *data)
{
	Call *c = data;

	(void) error;
	if (rsp != NULL && rsp->partial_success != NULL) {
		c->rejected = rsp->partial_success->rejected_data_points;
		if (rsp->partial_success->error_message != NULL)
			snprintf(c->message, sizeof c->message, "%s",
				 rsp->partial_success->error_message);
	}
}

static void
export_status(const ProtobufCGrpcCallStatus *st, void *data)
{
	Call *c = data;
	ProtobufCGrpcOtlpExporter *ex = c->ex;

	if (st->code != PROTOBUF_C_ERROR_OK && st->message != NULL)
		snprintf(c->message, sizeof c->message, "%s", st->message);
	if (ex != NULL) {
		ex->call = NULL;
		ex->stats.last_status = st->code;
		if (st->code == PROTOBUF_C_ERROR_OK) {
			ex->stats.succeeded++;
		} else {
			ex->stats.failed++;
		}
		if (c->rejected > 0)
			ex->stats.rejected_data_points += (uint64_t) c->rejected;
		if (ex->on_export != NULL)
			ex->on_export(ex->data, st->code, c->rejected, c->message);
		if (c->done != NULL)
			c->done(c->done_data, st->code, c->rejected, c->message);
	}
	free(c);
}

int
protobuf_c_grpc_otlp_exporter_flush(ProtobufCGrpcOtlpExporter *ex,
				    ProtobufCGrpcOtlpResultFunc done, void *data)
{
	Arena a = { 0 };
	Request *req;
	Call *c;
	ProtobufCGrpcClientCaller caller;

	if (ex == NULL || ex->call != NULL)
		return -1;
	req = build_request(ex, &a);
	if (req == NULL) {
		arena_free(&a);
		ex->stats.failed++;
		ex->stats.last_status = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		return -1;
	}
	c = calloc(1, sizeof(*c));
	if (c == NULL || protobuf_c_grpc_client_caller_init(&caller, ex->svc) != 0) {
		free(c);
		arena_free(&a);
		return -1;
	}
	c->ex = ex;
	c->done = done;
	c->done_data = data;
	ex->call = c;
	caller.timeout_ms = ex->timeout_ms;
	caller.request_headers = ex->headers;
	caller.n_request_headers = ex->n_headers;
	caller.status = export_status;
	caller.data = c;
	/* the call packs the request as it is made: the arena can go at once */
	opentelemetry__proto__collector__metrics__v1__metrics_service__async_svc__export(
		&caller.service, req, export_closure, c);
	arena_free(&a);
	return 0;
}

static void
exporter_tick(void *data)
{
	ProtobufCGrpcOtlpExporter *ex = data;

	if (ex->call != NULL)
		ex->stats.skipped++;
	else
		(void) protobuf_c_grpc_otlp_exporter_flush(ex, NULL, NULL);
	ex->io->timer_start(ex->io, ex->timer, ex->interval_ms);
}

ProtobufCGrpcOtlpExporterStats
protobuf_c_grpc_otlp_exporter_get_stats(const ProtobufCGrpcOtlpExporter *ex)
{
	return ex->stats;
}

/* ---- new and free ---- */

static void
exporter_release(ProtobufCGrpcOtlpExporter *ex)
{
	size_t i;

	for (i = 0; i < ex->n_attrs; i++) {
		free((char *) ex->attrs[i].key);
		free((char *) ex->attrs[i].value);
	}
	free(ex->attrs);
	for (i = 0; i < ex->n_headers; i++) {
		free((char *) ex->headers[i].name);
		free((char *) ex->headers[i].value);
	}
	free(ex->headers);
	free(ex->service_name);
	free(ex->service_namespace);
	free(ex->service_instance_id);
	free(ex->service_version);
	free(ex);
}

ProtobufCGrpcOtlpExporter *
protobuf_c_grpc_otlp_exporter_try_new(const ProtobufCGrpcOtlpOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcOtlpExporter *ex;
	ProtobufCGrpcClientOptions co;
	size_t i, n;

	if (error != NULL)
		protobuf_c_error_init(error);

	if (options == NULL || options->registry == NULL || options->client == NULL ||
	    options->client->io == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the options need a registry and client options with io");
		return NULL;
	}
	if (!(protobuf_c_grpc_prometheus_styles(options->registry) &
	      PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the registry needs PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL");
		return NULL;		/* it has nothing to export */
	}
	memset(&co, 0, sizeof co);
	n = options->client->struct_size < sizeof co ? options->client->struct_size : sizeof co;
	memcpy(&co, options->client, n);
	co.struct_size = sizeof co;
	if (co.host == NULL)
		co.host = "localhost";
	if (co.port == 0)
		co.port = DEFAULT_PORT;
	ex = calloc(1, sizeof(*ex));
	if (ex == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	ex->registry = options->registry;
	ex->io = co.io;
	ex->interval_ms = options->interval_ms ? options->interval_ms : DEFAULT_INTERVAL_MS;
	ex->timeout_ms = options->timeout_ms ? options->timeout_ms : DEFAULT_TIMEOUT_MS;
	ex->service_name = strdup(options->service_name != NULL ? options->service_name
							       : "unknown_service");
	ex->on_export = options->on_export;
	ex->data = options->data;
	if (ex->service_name == NULL)
		goto fail;
	if (options->struct_size >= offsetof(ProtobufCGrpcOtlpOptions, service_version) + sizeof options->service_version) {
		if ((options->service_namespace != NULL &&
		     (ex->service_namespace = strdup(options->service_namespace)) == NULL) ||
		    (options->service_instance_id != NULL &&
		     (ex->service_instance_id = strdup(options->service_instance_id)) == NULL) ||
		    (options->service_version != NULL &&
		     (ex->service_version = strdup(options->service_version)) == NULL))
			goto fail;
	}
	if (options->n_resource_attributes > 0) {
		ex->attrs = calloc(options->n_resource_attributes, sizeof(*ex->attrs));
		if (ex->attrs == NULL)
			goto fail;
		for (i = 0; i < options->n_resource_attributes; i++) {
			ex->attrs[i].key = strdup(options->resource_attributes[i].key);
			ex->attrs[i].value = strdup(options->resource_attributes[i].value);
			ex->n_attrs = i + 1;
			if (ex->attrs[i].key == NULL || ex->attrs[i].value == NULL)
				goto fail;
			/* a key that a field of the options says already */
			if ((ex->service_namespace != NULL && strcmp(ex->attrs[i].key, "service.namespace") == 0) ||
			    (ex->service_instance_id != NULL && strcmp(ex->attrs[i].key, "service.instance.id") == 0) ||
			    (ex->service_version != NULL && strcmp(ex->attrs[i].key, "service.version") == 0))
				goto fail;
		}
	}
	if (options->n_headers > 0) {
		ex->headers = calloc(options->n_headers, sizeof(*ex->headers));
		if (ex->headers == NULL)
			goto fail;
		for (i = 0; i < options->n_headers; i++) {
			ex->headers[i].name = strdup(options->headers[i].name);
			ex->headers[i].value = strdup(options->headers[i].value);
			ex->n_headers = i + 1;
			if (ex->headers[i].name == NULL || ex->headers[i].value == NULL)
				goto fail;
		}
	}
	ex->client = protobuf_c_grpc_client_try_new(&co, error);
	if (ex->client == NULL)
		goto fail;
	ex->svc = protobuf_c_grpc_client_try_add_service(ex->client,
		&opentelemetry__proto__collector__metrics__v1__metrics_service__svc_descriptor,
		NULL, error);
	if (ex->svc == NULL)
		goto fail_client;
	if (ex->io->ref != NULL) {
		ex->io->ref(ex->io);
		ex->took_ref = 1;
	}
	ex->timer = ex->io->timer_new(ex->io, exporter_tick, ex);
	if (ex->timer == NULL) {
		if (ex->took_ref && ex->io->destroy != NULL)
			ex->io->destroy(ex->io);
		goto fail_client;
	}
	ex->io->timer_start(ex->io, ex->timer, ex->interval_ms);
	return ex;
fail_client:
	protobuf_c_grpc_client_free(ex->client);
fail:
	if (error != NULL && error->code == PROTOBUF_C_ERROR_OK)
		protobuf_c_grpc__error_set(error,
			PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad resource attributes or headers, or out of memory");
	exporter_release(ex);
	return NULL;
}

ProtobufCGrpcOtlpExporter *
protobuf_c_grpc_otlp_exporter_new(const ProtobufCGrpcOtlpOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcOtlpExporter *made =
		protobuf_c_grpc_otlp_exporter_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("otlp_exporter_new", &error);
	return made;
}

void
protobuf_c_grpc_otlp_exporter_free(ProtobufCGrpcOtlpExporter *ex)
{
	if (ex == NULL)
		return;
	ex->io->timer_free(ex->io, ex->timer);
	if (ex->call != NULL)
		ex->call->ex = NULL;	/* its status will come, to nobody */
	protobuf_c_grpc_client_free(ex->client);
	if (ex->took_ref && ex->io->destroy != NULL)
		ex->io->destroy(ex->io);
	exporter_release(ex);
}
