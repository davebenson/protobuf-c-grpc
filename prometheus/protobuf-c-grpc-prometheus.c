/*
 * Prometheus metrics: a stats updater that wraps the default one (so that the
 * usual snapshots work) and counts into a registry shared by servers and
 * clients; the text format; and a small HTTP/1.1 endpoint.
 */
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "protobuf-c-grpc/protobuf-c-grpc-svc.h"

#define N_CODES 17		/* gRPC status codes 0..16 */

typedef _Atomic uint64_t Counter;

typedef struct Method {
	const ProtobufCSvcMethodDescriptor *desc;
	const char *type;
	Counter started, msg_in, msg_out, count, sum_ns;
	Counter codes[N_CODES];
	Counter *buckets;		/* n_bounds + 1: the last is +Inf */
	/* message sizes: [0] received, [1] sent */
	Counter *size_buckets[2];	/* n_size_bounds + 1 each */
	Counter size_count[2], size_sum[2], wire_sum[2];
	/* what the wrapped updater gave for this method (a stock updater's cookie
	 * is the same for every call of a method) */
	_Atomic(void *) inner_cookie;
} Method;

typedef struct ServiceEntry {
	const ProtobufCSvcDescriptor *svc;
	Method *methods;
	struct ServiceEntry *next;
} ServiceEntry;

typedef struct {
	ServiceEntry *head, *tail;
	Counter opened, closed, connect_failed;
} Role;

enum { ROLE_SERVER = 0, ROLE_CLIENT = 1 };

struct ProtobufCGrpcPrometheus {
	ProtobufCGrpcStatsUpdaterFactory factory;	/* must be first */
	pthread_mutex_t mu;		/* the lists of services */
	double *bounds;
	size_t n_bounds;
	double *size_bounds;
	size_t n_size_bounds;
	Role role[2];
};

static const double default_bounds[] = {
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 };
static const double default_size_bounds[] = {
	64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304 };

/* ---- the registry ---- */

static const char *
method_type(const ProtobufCSvcMethodDescriptor *m)
{
	int in = (m->flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) != 0;
	int out = (m->flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) != 0;

	return in ? (out ? "bidi_stream" : "client_stream")
		  : (out ? "server_stream" : "unary");
}

/* The entry of a service in a role; made if there is none. Caller has the lock. */
static ServiceEntry *
entry_find_or_add(ProtobufCGrpcPrometheus *p, Role *role,
		  const ProtobufCSvcDescriptor *svc)
{
	ServiceEntry *e;
	unsigned i;

	for (e = role->head; e != NULL; e = e->next)
		if (e->svc == svc)
			return e;
	e = calloc(1, sizeof(*e));
	if (e == NULL)
		return NULL;
	e->svc = svc;
	e->methods = calloc(svc->n_methods ? svc->n_methods : 1, sizeof(Method));
	if (e->methods == NULL) {
		free(e);
		return NULL;
	}
	for (i = 0; i < svc->n_methods; i++) {
		Method *m = &e->methods[i];

		m->desc = &svc->methods[i];
		m->type = method_type(m->desc);
		m->buckets = calloc(p->n_bounds + 1, sizeof(Counter));
		m->size_buckets[0] = calloc(2 * (p->n_size_bounds + 1), sizeof(Counter));
		if (m->buckets == NULL || m->size_buckets[0] == NULL) {
			free(m->buckets);
			free(m->size_buckets[0]);
			while (i-- > 0) {
				free(e->methods[i].buckets);
				free(e->methods[i].size_buckets[0]);
			}
			free(e->methods);
			free(e);
			return NULL;
		}
		m->size_buckets[1] = m->size_buckets[0] + p->n_size_bounds + 1;
	}
	if (role->tail != NULL)
		role->tail->next = e;
	else
		role->head = e;
	role->tail = e;
	return e;
}

/* A copy of bounds that ascend, or NULL */
static double *
copy_bounds(const double *b, size_t n)
{
	double *copy;
	size_t i;

	for (i = 0; i < n; i++)
		if (!isfinite(b[i]) || (i > 0 && !(b[i] > b[i - 1])))
			return NULL;
	copy = malloc((n ? n : 1) * sizeof(double));
	if (copy != NULL)
		memcpy(copy, b, n * sizeof(double));
	return copy;
}

ProtobufCGrpcPrometheus *
protobuf_c_grpc_prometheus_new(const ProtobufCGrpcPrometheusOptions *options)
{
	ProtobufCGrpcPrometheus *p = calloc(1, sizeof(*p));
	const double *b = default_bounds, *sb = default_size_bounds;
	size_t n = sizeof default_bounds / sizeof default_bounds[0];
	size_t sn = sizeof default_size_bounds / sizeof default_size_bounds[0];

	if (p == NULL)
		return NULL;
	if (options != NULL && (options->buckets != NULL || options->n_buckets > 0)) {
		b = options->buckets;
		n = options->n_buckets;
	}
	if (options != NULL && (options->size_buckets != NULL || options->n_size_buckets > 0)) {
		sb = options->size_buckets;
		sn = options->n_size_buckets;
	}
	p->bounds = copy_bounds(b, n);
	p->size_bounds = copy_bounds(sb, sn);
	if (p->bounds == NULL || p->size_bounds == NULL ||
	    pthread_mutex_init(&p->mu, NULL) != 0) {
		free(p->bounds);
		free(p->size_bounds);
		free(p);
		return NULL;
	}
	p->n_bounds = n;
	p->n_size_bounds = sn;
	return p;
}

void
protobuf_c_grpc_prometheus_free(ProtobufCGrpcPrometheus *p)
{
	int r;

	if (p == NULL)
		return;
	for (r = 0; r < 2; r++) {
		ServiceEntry *e = p->role[r].head;

		while (e != NULL) {
			ServiceEntry *next = e->next;
			unsigned i;

			for (i = 0; i < e->svc->n_methods; i++) {
				free(e->methods[i].buckets);
				free(e->methods[i].size_buckets[0]);	/* both */
			}
			free(e->methods);
			free(e);
			e = next;
		}
	}
	pthread_mutex_destroy(&p->mu);
	free(p->bounds);
	free(p->size_bounds);
	free(p);
}

/* ---- the updater: one block per server or client ---- */

typedef struct {
	ProtobufCGrpcPrometheus *prom;
	Role *role;
	ProtobufCGrpcStatsUpdater *inner;
	const ProtobufCSvcDescriptor *last_svc;		/* of this thread's calls */
	ServiceEntry *last_entry;
} Common;

typedef struct {
	Common c;
	union {		/* the updater's members are at the start of both */
		ProtobufCGrpcServerStatsUpdater server;
		ProtobufCGrpcClientStatsUpdater client;
	} u;
} Block;

#define COMMON(self) (&((Block *) ((char *) (self) - offsetof(Block, u)))->c)

static Method *
method_of(Common *c, const ProtobufCSvcDescriptor *svc, unsigned index)
{
	if (svc != c->last_svc || c->last_entry == NULL) {
		ServiceEntry *e;

		pthread_mutex_lock(&c->prom->mu);
		e = entry_find_or_add(c->prom, c->role, svc);
		pthread_mutex_unlock(&c->prom->mu);
		if (e == NULL)
			return NULL;
		c->last_svc = svc;
		c->last_entry = e;
	}
	return &c->last_entry->methods[index];
}

static void *
pu_start(ProtobufCGrpcStatsUpdater *self, const ProtobufCSvcDescriptor *svc,
	 unsigned index)
{
	Common *c = COMMON(self);
	Method *m = method_of(c, svc, index);
	void *ic;

	if (m == NULL)
		return NULL;	/* out of memory: this call is not counted at all */
	ic = c->inner->method_start(c->inner, svc, index);
	atomic_store_explicit(&m->inner_cookie, ic, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->started, 1, memory_order_relaxed);
	return m;
}

static void *
inner_cookie(Method *m)
{
	return atomic_load_explicit(&m->inner_cookie, memory_order_relaxed);
}

static void
pu_input(ProtobufCGrpcStatsUpdater *self, void *cookie)
{
	Common *c = COMMON(self);
	Method *m = cookie;

	if (m == NULL)
		return;
	atomic_fetch_add_explicit(&m->msg_in, 1, memory_order_relaxed);
	c->inner->method_input(c->inner, inner_cookie(m));
}

static void
pu_output(ProtobufCGrpcStatsUpdater *self, void *cookie)
{
	Common *c = COMMON(self);
	Method *m = cookie;

	if (m == NULL)
		return;
	atomic_fetch_add_explicit(&m->msg_out, 1, memory_order_relaxed);
	c->inner->method_output(c->inner, inner_cookie(m));
}

static void
pu_end(ProtobufCGrpcStatsUpdater *self, void *cookie, ProtobufCErrorCode status)
{
	Common *c = COMMON(self);
	Method *m = cookie;
	unsigned code = (unsigned) status < N_CODES ? (unsigned) status
						     : PROTOBUF_C_ERROR_UNKNOWN;

	if (m == NULL)
		return;
	atomic_fetch_add_explicit(&m->codes[code], 1, memory_order_relaxed);
	c->inner->method_end(c->inner, inner_cookie(m), status);
}

static void
pu_duration(ProtobufCGrpcStatsUpdater *self, void *cookie,
	    ProtobufCErrorCode status, uint64_t ns)
{
	Common *c = COMMON(self);
	Method *m = cookie;
	double seconds = (double) ns / 1e9;
	size_t i;

	if (m == NULL)
		return;
	for (i = 0; i < c->prom->n_bounds; i++)
		if (seconds <= c->prom->bounds[i])
			break;
	atomic_fetch_add_explicit(&m->buckets[i], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->sum_ns, ns, memory_order_relaxed);
	if (c->inner->method_finished_duration != NULL)
		c->inner->method_finished_duration(c->inner, inner_cookie(m), status, ns);
}

static void
observe_size(Common *c, Method *m, int dir, size_t bytes, size_t wire)
{
	size_t i;

	for (i = 0; i < c->prom->n_size_bounds; i++)
		if ((double) bytes <= c->prom->size_bounds[i])
			break;
	atomic_fetch_add_explicit(&m->size_buckets[dir][i], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->size_count[dir], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->size_sum[dir], bytes, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->wire_sum[dir], wire, memory_order_relaxed);
}

static void
pu_input_size(ProtobufCGrpcStatsUpdater *self, void *cookie, size_t bytes, size_t wire)
{
	Common *c = COMMON(self);
	Method *m = cookie;

	if (m == NULL)
		return;
	observe_size(c, m, 0, bytes, wire);
	if (c->inner->method_input_size != NULL)
		c->inner->method_input_size(c->inner, inner_cookie(m), bytes, wire);
}

static void
pu_output_size(ProtobufCGrpcStatsUpdater *self, void *cookie, size_t bytes, size_t wire)
{
	Common *c = COMMON(self);
	Method *m = cookie;

	if (m == NULL)
		return;
	observe_size(c, m, 1, bytes, wire);
	if (c->inner->method_output_size != NULL)
		c->inner->method_output_size(c->inner, inner_cookie(m), bytes, wire);
}

static int
pu_service_added(ProtobufCGrpcStatsUpdater *self, const ProtobufCSvcDescriptor *svc)
{
	Common *c = COMMON(self);
	ServiceEntry *e;

	pthread_mutex_lock(&c->prom->mu);
	e = entry_find_or_add(c->prom, c->role, svc);
	pthread_mutex_unlock(&c->prom->mu);
	if (e == NULL)
		return -1;
	return c->inner->service_added(c->inner, svc);
}

static ProtobufCGrpcStats *
pu_get_stats(ProtobufCGrpcStatsUpdater *self)
{
	Common *c = COMMON(self);

	return c->inner->get_stats(c->inner);
}

static void
pu_free_stats(ProtobufCGrpcStatsUpdater *self, ProtobufCGrpcStats *s)
{
	Common *c = COMMON(self);

	c->inner->free_stats(c->inner, s);
}

static void
pu_destroy(ProtobufCGrpcStatsUpdater *self)
{
	Common *c = COMMON(self);

	if (c->inner->destroy != NULL)
		c->inner->destroy(c->inner);
	free(c);	/* the Block starts with its Common */
}

static void
pu_server_opened(ProtobufCGrpcServerStatsUpdater *self)
{
	Common *c = COMMON(self);

	atomic_fetch_add_explicit(&c->role->opened, 1, memory_order_relaxed);
	((ProtobufCGrpcServerStatsUpdater *) c->inner)->connection_opened(
		(ProtobufCGrpcServerStatsUpdater *) c->inner);
}

static void
pu_server_closed(ProtobufCGrpcServerStatsUpdater *self)
{
	Common *c = COMMON(self);

	atomic_fetch_add_explicit(&c->role->closed, 1, memory_order_relaxed);
	((ProtobufCGrpcServerStatsUpdater *) c->inner)->connection_closed(
		(ProtobufCGrpcServerStatsUpdater *) c->inner);
}

static void
pu_client_opened(ProtobufCGrpcClientStatsUpdater *self)
{
	Common *c = COMMON(self);

	atomic_fetch_add_explicit(&c->role->opened, 1, memory_order_relaxed);
	((ProtobufCGrpcClientStatsUpdater *) c->inner)->connection_opened(
		(ProtobufCGrpcClientStatsUpdater *) c->inner);
}

static void
pu_client_closed(ProtobufCGrpcClientStatsUpdater *self)
{
	Common *c = COMMON(self);

	atomic_fetch_add_explicit(&c->role->closed, 1, memory_order_relaxed);
	((ProtobufCGrpcClientStatsUpdater *) c->inner)->connection_closed(
		(ProtobufCGrpcClientStatsUpdater *) c->inner);
}

static void
pu_client_failed(ProtobufCGrpcClientStatsUpdater *self)
{
	Common *c = COMMON(self);

	atomic_fetch_add_explicit(&c->role->connect_failed, 1, memory_order_relaxed);
	((ProtobufCGrpcClientStatsUpdater *) c->inner)->connect_failed(
		(ProtobufCGrpcClientStatsUpdater *) c->inner);
}

static void
fill_base(ProtobufCGrpcStatsUpdater *b)
{
	b->method_start = pu_start;
	b->method_input = pu_input;
	b->method_output = pu_output;
	b->method_end = pu_end;
	b->service_added = pu_service_added;
	b->get_stats = pu_get_stats;
	b->free_stats = pu_free_stats;
	b->destroy = pu_destroy;
	b->method_finished_duration = pu_duration;
	b->method_input_size = pu_input_size;
	b->method_output_size = pu_output_size;
}

static ProtobufCGrpcServerStatsUpdater *
pf_new_server(ProtobufCGrpcStatsUpdaterFactory *self)
{
	ProtobufCGrpcPrometheus *p = (ProtobufCGrpcPrometheus *) self;
	ProtobufCGrpcServerStatsUpdater *inner =
		protobuf_c_grpc_stats_factory_default_timed()->new_server(
			protobuf_c_grpc_stats_factory_default_timed());
	Block *b;

	if (inner == NULL)
		return NULL;
	b = calloc(1, sizeof(*b));
	if (b == NULL) {
		if (inner->base.destroy != NULL)
			inner->base.destroy(&inner->base);
		return NULL;
	}
	b->c.prom = p;
	b->c.role = &p->role[ROLE_SERVER];
	b->c.inner = &inner->base;
	fill_base(&b->u.server.base);
	b->u.server.connection_opened = pu_server_opened;
	b->u.server.connection_closed = pu_server_closed;
	return &b->u.server;
}

static ProtobufCGrpcClientStatsUpdater *
pf_new_client(ProtobufCGrpcStatsUpdaterFactory *self)
{
	ProtobufCGrpcPrometheus *p = (ProtobufCGrpcPrometheus *) self;
	ProtobufCGrpcClientStatsUpdater *inner =
		protobuf_c_grpc_stats_factory_default_timed()->new_client(
			protobuf_c_grpc_stats_factory_default_timed());
	Block *b;

	if (inner == NULL)
		return NULL;
	b = calloc(1, sizeof(*b));
	if (b == NULL) {
		if (inner->base.destroy != NULL)
			inner->base.destroy(&inner->base);
		return NULL;
	}
	b->c.prom = p;
	b->c.role = &p->role[ROLE_CLIENT];
	b->c.inner = &inner->base;
	fill_base(&b->u.client.base);
	b->u.client.connection_opened = pu_client_opened;
	b->u.client.connection_closed = pu_client_closed;
	b->u.client.connect_failed = pu_client_failed;
	return &b->u.client;
}

ProtobufCGrpcStatsUpdaterFactory *
protobuf_c_grpc_prometheus_factory(ProtobufCGrpcPrometheus *p)
{
	p->factory.name = "prometheus";
	p->factory.new_client = pf_new_client;
	p->factory.new_server = pf_new_server;
	return &p->factory;
}

/* ---- the text format ---- */

typedef struct {
	char *p;
	size_t n, cap;
	int oom;
} Buf;

static void
buf_put(Buf *b, const char *s, size_t n)
{
	if (b->oom)
		return;
	if (b->n + n + 1 > b->cap) {
		size_t cap = (b->n + n + 1) * 2;
		char *q = realloc(b->p, cap);

		if (q == NULL) {
			b->oom = 1;
			return;
		}
		b->p = q;
		b->cap = cap;
	}
	memcpy(b->p + b->n, s, n);
	b->n += n;
	b->p[b->n] = 0;
}

static void
buf_str(Buf *b, const char *s)
{
	buf_put(b, s, strlen(s));
}

static void
buf_printf(Buf *b, const char *fmt, ...)
{
	char tmp[256], *big = NULL;
	va_list ap, ap2;
	int n;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	n = vsnprintf(tmp, sizeof tmp, fmt, ap);
	va_end(ap);
	if (n >= 0 && (size_t) n < sizeof tmp) {
		buf_put(b, tmp, (size_t) n);
	} else if (n >= 0 && (big = malloc((size_t) n + 1)) != NULL) {
		vsnprintf(big, (size_t) n + 1, fmt, ap2);
		buf_put(b, big, (size_t) n);
		free(big);
	} else {
		b->oom = 1;
	}
	va_end(ap2);
}

/* a label value: backslash, double quote and newline are escaped */
static void
buf_label_value(Buf *b, const char *s)
{
	for (; *s != 0; s++) {
		if (*s == '\\')
			buf_str(b, "\\\\");
		else if (*s == '"')
			buf_str(b, "\\\"");
		else if (*s == '\n')
			buf_str(b, "\\n");
		else
			buf_put(b, s, 1);
	}
}

/* NAME SUFFIX{grpc_type="..",grpc_service="..",grpc_method=".." (not closed) */
static void
sample_head(Buf *b, const char *name, const char *suffix,
	    const ProtobufCSvcDescriptor *svc, const Method *m)
{
	buf_str(b, name);
	buf_str(b, suffix);
	buf_str(b, "{grpc_type=\"");
	buf_str(b, m->type);
	buf_str(b, "\",grpc_service=\"");
	buf_label_value(b, svc->name != NULL ? svc->name : "");
	buf_str(b, "\",grpc_method=\"");
	buf_label_value(b, m->desc->name != NULL ? m->desc->name : "");
	buf_str(b, "\"");
}

static uint64_t
load(const Counter *c)
{
	return (uint64_t) atomic_load_explicit((Counter *) c, memory_order_relaxed);
}

static void
family(Buf *b, const char *name, const char *type, const char *help)
{
	buf_printf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, type);
}

/* the samples of one method of a histogram: cumulative buckets, +Inf, sum, count */
static void
emit_histogram(Buf *b, const char *name, const double *bounds, size_t n_bounds,
	       const Counter *buckets, uint64_t count, double sum,
	       const ProtobufCSvcDescriptor *svc, const Method *m)
{
	uint64_t cum = 0;
	size_t k;

	for (k = 0; k <= n_bounds; k++) {
		cum += load(&buckets[k]);
		sample_head(b, name, "_bucket", svc, m);
		if (k < n_bounds)
			buf_printf(b, ",le=\"%g\"} %llu\n", bounds[k], (unsigned long long) cum);
		else
			buf_printf(b, ",le=\"+Inf\"} %llu\n", (unsigned long long) cum);
	}
	sample_head(b, name, "_sum", svc, m);
	buf_printf(b, "} %.9g\n", sum);
	sample_head(b, name, "_count", svc, m);
	buf_printf(b, "} %llu\n", (unsigned long long) count);
}

/* what is said of each method, in this order */
typedef enum {
	F_STARTED, F_HANDLED, F_MSG_RECEIVED, F_MSG_SENT, F_SECONDS,
	F_RECEIVED_BYTES, F_SENT_BYTES, F_RECEIVED_WIRE, F_SENT_WIRE, N_FAMILIES
} FamilyId;

static const char *const family_suffix[N_FAMILIES] = {
	"started_total", "handled_total", "msg_received_total", "msg_sent_total",
	"handling_seconds", "msg_received_bytes", "msg_sent_bytes",
	"msg_received_wire_bytes_total", "msg_sent_wire_bytes_total"
};

static void
render_role(Buf *b, ProtobufCGrpcPrometheus *p, int which)
{
	Role *role = &p->role[which];
	const char *who = which == ROLE_SERVER ? "server" : "client";
	const char *in_what = which == ROLE_SERVER ? "requests" : "responses";
	const char *out_what = which == ROLE_SERVER ? "responses" : "requests";
	char name[96], help[200];
	ServiceEntry *e;
	unsigned i;
	int f;

	if (role->head == NULL && load(&role->opened) == 0 &&
	    load(&role->closed) == 0 && load(&role->connect_failed) == 0)
		return;
	for (f = 0; role->head != NULL && f < N_FAMILIES; f++) {
		int hist = f == F_SECONDS || f == F_RECEIVED_BYTES || f == F_SENT_BYTES;

		snprintf(name, sizeof name, "grpc_%s_%s", who, family_suffix[f]);
		switch (f) {
		case F_STARTED:
			snprintf(help, sizeof help, "Total number of RPCs started on the %s.", who);
			break;
		case F_HANDLED:
			snprintf(help, sizeof help, "Total number of RPCs completed on the %s, regardless of success or failure.", who);
			break;
		case F_MSG_RECEIVED:
			snprintf(help, sizeof help, "Total number of messages received on the %s (%s).", who, in_what);
			break;
		case F_MSG_SENT:
			snprintf(help, sizeof help, "Total number of messages sent by the %s (%s).", who, out_what);
			break;
		case F_SECONDS:
			snprintf(help, sizeof help, "Histogram of response latency (seconds) of RPCs on the %s.", who);
			break;
		case F_RECEIVED_BYTES:
			snprintf(help, sizeof help, "Histogram of the sizes in bytes of the messages received by the %s (%s), as protobuf, after decompression.", who, in_what);
			break;
		case F_SENT_BYTES:
			snprintf(help, sizeof help, "Histogram of the sizes in bytes of the messages sent by the %s (%s), as protobuf, before compression.", who, out_what);
			break;
		case F_RECEIVED_WIRE:
			snprintf(help, sizeof help, "Total bytes of messages received by the %s (%s) as they came: compressed if they were, without the 5 bytes of framing.", who, in_what);
			break;
		default:
			snprintf(help, sizeof help, "Total bytes of messages sent by the %s (%s) as they went: compressed if they were, without the 5 bytes of framing.", who, out_what);
			break;
		}
		family(b, name, hist ? "histogram" : "counter", help);
		for (e = role->head; e != NULL; e = e->next) {
			for (i = 0; i < e->svc->n_methods; i++) {
				Method *m = &e->methods[i];
				unsigned code;

				switch (f) {
				case F_HANDLED:
					for (code = 0; code < N_CODES; code++) {
						uint64_t v = load(&m->codes[code]);

						if (v == 0 && code != 0)
							continue;
						sample_head(b, name, "", e->svc, m);
						buf_printf(b, ",grpc_code=\"%s\"} %llu\n",
							   protobuf_c_grpc_status_name((ProtobufCErrorCode) code),
							   (unsigned long long) v);
					}
					break;
				case F_SECONDS:
					emit_histogram(b, name, p->bounds, p->n_bounds, m->buckets,
						       load(&m->count), (double) load(&m->sum_ns) / 1e9,
						       e->svc, m);
					break;
				case F_RECEIVED_BYTES:
				case F_SENT_BYTES: {
					int dir = f == F_SENT_BYTES;

					emit_histogram(b, name, p->size_bounds, p->n_size_bounds,
						       m->size_buckets[dir], load(&m->size_count[dir]),
						       (double) load(&m->size_sum[dir]), e->svc, m);
					break;
				}
				default: {
					const Counter *c = f == F_STARTED ? &m->started
						: f == F_MSG_RECEIVED ? &m->msg_in
						: f == F_MSG_SENT ? &m->msg_out
						: f == F_RECEIVED_WIRE ? &m->wire_sum[0]
						: &m->wire_sum[1];

					sample_head(b, name, "", e->svc, m);
					buf_printf(b, "} %llu\n", (unsigned long long) load(c));
					break;
				}
				}
			}
		}
	}
	snprintf(name, sizeof name, "grpc_%s_connections_opened_total", who);
	snprintf(help, sizeof help, "Total number of connections %s.",
		 which == ROLE_SERVER ? "accepted by the server" : "made by the client");
	family(b, name, "counter", help);
	buf_printf(b, "%s %llu\n", name, (unsigned long long) load(&role->opened));
	snprintf(name, sizeof name, "grpc_%s_connections_closed_total", who);
	snprintf(help, sizeof help, "Total number of connections of the %s that ended.", who);
	family(b, name, "counter", help);
	buf_printf(b, "%s %llu\n", name, (unsigned long long) load(&role->closed));
	if (which == ROLE_CLIENT) {
		family(b, "grpc_client_connect_failures_total", "counter",
		       "Total number of connection attempts of the client that failed or timed out.");
		buf_printf(b, "grpc_client_connect_failures_total %llu\n",
			   (unsigned long long) load(&role->connect_failed));
	}
}

char *
protobuf_c_grpc_prometheus_render(ProtobufCGrpcPrometheus *p)
{
	Buf b = {0};

	pthread_mutex_lock(&p->mu);
	render_role(&b, p, ROLE_SERVER);
	render_role(&b, p, ROLE_CLIENT);
	pthread_mutex_unlock(&p->mu);
	if (b.oom) {
		free(b.p);
		return NULL;
	}
	if (b.p == NULL)
		return calloc(1, 1);
	return b.p;
}

/* ---- the HTTP endpoint ---- */

#define REQUEST_MAX 8192
#define IDLE_MS 10000

typedef struct HConn HConn;

struct ProtobufCGrpcPrometheusEndpoint {
	ProtobufCGrpcPrometheus *prom;
	ProtobufCGrpcIoSystem *io;
	void *listener;
	char *path;
	int took_ref;
	bool dead;			/* freed by the user; goes with its last connection */
	HConn *conns;
};

struct HConn {
	ProtobufCGrpcPrometheusEndpoint *ep;
	ProtobufCGrpcIoSystem *io;
	void *stream, *timer;
	char buf[REQUEST_MAX];
	size_t n;
	bool answered, closing;
	HConn *prev, *next;
};

static void
hconn_close(HConn *h)
{
	if (h->closing)
		return;
	h->closing = true;
	h->io->timer_stop(h->io, h->timer);
	h->io->stream_close(h->io, h->stream);
}

static void
hconn_idle(void *data)
{
	hconn_close(data);
}

static void
hconn_answer(HConn *h, const char *status, const char *extra, const char *ctype,
	     const char *body, size_t body_len, bool with_body)
{
	char head[512];
	int n = snprintf(head, sizeof head,
			 "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
			 "Connection: close\r\n%s\r\n",
			 status, ctype, body_len, extra);

	if (n < 0 || (size_t) n >= sizeof head) {
		hconn_close(h);
		return;
	}
	h->answered = true;
	if (h->io->stream_write(h->io, h->stream, (const uint8_t *) head, (size_t) n) != 0 ||
	    (with_body && body_len > 0 &&
	     h->io->stream_write(h->io, h->stream, (const uint8_t *) body, body_len) != 0)) {
		hconn_close(h);
		return;
	}
	/* the client closes (it was told to); if it does not, the timer does */
	h->io->timer_start(h->io, h->timer, 2000);
}

static void
hconn_request(HConn *h, size_t head_len)
{
	char *line_end = memchr(h->buf, '\r', head_len);
	char method[16], target[1024];
	char *q;

	h->buf[head_len > 0 ? head_len - 1 : 0] = 0;
	if (line_end == NULL || sscanf(h->buf, "%15s %1023s", method, target) != 2) {
		hconn_answer(h, "400 Bad Request", "", "text/plain", "bad request\n", 12, true);
		return;
	}
	q = strchr(target, '?');
	if (q != NULL)
		*q = 0;
	if (strcmp(target, h->ep->path) != 0) {
		hconn_answer(h, "404 Not Found", "", "text/plain", "not found\n", 10, true);
		return;
	}
	if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
		hconn_answer(h, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "text/plain",
			     "method not allowed\n", 19, true);
		return;
	}
	{
		char *text = protobuf_c_grpc_prometheus_render(h->ep->prom);

		if (text == NULL) {
			hconn_answer(h, "500 Internal Server Error", "", "text/plain",
				     "out of memory\n", 14, true);
			return;
		}
		hconn_answer(h, "200 OK", "", "text/plain; version=0.0.4; charset=utf-8",
			     text, strlen(text), strcmp(method, "HEAD") != 0);
		free(text);
	}
}

static void
hconn_received(void *data, const uint8_t *bytes, size_t len)
{
	HConn *h = data;
	size_t i;

	if (h->closing || h->answered)
		return;		/* one request per connection */
	if (len > REQUEST_MAX - h->n)
		len = REQUEST_MAX - h->n;
	memcpy(h->buf + h->n, bytes, len);
	h->n += len;
	for (i = 3; i < h->n; i++)
		if (memcmp(h->buf + i - 3, "\r\n\r\n", 4) == 0) {
			hconn_request(h, i + 1);
			return;
		}
	if (h->n >= REQUEST_MAX)
		hconn_answer(h, "431 Request Header Fields Too Large", "", "text/plain",
			     "too large\n", 10, true);
}

static void
hconn_eof(void *data, int error)
{
	(void) error;
	hconn_close(data);
}

static void endpoint_finish(ProtobufCGrpcPrometheusEndpoint *ep);

static void
hconn_closed(void *data)
{
	HConn *h = data;
	ProtobufCGrpcPrometheusEndpoint *ep = h->ep;

	if (h->prev != NULL)
		h->prev->next = h->next;
	else
		ep->conns = h->next;
	if (h->next != NULL)
		h->next->prev = h->prev;
	h->io->timer_free(h->io, h->timer);
	free(h);
	if (ep->dead && ep->conns == NULL)
		endpoint_finish(ep);
}

static void
endpoint_accepted(void *data, void *stream)
{
	ProtobufCGrpcPrometheusEndpoint *ep = data;
	ProtobufCGrpcIoHandler handler;
	HConn *h = calloc(1, sizeof(*h));

	if (h == NULL) {
		ep->io->stream_close(ep->io, stream);
		return;
	}
	h->ep = ep;
	h->io = ep->io;
	h->stream = stream;
	h->timer = ep->io->timer_new(ep->io, hconn_idle, h);
	memset(&handler, 0, sizeof handler);
	handler.received = hconn_received;
	handler.eof = hconn_eof;
	handler.closed = hconn_closed;
	handler.data = h;
	if (h->timer == NULL ||
	    ep->io->stream_start(ep->io, stream, &handler) != 0) {
		if (h->timer != NULL)
			ep->io->timer_free(ep->io, h->timer);
		ep->io->stream_close(ep->io, stream);	/* never started: just released */
		free(h);
		return;
	}
	h->next = ep->conns;
	if (ep->conns != NULL)
		ep->conns->prev = h;
	ep->conns = h;
	ep->io->timer_start(ep->io, h->timer, IDLE_MS);
}

ProtobufCGrpcPrometheusEndpoint *
protobuf_c_grpc_prometheus_listen(ProtobufCGrpcPrometheus *prom,
				  ProtobufCGrpcIoSystem *io, const char *host,
				  unsigned port, const char *path)
{
	ProtobufCGrpcPrometheusEndpoint *ep = calloc(1, sizeof(*ep));

	if (ep == NULL)
		return NULL;
	ep->prom = prom;
	ep->io = io;
	ep->path = strdup(path != NULL ? path : "/metrics");
	if (ep->path == NULL) {
		free(ep);
		return NULL;
	}
	if (io->listen(io, host, port, endpoint_accepted, ep, &ep->listener) != 0) {
		free(ep->path);
		free(ep);
		return NULL;
	}
	if (io->ref != NULL) {
		io->ref(io);
		ep->took_ref = 1;
	}
	return ep;
}

/* the endpoint, and its reference to the I/O system, go with the last connection */
static void
endpoint_finish(ProtobufCGrpcPrometheusEndpoint *ep)
{
	ProtobufCGrpcIoSystem *io = ep->io;

	free(ep->path);
	if (ep->took_ref && io->destroy != NULL)
		io->destroy(io);
	free(ep);
}

void
protobuf_c_grpc_prometheus_endpoint_free(ProtobufCGrpcPrometheusEndpoint *ep)
{
	HConn *h, *next;

	if (ep == NULL)
		return;
	ep->dead = true;
	ep->io->unlisten(ep->io, ep->listener);
	if (ep->conns == NULL) {
		endpoint_finish(ep);
		return;
	}
	for (h = ep->conns; h != NULL; h = next) {
		next = h->next;
		hconn_close(h);
	}
}
