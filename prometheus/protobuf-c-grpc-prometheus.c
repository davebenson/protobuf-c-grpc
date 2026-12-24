/*
 * Prometheus metrics: a stats observer that wraps the default one (so that the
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
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "protobuf-c-grpc/protobuf-c-grpc-svc.h"

#define N_CODES 17		/* gRPC status codes 0..16 */

typedef _Atomic uint64_t Counter;

typedef struct Method {
	const ProtobufCSvcMethodDescriptor *desc;
	const char *type;
	Counter started, msg_in, msg_out, count, sum_ns;
	Counter invalid_in, invalid_out;	/* messages that a validator refused */
	Counter codes[N_CODES];
	Counter *buckets;		/* n_bounds + 1: the last is +Inf */
	/* message sizes: [0] received, [1] sent */
	Counter *size_buckets[2];	/* n_size_bounds + 1 each */
	Counter size_count[2], size_sum[2], wire_sum[2];
	/* what the wrapped observer gave for this method (a stock observer's cookie
	 * is the same for every call of a method) */
	_Atomic(void *) inner_cookie;
} Method;

typedef struct ServiceEntry {
	const ProtobufCSvcDescriptor *svc;
	Method *methods;
	struct ServiceEntry *next;
} ServiceEntry;

typedef struct OtelEntry OtelEntry;

/* What the health service of a server says of a service, and how its probe does (HEALTH_CHANGED and HEALTH_PROBE events) */
typedef struct HealthGauge {
	char *service;
	int serving;			/* 1 SERVING, 0 NOT_SERVING */
	int have_probe;			/* a run of its probe has been told of */
	int probe_up;			/* the last run passed */
	double probe_seconds;		/* how long the last run took */
	uint64_t probes[3];		/* runs that passed, failed, and took too long */
	struct HealthGauge *next;
} HealthGauge;

typedef struct {
	ServiceEntry *head, *tail;
	HealthGauge *health;		/* a server's, under the lock of the registry */
	OtelEntry *ohead, *otail;
	Counter opened, closed, connect_failed;
	/* a client's subchannels in each state now (idle, connecting, ready, backoff: gauges), and whether there
	 * has been any, so that the metric stays once it is there */
	Counter subchannels[4], subchannels_seen;
	Counter lb_addresses, lb_updates, lb_resolve_failures;
} Role;

/* gRFC A66: histograms per method and status, of totals per call */
typedef struct OtelStatus {
	Counter *lat, *sent, *rcvd;	/* n + 1 each, the last is +Inf */
	Counter lat_count, lat_sum_ns, sent_count, sent_sum, rcvd_count, rcvd_sum;
	/* a client's calls (not its attempts): their durations */
	Counter *call_lat;		/* n + 1, the last is +Inf */
	Counter call_lat_count, call_lat_sum_ns;
} OtelStatus;

/* gRFC A96: histograms per method, of what a call's retries came to (made when a call first has any) */
enum { N_RETRY_BOUNDS = 5, N_TRANSPARENT_BOUNDS = 6 };
typedef struct OtelRetry {
	Counter retries[N_RETRY_BOUNDS + 1], retries_count, retries_sum;
	Counter transparent[N_TRANSPARENT_BOUNDS + 1], transparent_count, transparent_sum;
	Counter hedges[N_RETRY_BOUNDS + 1], hedges_count, hedges_sum;
	Counter *delay;			/* n_otel_lat + 1, the last is +Inf */
	Counter delay_count, delay_sum_ns;
} OtelRetry;

typedef struct OtelMethod {
	Counter started;
	_Atomic(OtelStatus *) status[N_CODES];	/* made when a call first ends so */
	_Atomic(OtelRetry *) retry;		/* a client's: made when a call first has a retry, transparent retry or hedge */
} OtelMethod;

struct OtelEntry {
	char *target;			/* "" for a server */
	const ProtobufCSvcDescriptor *svc;
	OtelMethod *methods;
	struct OtelEntry *next;
};

/* what is known of a call while it goes on (with the GRPC_OTEL style) */
typedef struct CallState {
	Method *m;
	OtelMethod *om;
	uint64_t sent, rcvd;		/* wire bytes so far */
} CallState;

enum { ROLE_SERVER = 0, ROLE_CLIENT = 1 };

#define MAX_CONST_LABELS 16

struct ProtobufCGrpcPrometheus {
	pthread_mutex_t mu;		/* the lists of services */
	size_t n_bounds;
	double *bounds;
	size_t n_size_bounds;
	double *size_bounds;
	unsigned styles;
	uint64_t start_unix_ns;		/* of the registry */
	size_t n_otel_lat, n_otel_size;
	double *otel_lat, *otel_size;
	/* the constant labels: copies, and as text for the text format (`,k="v",k2="v2"`, or "") */
	char *const_names[MAX_CONST_LABELS], *const_values[MAX_CONST_LABELS];
	size_t n_consts;
	ProtobufCGrpcMetricLabel consts[MAX_CONST_LABELS];
	char *const_text;
	Role role[2];
};

static const double default_bounds[] = {
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 };
static const double default_size_bounds[] = {
	64, 256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304 };

/* the buckets of gRFC A66 */
static const double a66_latency_bounds[] = {
	0, 0.00001, 0.00005, 0.0001, 0.0003, 0.0006, 0.0008, 0.001, 0.002, 0.003,
	0.004, 0.005, 0.006, 0.008, 0.01, 0.013, 0.016, 0.02, 0.025, 0.03, 0.04,
	0.05, 0.065, 0.08, 0.1, 0.13, 0.16, 0.2, 0.25, 0.3, 0.4, 0.5, 0.65, 0.8,
	1, 2, 5, 10, 20, 50, 100 };
/* the buckets of gRFC A96 for what the retries of a call come to */
static const double a96_retry_bounds[N_RETRY_BOUNDS] = { 1, 2, 3, 4, 5 };
static const double a96_transparent_bounds[N_TRANSPARENT_BOUNDS] = { 1, 2, 3, 4, 5, 10 };

static const double a66_size_bounds[] = {
	0, 1024, 2048, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216,
	67108864, 268435456, 1073741824, 4294967296.0 };

#define STYLE_GO ((p->styles & PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GO_GRPC) != 0)
#define STYLE_OTEL ((p->styles & PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL) != 0)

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
copy_bounds(size_t n, const double *b)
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

/* The A66 entry of a service of a target in a role; made if there is none.
 * Caller has the lock. */
static OtelEntry *
otel_find_or_add(Role *role, const char *target, const ProtobufCSvcDescriptor *svc)
{
	OtelEntry *e;

	for (e = role->ohead; e != NULL; e = e->next)
		if (e->svc == svc && strcmp(e->target, target) == 0)
			return e;
	e = calloc(1, sizeof(*e));
	if (e == NULL)
		return NULL;
	e->target = strdup(target);
	e->svc = svc;
	e->methods = calloc(svc->n_methods ? svc->n_methods : 1, sizeof(OtelMethod));
	if (e->target == NULL || e->methods == NULL) {
		free(e->target);
		free(e->methods);
		free(e);
		return NULL;
	}
	if (role->otail != NULL)
		role->otail->next = e;
	else
		role->ohead = e;
	role->otail = e;
	return e;
}

/* The histograms of a status of a method, made when first wanted. */
static OtelStatus *
otel_status(ProtobufCGrpcPrometheus *p, OtelMethod *om, unsigned code)
{
	OtelStatus *s = atomic_load_explicit(&om->status[code], memory_order_acquire);

	if (s == NULL) {
		size_t n = 2 * (p->n_otel_lat + 1) + 2 * (p->n_otel_size + 1);

		pthread_mutex_lock(&p->mu);
		s = atomic_load_explicit(&om->status[code], memory_order_acquire);
		if (s == NULL) {
			s = calloc(1, sizeof(*s));
			if (s != NULL) {
				s->lat = calloc(n, sizeof(Counter));
				if (s->lat == NULL) {
					free(s);
					s = NULL;
				} else {
					s->sent = s->lat + p->n_otel_lat + 1;
					s->rcvd = s->sent + p->n_otel_size + 1;
					s->call_lat = s->rcvd + p->n_otel_size + 1;
					atomic_store_explicit(&om->status[code], s,
							      memory_order_release);
				}
			}
		}
		pthread_mutex_unlock(&p->mu);
	}
	return s;
}

/* ---- constant labels ---- */

static void
free_const_labels(ProtobufCGrpcPrometheus *p)
{
	size_t i;

	for (i = 0; i < p->n_consts; i++) {
		free(p->const_names[i]);
		free(p->const_values[i]);
	}
	p->n_consts = 0;
	free(p->const_text);
	p->const_text = NULL;
}

/* a Prometheus label name that is not one of ours */
static int
const_label_name_ok(const char *s)
{
	static const char *const reserved[] = {
		"grpc_type", "grpc_service", "grpc_method", "grpc_code", "grpc_target", "grpc_status", "le"
	};
	size_t i;

	if (s == NULL || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z') || s[0] == '_'))
		return 0;
	if (s[0] == '_' && s[1] == '_')
		return 0;
	for (i = 0; s[i] != 0; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
		      (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
			return 0;
	for (i = 0; i < sizeof reserved / sizeof reserved[0]; i++)
		if (strcmp(s, reserved[i]) == 0)
			return 0;
	return 1;
}

/* the text of a label value: backslash, double quote and newline are escaped */
static size_t
label_value_text(const char *s, char *out)
{
	size_t n = 0;

	for (; *s != 0; s++) {
		if (*s == '\\' || *s == '"' || *s == '\n') {
			if (out != NULL) {
				out[n] = '\\';
				out[n + 1] = *s == '\n' ? 'n' : *s;
			}
			n += 2;
		} else {
			if (out != NULL)
				out[n] = *s;
			n++;
		}
	}
	return n;
}

/* 0, or -1: a label that is not usable (or a name twice), or no memory */
static int
const_labels_set(ProtobufCGrpcPrometheus *p, const ProtobufCGrpcPrometheusOptions *o)
{
	size_t i, j, total = 1;
	char *t;

	if (o->struct_size < offsetof(ProtobufCGrpcPrometheusOptions, n_const_labels) + sizeof o->n_const_labels ||
	    o->n_const_labels == 0)
		return 0;
	if (o->n_const_labels > MAX_CONST_LABELS || o->const_labels == NULL)
		return -1;
	for (i = 0; i < o->n_const_labels; i++) {
		if (!const_label_name_ok(o->const_labels[i].name) || o->const_labels[i].value == NULL)
			return -1;
		for (j = 0; j < i; j++)
			if (strcmp(o->const_labels[j].name, o->const_labels[i].name) == 0)
				return -1;
		p->const_names[i] = strdup(o->const_labels[i].name);
		p->const_values[i] = strdup(o->const_labels[i].value);
		p->n_consts = i + 1;
		if (p->const_names[i] == NULL || p->const_values[i] == NULL)
			return -1;
		p->consts[i].name = p->const_names[i];
		p->consts[i].value = p->const_values[i];
		total += 1 + strlen(p->const_names[i]) + 2 + label_value_text(p->const_values[i], NULL) + 1;
	}
	t = p->const_text = malloc(total);
	if (t == NULL)
		return -1;
	for (i = 0; i < p->n_consts; i++) {
		size_t nl = strlen(p->const_names[i]);

		*t++ = ',';
		memcpy(t, p->const_names[i], nl);
		t += nl;
		*t++ = '=';
		*t++ = '"';
		t += label_value_text(p->const_values[i], t);
		*t++ = '"';
	}
	*t = 0;
	return 0;
}

ProtobufCGrpcPrometheus *
protobuf_c_grpc_prometheus_try_new(const ProtobufCGrpcPrometheusOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcPrometheus *p = calloc(1, sizeof(*p));
	const double *b = default_bounds, *sb = default_size_bounds;
	size_t n = sizeof default_bounds / sizeof default_bounds[0];
	size_t sn = sizeof default_size_bounds / sizeof default_size_bounds[0];

	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (options != NULL && (options->buckets != NULL || options->n_buckets > 0)) {
		b = options->buckets;
		n = options->n_buckets;
	}
	if (options != NULL && (options->size_buckets != NULL || options->n_size_buckets > 0)) {
		sb = options->size_buckets;
		sn = options->n_size_buckets;
	}
	p->bounds = copy_bounds(n, b);
	p->size_bounds = copy_bounds(sn, sb);
	p->styles = options != NULL && options->styles != 0 ? options->styles
		: PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GO_GRPC;
	{
		const double *ol = a66_latency_bounds, *os = a66_size_bounds;
		size_t oln = sizeof a66_latency_bounds / sizeof a66_latency_bounds[0];
		size_t osn = sizeof a66_size_bounds / sizeof a66_size_bounds[0];

		if (options != NULL && (options->otel_buckets != NULL || options->n_otel_buckets > 0)) {
			ol = options->otel_buckets;
			oln = options->n_otel_buckets;
		}
		if (options != NULL && (options->otel_size_buckets != NULL ||
					options->n_otel_size_buckets > 0)) {
			os = options->otel_size_buckets;
			osn = options->n_otel_size_buckets;
		}
		p->otel_lat = copy_bounds(oln, ol);
		p->otel_size = copy_bounds(osn, os);
		p->n_otel_lat = oln;
		p->n_otel_size = osn;
	}
	if (p->bounds == NULL || p->size_bounds == NULL || p->otel_lat == NULL ||
	    p->otel_size == NULL || pthread_mutex_init(&p->mu, NULL) != 0 ||
	    (options != NULL && const_labels_set(p, options) != 0)) {
		free_const_labels(p);
		free(p->bounds);
		free(p->size_bounds);
		free(p->otel_lat);
		free(p->otel_size);
		free(p);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad buckets (they must increase) or constant labels, or out of memory");
		return NULL;
	}
	p->n_bounds = n;
	p->n_size_bounds = sn;
	{
		struct timespec ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		p->start_unix_ns = (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
	}
	return p;
}

ProtobufCGrpcPrometheus *
protobuf_c_grpc_prometheus_new(const ProtobufCGrpcPrometheusOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcPrometheus *made =
		protobuf_c_grpc_prometheus_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("prometheus_new", &error);
	return made;
}

void
protobuf_c_grpc_prometheus_free(ProtobufCGrpcPrometheus *p)
{
	int r;

	if (p == NULL)
		return;
	free_const_labels(p);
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
	for (r = 0; r < 2; r++) {
		HealthGauge *g = p->role[r].health;

		while (g != NULL) {
			HealthGauge *next = g->next;

			free(g->service);
			free(g);
			g = next;
		}
	}
	for (r = 0; r < 2; r++) {
		OtelEntry *e = p->role[r].ohead;

		while (e != NULL) {
			OtelEntry *next = e->next;
			unsigned i, code;

			for (i = 0; i < e->svc->n_methods; i++) {
				OtelRetry *r = atomic_load(&e->methods[i].retry);

				if (r != NULL)
					free(r->delay);
				free(r);
				for (code = 0; code < N_CODES; code++) {
					OtelStatus *s = atomic_load(&e->methods[i].status[code]);

					if (s != NULL)
						free(s->lat);	/* all three */
					free(s);
				}
			}
			free(e->methods);
			free(e->target);
			free(e);
			e = next;
		}
	}
	pthread_mutex_destroy(&p->mu);
	free(p->bounds);
	free(p->size_bounds);
	free(p->otel_lat);
	free(p->otel_size);
	free(p);
}

/* ---- the observer: one block per server or client ---- */

typedef struct {
	ProtobufCGrpcPrometheus *prom;
	Role *role;
	ProtobufCGrpcObserver *inner;	/* the stock timed one: it answers get_stats() */
	char *target;			/* of a client: "dns:///host:port"; "" else */
	const ProtobufCSvcDescriptor *last_svc;		/* of this thread's calls */
	ServiceEntry *last_entry;
	const ProtobufCSvcDescriptor *olast_svc;
	OtelEntry *olast_entry;
} Common;

typedef struct {
	Common c;			/* must be first */
	ProtobufCGrpcObserver base;
} Block;

#define COMMON(self) (&((Block *) ((char *) (self) - offsetof(Block, base)))->c)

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

static OtelMethod *
otel_method_of(Common *c, const ProtobufCSvcDescriptor *svc, unsigned index)
{
	if (svc != c->olast_svc || c->olast_entry == NULL) {
		OtelEntry *e;

		pthread_mutex_lock(&c->prom->mu);
		e = otel_find_or_add(c->role, c->target, svc);
		pthread_mutex_unlock(&c->prom->mu);
		if (e == NULL)
			return NULL;
		c->olast_svc = svc;
		c->olast_entry = e;
	}
	return &c->olast_entry->methods[index];
}

/* The cookie of a call is its Method, or, with the GRPC_OTEL style (which
 * needs the totals of a call), a CallState that has it. */
static Method *
cookie_method(Common *c, void *cookie)
{
	if (cookie == NULL)
		return NULL;
	return (c->prom->styles & PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL)
		? ((CallState *) cookie)->m : cookie;
}

/* The inner observer is told the same event, with the state that it keeps for the
 * method: the same for all calls of the method (it is that method's counters),
 * so it is kept in the Method. */
static void
inner_event(Common *c, const ProtobufCGrpcEvent *ev, Method *m)
{
	ProtobufCGrpcEvent e = *ev;
	void *st = m != NULL ? atomic_load_explicit(&m->inner_cookie, memory_order_relaxed) : NULL;

	e.state = ev->state != NULL ? &st : NULL;
	c->inner->event(c->inner, &e);
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED && m != NULL)
		atomic_store_explicit(&m->inner_cookie, st, memory_order_relaxed);
}

/* A call begins: its cookie (kept in the event's state) is its Method, or, with the
 * GRPC_OTEL style (which needs the totals of a call), a CallState that has it. */
static void
pu_start(Common *c, const ProtobufCGrpcEvent *ev)
{
	ProtobufCGrpcPrometheus *p = c->prom;
	Method *m = method_of(c, ev->service, ev->method_index);
	OtelMethod *om = NULL;
	CallState *cs = NULL;

	if (m == NULL)
		return;		/* out of memory: this call is not counted at all */
	if (STYLE_OTEL) {
		om = otel_method_of(c, ev->service, ev->method_index);
		cs = calloc(1, sizeof(*cs));
		if (om == NULL || cs == NULL) {
			free(cs);
			return;
		}
		cs->m = m;
		cs->om = om;
		atomic_fetch_add_explicit(&om->started, 1, memory_order_relaxed);
	}
	inner_event(c, ev, m);
	atomic_fetch_add_explicit(&m->started, 1, memory_order_relaxed);
	*ev->state = cs != NULL ? (void *) cs : (void *) m;
}

static size_t
bucket_of(size_t n, const double *bounds, double v)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (v <= bounds[i])
			break;
	return i;
}

/* a client's call is over, after however many attempts: how long it took */
static void
otel_observe_call(ProtobufCGrpcPrometheus *p, OtelMethod *om, ProtobufCErrorCode status,
		  uint64_t ns)
{
	unsigned code = (unsigned) status < N_CODES ? (unsigned) status
						     : PROTOBUF_C_ERROR_UNKNOWN;
	OtelStatus *s = otel_status(p, om, code);

	if (s == NULL)
		return;
	atomic_fetch_add_explicit(&s->call_lat[bucket_of(p->n_otel_lat, p->otel_lat,
							 (double) ns / 1e9)], 1,
				  memory_order_relaxed);
	atomic_fetch_add_explicit(&s->call_lat_count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->call_lat_sum_ns, ns, memory_order_relaxed);
}

/* The histograms of a method's retries, made when first wanted. */
static OtelRetry *
otel_retry(ProtobufCGrpcPrometheus *p, OtelMethod *om)
{
	OtelRetry *r = atomic_load_explicit(&om->retry, memory_order_acquire);

	if (r == NULL) {
		pthread_mutex_lock(&p->mu);
		r = atomic_load_explicit(&om->retry, memory_order_acquire);
		if (r == NULL) {
			r = calloc(1, sizeof(*r));
			if (r != NULL) {
				r->delay = calloc(p->n_otel_lat + 1, sizeof(Counter));
				if (r->delay == NULL) {
					free(r);
					r = NULL;
				} else {
					atomic_store_explicit(&om->retry, r, memory_order_release);
				}
			}
		}
		pthread_mutex_unlock(&p->mu);
	}
	return r;
}

/* A client's call is over: what its retries came to (gRFC A96: only what there was, not a zero), and the time
 * it waited between attempts, for a call that had any. */
static void
otel_observe_retries(ProtobufCGrpcPrometheus *p, OtelMethod *om, const ProtobufCGrpcEvent *ev)
{
	OtelRetry *r;

	if (ev->n_retries == 0 && ev->n_transparent_retries == 0 && ev->n_hedges == 0)
		return;
	r = otel_retry(p, om);
	if (r == NULL)
		return;
	if (ev->n_retries > 0) {
		atomic_fetch_add_explicit(&r->retries[bucket_of(N_RETRY_BOUNDS, a96_retry_bounds,
								(double) ev->n_retries)], 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&r->retries_count, 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&r->retries_sum, ev->n_retries, memory_order_relaxed);
	}
	if (ev->n_transparent_retries > 0) {
		atomic_fetch_add_explicit(&r->transparent[bucket_of(N_TRANSPARENT_BOUNDS, a96_transparent_bounds,
								    (double) ev->n_transparent_retries)], 1,
					  memory_order_relaxed);
		atomic_fetch_add_explicit(&r->transparent_count, 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&r->transparent_sum, ev->n_transparent_retries, memory_order_relaxed);
	}
	if (ev->n_hedges > 0) {
		atomic_fetch_add_explicit(&r->hedges[bucket_of(N_RETRY_BOUNDS, a96_retry_bounds,
							       (double) ev->n_hedges)], 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&r->hedges_count, 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&r->hedges_sum, ev->n_hedges, memory_order_relaxed);
	}
	atomic_fetch_add_explicit(&r->delay[bucket_of(p->n_otel_lat, p->otel_lat,
						      (double) ev->retry_delay_ns / 1e9)], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&r->delay_count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&r->delay_sum_ns, ev->retry_delay_ns, memory_order_relaxed);
}

/* the call is over (and `method_end` has been told): what the totals say */
static void
otel_observe(ProtobufCGrpcPrometheus *p, CallState *cs, ProtobufCErrorCode status,
	     uint64_t ns)
{
	unsigned code = (unsigned) status < N_CODES ? (unsigned) status
						     : PROTOBUF_C_ERROR_UNKNOWN;
	OtelStatus *s = otel_status(p, cs->om, code);

	if (s == NULL)
		return;
	atomic_fetch_add_explicit(&s->lat[bucket_of(p->n_otel_lat, p->otel_lat,
						    (double) ns / 1e9)], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->lat_count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->lat_sum_ns, ns, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->sent[bucket_of(p->n_otel_size, p->otel_size,
						     (double) cs->sent)], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->sent_count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->sent_sum, cs->sent, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->rcvd[bucket_of(p->n_otel_size, p->otel_size,
						     (double) cs->rcvd)], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->rcvd_count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&s->rcvd_sum, cs->rcvd, memory_order_relaxed);
}

static void
observe_size(Common *c, Method *m, int dir, size_t bytes, size_t wire)
{
	size_t i = bucket_of(c->prom->n_size_bounds, c->prom->size_bounds, (double) bytes);

	atomic_fetch_add_explicit(&m->size_buckets[dir][i], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->size_count[dir], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->size_sum[dir], bytes, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->wire_sum[dir], wire, memory_order_relaxed);
}

/* the call is over: its status, and then its duration (the call's state goes) */
static void
pu_end(Common *c, const ProtobufCGrpcEvent *ev, void *cookie, Method *m)
{
	ProtobufCGrpcPrometheus *p = c->prom;
	unsigned code = (unsigned) ev->status < N_CODES ? (unsigned) ev->status
							: PROTOBUF_C_ERROR_UNKNOWN;
	size_t i;

	atomic_fetch_add_explicit(&m->codes[code], 1, memory_order_relaxed);
	inner_event(c, ev, m);
	i = bucket_of(p->n_bounds, p->bounds, (double) ev->duration_ns / 1e9);
	atomic_fetch_add_explicit(&m->buckets[i], 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->count, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&m->sum_ns, ev->duration_ns, memory_order_relaxed);
	if (STYLE_OTEL) {
		otel_observe(p, cookie, ev->status, ev->duration_ns);
		free(cookie);		/* the call's state, now that it is over */
	}
}

static void
pu_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	Common *c = COMMON(self);
	ProtobufCGrpcPrometheus *p = c->prom;
	void *cookie = ev->state != NULL ? *ev->state : NULL;
	Method *m;

	switch (ev->kind) {
	case PROTOBUF_C_GRPC_EVENT_CALL_STARTED:
		pu_start(c, ev);
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED:
		m = cookie_method(c, cookie);
		if (m == NULL)
			break;
		atomic_fetch_add_explicit(&m->msg_in, 1, memory_order_relaxed);
		inner_event(c, ev, m);
		observe_size(c, m, 0, ev->message_bytes, ev->wire_bytes);
		if (STYLE_OTEL)
			((CallState *) cookie)->rcvd += ev->wire_bytes;
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT:
		m = cookie_method(c, cookie);
		if (m == NULL)
			break;
		atomic_fetch_add_explicit(&m->msg_out, 1, memory_order_relaxed);
		inner_event(c, ev, m);
		observe_size(c, m, 1, ev->message_bytes, ev->wire_bytes);
		if (STYLE_OTEL)
			((CallState *) cookie)->sent += ev->wire_bytes;
		break;
	case PROTOBUF_C_GRPC_EVENT_CALL_ENDED:
		m = cookie_method(c, cookie);
		if (m != NULL)
			pu_end(c, ev, cookie, m);
		break;
	case PROTOBUF_C_GRPC_EVENT_CALL_FINISHED:
		if (STYLE_OTEL) {
			OtelMethod *om = otel_method_of(c, ev->service, ev->method_index);

			if (om != NULL) {
				otel_observe_call(p, om, ev->status, ev->duration_ns);
				otel_observe_retries(p, om, ev);
			}
		}
		break;
	case PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED:
		m = cookie_method(c, cookie);
		if (m == NULL)
			break;
		/* a server's requests and a client's responses are what came in */
		if ((c->role == &p->role[ROLE_SERVER]) != (ev->response != 0))
			atomic_fetch_add_explicit(&m->invalid_in, 1, memory_order_relaxed);
		else
			atomic_fetch_add_explicit(&m->invalid_out, 1, memory_order_relaxed);
		inner_event(c, ev, m);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_OPENED:
		atomic_fetch_add_explicit(&c->role->opened, 1, memory_order_relaxed);
		inner_event(c, ev, NULL);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_CLOSED:
		atomic_fetch_add_explicit(&c->role->closed, 1, memory_order_relaxed);
		inner_event(c, ev, NULL);
		break;
	case PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED:
		atomic_fetch_add_explicit(&c->role->connect_failed, 1, memory_order_relaxed);
		inner_event(c, ev, NULL);
		break;
	case PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE:
		if (ev->subchannel_old_state >= 0 && ev->subchannel_old_state < 4)
			atomic_fetch_sub_explicit(&c->role->subchannels[ev->subchannel_old_state], 1, memory_order_relaxed);
		if (ev->subchannel_state >= 0 && ev->subchannel_state < 4)
			atomic_fetch_add_explicit(&c->role->subchannels[ev->subchannel_state], 1, memory_order_relaxed);
		atomic_store_explicit(&c->role->subchannels_seen, 1, memory_order_relaxed);
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES:
		atomic_fetch_add_explicit(&c->role->lb_updates, 1, memory_order_relaxed);
		atomic_store_explicit(&c->role->lb_addresses, ev->n_addresses, memory_order_relaxed);
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED:
		atomic_fetch_add_explicit(&c->role->lb_resolve_failures, 1, memory_order_relaxed);
		break;
	case PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED:
	case PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE: {
		HealthGauge **pp, *g;

		if (ev->health_service == NULL)
			break;
		pthread_mutex_lock(&p->mu);
		for (pp = &c->role->health; *pp != NULL && strcmp((*pp)->service, ev->health_service) != 0; pp = &(*pp)->next)
			;
		g = *pp;
		if (g == NULL && !(ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED && ev->health_new_status == 3)) {
			g = calloc(1, sizeof *g);
			if (g != NULL && (g->service = strdup(ev->health_service)) == NULL) {
				free(g);
				g = NULL;
			}
			if (g != NULL) {
				g->next = c->role->health;
				c->role->health = g;
				pp = &c->role->health;
			}
		}
		if (g != NULL && ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED) {
			if (ev->health_new_status == 3) {	/* it is not in the table any more: no gauge */
				for (pp = &c->role->health; *pp != g; pp = &(*pp)->next)
					;
				*pp = g->next;
				free(g->service);
				free(g);
			} else {
				g->serving = ev->health_new_status == 1;
			}
		} else if (g != NULL) {
			g->have_probe = 1;
			g->probe_up = ev->probe_result == 0;
			g->probe_seconds = (double) ev->duration_ns / 1e9;
			g->probes[(unsigned) ev->probe_result < 3 ? ev->probe_result : 1]++;
		}
		pthread_mutex_unlock(&p->mu);
		break;
	}
	default:
		break;
	}
}

static int
pu_service_added(ProtobufCGrpcObserver *self, const ProtobufCSvcDescriptor *svc)
{
	Common *c = COMMON(self);
	ProtobufCGrpcPrometheus *p = c->prom;
	ServiceEntry *e;
	OtelEntry *oe = NULL;

	pthread_mutex_lock(&p->mu);
	e = entry_find_or_add(p, c->role, svc);
	if (e != NULL && STYLE_OTEL)
		oe = otel_find_or_add(c->role, c->target, svc);
	pthread_mutex_unlock(&p->mu);
	if (e == NULL || (STYLE_OTEL && oe == NULL))
		return -1;
	return c->inner->service_added(c->inner, svc);
}

static ProtobufCGrpcStats *
pu_get_stats(ProtobufCGrpcObserver *self)
{
	Common *c = COMMON(self);

	return c->inner->get_stats(c->inner);
}

static void
pu_free_stats(ProtobufCGrpcObserver *self, ProtobufCGrpcStats *s)
{
	Common *c = COMMON(self);

	c->inner->free_stats(c->inner, s);
}

static void
pu_destroy(ProtobufCGrpcObserver *self)
{
	Common *c = COMMON(self);

	protobuf_c_grpc_stats_observer_free(c->inner);
	free(c->target);
	free(c);	/* the Block starts with its Common */
}

/* made for a server or for a client; a client's target is told here */
static int
pu_attached(ProtobufCGrpcObserver *self, int is_server, const char *target)
{
	Common *c = COMMON(self);
	char *t;

	if ((c->role == &c->prom->role[ROLE_SERVER]) != (is_server != 0))
		return -1;
	t = strdup(target != NULL ? target : "");
	if (t == NULL)
		return -1;
	free(c->target);
	c->target = t;
	c->last_svc = NULL;
	c->last_entry = NULL;
	c->olast_svc = NULL;
	c->olast_entry = NULL;
	return 0;
}

static ProtobufCGrpcObserver *
observer_new(ProtobufCGrpcPrometheus *p, bool server,
	 ProtobufCError *error)
{
	ProtobufCGrpcObserver *inner = server
		? protobuf_c_grpc_stats_observer_try_new_server_default_timed(error)
		: protobuf_c_grpc_stats_observer_try_new_client_default_timed(error);
	Block *b;

	if (inner == NULL)
		return NULL;
	b = calloc(1, sizeof(*b));
	if (b != NULL)
		b->c.target = strdup("");
	if (b == NULL || b->c.target == NULL) {
		free(b);
		protobuf_c_grpc_stats_observer_free(inner);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	b->c.prom = p;
	b->c.role = &p->role[server ? ROLE_SERVER : ROLE_CLIENT];
	b->c.inner = inner;
	b->base.interest = inner->interest | PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) |
			   (server ? PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED) |
				     PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE) : 0);
	b->base.wants_duration = 1;
	b->base.event = pu_event;
	b->base.service_added = pu_service_added;
	b->base.destroy = pu_destroy;
	b->base.get_stats = pu_get_stats;
	b->base.free_stats = pu_free_stats;
	b->base.attached = pu_attached;
	return &b->base;
}

ProtobufCGrpcObserver *
protobuf_c_grpc_prometheus_observer_try_new_server(ProtobufCGrpcPrometheus *p,
			ProtobufCError *error)
{
	return observer_new(p, true, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_prometheus_observer_new_server(ProtobufCGrpcPrometheus *p)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_prometheus_observer_try_new_server(p, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("prometheus_observer_new_server", &error);
	return made;
}

ProtobufCGrpcObserver *
protobuf_c_grpc_prometheus_observer_try_new_client(ProtobufCGrpcPrometheus *p,
			ProtobufCError *error)
{
	return observer_new(p, false, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_prometheus_observer_new_client(ProtobufCGrpcPrometheus *p)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_prometheus_observer_try_new_client(p, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("prometheus_observer_new_client", &error);
	return made;
}

/* ---- the text format ---- */

typedef struct {
	size_t n, cap;
	char *p;
	int oom;
	const char *consts;		/* the constant labels, as `,k="v"...`, or "" */
} Buf;

static void
buf_put(Buf *b, size_t n, const char *s)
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
	buf_put(b, strlen(s), s);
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
		buf_put(b, (size_t) n, tmp);
	} else if (n >= 0 && (big = malloc((size_t) n + 1)) != NULL) {
		vsnprintf(big, (size_t) n + 1, fmt, ap2);
		buf_put(b, (size_t) n, big);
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
			buf_put(b, 1, s);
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
	buf_str(b, b->consts);
}

/* A sample that has no labels of gRPC: the constant ones only, if there are any. */
static void
plain_sample(Buf *b, const char *name, uint64_t value)
{
	buf_str(b, name);
	if (b->consts[0] != 0) {
		buf_str(b, "{");
		buf_str(b, b->consts + 1);	/* without the comma that starts it */
		buf_str(b, "}");
	}
	buf_printf(b, " %llu\n", (unsigned long long) value);
}

/* Text that reads back as `v` (printf's %g stops at six digits: it would make
 * 1048576 into 1.04858e+06; and with the fewest digits 10 would be 1e+01). */
static void
fmt_double(size_t size, char *out, double v)
{
	int prec;

	for (prec = 15; prec <= 17; prec++) {
		snprintf(out, size, "%.*g", prec, v);
		if (strtod(out, NULL) == v)
			return;
	}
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
emit_histogram(Buf *b, const char *name, size_t n_bounds, const double *bounds,
	       const Counter *buckets, uint64_t count, double sum,
	       const ProtobufCSvcDescriptor *svc, const Method *m)
{
	uint64_t cum = 0;
	size_t k;

	for (k = 0; k <= n_bounds; k++) {
		cum += load(&buckets[k]);
		sample_head(b, name, "_bucket", svc, m);
		if (k < n_bounds) {
			char le[40];

			fmt_double(sizeof le, le, bounds[k]);
			buf_printf(b, ",le=\"%s\"} %llu\n", le, (unsigned long long) cum);
		} else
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
	F_RECEIVED_BYTES, F_SENT_BYTES, F_RECEIVED_WIRE, F_SENT_WIRE, F_INVALID_RECEIVED, F_INVALID_SENT,
	N_FAMILIES
} FamilyId;

static const char *const family_suffix[N_FAMILIES] = {
	"started_total", "handled_total", "msg_received_total", "msg_sent_total",
	"handling_seconds", "msg_received_bytes", "msg_sent_bytes",
	"msg_received_wire_bytes_total", "msg_sent_wire_bytes_total",
	"msg_received_invalid_total", "msg_sent_invalid_total"
};

/* ---- gRFC A66: the metrics as values, in OpenTelemetry's terms ---- */

typedef enum { O_STARTED, O_DURATION, O_SENT, O_RCVD, O_CALL_DURATION,
	       O_RETRIES, O_TRANSPARENT, O_HEDGES, O_RETRY_DELAY } OtelFamily;

/* does any method of the role have data for this family of gRFC A96? (They have none until a call has retried.) */
static bool
otel_retry_family_has_data(Role *role, OtelFamily f)
{
	OtelEntry *e;
	unsigned i;

	for (e = role->ohead; e != NULL; e = e->next)
		for (i = 0; i < e->svc->n_methods; i++) {
			OtelRetry *r = atomic_load_explicit(&e->methods[i].retry, memory_order_acquire);

			if (r != NULL && load(f == O_RETRIES ? &r->retries_count
					      : f == O_TRANSPARENT ? &r->transparent_count
					      : f == O_HEDGES ? &r->hedges_count : &r->delay_count) > 0)
				return true;
		}
	return false;
}

/* every data point of the A66 families of a role, family by family */
static int
visit_otel_role(ProtobufCGrpcPrometheus *p, int which, const ProtobufCGrpcMetricVisitor *v)
{
	Role *role = &p->role[which];
	int client = which == ROLE_CLIENT;
	static const OtelFamily server_order[] = { O_STARTED, O_SENT, O_RCVD, O_DURATION };
	static const OtelFamily client_order[] = { O_STARTED, O_DURATION, O_SENT, O_RCVD,
						   O_CALL_DURATION, O_RETRIES, O_TRANSPARENT, O_HEDGES,
						   O_RETRY_DELAY };
	const OtelFamily *order = client ? client_order : server_order;
	size_t n_order = client ? sizeof client_order / sizeof client_order[0]
				: sizeof server_order / sizeof server_order[0];
	uint64_t *counts;
	size_t k, max_counts = p->n_otel_lat > p->n_otel_size ? p->n_otel_lat : p->n_otel_size;

	if (max_counts < N_TRANSPARENT_BOUNDS)
		max_counts = N_TRANSPARENT_BOUNDS;

	counts = malloc((max_counts + 1) * sizeof(*counts));
	if (counts == NULL)
		return -1;
	for (k = 0; k < n_order; k++) {
		OtelFamily f = order[k];
		const char *name, *unit, *help;
		OtelEntry *e;

		switch (f) {
		case O_STARTED:
			name = client ? "grpc.client.attempt.started" : "grpc.server.call.started";
			unit = client ? "{attempt}" : "{call}";
			help = client ? "The total number of RPC attempts started, including those that have not completed."
				      : "The total number of RPCs started, including those that have not completed.";
			break;
		case O_DURATION:
			name = client ? "grpc.client.attempt.duration" : "grpc.server.call.duration";
			unit = "s";
			help = client ? "End-to-end time taken to complete an RPC attempt including the time it takes to pick a subchannel."
				      : "End2end time taken to complete an RPC from the server transport's perspective.";
			break;
		case O_SENT:
			name = client ? "grpc.client.attempt.sent_total_compressed_message_size"
				      : "grpc.server.call.sent_total_compressed_message_size";
			unit = "By";
			help = client ? "Total bytes (compressed but not encrypted) sent across all request messages (metadata excluded) per RPC attempt; does not include grpc or transport framing bytes."
				      : "Total bytes (compressed but not encrypted) sent across all response messages (metadata excluded) per RPC; does not include grpc or transport framing bytes.";
			break;
		case O_RCVD:
			name = client ? "grpc.client.attempt.rcvd_total_compressed_message_size"
				      : "grpc.server.call.rcvd_total_compressed_message_size";
			unit = "By";
			help = client ? "Total bytes (compressed but not encrypted) received across all response messages (metadata excluded) per RPC attempt; does not include grpc or transport framing bytes."
				      : "Total bytes (compressed but not encrypted) received across all request messages (metadata excluded) per RPC; does not include grpc or transport framing bytes.";
			break;
		case O_RETRIES:
			name = "grpc.client.call.retries";
			unit = "{retry}";
			help = "Number of retries during the client call. If there were no retries, 0 is not reported.";
			break;
		case O_TRANSPARENT:
			name = "grpc.client.call.transparent_retries";
			unit = "{transparent_retry}";
			help = "Number of transparent retries during the client call. If there were no transparent retries, 0 is not reported.";
			break;
		case O_HEDGES:
			name = "grpc.client.call.hedges";
			unit = "{hedge}";
			help = "Number of hedges during the client call. If there were no hedges, 0 is not reported.";
			break;
		case O_RETRY_DELAY:
			name = "grpc.client.call.retry_delay";
			unit = "s";
			help = "Total time of delay while there is no active attempt during the client call.";
			break;
		default:
			name = "grpc.client.call.duration";
			unit = "s";
			help = "End-to-end time the gRPC library takes to complete an RPC from the application's perspective.";
			break;
		}
		if (f >= O_RETRIES && !otel_retry_family_has_data(role, f))
			continue;	/* nothing has retried: the metric is not there */
		v->begin(v->data, name, unit, help, f != O_STARTED);
		for (e = role->ohead; e != NULL; e = e->next) {
			unsigned i, code;
			char method[300];

			for (i = 0; i < e->svc->n_methods; i++) {
				OtelMethod *om = &e->methods[i];
				ProtobufCGrpcMetricLabel labels[MAX_CONST_LABELS + 3];
				size_t n_labels = 0;

				snprintf(method, sizeof method, "%s/%s",
					 e->svc->name != NULL ? e->svc->name : "",
					 e->svc->methods[i].name != NULL ? e->svc->methods[i].name : "");
				for (code = 0; code < p->n_consts; code++)	/* the constant ones, first */
					labels[n_labels++] = p->consts[code];
				labels[n_labels].name = "grpc.method";
				labels[n_labels++].value = method;
				if (client) {
					labels[n_labels].name = "grpc.target";
					labels[n_labels++].value = e->target;
				}
				if (f == O_STARTED) {
					v->counter(v->data, n_labels, labels, load(&om->started));
					continue;
				}
				if (f >= O_RETRIES) {		/* gRFC A96: by method only, not by status */
					OtelRetry *r = atomic_load_explicit(&om->retry, memory_order_acquire);
					const double *bounds;
					const Counter *buckets;
					size_t nb, kk;
					uint64_t count;
					double sum;

					if (r == NULL)
						continue;
					switch (f) {
					case O_RETRIES:
						bounds = a96_retry_bounds; nb = N_RETRY_BOUNDS; buckets = r->retries;
						count = load(&r->retries_count); sum = (double) load(&r->retries_sum);
						break;
					case O_TRANSPARENT:
						bounds = a96_transparent_bounds; nb = N_TRANSPARENT_BOUNDS; buckets = r->transparent;
						count = load(&r->transparent_count); sum = (double) load(&r->transparent_sum);
						break;
					case O_HEDGES:
						bounds = a96_retry_bounds; nb = N_RETRY_BOUNDS; buckets = r->hedges;
						count = load(&r->hedges_count); sum = (double) load(&r->hedges_sum);
						break;
					default:
						bounds = p->otel_lat; nb = p->n_otel_lat; buckets = r->delay;
						count = load(&r->delay_count); sum = (double) load(&r->delay_sum_ns) / 1e9;
						break;
					}
					if (count == 0)
						continue;
					for (kk = 0; kk <= nb; kk++)
						counts[kk] = load(&buckets[kk]);
					v->histogram(v->data, n_labels, labels, nb, bounds, counts, count, sum);
					continue;
				}
				for (code = 0; code < N_CODES; code++) {
					OtelStatus *s = atomic_load_explicit(&om->status[code],
									     memory_order_acquire);
					const double *bounds;
					size_t nb, kk;
					const Counter *buckets;
					uint64_t count;
					double sum;

					if (s == NULL)
						continue;
					labels[n_labels].name = "grpc.status";
					labels[n_labels].value = protobuf_c_grpc_status_name((ProtobufCErrorCode) code);
					if (f == O_DURATION || f == O_CALL_DURATION) {
						bounds = p->otel_lat;
						nb = p->n_otel_lat;
						buckets = f == O_CALL_DURATION ? s->call_lat : s->lat;
						count = load(f == O_CALL_DURATION ? &s->call_lat_count
										  : &s->lat_count);
						sum = (double) load(f == O_CALL_DURATION ? &s->call_lat_sum_ns
											 : &s->lat_sum_ns) / 1e9;
					} else {
						bounds = p->otel_size;
						nb = p->n_otel_size;
						buckets = f == O_SENT ? s->sent : s->rcvd;
						count = load(f == O_SENT ? &s->sent_count : &s->rcvd_count);
						sum = (double) load(f == O_SENT ? &s->sent_sum : &s->rcvd_sum);
					}
					if (f == O_CALL_DURATION && count == 0)
						continue;	/* only attempts ended with this status */
					for (kk = 0; kk <= nb; kk++)
						counts[kk] = load(&buckets[kk]);
					v->histogram(v->data, n_labels + 1, labels, nb, bounds, counts,
						     count, sum);
				}
			}
		}
	}
	free(counts);
	return 0;
}

int
protobuf_c_grpc_prometheus_visit_otel(ProtobufCGrpcPrometheus *p,
				      const ProtobufCGrpcMetricVisitor *v)
{
	int rv;

	if (!STYLE_OTEL)
		return -1;
	pthread_mutex_lock(&p->mu);
	rv = visit_otel_role(p, ROLE_SERVER, v);
	if (rv == 0)
		rv = visit_otel_role(p, ROLE_CLIENT, v);
	pthread_mutex_unlock(&p->mu);
	return rv;
}

unsigned
protobuf_c_grpc_prometheus_styles(const ProtobufCGrpcPrometheus *p)
{
	return p->styles;
}

uint64_t
protobuf_c_grpc_prometheus_start_time_unix_nano(const ProtobufCGrpcPrometheus *p)
{
	return p->start_unix_ns;
}

/* The text format of those: a visitor that writes it, as OpenTelemetry's
 * Prometheus exporter would (dots to underscores; the unit as a suffix; _total
 * for counters). */
typedef struct {
	Buf *b;
	char name[160];
	int histogram;
} TextSink;

static void
sink_begin(void *data, const char *name, const char *unit, const char *help, int histogram)
{
	TextSink *s = data;
	size_t n = 0;

	for (; *name != 0 && n < sizeof s->name - 24; name++)
		s->name[n++] = *name == '.' ? '_' : *name;
	s->name[n] = 0;
	if (strcmp(unit, "s") == 0)
		strcat(s->name, "_seconds");
	else if (strcmp(unit, "By") == 0)
		strcat(s->name, "_bytes");
	if (!histogram)
		strcat(s->name, "_total");
	s->histogram = histogram;
	family(s->b, s->name, histogram ? "histogram" : "counter", help);
}

/* NAME SUFFIX{label="value",...  (not closed) */
static void
sink_head(TextSink *s, const char *suffix, size_t n, const ProtobufCGrpcMetricLabel *labels)
{
	size_t i;

	buf_str(s->b, s->name);
	buf_str(s->b, suffix);
	for (i = 0; i < n; i++) {
		const char *c;

		buf_str(s->b, i == 0 ? "{" : ",");
		for (c = labels[i].name; *c != 0; c++)
			buf_put(s->b, 1, *c == '.' ? "_" : c);
		buf_str(s->b, "=\"");
		buf_label_value(s->b, labels[i].value);
		buf_str(s->b, "\"");
	}
}

static void
sink_counter(void *data, size_t n, const ProtobufCGrpcMetricLabel *labels, uint64_t value)
{
	TextSink *s = data;

	sink_head(s, "", n, labels);
	buf_printf(s->b, "} %llu\n", (unsigned long long) value);
}

static void
sink_histogram(void *data, size_t n, const ProtobufCGrpcMetricLabel *labels,
	       size_t n_bounds, const double *bounds, const uint64_t *counts,
	       uint64_t count, double sum)
{
	TextSink *s = data;
	uint64_t cum = 0;
	size_t k;

	for (k = 0; k <= n_bounds; k++) {
		cum += counts[k];
		sink_head(s, "_bucket", n, labels);
		if (k < n_bounds) {
			char le[40];

			fmt_double(sizeof le, le, bounds[k]);
			buf_printf(s->b, ",le=\"%s\"} %llu\n", le, (unsigned long long) cum);
		} else {
			buf_printf(s->b, ",le=\"+Inf\"} %llu\n", (unsigned long long) cum);
		}
	}
	sink_head(s, "_sum", n, labels);
	buf_printf(s->b, "} %.9g\n", sum);
	sink_head(s, "_count", n, labels);
	buf_printf(s->b, "} %llu\n", (unsigned long long) count);
}

static void
render_otel(Buf *b, ProtobufCGrpcPrometheus *p, int which)
{
	TextSink sink = { .b = b };
	ProtobufCGrpcMetricVisitor v = { &sink, sink_begin, sink_counter, sink_histogram };

	if (visit_otel_role(p, which, &v) != 0)
		b->oom = 1;
}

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

	if (role->head == NULL && role->ohead == NULL && load(&role->opened) == 0 &&
	    load(&role->closed) == 0 && load(&role->connect_failed) == 0 && load(&role->subchannels_seen) == 0 &&
	    role->health == NULL)
		return;
	if (STYLE_OTEL && role->ohead != NULL)
		render_otel(b, p, which);
	for (f = 0; STYLE_GO && role->head != NULL && f < N_FAMILIES; f++) {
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
		case F_INVALID_RECEIVED:
			snprintf(help, sizeof help, "Total number of messages received by the %s (%s) that a validator refused.", who, in_what);
			break;
		case F_INVALID_SENT:
			snprintf(help, sizeof help, "Total number of messages that the %s (%s) was to send and a validator refused.", who, out_what);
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
					emit_histogram(b, name, p->n_bounds, p->bounds, m->buckets,
						       load(&m->count), (double) load(&m->sum_ns) / 1e9,
						       e->svc, m);
					break;
				case F_RECEIVED_BYTES:
				case F_SENT_BYTES: {
					int dir = f == F_SENT_BYTES;

					emit_histogram(b, name, p->n_size_bounds, p->size_bounds,
						       m->size_buckets[dir], load(&m->size_count[dir]),
						       (double) load(&m->size_sum[dir]), e->svc, m);
					break;
				}
				default: {
					const Counter *c = f == F_STARTED ? &m->started
						: f == F_MSG_RECEIVED ? &m->msg_in
						: f == F_MSG_SENT ? &m->msg_out
						: f == F_INVALID_RECEIVED ? &m->invalid_in
						: f == F_INVALID_SENT ? &m->invalid_out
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
	plain_sample(b, name, load(&role->opened));
	snprintf(name, sizeof name, "grpc_%s_connections_closed_total", who);
	snprintf(help, sizeof help, "Total number of connections of the %s that ended.", who);
	family(b, name, "counter", help);
	plain_sample(b, name, load(&role->closed));
	if (which == ROLE_SERVER && role->health != NULL) {
		const HealthGauge *g;
		static const char *const results[3] = { "passed", "failed", "timed_out" };
		unsigned k;

		family(b, "grpc_server_health_serving", "gauge",
		       "Whether the health service of the server says that the service is serving (1) or not (0).");
		for (g = role->health; g != NULL; g = g->next) {
			buf_printf(b, "grpc_server_health_serving{service=\"");
			buf_label_value(b, g->service);
			buf_printf(b, "\"%s} %d\n", b->consts, g->serving);
		}
		family(b, "grpc_server_health_probe_up", "gauge",
		       "Whether the last run of the health probe of the service passed (1) or not (0).");
		for (g = role->health; g != NULL; g = g->next) {
			if (!g->have_probe)
				continue;
			buf_printf(b, "grpc_server_health_probe_up{service=\"");
			buf_label_value(b, g->service);
			buf_printf(b, "\"%s} %d\n", b->consts, g->probe_up);
		}
		family(b, "grpc_server_health_probe_duration_seconds", "gauge",
		       "How long the last run of the health probe of the service took (the time that it was given, if it was given up).");
		for (g = role->health; g != NULL; g = g->next) {
			if (!g->have_probe)
				continue;
			buf_printf(b, "grpc_server_health_probe_duration_seconds{service=\"");
			buf_label_value(b, g->service);
			buf_printf(b, "\"%s} %.6f\n", b->consts, g->probe_seconds);
		}
		family(b, "grpc_server_health_probes_total", "counter",
		       "Total number of runs of the health probe of the service, by how they went.");
		for (g = role->health; g != NULL; g = g->next)
			for (k = 0; g->have_probe && k < 3; k++) {
				buf_printf(b, "grpc_server_health_probes_total{service=\"");
				buf_label_value(b, g->service);
				buf_printf(b, "\",result=\"%s\"%s} %llu\n", results[k], b->consts,
					   (unsigned long long) g->probes[k]);
			}
	}
	if (which == ROLE_CLIENT) {
		family(b, "grpc_client_connect_failures_total", "counter",
		       "Total number of connection attempts of the client that failed or timed out.");
		plain_sample(b, "grpc_client_connect_failures_total", load(&role->connect_failed));
		if (load(&role->subchannels_seen) != 0) {
			static const char *const states[4] = { "idle", "connecting", "ready", "backoff" };
			unsigned k;

			family(b, "grpc_client_subchannels", "gauge",
			       "Connections to one address each (subchannels) of the client, by state.");
			for (k = 0; k < 4; k++)
				buf_printf(b, "grpc_client_subchannels{state=\"%s\"%s} %llu\n", states[k], b->consts,
					   (unsigned long long) load(&role->subchannels[k]));
		}
		if (load(&role->lb_updates) != 0 || load(&role->lb_resolve_failures) != 0) {
			family(b, "grpc_client_lb_addresses", "gauge",
			       "Addresses in the last list that the resolver of the client gave.");
			plain_sample(b, "grpc_client_lb_addresses", load(&role->lb_addresses));
			family(b, "grpc_client_lb_updates_total", "counter",
			       "Total number of lists of addresses that the resolver of the client gave.");
			plain_sample(b, "grpc_client_lb_updates_total", load(&role->lb_updates));
			family(b, "grpc_client_lb_resolve_failures_total", "counter",
			       "Total number of times that the resolver of the client could not find the addresses.");
			plain_sample(b, "grpc_client_lb_resolve_failures_total", load(&role->lb_resolve_failures));
		}
	}
}

char *
protobuf_c_grpc_prometheus_render(ProtobufCGrpcPrometheus *p)
{
	Buf b = {0};
	b.consts = p->const_text != NULL ? p->const_text : "";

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
	size_t n;
	char buf[REQUEST_MAX];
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
	     size_t body_len, const char *body, bool with_body)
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
	if (h->io->stream_write(h->io, h->stream, (size_t) n, (const uint8_t *) head) != 0 ||
	    (with_body && body_len > 0 &&
	     h->io->stream_write(h->io, h->stream, body_len, (const uint8_t *) body) != 0)) {
		hconn_close(h);
		return;
	}
	/* the client closes (it was told to); if it does not, the timer does */
	h->io->timer_start(h->io, h->timer, 2000);
}

static void
hconn_request(size_t head_len, HConn *h)
{
	char *line_end = memchr(h->buf, '\r', head_len);
	char method[16], target[1024];
	char *q;

	h->buf[head_len > 0 ? head_len - 1 : 0] = 0;
	if (line_end == NULL || sscanf(h->buf, "%15s %1023s", method, target) != 2) {
		hconn_answer(h, "400 Bad Request", "", "text/plain", 12, "bad request\n", true);
		return;
	}
	q = strchr(target, '?');
	if (q != NULL)
		*q = 0;
	if (strcmp(target, h->ep->path) != 0) {
		hconn_answer(h, "404 Not Found", "", "text/plain", 10, "not found\n", true);
		return;
	}
	if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
		hconn_answer(h, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "text/plain",
			     19, "method not allowed\n", true);
		return;
	}
	{
		char *text = protobuf_c_grpc_prometheus_render(h->ep->prom);

		if (text == NULL) {
			hconn_answer(h, "500 Internal Server Error", "", "text/plain",
				     14, "out of memory\n", true);
			return;
		}
		hconn_answer(h, "200 OK", "", "text/plain; version=0.0.4; charset=utf-8",
			     strlen(text), text, strcmp(method, "HEAD") != 0);
		free(text);
	}
}

static void
hconn_received(void *data, size_t len, const uint8_t *bytes)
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
			hconn_request(i + 1, h);
			return;
		}
	if (h->n >= REQUEST_MAX)
		hconn_answer(h, "431 Request Header Fields Too Large", "", "text/plain",
			     10, "too large\n", true);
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
protobuf_c_grpc_prometheus_try_listen(ProtobufCGrpcPrometheus *prom,
				  ProtobufCGrpcIoSystem *io, const char *host,
				  unsigned port, const char *path,
			ProtobufCError *error)
{
	ProtobufCGrpcPrometheusEndpoint *ep = calloc(1, sizeof(*ep));

	if (io == NULL)
		io = protobuf_c_grpc_main_get_io();
	if (ep == NULL || io == NULL) {
		free(ep);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot make the default I/O system, or out of memory");
		return NULL;
	}
	ep->prom = prom;
	ep->io = io;
	ep->path = strdup(path != NULL ? path : "/metrics");
	if (ep->path == NULL) {
		free(ep);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (io->listen(io, host, port, endpoint_accepted, ep, &ep->listener) != 0) {
		free(ep->path);
		free(ep);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot listen on %s:%u", host, port);
		return NULL;
	}
	if (io->ref != NULL) {
		io->ref(io);
		ep->took_ref = 1;
	}
	return ep;
}

ProtobufCGrpcPrometheusEndpoint *
protobuf_c_grpc_prometheus_listen(ProtobufCGrpcPrometheus *prom,
				  ProtobufCGrpcIoSystem *io, const char *host,
				  unsigned port, const char *path)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcPrometheusEndpoint *made =
		protobuf_c_grpc_prometheus_try_listen(prom, io, host, port, path, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("prometheus_listen", &error);
	return made;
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
