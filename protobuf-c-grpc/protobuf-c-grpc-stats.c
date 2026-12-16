/*
 * The stock stats updaters: "default" (totals and every method) and "small"
 * (totals only), each in a flavour for servers and one for clients. The two
 * flavours are different structs, so that neither carries what only the
 * other needs.
 *
 * Everything runs on the loop thread: plain integers, no locks.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

/* ---- shared pieces ---- */

typedef struct {
	uint64_t started, completed, failed, inbound, outbound;
	uint64_t total_ns, max_ns;	/* only for the timed updaters */
} Counters;

static void
counters_duration(Counters *c, uint64_t ns)
{
	c->total_ns += ns;
	if (ns > c->max_ns)
		c->max_ns = ns;
}

static void
counters_end(Counters *c, int status)
{
	c->completed++;
	if (status != PROTOBUF_C_ERROR_OK)
		c->failed++;
}

static void
fill_totals(ProtobufCGrpcStats *s, const Counters *c, bool timed)
{
	s->struct_size = sizeof *s;
	s->has_timings = timed;
	s->total_duration_ns = c->total_ns;
	s->max_duration_ns = c->max_ns;
	s->completed = c->completed;
	s->pending = c->started > c->completed ? c->started - c->completed : 0;
	s->failed = c->failed;
	s->inbound = c->inbound;
	s->outbound = c->outbound;
}

/* The per-method counters of the "default" updaters. A call's cookie is a
 * pointer to its method's Counters; the arrays do not move once made. */
typedef struct {
	const ProtobufCSvcDescriptor *descriptor;
	Counters *methods;
	size_t n_methods;
} ServiceEntry;

typedef struct {
	ServiceEntry *services;		/* sorted by descriptor address */
	size_t n_services;
	size_t last;			/* the entry used last: calls come in runs */
} MethodTable;

/* The place of `d` in the sorted entries: the first entry that is not
 * before it (so, where it is, if it is there). Addresses are compared as
 * integers, as unrelated pointers cannot be compared otherwise. */
static size_t
table_lower_bound(const MethodTable *t, const ProtobufCSvcDescriptor *d)
{
	size_t lo = 0, hi = t->n_services;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if ((uintptr_t) t->services[mid].descriptor < (uintptr_t) d)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* The entry of a service, found by binary search, and made (one insertion
 * into the sorted array) if `create` and it is not there. NULL if it is not
 * there and not made, or out of memory. */
static ServiceEntry *
table_find(MethodTable *t, const ProtobufCSvcDescriptor *d, bool create)
{
	ServiceEntry *e;
	Counters *methods;
	size_t pos;

	if (t->last < t->n_services && t->services[t->last].descriptor == d)
		return &t->services[t->last];
	pos = table_lower_bound(t, d);
	if (pos < t->n_services && t->services[pos].descriptor == d) {
		t->last = pos;
		return &t->services[pos];
	}
	if (!create)
		return NULL;
	methods = calloc(d->n_methods ? d->n_methods : 1, sizeof(Counters));
	if (methods == NULL)
		return NULL;
	e = realloc(t->services, (t->n_services + 1) * sizeof(*e));
	if (e == NULL) {
		free(methods);
		return NULL;
	}
	t->services = e;
	/* insertion: move the larger entries up one place. (The counters stay
	 * where they are, so the cookies of calls in flight stay good.) */
	memmove(&e[pos + 1], &e[pos], (t->n_services - pos) * sizeof(*e));
	e[pos].descriptor = d;
	e[pos].methods = methods;
	e[pos].n_methods = d->n_methods;
	t->n_services++;
	t->last = pos;
	return &e[pos];
}

static void
table_free(MethodTable *t)
{
	size_t i;

	for (i = 0; i < t->n_services; i++)
		free(t->services[i].methods);
	free(t->services);
}

/* Counters of a method, or NULL (out of memory: then only the totals count). */
static Counters *
table_method(MethodTable *t, const ProtobufCSvcDescriptor *d, unsigned index)
{
	ServiceEntry *e = table_find(t, d, true);

	return e != NULL && index < e->n_methods ? &e->methods[index] : NULL;
}

static const char *
service_name(const ServiceEntry *e)
{
	return e->descriptor->name != NULL ? e->descriptor->name : "";
}

/* Fill in the methods of a snapshot: the methods that have had a call (a
 * method never called is all zeros: not worth a line), services in the order
 * of their names (the table's own order is by address, which differs from
 * run to run). 0, or -1 if out of memory. */
static int
table_snapshot(const MethodTable *t, ProtobufCGrpcStats *s)
{
	const ServiceEntry **order;
	size_t i, j, n = 0, total = 0;

	for (i = 0; i < t->n_services; i++)
		total += t->services[i].n_methods;
	if (total == 0)
		return 0;
	order = malloc(t->n_services * sizeof(*order));
	s->methods = calloc(total, sizeof(*s->methods));
	if (order == NULL || s->methods == NULL) {
		free(order);
		free(s->methods);
		s->methods = NULL;
		return -1;
	}
	for (i = 0; i < t->n_services; i++) {	/* insertion sort by name */
		const ServiceEntry *e = &t->services[i];

		for (j = i; j > 0 &&
		     strcmp(service_name(order[j - 1]), service_name(e)) > 0; j--)
			order[j] = order[j - 1];
		order[j] = e;
	}
	for (i = 0; i < t->n_services; i++) {
		const ServiceEntry *e = order[i];

		for (j = 0; j < e->n_methods; j++) {
			const Counters *c = &e->methods[j];
			ProtobufCGrpcMethodStats *m = &s->methods[n];

			if (e->descriptor->methods[j].name == NULL ||
			    c->started == 0)
				continue;
			m->struct_size = sizeof *m;
			m->service = e->descriptor;
			m->method = &e->descriptor->methods[j];
			m->completed = c->completed;
			m->pending = c->started > c->completed
				? c->started - c->completed : 0;
			m->failed = c->failed;
			m->inbound = c->inbound;
			m->outbound = c->outbound;
			m->total_duration_ns = c->total_ns;
			m->max_duration_ns = c->max_ns;
			n++;
		}
	}
	free(order);
	s->n_methods = n;
	if (n == 0) {			/* nothing was called: no list at all */
		free(s->methods);
		s->methods = NULL;
	}
	return 0;
}

static void
stats_free(ProtobufCGrpcStatsUpdater *self, ProtobufCGrpcStats *s)
{
	(void) self;
	if (s != NULL) {
		free(s->methods);
		free(s);
	}
}

/* ---- "default" ---- */

typedef struct {
	ProtobufCGrpcServerStatsUpdater base;	/* must be first */
	bool timed;
	Counters total;
	uint64_t opened, closed;
	MethodTable table;
} DefaultServer;

typedef struct {
	ProtobufCGrpcClientStatsUpdater base;	/* must be first */
	bool timed;
	Counters total;
	uint64_t opened, closed, connect_failures;
	MethodTable table;
} DefaultClient;

/* A call begins: the same for both flavours, which hand over their totals
 * and tables. */
static void *
default_start(Counters *total, MethodTable *table,
	      const ProtobufCSvcDescriptor *d, unsigned index)
{
	Counters *m = table_method(table, d, index);

	total->started++;
	if (m != NULL)
		m->started++;
	return m;
}

static void *
dserver_start(ProtobufCGrpcStatsUpdater *u, const ProtobufCSvcDescriptor *d,
	      unsigned index)
{
	DefaultServer *s = (DefaultServer *) u;

	return default_start(&s->total, &s->table, d, index);
}

static void *
dclient_start(ProtobufCGrpcStatsUpdater *u, const ProtobufCSvcDescriptor *d,
	      unsigned index)
{
	DefaultClient *c = (DefaultClient *) u;

	return default_start(&c->total, &c->table, d, index);
}

static void
dserver_input(ProtobufCGrpcStatsUpdater *u, void *m)
{
	((DefaultServer *) u)->total.inbound++;
	if (m != NULL)
		((Counters *) m)->inbound++;
}

static void
dclient_input(ProtobufCGrpcStatsUpdater *u, void *m)
{
	((DefaultClient *) u)->total.inbound++;
	if (m != NULL)
		((Counters *) m)->inbound++;
}

static void
dserver_output(ProtobufCGrpcStatsUpdater *u, void *m)
{
	((DefaultServer *) u)->total.outbound++;
	if (m != NULL)
		((Counters *) m)->outbound++;
}

static void
dclient_output(ProtobufCGrpcStatsUpdater *u, void *m)
{
	((DefaultClient *) u)->total.outbound++;
	if (m != NULL)
		((Counters *) m)->outbound++;
}

static void
dserver_end(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status)
{
	counters_end(&((DefaultServer *) u)->total, status);
	if (m != NULL)
		counters_end((Counters *) m, status);
}

static void
dclient_end(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status)
{
	counters_end(&((DefaultClient *) u)->total, status);
	if (m != NULL)
		counters_end((Counters *) m, status);
}

static void
dserver_duration(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status, uint64_t ns)
{
	(void) status;
	counters_duration(&((DefaultServer *) u)->total, ns);
	if (m != NULL)
		counters_duration((Counters *) m, ns);
}

static void
dclient_duration(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status, uint64_t ns)
{
	(void) status;
	counters_duration(&((DefaultClient *) u)->total, ns);
	if (m != NULL)
		counters_duration((Counters *) m, ns);
}

static int
dserver_service_added(ProtobufCGrpcStatsUpdater *u,
		      const ProtobufCSvcDescriptor *d)
{
	return table_find(&((DefaultServer *) u)->table, d, true) != NULL ? 0 : -1;
}

static int
dclient_service_added(ProtobufCGrpcStatsUpdater *u,
		      const ProtobufCSvcDescriptor *d)
{
	return table_find(&((DefaultClient *) u)->table, d, true) != NULL ? 0 : -1;
}

static ProtobufCGrpcStats *
dserver_get(ProtobufCGrpcStatsUpdater *u)
{
	DefaultServer *d = (DefaultServer *) u;
	ProtobufCGrpcStats *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	fill_totals(s, &d->total, d->timed);
	s->is_server = true;
	s->connections_opened = d->opened;
	s->connections_closed = d->closed;
	if (table_snapshot(&d->table, s) != 0) {
		free(s);
		return NULL;
	}
	return s;
}

static ProtobufCGrpcStats *
dclient_get(ProtobufCGrpcStatsUpdater *u)
{
	DefaultClient *d = (DefaultClient *) u;
	ProtobufCGrpcStats *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	fill_totals(s, &d->total, d->timed);
	s->connections_opened = d->opened;
	s->connections_closed = d->closed;
	s->connect_failures = d->connect_failures;
	if (table_snapshot(&d->table, s) != 0) {
		free(s);
		return NULL;
	}
	return s;
}

static void
dserver_destroy(ProtobufCGrpcStatsUpdater *u)
{
	DefaultServer *d = (DefaultServer *) u;

	table_free(&d->table);
	free(d);
}

static void
dclient_destroy(ProtobufCGrpcStatsUpdater *u)
{
	DefaultClient *d = (DefaultClient *) u;

	table_free(&d->table);
	free(d);
}

static void
dserver_opened(ProtobufCGrpcServerStatsUpdater *u)
{
	((DefaultServer *) u)->opened++;
}

static void
dserver_closed(ProtobufCGrpcServerStatsUpdater *u)
{
	((DefaultServer *) u)->closed++;
}

static void
dclient_opened(ProtobufCGrpcClientStatsUpdater *u)
{
	((DefaultClient *) u)->opened++;
}

static void
dclient_closed(ProtobufCGrpcClientStatsUpdater *u)
{
	((DefaultClient *) u)->closed++;
}

static void
dclient_connect_failed(ProtobufCGrpcClientStatsUpdater *u)
{
	((DefaultClient *) u)->connect_failures++;
}

/* The stock factories: a factory and whether it times calls. */
typedef struct {
	ProtobufCGrpcStatsUpdaterFactory base;	/* must be first */
	bool timed;
} StockFactory;

static ProtobufCGrpcServerStatsUpdater *
default_new_server(ProtobufCGrpcStatsUpdaterFactory *f)
{
	DefaultServer *d = calloc(1, sizeof(*d));

	if (d == NULL)
		return NULL;
	d->timed = ((StockFactory *) f)->timed;
	if (d->timed)
		d->base.base.method_finished_duration = dserver_duration;
	d->base.base.method_start = dserver_start;
	d->base.base.method_input = dserver_input;
	d->base.base.method_output = dserver_output;
	d->base.base.method_end = dserver_end;
	d->base.base.service_added = dserver_service_added;
	d->base.base.get_stats = dserver_get;
	d->base.base.free_stats = stats_free;
	d->base.base.destroy = dserver_destroy;
	d->base.connection_opened = dserver_opened;
	d->base.connection_closed = dserver_closed;
	return &d->base;
}

static ProtobufCGrpcClientStatsUpdater *
default_new_client(ProtobufCGrpcStatsUpdaterFactory *f)
{
	DefaultClient *d = calloc(1, sizeof(*d));

	if (d == NULL)
		return NULL;
	d->timed = ((StockFactory *) f)->timed;
	if (d->timed)
		d->base.base.method_finished_duration = dclient_duration;
	d->base.base.method_start = dclient_start;
	d->base.base.method_input = dclient_input;
	d->base.base.method_output = dclient_output;
	d->base.base.method_end = dclient_end;
	d->base.base.service_added = dclient_service_added;
	d->base.base.get_stats = dclient_get;
	d->base.base.free_stats = stats_free;
	d->base.base.destroy = dclient_destroy;
	d->base.connection_opened = dclient_opened;
	d->base.connection_closed = dclient_closed;
	d->base.connect_failed = dclient_connect_failed;
	return &d->base;
}

static StockFactory default_factory = {
	{ "default", default_new_client, default_new_server, NULL }, false
};
static StockFactory default_timed_factory = {
	{ "default-timed", default_new_client, default_new_server, NULL }, true
};

ProtobufCGrpcStatsUpdaterFactory *
protobuf_c_grpc_stats_factory_default(void)
{
	return &default_factory.base;
}

ProtobufCGrpcStatsUpdaterFactory *
protobuf_c_grpc_stats_factory_default_timed(void)
{
	return &default_timed_factory.base;
}

/* ---- "small": totals only ---- */

typedef struct {
	ProtobufCGrpcServerStatsUpdater base;	/* must be first */
	bool timed;
	Counters total;
	uint64_t opened, closed;
} SmallServer;

typedef struct {
	ProtobufCGrpcClientStatsUpdater base;	/* must be first */
	bool timed;
	Counters total;
	uint64_t opened, closed, connect_failures;
} SmallClient;

static void *
sserver_start(ProtobufCGrpcStatsUpdater *u, const ProtobufCSvcDescriptor *d,
	      unsigned index)
{
	(void) d; (void) index;
	((SmallServer *) u)->total.started++;
	return NULL;
}

static void *
sclient_start(ProtobufCGrpcStatsUpdater *u, const ProtobufCSvcDescriptor *d,
	      unsigned index)
{
	(void) d; (void) index;
	((SmallClient *) u)->total.started++;
	return NULL;
}

static void
sserver_input(ProtobufCGrpcStatsUpdater *u, void *m)
{
	(void) m;
	((SmallServer *) u)->total.inbound++;
}

static void
sclient_input(ProtobufCGrpcStatsUpdater *u, void *m)
{
	(void) m;
	((SmallClient *) u)->total.inbound++;
}

static void
sserver_output(ProtobufCGrpcStatsUpdater *u, void *m)
{
	(void) m;
	((SmallServer *) u)->total.outbound++;
}

static void
sclient_output(ProtobufCGrpcStatsUpdater *u, void *m)
{
	(void) m;
	((SmallClient *) u)->total.outbound++;
}

static void
sserver_end(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status)
{
	(void) m;
	counters_end(&((SmallServer *) u)->total, status);
}

static void
sclient_end(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status)
{
	(void) m;
	counters_end(&((SmallClient *) u)->total, status);
}

static void
sserver_duration(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status, uint64_t ns)
{
	(void) m; (void) status;
	counters_duration(&((SmallServer *) u)->total, ns);
}

static void
sclient_duration(ProtobufCGrpcStatsUpdater *u, void *m, ProtobufCErrorCode status, uint64_t ns)
{
	(void) m; (void) status;
	counters_duration(&((SmallClient *) u)->total, ns);
}

static int
small_service_added(ProtobufCGrpcStatsUpdater *u,
		    const ProtobufCSvcDescriptor *d)
{
	(void) u; (void) d;
	return 0;
}

static ProtobufCGrpcStats *
sserver_get(ProtobufCGrpcStatsUpdater *u)
{
	SmallServer *d = (SmallServer *) u;
	ProtobufCGrpcStats *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	fill_totals(s, &d->total, d->timed);
	s->is_server = true;
	s->connections_opened = d->opened;
	s->connections_closed = d->closed;
	return s;
}

static ProtobufCGrpcStats *
sclient_get(ProtobufCGrpcStatsUpdater *u)
{
	SmallClient *d = (SmallClient *) u;
	ProtobufCGrpcStats *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	fill_totals(s, &d->total, d->timed);
	s->connections_opened = d->opened;
	s->connections_closed = d->closed;
	s->connect_failures = d->connect_failures;
	return s;
}

static void
small_destroy(ProtobufCGrpcStatsUpdater *u)
{
	free(u);			/* `base` is first in both flavours */
}

static void
sserver_opened(ProtobufCGrpcServerStatsUpdater *u)
{
	((SmallServer *) u)->opened++;
}

static void
sserver_closed(ProtobufCGrpcServerStatsUpdater *u)
{
	((SmallServer *) u)->closed++;
}

static void
sclient_opened(ProtobufCGrpcClientStatsUpdater *u)
{
	((SmallClient *) u)->opened++;
}

static void
sclient_closed(ProtobufCGrpcClientStatsUpdater *u)
{
	((SmallClient *) u)->closed++;
}

static void
sclient_connect_failed(ProtobufCGrpcClientStatsUpdater *u)
{
	((SmallClient *) u)->connect_failures++;
}

static ProtobufCGrpcServerStatsUpdater *
small_new_server(ProtobufCGrpcStatsUpdaterFactory *f)
{
	SmallServer *d = calloc(1, sizeof(*d));

	if (d == NULL)
		return NULL;
	d->timed = ((StockFactory *) f)->timed;
	if (d->timed)
		d->base.base.method_finished_duration = sserver_duration;
	d->base.base.method_start = sserver_start;
	d->base.base.method_input = sserver_input;
	d->base.base.method_output = sserver_output;
	d->base.base.method_end = sserver_end;
	d->base.base.service_added = small_service_added;
	d->base.base.get_stats = sserver_get;
	d->base.base.free_stats = stats_free;
	d->base.base.destroy = small_destroy;
	d->base.connection_opened = sserver_opened;
	d->base.connection_closed = sserver_closed;
	return &d->base;
}

static ProtobufCGrpcClientStatsUpdater *
small_new_client(ProtobufCGrpcStatsUpdaterFactory *f)
{
	SmallClient *d = calloc(1, sizeof(*d));

	if (d == NULL)
		return NULL;
	d->timed = ((StockFactory *) f)->timed;
	if (d->timed)
		d->base.base.method_finished_duration = sclient_duration;
	d->base.base.method_start = sclient_start;
	d->base.base.method_input = sclient_input;
	d->base.base.method_output = sclient_output;
	d->base.base.method_end = sclient_end;
	d->base.base.service_added = small_service_added;
	d->base.base.get_stats = sclient_get;
	d->base.base.free_stats = stats_free;
	d->base.base.destroy = small_destroy;
	d->base.connection_opened = sclient_opened;
	d->base.connection_closed = sclient_closed;
	d->base.connect_failed = sclient_connect_failed;
	return &d->base;
}

static StockFactory small_factory = {
	{ "small", small_new_client, small_new_server, NULL }, false
};
static StockFactory small_timed_factory = {
	{ "small-timed", small_new_client, small_new_server, NULL }, true
};

ProtobufCGrpcStatsUpdaterFactory *
protobuf_c_grpc_stats_factory_small(void)
{
	return &small_factory.base;
}

ProtobufCGrpcStatsUpdaterFactory *
protobuf_c_grpc_stats_factory_small_timed(void)
{
	return &small_timed_factory.base;
}

/* ---- the entry points of servers and clients ---- */

ProtobufCGrpcStats *
protobuf_c_grpc_server_get_stats(ProtobufCGrpcServer *server)
{
	if (server == NULL || server->obs.stats == NULL)
		return NULL;
	return server->obs.stats->get_stats(server->obs.stats);
}

void
protobuf_c_grpc_server_free_stats(ProtobufCGrpcServer *server,
				   ProtobufCGrpcStats *stats)
{
	if (server != NULL && server->obs.stats != NULL && stats != NULL)
		server->obs.stats->free_stats(server->obs.stats, stats);
}

/* ---- text ---- */

typedef struct {
	char *p;
	size_t len, cap;
	bool failed;
} Text;

static void
text_printf(Text *t, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (t->failed)
		return;
	for (;;) {
		va_start(ap, fmt);
		n = vsnprintf(t->p != NULL ? t->p + t->len : NULL,
			      t->cap - t->len, fmt, ap);
		va_end(ap);
		if (n < 0) {
			t->failed = true;
			return;
		}
		if (t->p != NULL && (size_t) n < t->cap - t->len) {
			t->len += (size_t) n;
			return;
		}
		{
			size_t cap = t->cap ? t->cap * 2 : 256;
			char *np;

			while (cap - t->len <= (size_t) n)
				cap *= 2;
			np = realloc(t->p, cap);
			if (np == NULL) {
				t->failed = true;
				return;
			}
			t->p = np;
			t->cap = cap;
		}
	}
}

/* 123 ns, 1.5 us, 2.0 ms, 3.00 s */
static void
format_duration(char out[24], uint64_t ns)
{
	if (ns < 1000)
		snprintf(out, 24, "%llu ns", (unsigned long long) ns);
	else if (ns < 1000000)
		snprintf(out, 24, "%.1f us", (double) ns / 1e3);
	else if (ns < 1000000000)
		snprintf(out, 24, "%.1f ms", (double) ns / 1e6);
	else
		snprintf(out, 24, "%.2f s", (double) ns / 1e9);
}

static void
text_timings(Text *t, uint64_t completed, uint64_t total, uint64_t max)
{
	char a[24], b[24], c[24];

	format_duration(a, total);
	format_duration(b, completed > 0 ? total / completed : 0);
	format_duration(c, max);
	text_printf(t, ", total %s, mean %s, max %s", a, b, c);
}

char *
protobuf_c_grpc_stats_to_string(const ProtobufCGrpcStats *s)
{
	Text t = { NULL, 0, 0, false };
	size_t i;

	if (s == NULL)
		return NULL;
	text_printf(&t, "%s: %llu calls (%llu pending, %llu completed, %llu failed), "
		    "%llu in, %llu out; %llu connections opened, %llu closed",
		    s->is_server ? "server" : "client",
		    (unsigned long long) (s->pending + s->completed),
		    (unsigned long long) s->pending,
		    (unsigned long long) s->completed,
		    (unsigned long long) s->failed,
		    (unsigned long long) s->inbound,
		    (unsigned long long) s->outbound,
		    (unsigned long long) s->connections_opened,
		    (unsigned long long) s->connections_closed);
	if (!s->is_server)
		text_printf(&t, ", %llu connection attempts failed",
			    (unsigned long long) s->connect_failures);
	if (s->has_timings)
		text_timings(&t, s->completed, s->total_duration_ns,
			     s->max_duration_ns);
	text_printf(&t, "\n");
	for (i = 0; i < s->n_methods; i++) {
		const ProtobufCGrpcMethodStats *m = &s->methods[i];

		text_printf(&t, "  %s/%s: %llu pending, %llu completed (%llu failed), "
			    "%llu in, %llu out",
			    m->service->name != NULL ? m->service->name : "?",
			    m->method->name,
			    (unsigned long long) m->pending,
			    (unsigned long long) m->completed,
			    (unsigned long long) m->failed,
			    (unsigned long long) m->inbound,
			    (unsigned long long) m->outbound);
		if (s->has_timings)
			text_timings(&t, m->completed, m->total_duration_ns,
				     m->max_duration_ns);
		text_printf(&t, "\n");
	}
	if (t.failed) {
		free(t.p);
		return NULL;
	}
	return t.p;
}
