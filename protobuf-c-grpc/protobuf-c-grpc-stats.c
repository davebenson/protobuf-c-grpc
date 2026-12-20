/*
 * The stock stats observers: "default" (totals and every method) and "small"
 * (totals only), each timed or not, for a server or for a client. One struct
 * serves all eight: what only a server or only a client counts costs a number.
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
	uint64_t invalid_in, invalid_out;
	uint64_t total_ns, max_ns;	/* only for the timed observers */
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
	s->invalid_inbound = c->invalid_in;
	s->invalid_outbound = c->invalid_out;
}

/* The per-method counters of the "default" observers. A call's cookie is a
 * pointer to its method's Counters; the arrays do not move once made. */
typedef struct {
	const ProtobufCSvcDescriptor *descriptor;
	size_t n_methods;
	Counters *methods;
} ServiceEntry;

typedef struct {
	size_t n_services;
	ServiceEntry *services;		/* sorted by descriptor address */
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
			m->invalid_inbound = c->invalid_in;
			m->invalid_outbound = c->invalid_out;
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

/* ---- the observers ---- */

typedef struct {
	ProtobufCGrpcObserver base;	/* must be first */
	bool is_server;
	bool timed;
	bool per_method;		/* "default": a table of the methods */
	Counters total;
	uint64_t opened, closed, connect_failures;
	uint64_t subchannels[4];	/* in each state now (idle, connecting, ready, backoff) */
	uint64_t lb_addresses, lb_updates, lb_resolve_failures;
	MethodTable table;
} StockStats;

/* The cookie of a call, kept in the event's state, is the Counters of its method (or
 * NULL: "small", or out of memory: then only the totals count). */
static void
stats_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	StockStats *s = (StockStats *) self;
	Counters *m = ev->state != NULL ? *ev->state : NULL;

	switch (ev->kind) {
	case PROTOBUF_C_GRPC_EVENT_CALL_STARTED:
		s->total.started++;
		if (s->per_method) {
			m = table_method(&s->table, ev->service, ev->method_index);
			if (m != NULL)
				m->started++;
			*ev->state = m;
		}
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED:
		s->total.inbound++;
		if (m != NULL)
			m->inbound++;
		break;
	case PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT:
		s->total.outbound++;
		if (m != NULL)
			m->outbound++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CALL_ENDED:
		counters_end(&s->total, (int) ev->status);
		if (m != NULL)
			counters_end(m, (int) ev->status);
		if (s->timed) {
			counters_duration(&s->total, ev->duration_ns);
			if (m != NULL)
				counters_duration(m, ev->duration_ns);
		}
		break;
	case PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED:
		/* a server's requests and a client's responses are what came in */
		if (s->is_server != (ev->response != 0)) {
			s->total.invalid_in++;
			if (m != NULL)
				m->invalid_in++;
		} else {
			s->total.invalid_out++;
			if (m != NULL)
				m->invalid_out++;
		}
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_OPENED:
		s->opened++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CONN_CLOSED:
		s->closed++;
		break;
	case PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED:
		s->connect_failures++;
		break;
	case PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE:
		/* GONE, as the old state, is a new subchannel; as the new, one that is no more */
		if (ev->subchannel_old_state >= 0 && ev->subchannel_old_state < 4 && s->subchannels[ev->subchannel_old_state] > 0)
			s->subchannels[ev->subchannel_old_state]--;
		if (ev->subchannel_state >= 0 && ev->subchannel_state < 4)
			s->subchannels[ev->subchannel_state]++;
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES:
		s->lb_updates++;
		s->lb_addresses = ev->n_addresses;
		break;
	case PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED:
		s->lb_resolve_failures++;
		break;
	default:
		break;
	}
}

static int
stats_service_added(ProtobufCGrpcObserver *self, const ProtobufCSvcDescriptor *d)
{
	StockStats *s = (StockStats *) self;

	return !s->per_method || table_find(&s->table, d, true) != NULL ? 0 : -1;
}

/* only for the side that it was made for */
static int
stats_attached(ProtobufCGrpcObserver *self, int is_server, const char *target)
{
	(void) target;
	return (!is_server) == (!((StockStats *) self)->is_server) ? 0 : -1;
}

static ProtobufCGrpcStats *
stats_get(ProtobufCGrpcObserver *self)
{
	StockStats *d = (StockStats *) self;
	ProtobufCGrpcStats *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	fill_totals(s, &d->total, d->timed);
	s->is_server = d->is_server;
	s->connections_opened = d->opened;
	s->connections_closed = d->closed;
	s->connect_failures = d->connect_failures;
	s->subchannels_idle = d->subchannels[0];
	s->subchannels_connecting = d->subchannels[1];
	s->subchannels_ready = d->subchannels[2];
	s->subchannels_backoff = d->subchannels[3];
	s->lb_addresses = d->lb_addresses;
	s->lb_updates = d->lb_updates;
	s->lb_resolve_failures = d->lb_resolve_failures;
	if (d->per_method && table_snapshot(&d->table, s) != 0) {
		free(s);
		return NULL;
	}
	return s;
}

static void
stats_free(ProtobufCGrpcObserver *self, ProtobufCGrpcStats *s)
{
	(void) self;
	if (s != NULL) {
		free(s->methods);
		free(s);
	}
}

static void
stats_destroy(ProtobufCGrpcObserver *self)
{
	StockStats *d = (StockStats *) self;

	table_free(&d->table);
	free(d);
}

static ProtobufCGrpcObserver *
stock_new(bool is_server, bool per_method, bool timed, ProtobufCError *error)
{
	StockStats *d = calloc(1, sizeof(*d));
	uint32_t interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONN_OPENED) |
		PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED);

	if (d == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (!is_server)
		interest |= PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED) |
			PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE) |
			PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES) |
			PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_LB_RESOLVE_FAILED);
	d->is_server = is_server;
	d->per_method = per_method;
	d->timed = timed;
	d->base.interest = interest;
	d->base.wants_duration = timed;
	d->base.event = stats_event;
	d->base.service_added = stats_service_added;
	d->base.destroy = stats_destroy;
	d->base.get_stats = stats_get;
	d->base.free_stats = stats_free;
	d->base.attached = stats_attached;
	return &d->base;
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_server_default(ProtobufCError *error)
{
	return stock_new(true, true, false, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_server_default(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_server_default(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_server_default", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_server_default_timed(ProtobufCError *error)
{
	return stock_new(true, true, true, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_server_default_timed(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_server_default_timed(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_server_default_timed", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_server_small(ProtobufCError *error)
{
	return stock_new(true, false, false, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_server_small(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_server_small(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_server_small", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_server_small_timed(ProtobufCError *error)
{
	return stock_new(true, false, true, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_server_small_timed(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_server_small_timed(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_server_small_timed", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_client_default(ProtobufCError *error)
{
	return stock_new(false, true, false, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_client_default(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_client_default(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_client_default", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_client_default_timed(ProtobufCError *error)
{
	return stock_new(false, true, true, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_client_default_timed(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_client_default_timed(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_client_default_timed", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_client_small(ProtobufCError *error)
{
	return stock_new(false, false, false, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_client_small(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_client_small(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_client_small", &error);
	return made;
}
ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_try_new_client_small_timed(ProtobufCError *error)
{
	return stock_new(false, false, true, error);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_stats_observer_new_client_small_timed(void)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_stats_observer_try_new_client_small_timed(&error);

	if (made == NULL)
		protobuf_c_grpc__fatal("stats_observer_new_client_small_timed", &error);
	return made;
}

void
protobuf_c_grpc_stats_observer_free(ProtobufCGrpcObserver *observer)
{
	if (observer != NULL && observer->destroy != NULL)
		observer->destroy(observer);
}

ProtobufCGrpcStats *
protobuf_c_grpc_stats_observer_get_stats(ProtobufCGrpcObserver *observer)
{
	return observer != NULL && observer->get_stats != NULL ? observer->get_stats(observer) : NULL;
}

void
protobuf_c_grpc_stats_observer_free_stats(ProtobufCGrpcObserver *observer, ProtobufCGrpcStats *stats)
{
	if (observer != NULL && observer->free_stats != NULL && stats != NULL)
		observer->free_stats(observer, stats);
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
	size_t len, cap;
	char *p;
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
	Text t = { 0, 0, NULL, false };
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
	if (s->invalid_inbound != 0 || s->invalid_outbound != 0)
		text_printf(&t, ", %llu invalid in, %llu invalid out",
			    (unsigned long long) s->invalid_inbound,
			    (unsigned long long) s->invalid_outbound);
	if (!s->is_server)
		text_printf(&t, ", %llu connection attempts failed",
			    (unsigned long long) s->connect_failures);
	if (!s->is_server && (s->lb_updates != 0 || s->lb_resolve_failures != 0))
		text_printf(&t, "; %llu addresses (%llu ready, %llu connecting, %llu idle, %llu backing off), "
			    "%llu lists, %llu lookups failed",
			    (unsigned long long) s->lb_addresses,
			    (unsigned long long) s->subchannels_ready,
			    (unsigned long long) s->subchannels_connecting,
			    (unsigned long long) s->subchannels_idle,
			    (unsigned long long) s->subchannels_backoff,
			    (unsigned long long) s->lb_updates,
			    (unsigned long long) s->lb_resolve_failures);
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
		if (m->invalid_inbound != 0 || m->invalid_outbound != 0)
			text_printf(&t, ", %llu invalid in, %llu invalid out",
				    (unsigned long long) m->invalid_inbound,
				    (unsigned long long) m->invalid_outbound);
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
