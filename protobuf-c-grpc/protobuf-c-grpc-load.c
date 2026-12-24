/*
 * How loaded a server is (protobuf_c_grpc_server_get_load()): the rates over a sliding window
 * of the calls that ended, which an internal observer counts, and how full the
 * connections are, which is looked at when asked (once a second at most).
 *
 * The same figures serve health checking and the ORCA reports, which is why they are
 * taken here, once.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc-internal.h"

#define MAX_WINDOW_S 60
#define DEFAULT_WINDOW_S 10
#define GAUGE_REFRESH_NS ((uint64_t) 1000000000u)
#define AGE_BUCKETS 64			/* seconds that the age of a running call is told apart over; older ones are counted together */

typedef struct {
	uint64_t sec;			/* the second of the monotonic clock that it counts; 0: none */
	uint64_t calls, errors;
} Bucket;

struct ServerLoad {
	ProtobufCGrpcObserver obs;	/* first */
	ProtobufCGrpcServer *server;
	unsigned window_s;
	size_t max_pending;
	uint64_t start_ns;
	uint64_t pending;
	Bucket buckets[MAX_WINDOW_S];
	/* the calls that are running and are not streams, by the second that they began in (a stream may run for as long as it likes, so
	 * it is no sign that something is stuck): a call's second is kept in its cookie, so that nothing is allocated for a call */
	uint64_t running[AGE_BUCKETS];
	uint64_t stale;			/* those that began AGE_BUCKETS seconds ago or earlier */
	uint64_t adv_sec;		/* the second that `running` is brought up to */
	uint64_t pending_unary;
	/* looked at when asked, at most once a second */
	uint64_t gauges_at_ns;		/* 0: never */
	double streams_u, buffer_u;
};

static uint64_t
clock_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
}

/* Is it the server's fault that a call ended with this? The caller's mistakes and the caller's
 * leaving are not. */
static bool
status_is_server_fault(ProtobufCErrorCode code)
{
	switch (code) {
	case PROTOBUF_C_ERROR_INTERNAL:
	case PROTOBUF_C_ERROR_UNKNOWN:
	case PROTOBUF_C_ERROR_UNAVAILABLE:
	case PROTOBUF_C_ERROR_DATA_LOSS:
	case PROTOBUF_C_ERROR_DEADLINE_EXCEEDED:
		return true;
	default:
		return false;
	}
}

/* Bring `running` up to second `sec`: what began a bucket's cycle ago is stale now. */
static void
advance(struct ServerLoad *l, uint64_t sec)
{
	uint64_t s;

	if (sec <= l->adv_sec)
		return;
	if (sec - l->adv_sec >= AGE_BUCKETS) {
		for (s = 0; s < AGE_BUCKETS; s++) {
			l->stale += l->running[s];
			l->running[s] = 0;
		}
	} else {
		for (s = l->adv_sec + 1; s <= sec; s++) {
			l->stale += l->running[s % AGE_BUCKETS];
			l->running[s % AGE_BUCKETS] = 0;
		}
	}
	l->adv_sec = sec;
}

static void
load_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	struct ServerLoad *l = (struct ServerLoad *) self;

	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED) {
		l->pending++;
		if (ev->state != NULL) {
			bool unary = ev->service != NULL && ev->method_index < ev->service->n_methods &&
				!(ev->service->methods[ev->method_index].flags &
				  (PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING | PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING));

			if (unary) {
				uint64_t sec = clock_ns() / 1000000000u;

				advance(l, sec);
				l->running[sec % AGE_BUCKETS]++;
				l->pending_unary++;
				*ev->state = (void *) (uintptr_t) (sec + 2);	/* its second (2 and over: 1 is a stream, NULL none) */
			} else {
				*ev->state = (void *) (uintptr_t) 1;
			}
		}
	} else if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED) {
		uint64_t sec = clock_ns() / 1000000000u;
		Bucket *b = &l->buckets[sec % l->window_s];
		uintptr_t cookie = ev->state != NULL ? (uintptr_t) *ev->state : 0;

		if (cookie >= 2) {
			uint64_t began = cookie - 2;

			advance(l, sec);
			if (l->pending_unary > 0)
				l->pending_unary--;
			if (l->adv_sec - began < AGE_BUCKETS) {
				if (l->running[began % AGE_BUCKETS] > 0)
					l->running[began % AGE_BUCKETS]--;
			} else if (l->stale > 0) {
				l->stale--;
			}
		}
		if (l->pending > 0)
			l->pending--;
		if (b->sec != sec) {		/* an old second: this one starts afresh */
			b->sec = sec;
			b->calls = b->errors = 0;
		}
		b->calls++;
		if (status_is_server_fault(ev->status))
			b->errors++;
	}
}

struct ServerLoad *
protobuf_c_grpc__load_new(ProtobufCGrpcServer *server, unsigned window_s, size_t max_pending)
{
	struct ServerLoad *l = calloc(1, sizeof *l);

	if (l == NULL)
		return NULL;
	l->server = server;
	l->window_s = window_s == 0 ? DEFAULT_WINDOW_S : window_s > MAX_WINDOW_S ? MAX_WINDOW_S : window_s;
	l->max_pending = max_pending;
	l->start_ns = clock_ns();
	l->adv_sec = l->start_ns / 1000000000u;
	l->obs.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) |
			  PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED);
	l->obs.event = load_event;
	return l;
}

ProtobufCGrpcObserver *
protobuf_c_grpc__load_observer(struct ServerLoad *load)
{
	return &load->obs;
}

void
protobuf_c_grpc__load_free(struct ServerLoad *load)
{
	free(load);
}

/* How full the fullest connection is. */
static void
load_look_at_connections(struct ServerLoad *l, uint64_t now)
{
	const ConnPump *p;
	double streams_u = 0, buffer_u = 0;

	for (p = l->server->conns; p != NULL; p = p->next) {
		size_t open, max_streams, buffered, max_buffered;
		double u;

		if (p->conn == NULL)
			continue;
		protobuf_c_grpc__conn_load(p->conn, &open, &max_streams, &buffered, &max_buffered);
		u = max_streams ? (double) open / (double) max_streams : 0;
		if (u > streams_u)
			streams_u = u;
		u = max_buffered ? (double) buffered / (double) max_buffered : 0;
		if (u > buffer_u)
			buffer_u = u;
	}
	l->streams_u = streams_u;
	l->buffer_u = buffer_u;
	l->gauges_at_ns = now;
}

int
protobuf_c_grpc__load_get(struct ServerLoad *l, ProtobufCGrpcLoad *out)
{
	uint64_t now = clock_ns(), sec = now / 1000000000u, calls = 0, errors = 0;
	double span, u;
	unsigned i;

	for (i = 0; i < l->window_s; i++) {
		const Bucket *b = &l->buckets[i];

		if (b->sec != 0 && b->sec <= sec && sec - b->sec < l->window_s) {
			calls += b->calls;
			errors += b->errors;
		}
	}
	/* right after the start the window is not yet full: the rates are over the time there has been (and not
	 * over less than a second, which would make one call a large rate) */
	span = (double) (now - l->start_ns) / 1e9;
	if (span > l->window_s)
		span = l->window_s;
	if (span < 1.0)
		span = 1.0;
	if (l->gauges_at_ns == 0 || now - l->gauges_at_ns >= GAUGE_REFRESH_NS)
		load_look_at_connections(l, now);

	memset(out, 0, sizeof *out);
	out->struct_size = sizeof *out;
	out->window_s = span;
	out->calls = calls;
	out->errors = errors;
	out->rps = (double) calls / span;
	out->eps = (double) errors / span;
	out->pending = l->pending;
	out->n_connections = l->server->n_conns;
	out->streams_utilization = l->streams_u;
	out->buffer_utilization = l->buffer_u;
	out->pending_utilization = l->max_pending ? (double) l->pending / (double) l->max_pending : 0;
	u = out->streams_utilization;
	if (out->buffer_utilization > u)
		u = out->buffer_utilization;
	if (out->pending_utilization > u)
		u = out->pending_utilization;
	out->utilization = u;
	out->pending_unary = l->pending_unary;
	/* the age of the oldest call that is running and is not a stream, as a lower bound (its second is all that is known) */
	advance(l, sec);
	if (l->stale > 0) {
		out->oldest_call_age_ms = 63000 + (now - sec * 1000000000u) / 1000000u;
	} else {
		uint64_t s;

		for (s = l->adv_sec >= AGE_BUCKETS - 1 ? l->adv_sec - (AGE_BUCKETS - 1) : 0;
		     s <= l->adv_sec && l->pending_unary > 0; s++)
			if (l->running[s % AGE_BUCKETS] > 0) {
				uint64_t from = (s + 1) * 1000000000u;

				out->oldest_call_age_ms = now > from ? (now - from) / 1000000u : 0;
				break;
			}
	}
	return 0;
}
