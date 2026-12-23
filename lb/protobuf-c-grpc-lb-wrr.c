/*
 * weighted_round_robin (gRFC A58): each ready subchannel is picked in proportion to its weight, which the ORCA reports of
 * its backend give (protobuf-c-grpc-lb.h, docs/ORCA.md). The order is "earliest deadline first": a subchannel's deadline
 * moves on by the inverse of its weight each time it is picked, and the earliest is picked.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-features.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "xds/data/orca/v3/orca_load_report.pb-c.h"
#endif

#define MIN_UPDATE_PERIOD_MS 100

/* What the policy knows of a subchannel. */
typedef struct {
	ProtobufCGrpcLbSubchannel *sub;
	double weight;			/* the last that a report gave; 0: none */
	uint64_t last_updated_ns;	/* when it was given */
	uint64_t non_empty_since_ns;	/* since when the reports have been coming; 0: not */
	bool was_ready;			/* at the last look: a subchannel that becomes ready starts its blackout again */
	bool in_schedule;		/* ready when the order was made */
	bool keep;			/* (while it is made again) it was in the old order and still is: its deadline stays */
	double period;			/* 1 / the weight that the order was made with */
	double tmp_w;			/* (while it is made again) the weight that the reports give now */
	double deadline;
} WrrSub;

typedef struct {
	ProtobufCGrpcLbPolicy base;	/* first */
	ProtobufCGrpcLbWeightedRoundRobinOptions o;
	size_t n;
	WrrSub *subs;
	uint64_t built_ns;		/* when the order was made; 0: not yet */
	uint64_t rng;
	size_t next_connect;		/* where the search for a subchannel that is not ready begins */
} Wrr;

static uint64_t
clock_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
}

static double
rand_unit(Wrr *p)
{
	/* xorshift64*: only the order of the first picks depends on it */
	p->rng ^= p->rng >> 12;
	p->rng ^= p->rng << 25;
	p->rng ^= p->rng >> 27;
	return (double) ((p->rng * 0x2545F4914F6CDD1Dull) >> 11) / 9007199254740992.0;	/* 2^53 */
}

static WrrSub *
find(Wrr *p, const ProtobufCGrpcLbSubchannel *sub)
{
	size_t i;

	for (i = 0; i < p->n; i++)
		if (p->subs[i].sub == sub)
			return &p->subs[i];
	return NULL;
}

/* The weight to use for it now: 0 while there is none (not heard of, in the blackout, or stale). */
static double
effective_weight(const Wrr *p, WrrSub *s, uint64_t now)
{
	if (s->non_empty_since_ns == 0)
		return 0;
	if (now - s->last_updated_ns > p->o.weight_expiration_period_ms * 1000000u) {
		s->non_empty_since_ns = 0;	/* stale: it starts again with the next report */
		return 0;
	}
	if (now - s->non_empty_since_ns < p->o.blackout_period_ms * 1000000u)
		return 0;
	return s->weight;
}

#if PROTOBUF_C_GRPC_HAVE_REGISTRY
/* What a report says: requests a second over the load, and the errors count as load. */
static void
ingest(Wrr *p, ProtobufCGrpcLbSubchannel *sub, const struct Xds__Data__Orca__V3__OrcaLoadReport *report)
{
	WrrSub *s = find(p, sub);
	double utilization, qps, eps, w;
	uint64_t now;

	if (s == NULL || report == NULL)
		return;
	utilization = report->application_utilization > 0 ? report->application_utilization : report->cpu_utilization;
	qps = report->rps_fractional;
	eps = report->eps;
	if (utilization > 0 && qps > 0)
		utilization += eps / qps * p->o.error_utilization_penalty;
	w = utilization == 0 ? 0 : qps / utilization;
	if (!(w > 0))			/* none, or nothing to go by: the weight stays as it was */
		return;
	now = clock_ns();
	s->was_ready = true;		/* a report is from a ready subchannel: the blackout that it starts is not to be started
					 * again by the first pick that notices that it is ready */
	s->weight = w;
	s->last_updated_ns = now;
	if (s->non_empty_since_ns == 0)
		s->non_empty_since_ns = now;
}

static void
wrr_call_finished(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *sub, ProtobufCErrorCode status,
		  const struct Xds__Data__Orca__V3__OrcaLoadReport *report)
{
	Wrr *p = (Wrr *) self;

	(void) status;
	if (!p->o.enable_oob_load_report)	/* with the stream the reports of calls are not read */
		ingest(p, sub, report);
}

static void
wrr_oob_report(ProtobufCGrpcLbPolicy *self, ProtobufCGrpcLbSubchannel *sub,
	       const struct Xds__Data__Orca__V3__OrcaLoadReport *report)
{
	ingest((Wrr *) self, sub, report);
}
#endif

static void
wrr_update(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subs)
{
	Wrr *p = (Wrr *) self;
	WrrSub *fresh = calloc(n ? n : 1, sizeof *fresh);
	size_t i;

	if (fresh == NULL)
		return;			/* out of memory: what there is stays (and may name subchannels that are gone) */
	for (i = 0; i < n; i++) {
		WrrSub *old = find(p, subs[i]);

		if (old != NULL)
			fresh[i] = *old;	/* the subchannel stays, with what is known of it */
		fresh[i].sub = subs[i];
	}
	free(p->subs);
	p->subs = fresh;
	p->n = n;
	p->built_ns = 0;		/* the order is made again */
	p->next_connect = 0;
}

/* Make the order again: weights as they are now, the average for those without. */
static void
rebuild(Wrr *p, uint64_t now)
{
	size_t i, n_known = 0;
	double sum = 0, avg, base = 0;
	bool have_base = false;

	for (i = 0; i < p->n; i++) {
		WrrSub *s = &p->subs[i];
		bool ready = protobuf_c_grpc_lb_subchannel_state(s->sub) == PROTOBUF_C_GRPC_LB_READY;
		double w;

		if (ready && !s->was_ready)
			s->non_empty_since_ns = 0;	/* a new connection: the blackout starts again */
		s->was_ready = ready;
		s->keep = ready && s->in_schedule;	/* the order goes on where it was: starting it again at random would
							 * make the shares wander (a pick or two off, at every rebuild) */
		if (s->keep && (!have_base || s->deadline < base)) {
			base = s->deadline;
			have_base = true;
		}
		s->in_schedule = ready;
		if (!ready)
			continue;
		w = effective_weight(p, s, now);
		s->tmp_w = w;
		if (w > 0) {
			n_known++;
			sum += w;
		}
	}
	/* fewer than two weights: no one to compare, all are equal */
	avg = n_known >= 2 ? sum / (double) n_known : 1.0;
	for (i = 0; i < p->n; i++) {
		WrrSub *s = &p->subs[i];
		double w, period;

		if (!s->in_schedule)
			continue;
		w = n_known >= 2 ? (s->tmp_w > 0 ? s->tmp_w : avg) : 1.0;
		period = 1.0 / w;
		/* A deadline goes on where it was only if its step is the same: they are counted in steps, and a weight that
		 * changed makes the old ones mean something else. It starts again, in the first round, by the others' clock. */
		if (!s->keep || period != s->period)
			s->deadline = base + rand_unit(p) * period;
		s->period = period;
	}
	p->built_ns = now;
}

static ProtobufCGrpcLbSubchannel *
wrr_pick(ProtobufCGrpcLbPolicy *self)
{
	Wrr *p = (Wrr *) self;
	uint64_t now = clock_ns();
	ProtobufCGrpcLbSubchannel *connecting = NULL;
	WrrSub *best = NULL;
	bool changed = false;
	size_t i;

	for (i = 0; i < p->n; i++) {
		bool ready = protobuf_c_grpc_lb_subchannel_state(p->subs[i].sub) == PROTOBUF_C_GRPC_LB_READY;

		protobuf_c_grpc_lb_subchannel_connect(p->subs[i].sub);	/* idle ones: ready by the time they are wanted */
		if (ready != p->subs[i].in_schedule)
			changed = true;
	}
	if (p->built_ns == 0 || changed || now - p->built_ns >= p->o.weight_update_period_ms * 1000000u)
		rebuild(p, now);
	for (i = 0; i < p->n; i++) {
		WrrSub *s = &p->subs[i];

		if (s->in_schedule && (best == NULL || s->deadline < best->deadline))
			best = s;
		if (connecting == NULL && protobuf_c_grpc_lb_subchannel_state(s->sub) == PROTOBUF_C_GRPC_LB_CONNECTING)
			connecting = s->sub;
	}
	if (best != NULL) {
		best->deadline += best->period;
		return best->sub;
	}
	return connecting;		/* the call waits for it; NULL: all are backing off */
}

static void
wrr_destroy(ProtobufCGrpcLbPolicy *self)
{
	Wrr *p = (Wrr *) self;

	free(p->subs);
	free(p);
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_weighted_round_robin_try_new(const ProtobufCGrpcLbWeightedRoundRobinOptions *options,
							ProtobufCError *error)
{
	ProtobufCGrpcLbWeightedRoundRobinOptions defaults = PROTOBUF_C_GRPC_LB_WEIGHTED_ROUND_ROBIN_OPTIONS_INIT;
	Wrr *p;

	if (options == NULL)
		options = &defaults;
	if (options->struct_size < sizeof *options || !(options->error_utilization_penalty >= 0)) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad weighted_round_robin options: they need struct_size, and a penalty that is not negative");
		return NULL;
	}
	p = calloc(1, sizeof *p);
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	p->o = *options;
	if (p->o.weight_update_period_ms < MIN_UPDATE_PERIOD_MS)
		p->o.weight_update_period_ms = MIN_UPDATE_PERIOD_MS;
	p->rng = clock_ns() | 1;
	p->base.name = "weighted_round_robin";
	p->base.update = wrr_update;
	p->base.pick = wrr_pick;
	p->base.destroy = wrr_destroy;
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	p->base.call_finished = wrr_call_finished;
	p->base.oob_report = wrr_oob_report;
	p->base.oob_interval_ms = p->o.enable_oob_load_report ? p->o.oob_reporting_period_ms : 0;
#endif
	return &p->base;
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_weighted_round_robin_new(const ProtobufCGrpcLbWeightedRoundRobinOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbPolicy *made = protobuf_c_grpc_lb_policy_weighted_round_robin_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_policy_weighted_round_robin_new", &error);
	return made;
}

double
protobuf_c_grpc_lb_policy_weighted_round_robin_weight(const ProtobufCGrpcLbPolicy *policy,
						       const ProtobufCGrpcLbSubchannel *subchannel)
{
	Wrr *p = (Wrr *) policy;
	WrrSub *s = find(p, subchannel);

	return s != NULL ? effective_weight(p, s, clock_ns()) : 0;
}
