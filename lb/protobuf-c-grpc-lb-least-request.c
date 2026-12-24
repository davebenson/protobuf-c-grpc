/*
 * least_request (gRFC A48): of a few ready subchannels drawn at random, the call goes to the one that has the fewest
 * calls under way (protobuf_c_grpc_lb_subchannel_n_calls()).
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc/protobuf-c-grpc-lb.h"

#define MAX_CHOICES 10

typedef struct {
	ProtobufCGrpcLbPolicy base;	/* first */
	unsigned choices;
	size_t n;
	ProtobufCGrpcLbSubchannel *const *subs;
	uint64_t rng;
} LeastRequest;

static uint64_t
next_random(LeastRequest *p)
{
	/* xorshift64*: no more than a spread of the draws is asked of it */
	p->rng ^= p->rng >> 12;
	p->rng ^= p->rng << 25;
	p->rng ^= p->rng >> 27;
	return p->rng * 0x2545F4914F6CDD1Dull;
}

static void
lr_update(ProtobufCGrpcLbPolicy *self, size_t n, ProtobufCGrpcLbSubchannel *const *subs)
{
	LeastRequest *p = (LeastRequest *) self;

	p->subs = subs;
	p->n = n;
}

/* The `k`th of the subchannels that are ready (k below their number). */
static ProtobufCGrpcLbSubchannel *
nth_ready(const LeastRequest *p, size_t k)
{
	size_t i;

	for (i = 0; i < p->n; i++)
		if (protobuf_c_grpc_lb_subchannel_state(p->subs[i]) == PROTOBUF_C_GRPC_LB_READY) {
			if (k == 0)
				return p->subs[i];
			k--;
		}
	return NULL;
}

static ProtobufCGrpcLbSubchannel *
lr_pick(ProtobufCGrpcLbPolicy *self)
{
	LeastRequest *p = (LeastRequest *) self;
	ProtobufCGrpcLbSubchannel *connecting = NULL, *best = NULL;
	size_t i, n_ready = 0, best_calls = 0;
	unsigned c;

	for (i = 0; i < p->n; i++) {
		ProtobufCGrpcLbState st = protobuf_c_grpc_lb_subchannel_state(p->subs[i]);

		protobuf_c_grpc_lb_subchannel_connect(p->subs[i]);	/* idle ones: ready by the time they are wanted */
		if (st == PROTOBUF_C_GRPC_LB_READY)
			n_ready++;
		else if (connecting == NULL && st == PROTOBUF_C_GRPC_LB_CONNECTING)
			connecting = p->subs[i];
	}
	if (n_ready == 0)
		return connecting;		/* the call waits for it; NULL: all are backing off */
	for (c = 0; c < p->choices; c++) {
		ProtobufCGrpcLbSubchannel *sc = nth_ready(p, (size_t) (next_random(p) % n_ready));
		size_t calls = protobuf_c_grpc_lb_subchannel_n_calls(sc);

		if (best == NULL || calls < best_calls) {	/* (the first drawn, when they are equal) */
			best = sc;
			best_calls = calls;
		}
	}
	return best;
}

static void
lr_destroy(ProtobufCGrpcLbPolicy *self)
{
	free(self);
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_least_request_try_new(const ProtobufCGrpcLbLeastRequestOptions *options, ProtobufCError *error)
{
	ProtobufCGrpcLbLeastRequestOptions defaults = PROTOBUF_C_GRPC_LB_LEAST_REQUEST_OPTIONS_INIT;
	LeastRequest *p;
	struct timespec ts;

	if (options == NULL)
		options = &defaults;
	if (options->struct_size < sizeof *options || options->choice_count < 2) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad least_request options: they need struct_size and a choice_count of 2 or more");
		return NULL;
	}
	p = calloc(1, sizeof *p);
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return NULL;
	}
	p->choices = options->choice_count > MAX_CHOICES ? MAX_CHOICES : options->choice_count;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	p->rng = ((uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec) | 1;
	p->base.name = "least_request";
	p->base.update = lr_update;
	p->base.pick = lr_pick;
	p->base.destroy = lr_destroy;
	return &p->base;
}

ProtobufCGrpcLbPolicy *
protobuf_c_grpc_lb_policy_least_request_new(const ProtobufCGrpcLbLeastRequestOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcLbPolicy *made = protobuf_c_grpc_lb_policy_least_request_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("lb_policy_least_request_new", &error);
	return made;
}
