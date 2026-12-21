/* Retry policies: see protobuf-c-grpc-retry.h and docs/RETRY.md. */
#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-retry.h"
#include "protobuf-c-grpc-internal.h"

struct ProtobufCGrpcRetryPolicy {
	atomic_uint refs;
	ProtobufCGrpcRetryPolicyOptions options;	/* as the library reads it */
};

/* the status codes 1 (CANCELLED) to 16 (UNAUTHENTICATED); OK is not retried */
#define VALID_CODE_BITS UINT32_C(0x0001fffe)

static bool
check(ProtobufCError *error, bool ok, const char *what)
{
	if (!ok)
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
					   "retry policy: %s", what);
	return ok;
}

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_retry_policy_try_new(const ProtobufCGrpcRetryPolicyOptions *options,
				     ProtobufCError *error)
{
	ProtobufCGrpcRetryPolicy *p;

	if (!check(error, options != NULL, "no options"))
		return NULL;
	if (!check(error, options->struct_size >= sizeof *options,
		   "the options struct is too small"))
		return NULL;

	if (!options->transparent_only) {
		unsigned n = options->max_attempts;

		if (!check(error, n >= 1 && n <= PROTOBUF_C_GRPC_RETRY_MAX_ATTEMPTS,
			   "max_attempts must be from 1 to 5") ||
		    !check(error, (options->retryable_codes & ~VALID_CODE_BITS) == 0,
			   "retryable_codes has bits that are not status codes"))
			return NULL;
		if (options->allow_hedging &&
		    !check(error, n >= 2, "hedging needs max_attempts of at least 2"))
			return NULL;
		if (n >= 2 && !options->allow_hedging) {
			if (!check(error, options->retryable_codes != 0,
				   "no retryable_codes") ||
			    !check(error, options->initial_backoff_ms > 0,
				   "initial_backoff_ms must be positive") ||
			    !check(error, options->max_backoff_ms >= options->initial_backoff_ms,
				   "max_backoff_ms must be at least initial_backoff_ms") ||
			    !check(error, options->backoff_multiplier > 0.0,
				   "backoff_multiplier must be positive"))
				return NULL;
		}
	}

	p = calloc(1, sizeof *p);
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					   "out of memory");
		return NULL;
	}
	atomic_init(&p->refs, 1);
	p->options = *options;
	p->options.struct_size = sizeof p->options;
	if (p->options.buffer_limit == 0)
		p->options.buffer_limit = PROTOBUF_C_GRPC_RETRY_DEFAULT_BUFFER_LIMIT;
	if (options->transparent_only || options->max_attempts == 1) {
		/* nothing but transparent retries: no attempts beyond the first */
		p->options.max_attempts = 1;
		p->options.allow_hedging = false;
	}
	return p;
}

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_retry_policy_new(const ProtobufCGrpcRetryPolicyOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcRetryPolicy *p =
		protobuf_c_grpc_retry_policy_try_new(options, &error);

	if (p == NULL)
		protobuf_c_grpc__fatal("retry_policy_new", &error);
	return p;
}

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_retry_policy_ref(ProtobufCGrpcRetryPolicy *policy)
{
	if (policy != NULL)
		atomic_fetch_add_explicit(&policy->refs, 1, memory_order_relaxed);
	return policy;
}

void
protobuf_c_grpc_retry_policy_unref(ProtobufCGrpcRetryPolicy *policy)
{
	if (policy != NULL &&
	    atomic_fetch_sub_explicit(&policy->refs, 1, memory_order_acq_rel) == 1)
		free(policy);
}

const ProtobufCGrpcRetryPolicyOptions *
protobuf_c_grpc_retry_policy_get_options(const ProtobufCGrpcRetryPolicy *policy)
{
	return &policy->options;
}
