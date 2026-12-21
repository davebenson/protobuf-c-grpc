/**
 * @file
 * Retry policies: when a client repeats a call, and how. See docs/RETRY.md.
 *
 * Nothing here is used unless a policy is given to a service of a client, so a
 * program that does not retry pays for none of it.
 */
#ifndef PROTOBUF_C_GRPC_RETRY_H
#define PROTOBUF_C_GRPC_RETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>
#include <protobuf-c-grpc/protobuf-c-grpc-error.h>

/** The most attempts a policy allows for a call, the first included. */
#define PROTOBUF_C_GRPC_RETRY_MAX_ATTEMPTS 5
/** What `buffer_limit` 0 means: bytes of requests kept for retrying. */
#define PROTOBUF_C_GRPC_RETRY_DEFAULT_BUFFER_LIMIT (256u * 1024u)
/** The bit of `retryable_codes` for a status code, such as
 *  PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE). */
#define PROTOBUF_C_GRPC_RETRY_CODE(code) (UINT32_C(1) << (code))

/**
 * What a policy is made from; see protobuf_c_grpc_retry_policy_new(), and the
 * note about options structs in protobuf-c-grpc.h.
 */
typedef struct ProtobufCGrpcRetryPolicyOptions {
	/** sizeof(ProtobufCGrpcRetryPolicyOptions). */
	size_t struct_size;
	/**
	 * Only retry what no server can have processed (a request that never
	 * left the client, or that the server refused): safe for any method. The
	 * other members are then not used.
	 */
	bool transparent_only;
	/** Attempts for a call, the first included: 1 to
	 *  PROTOBUF_C_GRPC_RETRY_MAX_ATTEMPTS. 1 asks for no retries, which is
	 *  how a caller turns the handle's policy off. */
	unsigned max_attempts;
	/**
	 * The status codes that are tried again, as bits:
	 * `PROTOBUF_C_GRPC_RETRY_CODE(code)`. Required when retrying; with
	 * `allow_hedging`, the codes that start the next attempt at once.
	 */
	uint32_t retryable_codes;
	/** Bytes of requests that may be kept: 0 means
	 *  PROTOBUF_C_GRPC_RETRY_DEFAULT_BUFFER_LIMIT. */
	size_t buffer_limit;

	/** Between retries (not used when hedging): the first wait, the longest,
	 *  and the factor that the wait grows by. All positive when retrying. */
	uint64_t initial_backoff_ms;
	uint64_t max_backoff_ms;
	double backoff_multiplier;

	/** Run attempts at the same time instead of one after the other. Needs
	 *  `max_attempts` of at least 2. */
	bool allow_hedging;
	/** Between the starts of hedged attempts; 0: all at once. */
	uint64_t hedging_delay_ms;
} ProtobufCGrpcRetryPolicyOptions;

#define PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcRetryPolicyOptions) }

/**
 * Make a policy. It does not change once made, so calls, methods, services and
 * clients can share it, on any thread. It has one reference, the caller's;
 * whoever is given a policy takes a reference of their own, so the caller can
 * drop theirs as soon as it has handed the policy over.
 *
 * Refused (as protobuf_c_grpc_retry_policy_try_new() reports): `max_attempts`
 * out of range, retrying without codes or with backoffs that are not positive,
 * hedging with a single attempt, bits that are not status codes.
 *
 * Stops the program if it cannot.
 */
ProtobufCGrpcRetryPolicy *protobuf_c_grpc_retry_policy_new(
	const ProtobufCGrpcRetryPolicyOptions *options);
/** protobuf_c_grpc_retry_policy_new(), but a failure is returned: NULL, with
 *  the reason in `error` (may be NULL). */
ProtobufCGrpcRetryPolicy *protobuf_c_grpc_retry_policy_try_new(
	const ProtobufCGrpcRetryPolicyOptions *options, ProtobufCError *error);

/** Take another reference; returns `policy`. NULL is accepted. */
ProtobufCGrpcRetryPolicy *protobuf_c_grpc_retry_policy_ref(
	ProtobufCGrpcRetryPolicy *policy);
/** Drop a reference; the policy is freed with the last one. NULL is accepted. */
void protobuf_c_grpc_retry_policy_unref(ProtobufCGrpcRetryPolicy *policy);

/**
 * What the policy was made from, as the library reads it: `buffer_limit` is
 * never 0, and a policy that is `transparent_only` or has one attempt has no
 * hedging. Valid while the caller holds a reference.
 */
const ProtobufCGrpcRetryPolicyOptions *protobuf_c_grpc_retry_policy_get_options(
	const ProtobufCGrpcRetryPolicy *policy);

#endif
