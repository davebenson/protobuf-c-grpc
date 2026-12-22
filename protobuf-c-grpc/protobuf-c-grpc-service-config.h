/**
 * @file
 * Reading a gRPC service config: the JSON that says how clients should call a
 * service (https://github.com/grpc/grpc/blob/master/doc/service_config.md).
 * It is another way to give settings that C code can give, not a replacement:
 * the config says nothing about where the servers are, TLS or the event loop,
 * and the program decides what comes from it. See docs/SERVICE_CONFIG.md.
 *
 *     ProtobufCGrpcServiceConfig *config = protobuf_c_grpc_service_config_new(len, json);
 *
 *     ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
 *     lo.policy = protobuf_c_grpc_service_config_new_lb_policy(config);	// NULL if it names none
 *     ...
 *     ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_new(&lo);
 *     ProtobufCAsyncSvc *svc =
 *         protobuf_c_grpc_service_config_add_service(config, client, &demo__echo__svc_descriptor, NULL);
 *
 * What it reads: `loadBalancingConfig` (and the old `loadBalancingPolicy`),
 * and for each method, by service or by service and method, `timeout`, `waitForReady`, `retryPolicy` or
 * `hedgingPolicy`, and `retryThrottling`. The rest of what gRPC defines is
 * accepted (a typo is not), and is not acted on; see
 * ProtobufCGrpcServiceConfigOptions::on_unsupported.
 */
#ifndef PROTOBUF_C_GRPC_SERVICE_CONFIG_H
#define PROTOBUF_C_GRPC_SERVICE_CONFIG_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <protobuf-c-grpc/protobuf-c-grpc-client.h>
#include <protobuf-c-grpc/protobuf-c-grpc-lb.h>
#include <protobuf-c-grpc/protobuf-c-grpc-retry.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A parsed and checked service config. It does not change once made, so it may be
 *  shared by threads. */
typedef struct ProtobufCGrpcServiceConfig ProtobufCGrpcServiceConfig;

/**
 * Told, while the config is read, of each setting that it has and that nothing here acts
 * on: `setting` is its name in the config, as "methodConfig.maxRequestMessageBytes".
 */
typedef void (*ProtobufCGrpcServiceConfigUnsupportedFunc)(void *user_data, const char *setting);

/** What protobuf_c_grpc_service_config_try_new() takes; see the note about options
 *  structs in protobuf-c-grpc.h. */
typedef struct ProtobufCGrpcServiceConfigOptions {
	/** sizeof(ProtobufCGrpcServiceConfigOptions). */
	size_t struct_size;
	/**
	 * Accept what the config has that this library has never heard of (a setting of a newer gRPC)
	 * instead of failing; it is skipped, and not told to `on_unsupported`. Without this a typo
	 * is an error.
	 */
	bool ignore_unknown;
	/** Told of settings that are known and not acted on, such as `maxRequestMessageBytes`: a config is
	 *  not wrong for having them. NULL: not told. */
	ProtobufCGrpcServiceConfigUnsupportedFunc on_unsupported;
	void *user_data;
} ProtobufCGrpcServiceConfigOptions;

#define PROTOBUF_C_GRPC_SERVICE_CONFIG_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcServiceConfigOptions) }

/**
 * Read a config from `len` bytes of JSON. Refused: bad JSON, a setting that is not
 * in gRPC's schema (unless `ignore_unknown`), the same method named twice, a
 * balancing policy list with none that we have, and what gRPC refuses: a retry policy
 * with fewer than 2 attempts, or without status codes, or with backoffs that are not
 * positive, and throttling that is out of range.
 *
 * Stops the program if it cannot (see ::protobuf_c_grpc_service_config_try_new).
 */
ProtobufCGrpcServiceConfig *protobuf_c_grpc_service_config_new(size_t len, const char *json);
/** protobuf_c_grpc_service_config_new(), but with options, and a failure is
 *  returned: NULL, with the reason in `error` (may be NULL). `options` may be NULL. */
ProtobufCGrpcServiceConfig *protobuf_c_grpc_service_config_try_new(
	size_t len, const char *json,
	const ProtobufCGrpcServiceConfigOptions *options, ProtobufCError *error);
/** Free a config, and the policies that it made (those that were given to a client
 *  are the client's, by reference). NULL is accepted. */
void protobuf_c_grpc_service_config_free(ProtobufCGrpcServiceConfig *config);

/**
 * A new balancer policy, for ProtobufCGrpcLbOptions::policy: the first policy of
 * `loadBalancingConfig` that we have (`pick_first` or `round_robin`; or what the old
 * `loadBalancingPolicy` says). NULL if the config names none: that is the balancer's default.
 */
ProtobufCGrpcLbPolicy *protobuf_c_grpc_service_config_new_lb_policy(
	const ProtobufCGrpcServiceConfig *config);

/**
 * Set what the config says of throttling in the client's options:
 * `retry_max_tokens` and `retry_token_ratio`. Nothing is changed if it has none.
 */
void protobuf_c_grpc_service_config_client_options(
	const ProtobufCGrpcServiceConfig *config, ProtobufCGrpcClientOptions *options);

/**
 * The retry or hedging policy for a method, as gRPC chooses it: the entry that
 * names the service and the method, or else the one that names the service, or
 * else the one that names neither; NULL if that entry has no policy, or none matches.
 * `service` is the full name of the service ("demo.Echo"). The policy is the
 * config's: take a reference to keep it past the config.
 */
ProtobufCGrpcRetryPolicy *protobuf_c_grpc_service_config_retry_policy(
	const ProtobufCGrpcServiceConfig *config, const char *service, const char *method);

/**
 * The timeout in milliseconds that the config sets for a method, chosen as the retry policy is;
 * 0 if the entry has none, or none matches. The call's deadline is the sooner of this and the
 * timeout of the handle or caller (see ProtobufCGrpcClientAddServiceOptions::method_timeouts_ms).
 */
uint64_t protobuf_c_grpc_service_config_timeout_ms(
	const ProtobufCGrpcServiceConfig *config, const char *service, const char *method);

/**
 * Whether the config has calls of a method wait for a connection (`waitForReady`), chosen as the retry
 * policy is: YES, NO, or DEFAULT if the entry does not say or none matches. Set on a caller it is overridden
 * by the caller's own setting.
 */
ProtobufCGrpcWaitForReady protobuf_c_grpc_service_config_wait_for_ready(
	const ProtobufCGrpcServiceConfig *config, const char *service, const char *method);

/**
 * protobuf_c_grpc_client_add_service(), with the retry policies, timeouts and wait-for-ready settings of the
 * config for the methods of the service. What `options` gives (it may be NULL) is kept,
 * and a `retry`, `method_retries`, `method_timeouts_ms`, `wait_for_ready` or `method_wait_for_ready` of its own is
 * used instead of the config's.
 * Stops the program if it cannot.
 */
ProtobufCAsyncSvc *protobuf_c_grpc_service_config_add_service(
	const ProtobufCGrpcServiceConfig *config, ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options);
/** protobuf_c_grpc_service_config_add_service(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCAsyncSvc *protobuf_c_grpc_service_config_try_add_service(
	const ProtobufCGrpcServiceConfig *config, ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options, ProtobufCError *error);

#ifdef __cplusplus
}
#endif

#endif
