# Service config: design note

Status: stage 1 is built (`libprotobuf-c-grpc-service-config`, with protobuf-c
1.5.3 or newer): reading and checking the config, the balancer's policy, retry and
hedging policies and timeouts by method, and throttling. Not built: outlier
detection, and getting the config from DNS.
The trimmed schema is in
[service-config/service_config.proto](../service-config/service_config.proto).

A gRPC [service config](https://github.com/grpc/grpc/blob/master/doc/service_config.md)
is JSON that says how clients should call a service: which load balancing
policy, and per method the timeout and the retry policy. We would read it as
**another way to give settings that C code can give**, not as a replacement. It
says nothing about where the servers are, TLS or the event loop, so the
resolver and the client's options stay in C. A program that does not use it
links none of it.

```json
{
  "loadBalancingConfig": [ { "round_robin": {} } ],
  "methodConfig": [ {
    "name": [ { "service": "demo.Echo" } ],
    "timeout": "1s",
    "retryPolicy": {
      "maxAttempts": 4, "initialBackoff": "0.1s", "maxBackoff": "1s",
      "backoffMultiplier": 2, "retryableStatusCodes": [ "UNAVAILABLE" ]
    }
  } ]
}
```

## The schema

A trimmed copy of `grpc/service_config/service_config.proto`. The whole one,
with its imports, is about 6,800 lines of generated C, mostly for xDS and other
policies that we do not have; ours is about 1,200, and needs `duration`,
`struct` and `wrappers` besides.

The parser rejects unknown fields and enum names unless told otherwise, which
is what we want: a typo is an error. So that a setting that gRPC has and we do
not is not taken for a typo, the trimmed schema still declares each of them, as
a `google.protobuf.Struct`, whose contents are not checked. Tried on sample
configs:

| Config | Result |
|---|---|
| the one above, with `outlier_detection_experimental` first in the list | accepted; both entries seen |
| `"timout"` | `unknown field "timout" in ...MethodConfig` |
| policy `"roundrobin"` | `unknown field "roundrobin" in ...LoadBalancingConfig` |
| `retryPolicy` and `hedgingPolicy` on one method | `another member of its oneof is set` |

A config written for a newer gRPC than our copy can have settings that we have
never heard of. An option, `ignore_unknown`, accepts those, for configs that a
program does not write itself.

## The library

`libprotobuf-c-grpc-service-config` (`protobuf-c-grpc-service-config.h`) reads
the JSON and hands back the things that a program would otherwise make itself.
The core does not depend on it. It is built only with protobuf-c 1.5.3 or newer,
as the schema's generated code uses `ProtobufCFeatures`.

```c
/* parsed and checked; it does not change afterwards */
ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_new(size_t len, const char *json);
ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_try_new(
	size_t len, const char *json,
	const ProtobufCGrpcServiceConfigOptions *options, ProtobufCError *error);
void protobuf_c_grpc_service_config_free(ProtobufCGrpcServiceConfig *config);

/* the balancer's policy: the first in loadBalancingConfig that we have; NULL if it names none */
ProtobufCGrpcLbPolicy *
protobuf_c_grpc_service_config_new_lb_policy(const ProtobufCGrpcServiceConfig *config);

/* the client's throttling options */
void protobuf_c_grpc_service_config_client_options(
	const ProtobufCGrpcServiceConfig *config, ProtobufCGrpcClientOptions *options);

/* the retry or hedging policy of a method, as gRPC picks the entry (NULL: none) */
ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_service_config_retry_policy(
	const ProtobufCGrpcServiceConfig *config, const char *service, const char *method);

/* the timeout of a method, in milliseconds (0: none), chosen as the policy is */
uint64_t
protobuf_c_grpc_service_config_timeout_ms(
	const ProtobufCGrpcServiceConfig *config, const char *service, const char *method);

/* add_service(), with the config's retry policies and timeouts for the service's methods */
ProtobufCAsyncSvc *
protobuf_c_grpc_service_config_add_service(
	const ProtobufCGrpcServiceConfig *config, ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *service,
	const ProtobufCGrpcClientAddServiceOptions *options);	/* may be NULL */
```

```c
ProtobufCGrpcServiceConfig *config =
	protobuf_c_grpc_service_config_new(len, json);

ProtobufCGrpcLbOptions lb = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
lb.policy = protobuf_c_grpc_service_config_new_lb_policy(config);
...
ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_new(&lb);

svc = protobuf_c_grpc_service_config_add_service(config, client, &demo__echo__svc_descriptor, NULL);
protobuf_c_grpc_service_config_free(config);	/* the client has its own references */
```

The program decides what comes from the config: a `retry` or `method_retries`
that it gives `add_service()` is used instead of the config's, and it may set any
option of its own.

## Settings

**Which method.** As in gRPC, an entry that names the service and the method
wins over one that names the service, which wins over one with an empty name.
The same name in two entries is an error.

| Setting | Becomes | Needs |
|---|---|---|
| `loadBalancingConfig` | `pick_first`, `round_robin`, `least_request_experimental` (`choiceCount`) or `weighted_round_robin` (with its settings: [ORCA.md](ORCA.md)); none that we have is an error | |
| `loadBalancingPolicy` (old) | used if there is no list | |
| `shuffleAddressList` | | `pick_first` to shuffle |
| `timeout` | a timeout by method (done) | `method_timeouts_ms` in the options of `add_service()` |
| `retryPolicy` | a retry policy (done) | [RETRY.md](RETRY.md) |
| `hedgingPolicy` | the same, with `allow_hedging`; its non-fatal codes are the codes (done) | [RETRY.md](RETRY.md) |
| `retryThrottling` | the client's `retry_max_tokens` and `retry_token_ratio` (done) | [RETRY.md](RETRY.md) |
| `waitForReady` | `wait_for_ready` of the method, in `add_service()` (done) | [wait for ready](RETRY.md#wait-for-ready) |
| `maxRequestMessageBytes`, `maxResponseMessageBytes` | | limits by method: told to `on_unsupported` |
| `outlier_detection_experimental` | the balancer's outlier detection | see below |
| everything declared as a `Struct` | nothing | |

**Timeouts.** As in gRPC, the config's timeout applies where it is sooner than
what the program set, on the handle or the caller. `add_service()` gives them to the
client as `method_timeouts_ms` (one for each method, 0 for none; a program may give
those itself), and the call's deadline is the sooner of that and the timeout of the handle
or caller it is made through. A timeout of 0 is refused, as is a negative one.

**What we know and cannot do** is not an error: a `maxRequestMessageBytes`, say. It is not
silent either: the options of `try_new()` have a callback, `on_unsupported`, that
is told of each setting that will have no effect.

**`maxAttempts`** is not capped, where gRPC treats more than 5 as 5.

**Checks.** `try_new()` refuses what gRPC refuses: a retry policy without codes
or with `maxAttempts` under 2, backoffs that are not positive, throttling
numbers out of range.

## Outlier detection

The load balancer is to treat struggling servers better before retries are
added. gRPC's definition of that is its outlier detection
([gRFC A50](https://github.com/grpc/proposal/blob/master/A50-xds-outlier-detection.md)):
count successes and failures for each server over an interval, and eject for a
while those that fail far more than the rest, never more than a set share of
them. We propose to build that in the balancer, configurable from C, and then
to declare its message in the schema instead of the `Struct`.

## Stages

1. The library: parse and check, the balancer's policy, retry and hedging
   policies, timeouts by method, throttling (built).
2. Outlier detection in the balancer, then from the config.
3. (Retry and hedging: done, with stage 1.)
4. Getting the config from DNS (the `TXT` record of `_grpc_config.`*host*, with
   gRPC's percentage and host name selection), and applying a new one to a
   running client.

## Open questions

1. gRPC takes status codes in any case (`"unavailable"`) or as numbers. Our
   parser takes numbers, and names only as written. Add a parser flag, or
   accept the difference?
2. (Settled: `Struct` for the unsupported settings is kept; the library carries
   the generated code of `struct.proto` and `wrappers.proto`.)
3. Should the balancer's options take a config directly, as a shorthand for
   the calls above?
