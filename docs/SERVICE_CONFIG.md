# Service config: design note

Status: proposed. The trimmed schema is in
[service-config/service_config.proto](../service-config/service_config.proto);
nothing is built from it yet.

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

`libprotobuf-c-grpc-service-config` reads the JSON and hands back the things
that a program would otherwise make itself. The core does not depend on it.

```c
/* parsed and checked; it does not change afterwards */
ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_new(size_t len, const char *json);
ProtobufCGrpcServiceConfig *
protobuf_c_grpc_service_config_try_new(
	size_t len, const char *json,
	const ProtobufCGrpcServiceConfigOptions *options, ProtobufCError *error);
void protobuf_c_grpc_service_config_free(ProtobufCGrpcServiceConfig *config);

/* the balancer's policy: the first in loadBalancingConfig that we have */
ProtobufCGrpcLbPolicy *
protobuf_c_grpc_service_config_new_lb_policy(const ProtobufCGrpcServiceConfig *config);

/* fill in what add_service() takes, for this service */
void protobuf_c_grpc_service_config_service_options(
	const ProtobufCGrpcServiceConfig *config,
	const ProtobufCSvcDescriptor *service,
	ProtobufCGrpcClientAddServiceOptions *options);
```

```c
ProtobufCGrpcServiceConfig *config =
	protobuf_c_grpc_service_config_new(len, json);

lb.policy = protobuf_c_grpc_service_config_new_lb_policy(config);
ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_new(&lb);

ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
protobuf_c_grpc_service_config_service_options(config, &demo__echo__svc_descriptor, &so);
svc = protobuf_c_grpc_client_add_service(client, &demo__echo__svc_descriptor, &so);
```

The program decides what comes from the config: it may set a policy or an
option of its own instead.

## Settings

**Which method.** As in gRPC, an entry that names the service and the method
wins over one that names the service, which wins over one with an empty name.
The same name in two entries is an error.

| Setting | Becomes | Needs |
|---|---|---|
| `loadBalancingConfig` | `pick_first` or `round_robin`; none that we have is an error | |
| `loadBalancingPolicy` (old) | used if there is no list | |
| `shuffleAddressList` | | `pick_first` to shuffle |
| `timeout` | a timeout by method | per-method timeouts in the service options |
| `retryPolicy` | a retry policy | [RETRY.md](RETRY.md) |
| `hedgingPolicy` | the same, with `allow_hedging`; its non-fatal codes are the codes | [RETRY.md](RETRY.md) |
| `retryThrottling` | the client's `retry_max_tokens` and `retry_token_ratio` | [RETRY.md](RETRY.md) |
| `waitForReady` | | wait-for-ready, which we do not have |
| `maxRequestMessageBytes`, `maxResponseMessageBytes` | | limits by method |
| `outlier_detection_experimental` | the balancer's outlier detection | see below |
| everything declared as a `Struct` | nothing | |

**Timeouts.** As in gRPC, the config's timeout applies where it is sooner than
what the program set, on the handle or the caller.

**What we know and cannot do** is not an error: a `retryPolicy` before retries
exist, say. It is not silent either: the options of `try_new()` have a callback
that is told of each setting that will have no effect.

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

1. The library: parse and check, the balancer's policy, timeouts by method.
2. Outlier detection in the balancer, then from the config.
3. Retry and hedging, as their stages land.
4. Getting the config from DNS (the `TXT` record of `_grpc_config.`*host*, with
   gRPC's percentage and host name selection), and applying a new one to a
   running client.

## Open questions

1. gRPC takes status codes in any case (`"unavailable"`) or as numbers. Our
   parser takes numbers, and names only as written. Add a parser flag, or
   accept the difference?
2. Is `Struct` for the unsupported settings worth it? It costs the generated
   code of `struct.proto`. The other way is `ignore_unknown` always, and typos
   pass.
3. Should the balancer's options take a config directly, as a shorthand for
   the calls above?
