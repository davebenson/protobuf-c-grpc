# The gRPC guides, for protobuf-c-grpc

[grpc.io/docs/guides](https://grpc.io/docs/guides/) describes the features
people expect of a gRPC library. For each guide, this says what you can do with
protobuf-c-grpc today, and then, under **To improve**, what the library would
need.

It describes the code as of December 2026. Behaviour marked *(from the code)*
was found by reading it and has not been tested.

## At a glance

| Guide | Today |
|---|---|
| [Authentication](#authentication) | Supported |
| [Benchmarking](#benchmarking) | Own stress test; not gRPC's benchmark harness |
| [Cancellation](#cancellation) | Clients and handlers |
| [Compression](#compression) | Supported: negotiated, ranked, per call |
| [Custom Backend Metrics](#custom-backend-metrics) | Supported (ORCA; needs protobuf-c 1.5.3): server reports, `weighted_round_robin` |
| [Custom Load Balancing Policies](#custom-load-balancing-policies) | Supported (optional library): `pick_first`, `round_robin`, `least_request`, `weighted_round_robin`, your own |
| [Custom Name Resolution](#custom-name-resolution) | Supported (optional library): static list, DNS, your own |
| [Deadlines](#deadlines) | Mostly supported |
| [Debugging](#debugging) | Events and a log for connections and calls; statistics; no channelz |
| [Error Handling](#error-handling) | Supported |
| [Flow Control](#flow-control) | Advisory when sending; client only when receiving |
| [Graceful Shutdown](#graceful-shutdown) | Supported: `protobuf_c_grpc_server_shutdown()`, over when the connections are none |
| [Health Checking](#health-checking) | Supported (optional library): a table of statuses, probes, `NOT_SERVING` at shutdown |
| [Interceptors](#interceptors) | By wrapping services |
| [Keepalive](#keepalive) | Supported (off by default) |
| [Load Balancing](#load-balancing) | Supported (optional library): DNS and `round_robin`; connection counts and a ready hook |
| [Metadata](#metadata) | Supported (headers and trailers, both ends) |
| [OpenTelemetry Metrics](#opentelemetry-metrics) | Supported (optional libraries): gRPC's names (A66, and A96 for retries), pushed over OTLP |
| [Performance Best Practices](#performance-best-practices) | See below |
| [Reflection](#reflection) | Supported |
| [Request Hedging](#request-hedging) | Supported: `allow_hedging` in a retry policy |
| [Retry](#retry) | Supported: retry policies, throttling, transparent retry; off unless given |
| [Service Config](#service-config) | Partly: load balancing, timeouts, wait-for-ready, retry and hedging, throttling (optional library) |
| [Status Codes](#status-codes) | Supported |
| [Wait-for-Ready](#wait-for-ready) | Supported: `wait_for_ready` of a caller, a method or a service; off unless given |

**If you are deploying now**, the things to know are:

1. A producer that ignores `pause()`, and a server's streams of requests, are
   not held back ([Flow Control](#flow-control)).
2. A handler is told that its caller has given up only if it asks
   ([Cancellation](#cancellation)): `protobuf_c_grpc_invocation_on_end()`.
3. Set a timeout on every call, and turn on [keepalive](#keepalive): without it
   nothing notices a dead connection.

[A suggested order of work](#a-suggested-order-of-work) is at the end.

---

## Authentication

[Guide](https://grpc.io/docs/guides/auth/)

TLS (OpenSSL or GnuTLS), mutual TLS with peer identity, and per-call
credentials are supported; [AUTH.md](AUTH.md) and
[TRANSPORTS.md](TRANSPORTS.md) have the details.

* **Clients** attach *call credentials*: bearer token, basic authentication,
  OAuth 2.0 (client-credentials and refresh-token grants), or your own plugin.
* **Servers** check them with an *authenticator*, which is told the service,
  method and TLS peer identity, may answer later, and chooses the status of a
  refusal. A handler reads the identity with
  `protobuf_c_grpc_invocation_principal()`.

Without `secure_transport`, connections are cleartext. A client refuses to send
credentials over them unless `allow_insecure_credentials` is set.

**To improve**

* Credentials for a single call (a field of `ProtobufCGrpcClientCaller`);
  today they belong to the client.
* An authorization layer: rules by method and principal, so that each program
  does not write its own.
* Reloading certificates without recreating the server.
* ALTS and Google's compute-engine credentials are not planned unless wanted.

## Benchmarking

[Guide](https://grpc.io/docs/guides/benchmarking/)

`stress/` drives this library against gRPC C++, Rust, Go, Java, Python, Node
and C#; results are in [BENCHMARKS.md](BENCHMARKS.md) (throughput and latency)
and [COMPARISONS.md](COMPARISONS.md) (size, memory, CPU time).

**To improve**

* gRPC publishes comparable numbers using its `WorkerService` and
  `BenchmarkService` protocol. Implementing those would let their driver
  measure us under their scenarios.
* Measure what is not measured: TLS, large messages, long streams, and
  connections over a network with real latency (see the window limit under
  [Flow Control](#flow-control)).
* Run a benchmark regularly, to catch regressions.

## Cancellation

[Guide](https://grpc.io/docs/guides/cancellation/)

Clients can cancel a call, and handlers are told.

* **Clients:** a `ProtobufCGrpcClientCaller`'s `begin_call` tells you the
  call's ID (a single-threaded program can ask first, with
  `protobuf_c_grpc_client_call_next_id()`);
  `protobuf_c_grpc_client_call_cancel(client, id)` ends it with `CANCELLED`, and
  tells the server. With a `thread_safe` client any thread may do this,
  including to a waiting call. A response stream also has a `cancel`, and an
  `error()` on a request stream cancels its call.
* **Streams of requests:** the handler gets `end()` only if the client sent all
  it meant to, and `error()` if the call was cancelled, timed out or lost its
  connection.
* **Streams of responses:** the handler's `cancel` is called when the call is
  over before it has finished the stream, so a "watch" can be stopped.
* **Any handler**, through its call (`protobuf_c_grpc_current_invocation()`):
  `protobuf_c_grpc_invocation_is_cancelled(call)` is true, from any thread, once
  the client has cancelled the call, its deadline has passed or the connection
  has gone; and `protobuf_c_grpc_invocation_on_end(call, func, data)` calls
  `func(status, data)` once, on the loop thread, when the call is over however it
  ends. A unary handler that works after it has returned (it holds a reference
  to the call, see [Metadata](#metadata)) stops when `status->code` is
  `CANCELLED` or `DEADLINE_EXCEEDED`, and frees `data` there. A handler's answer
  to a call that is over is dropped; it must still call its closure.
* **Passing it on:** a handler that makes a call of its own, with a client, tells
  that call to stop from `func`:

        static void
        on_end(const ProtobufCGrpcCallStatus *status, void *data)
        {
                Work *w = data;

                if (status->code != PROTOBUF_C_ERROR_OK)
                        protobuf_c_grpc_client_call_cancel(w->client, w->call_id);
                free(w);
        }

**To improve**

* A way to link an outgoing call to the incoming one, so that it is cancelled
  without the handler's `on_end`.

## Compression

[Guide](https://grpc.io/docs/guides/compression/)

Supported, through a plugin interface (`protobuf-c-grpc-compress.h`) so that
the core does not depend on zlib; `protobuf-c-grpc-zlib` has `gzip` and
`deflate`, `protobuf-c-grpc-zstd` has `zstd`, `protobuf-c-grpc-snappy` has `snappy`
(raw blocks). One plugin serves clients and servers, in both directions.

A compressor is an object with its settings, made by a constructor and then owned by
the server or client that it is given to, which frees it (no compressor is shared: a program
with both makes two):

    ProtobufCGrpcCompressor *gz = protobuf_c_grpc_compressor_zlib_gzip_new(1);   /* fast */
    ProtobufCGrpcCompressor *zs = protobuf_c_grpc_compressor_zstd_new(19);
    ProtobufCGrpcCompressor *list[] = { zs, gz };       /* best first */
    co.compressors = list;  co.n_compressors = 2;

`protobuf_c_grpc_compressor_zlib_new()` takes a `ProtobufCGrpcZlibOptions` (format, level,
window size, memory level, strategy). Two with the same name are refused (`client_new()` and
`server_new()` return NULL, and take nothing). The static `protobuf_c_grpc_zlib_gzip`,
`protobuf_c_grpc_zlib_deflate`, `protobuf_c_grpc_zstd` and `protobuf_c_grpc_snappy`, at the
default level, have nothing to free and may be given to any number of servers and clients.

* **Receiving:** `compressors` in the client and server options are what is
  understood; they go out in `grpc-accept-encoding`. A message in an encoding
  that is not among them is answered with `UNIMPLEMENTED`, as when a message is
  flagged compressed without any `grpc-encoding` (that is `INTERNAL`, as in
  gRPC).
* **Priority and negotiation:** `compressors` is in order of preference, best
  first. Each end tells the other what it reads (`grpc-accept-encoding`; it is
  optional, and a peer may name only some of what it reads), and the default
  is to send compressed only in what the other has listed: the first of one's
  own `compressors` that it lists. A server knows from the request. A client
  learns from a response that lists some (the latest list counts; a response
  without the header changes nothing), so until then, and with a peer that never
  says, its requests go as they are.
* **Modes** (`ProtobufCGrpcCompressionMode`, the `compression` of the client,
  sync client and server options, of a caller, and of a handler's call):
  `AUTO` is the above, and the default. `FORCE_FIRST`: a client that does not
  know yet what the server reads sends in its first compressor anyway; a server
  that does not read it answers `UNIMPLEMENTED` with what it does read (as
  gRPC requires; `identity` from one that reads none), which the later calls
  use. The call is not retried. `FORCE`: always the first compressor, whatever
  the other end has listed, for peers that agree on an algorithm and do not
  list it (a server still sends as it is to a client that listed what it reads
  without it, as gRPC requires). `NONE`: send as it is, still reading
  compressed messages, as a default or for one call. `DEFAULT` in a caller or
  handler means what the options say.
* **One call:** `caller.compression = PROTOBUF_C_GRPC_COMPRESSION_NONE` for
  data that is compressed already, or that must not be (compression leaks a
  secret that sits next to data that someone else chooses);
  `protobuf_c_grpc_invocation_set_compression(call, NONE)` does it for a
  handler's responses, once, before they begin. Messages under
  `compression_min_size` (64 bytes), and those that do not get smaller, go as
  they are.
* **One message of a stream:** write it with
  `protobuf_c_grpc_stream_write(stream, msg, flags)` instead of
  `protobuf_c_push_stream_message()`: `PROTOBUF_C_GRPC_WRITE_NO_COMPRESS` sends
  it as it is though the call compresses the rest (gRPC's per-message flag),
  `PROTOBUF_C_GRPC_WRITE_COMPRESS` compresses it though it is short or would not
  get smaller. It works on the stream of requests of a client call and on a
  handler's stream of responses, also from another thread of a thread-safe
  client or server; on any other stream the flags are ignored, and the call's
  algorithm is the one it began with.
* **Across connections:** a client keeps what it learned of its server (the
  `grpc-accept-encoding` list) when the connection is remade, so the first
  request on the new one is compressed (`AUTO`) without waiting for a response.
* **Safety:** the decompressed size is limited by `max_message_size`, while it
  is being decompressed, so a small message cannot expand without bound.
* gzip is checked against grpc-go, both directions; zstd and snappy only against
  this library (grpc-go has neither without an extra package, and which framing
  gRPC implementations mean by "snappy" varies: this is the raw block).

**To improve**

* Turning it off for one message of a stream.
* A forced call is not retried when the server answers `UNIMPLEMENTED` and
  lists what it reads in `grpc-accept-encoding`.
* What a client has learned is kept for the connection: not across a
  reconnection.
* Levels for the plugins.
* More algorithms are only a plugin away.

## Custom Backend Metrics

[Guide](https://grpc.io/docs/guides/custom-backend-metrics/)

Supported (needs protobuf-c 1.5.3), off unless the server's `orca` option is set:
the report goes with the trailers of every call (`endpoint-load-metrics-bin`) and/or
`OpenRcaService/StreamCoreMetrics` streams it at an interval that the server's minimum bounds.
The program records what only it knows for the server and for a call
(`protobuf_c_grpc_orca_set()`, `protobuf_c_grpc_invocation_orca_set()`); the library fills in
requests and errors a second and how full the fullest connection is. On the client, a load-balancing
policy is told of each call's report and can ask for the out-of-band streams, and `weighted_round_robin`
(gRFC A58) uses them. See [ORCA.md](ORCA.md).

**To improve**

* More of A58 and A48's neighbours: outlier detection, and the other policies that gRPC has.

## Custom Load Balancing Policies

[Guide](https://grpc.io/docs/guides/custom-load-balancing/)

Supported by the optional `protobuf-c-grpc-lb` library: see
[Load Balancing](#load-balancing) for how to set one up, and
[LOAD_BALANCING.md](LOAD_BALANCING.md#policies) for the interface.

A policy is a struct of three functions: `update` (the subchannels now, in the
resolver's order), `pick` (the subchannel for a new call, or NULL to fail it) and
`destroy`; and, for one that balances by load, `call_finished` (a call ended, with its
status and the backend's [ORCA report](#custom-backend-metrics)), the number of calls under
way on a subchannel, and `oob_interval_ms`/`oob_report` (reports from the backends out of
band). `pick_first`, `round_robin`, `least_request` and `weighted_round_robin` come with
it; the first two are about 60 lines each, as examples. A client that does not use the
library has one connection to one server, as before.

**To improve**

* `ProtobufCGrpcLbAddress::weight` is kept and not used; no subsetting; no outlier detection.

## Custom Name Resolution

[Guide](https://grpc.io/docs/guides/custom-name-resolution/)

Supported by the optional `protobuf-c-grpc-lb` library: a resolver tells the
whole list of addresses, again whenever it changes, and the client keeps the
connections of the addresses that stay in the list. It comes with a static list
and a DNS resolver; see [Load Balancing](#load-balancing) and
[LOAD_BALANCING.md](LOAD_BALANCING.md#resolvers), which also shows how to write
one (Kubernetes endpoints, Consul, a file).

Without the library, `host` is a name or address, resolved by the I/O adapter at
each connection attempt. There are no target URIs (`dns:`, `unix:`, `xds:`)
except the unix-domain socket path of `host`. A plain client cannot change
address: make a new one.

The `poll`, `epoll`, `uring` and `dispatch` adapters resolve with a blocking
`getaddrinfo()`, which stalls the whole loop. `uv` and GLib do not block. The DNS
resolver of the library looks names up on a thread of its own and gives the
adapter IP addresses, so with it nothing blocks.

**To improve**

* Asynchronous resolution in the four blocking adapters, for a plain client.
* A Kubernetes endpoints resolver, and `dns:` and `unix:` target URIs.

## Deadlines

[Guide](https://grpc.io/docs/guides/deadlines/)

Supported. gRPC has no default deadline, here too, so set one:

    protobuf_c_grpc_client_service_set_timeout_ms(svc, 2000);

or for particular calls:

    ProtobufCGrpcClientCaller caller;
    protobuf_c_grpc_client_caller_init(&caller, svc);
    caller.timeout_ms = 500;
    example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);

(`default_timeout_ms` in the client options sets what handles start with.) The
time remaining is sent as `grpc-timeout`. Servers enforce it, and have
`default_timeout_ms` and `max_timeout_ms`.

**Limits**

* A handler may read what is left of its deadline, but a call it makes does not
  inherit it (below): it is passed on by hand.
* A call without credentials is queued as soon as it is made. If the loop is
  held up past the deadline before writing it, the server can still receive it,
  with the full timeout *(from the code)*.
* The loop enforces timeouts: a loop that is not running enforces nothing.

**In a handler:** `protobuf_c_grpc_invocation_remaining_ms(call, &ms)`, with the
call from `protobuf_c_grpc_current_invocation()`, returns 1 and the time left in
milliseconds if the call has a deadline (the client's `grpc-timeout`, cut to
`max_timeout_ms`, or `default_timeout_ms`), else 0. Give a call the handler
makes what is left:

    uint64_t left;
    ProtobufCGrpcClientCaller caller;

    protobuf_c_grpc_client_caller_init(&caller, svc);
    if (protobuf_c_grpc_invocation_remaining_ms(call, &left))
            caller.timeout_ms = left > 0 ? left : 1;
    example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);

When the deadline passes the library ends the call with `DEADLINE_EXCEEDED` and
tells the handler as for a cancellation ([Cancellation](#cancellation)).

**To improve**

* Giving an outgoing call "what is left" of the incoming deadline without
  the handler doing it.
* Close the queued-call gap.

## Debugging

[Guide](https://grpc.io/docs/guides/debugging/)

* **Events and a log.** Observers (`protobuf-c-grpc-events.h`, [EVENTS.md](EVENTS.md)) are told of connections (opened, closed,
  failed and why, GOAWAY, keepalive), of a client's connections to each address, of calls and their attempts (including each
  retry, hedge and wait for a connection: `call_retry`), of messages, headers and validation failures;
  `protobuf-c-grpc-log.h` writes them as lines of text or JSON, by level, to a file or a function of yours.
  Ask for the kinds you want: nothing is built for the others.
* `on_call_done` (client and server options) reports every call's method, status and message.
* [Statistics](METRICS.md) count calls and connections, and Prometheus and OTLP export them.
* A client says how many connections it has and how many are ready, and tells you when that changes
  (`ready_connections_changed`; see "Knowing when the connections are ready" in [USING.md](USING.md)).
* With `reflection`, `grpcurl` (or `examples/grpcurl-clone`, which shows retries and attempts under `-v`) can call your server.
* Wireshark decodes cleartext (h2c) traffic.

**To improve**

* The channelz service, which `grpcdebug` reads, and a health service.
* Some of what the log would want: a TLS handshake event (version, cipher, ALPN), the peer's address, a request
  ID in the events; more under Observability in [TODO.md](TODO.md).

## Error Handling

[Guide](https://grpc.io/docs/guides/error/)

**Clients** get every call's status and message, from the caller's `status`,
`on_call_done`, or the error of a call that waits (`..__sync()`):

    static void
    on_status(const ProtobufCGrpcCallStatus *status, void *data)
    {
        if (status->code != PROTOBUF_C_ERROR_OK)
            fprintf(stderr, "%s: %s\n",
                    protobuf_c_grpc_status_name(status->code),
                    status->message ? status->message : "");
    }

The response closure gets the error too, and a response stream gets it by its
`error()`. A unary call's response is delivered only once the status is OK.

**Servers** choose a status by giving a `ProtobufCError` to their closure, or to
`protobuf_c_push_stream_error()`:

    ProtobufCError e =
    	PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND,
    			      "no such file");
    closure(NULL, &e, closure_data);

The richer error model (`grpc-status-details-bin`) has its struct, `ProtobufCGrpcStatus`
(`protobuf-c-grpc-status.h`: a `google.rpc.Status` read from binary or base64 and packed again),
whose details are messages of the types of a registry. The common error detail types (`ErrorInfo`,
`RetryInfo`, `DebugInfo`, `QuotaFailure`, `PreconditionFailure`, `BadRequest`, `RequestInfo`,
`ResourceInfo`, `Help`, `LocalizedMessage`) are generated in
`<protobuf-c-grpc/google/rpc/error_details.pb-c.h>`, and are the standard registry's, which the
parsers use by default; a detail of any other type is left out unless you give them a registry that has
it (`protobuf_c_grpc_status_registry_new()` makes one to add yours to). There is a macro for each, such as
`protobuf_c_grpc_status_find_detail_bad_request(st)`, that finds the first one as a pointer to its struct (you
have to include the generated header to use them). Needs protobuf-c 1.5.3.

Calls use it. **A server** sends the status of an error that has one: give the `ProtobufCError` that a handler
answers with (a closure's, or a stream's `error()`) a detail with `protobuf_c_grpc_status_key` whose data
is a `ProtobufCGrpcStatus`, and it goes out in `grpc-status-details-bin`, next to the error's own code and message,
which stay the call's status (a status whose base64 is longer than 6 KiB is not sent: the call fails as it
would have). It works from a handler's own threads of a `thread_safe` server. **A client** reads the header
into the error that its call ends with, as a detail with the same key, holding the status with the details that
are of the types of the client's `status_registry` (the standard ones if it has none); a header that does not parse
is no status, and the call fails with the code and words alone:

    ProtobufCGrpcStatus *st = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad field");
    protobuf_c_grpc_status_add_detail(st, &bad_request.base);    /* a Google__Rpc__BadRequest */
    ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_INVALID_ARGUMENT, "bad field");
    protobuf_c_error_add_detail(&e, &protobuf_c_grpc_status_key, st);
    closure(NULL, &e, closure_data);
    protobuf_c_error_clear(&e);                                   /* frees st */

    /* the client's callback */
    const ProtobufCGrpcStatus *st = protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key);
    const Google__Rpc__BadRequest *br = st ? protobuf_c_grpc_status_find_detail_bad_request(st) : NULL;

A validator (protobuf-c-grpc-validator.h) can give a failure a status too, and the protovalidate adapter (`libprotobuf-c-grpc-protovalidate`) does: a request that breaks a rule is answered with
INVALID_ARGUMENT, the words, and a `BadRequest` with a `FieldViolation` for each rule that was broken (`field` is the
path of the field, `description` the sentence, `reason` the rule, such as `string.min_len`).

The sync client's results carry them too: `result.error` of a call with one response (and of an
upload), and the `error` that a pull stream gives (which stays the stream's until it is closed), have the status as a
detail, copied from the call's own (`copy` of the detail's key; the details that cannot be copied, those of
connection failures, are left out).

**To improve**

* Error details, as trailing metadata.

## Flow Control

[Guide](https://grpc.io/docs/guides/flow-control/)

* **Sending:** a producer that sets `pause()` on its stream is told to stop once
  64 KiB wait to be sent for the call, and to go on at 32 KiB: a server's
  responses and a client's requests alike. That is advice, but the queue is **bounded**: a call may have
  `max_buffered_bytes` (16 MiB) queued to send, and a connection `max_connection_buffered_bytes` (64 MiB)
  for all its calls, in the options of a server or a client. A call that passes either is ended with
  `RESOURCE_EXHAUSTED` (a handler's with that status; a client's is cancelled), so a producer that
  writes on, or sets no `pause()`, cannot grow it without limit. (A message larger than the limit cannot be sent.) A
  client's calls that wait take requests only as fast as they go.
* **Receiving:** a client can `pause()` a stream of responses, and the server
  is then made to wait. A handler can `protobuf_c_push_stream_pause()` its stream of requests
  in the same way (the client is held back by the stream's window, which is not given back until it goes on).
  What the library itself holds of what it has received is small and bounded: a message being put together
  (at most `max_message_size`), a request that waits for the authenticator (1 MiB, then the call ends
  `RESOURCE_EXHAUSTED`), and a sync client's queue of responses (by their number, then by the window).
* The window is HTTP/2's default 64 KiB and cannot be changed, which limits
  throughput to about 64 KiB per round trip on a distant connection
  *(from the code)*.

**To improve**

* A limit in bytes (not only in messages) on a sync client's queue of responses.
* Configurable windows and water marks.

## Graceful Shutdown

[Guide](https://grpc.io/docs/guides/server-graceful-stop/)

Supported, in two steps that the program sees: `protobuf_c_grpc_server_shutdown()` starts it, and the server's **number of connections**
reaching 0 ends it.

    static void conns(ProtobufCGrpcServer *server, size_t n, void *data)       /* option: connections_changed */
    {
            fprintf(stderr, "%zu connections\n", n);
    }
    static void done(ProtobufCGrpcServer *server, void *data)
    {
            protobuf_c_grpc_server_free(server);       /* allowed from here */
    }
    ...
    protobuf_c_grpc_server_shutdown(server, 30000, done, data);     /* 30 s of grace; 0: wait for ever */

It stops listening (the port is free for a server that takes over), and winds each connection down as HTTP/2 has it: a first
GOAWAY that warns the client but refuses nothing, a final one 500 ms later that names the last call accepted (so no call
that is on its way is lost), a wait for the calls under way, and the close shortly after the last of them. A client of this
library that hears the warning sends its new calls on a new connection, and closes the old one when it has no call left (so an idle
connection is often gone at once). When the **grace period** is over, the connections still open are closed and
their calls fail (`UNAVAILABLE`). `done` is called once, on the loop, when no connection is left: the number that
`protobuf_c_grpc_server_n_connections()` gives and `connections_changed` tells (as a client's `ready_connections_changed` does). Connections
that an HTTP/1.1 client made (`http1`) have no GOAWAY: they close at the end of the grace period.
`protobuf_c_grpc_server_is_shutting_down()` is for what should say so meanwhile (a health service answers `NOT_SERVING`).
`protobuf_c_grpc_server_free()` is still the abrupt way: no GOAWAY, and calls in flight fail.

**To improve**

* A health service that says `NOT_SERVING` by itself while a shutdown goes on.
* A shorter notice than 500 ms, as an option.

## Health Checking

[Guide](https://grpc.io/docs/guides/health-checking/)

The optional library `protobuf-c-grpc-health` (needs protobuf-c 1.5.3 for now) is a
`grpc.health.v1.Health` service over a table that the program keeps: `protobuf_c_grpc_health_attach()` puts it on
a server, `protobuf_c_grpc_health_set_status(health, "example.Greeter", ...)` says what each service is, and `Check`
and `Watch` answer from it (`NOT_FOUND` for a name that is not in it; `Watch` says `SERVICE_UNKNOWN` and goes on). The
server's graceful shutdown says `NOT_SERVING` for everything by itself, before the first GOAWAY. A service may have a **probe**, a check of
the program's own that the library runs every few seconds (asynchronously, one at a time, a timeout is a failure, two failures to go
and two successes to return). See [HEALTH.md](HEALTH.md),
which is also about making the answer mean something.

Clients do no health checking.

**To improve**

* Deciding from the recent calls (the share that the server failed; calls that do not finish), as [HEALTH.md](HEALTH.md) designs.
* Health `events` and gauges.
* Health checking by the client (gRFC A17), as part of the balancing.
* On protobuf-c before 1.5.3.

## Interceptors

[Guide](https://grpc.io/docs/guides/interceptors/)

There is no interceptor API, but a service is a small struct, so you can wrap
one: your `invoke` does its work, then forwards.

    typedef struct {
        ProtobufCAsyncSvc base;      /* descriptor, invoke, destroy */
        ProtobufCAsyncSvc *next;
    } Logging;

    static void
    logging_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
    {
        Logging *l = (Logging *) service;

        fprintf(stderr, "call %s\n",
                service->descriptor->methods[data->method_index].name);
        l->next->invoke(l->next, data);
    }

Give the server the wrapper in place of your service; on a client, call through
a wrapper of the handle. To see responses, copy `data` and wrap the closure or
stream in it.

Limits: a wrapper sees no metadata or deadline. A client wrapper cannot be given
to `protobuf_c_grpc_client_caller_init()`, which wants a real handle.

**To improve**

* An interceptor interface in the options, given a per-call context (method,
  metadata, deadline, status), which stacks and works with callers.

## Keepalive

[Guide](https://grpc.io/docs/guides/keepalive/)

Supported, off by default. Clients and servers have `keepalive_time_ms`,
`keepalive_timeout_ms` (20 s) and `keepalive_without_calls`: after that long
with nothing received, an HTTP/2 PING is sent, and a connection that does not
answer in time is closed, failing its calls with `UNAVAILABLE`.

    co.keepalive_time_ms = 300000;

gRPC servers by default object to pings more often than every 5 minutes without
data.

Servers also have `max_connection_idle_ms`, `max_connection_age_ms` and
`max_connection_age_grace_ms`. They send GOAWAY, and clients of this library
move new calls to a new connection.

**To improve**

* A client does not learn from a server's objection (GOAWAY with
  `ENHANCE_YOUR_CALM`): it reconnects and pings at the same rate. It should
  lengthen its interval.
* A server cannot enforce a minimum interval between a client's pings, as
  gRPC's do: nghttp2 does not report the PINGs it receives.
* Some randomness in `max_connection_age_ms`, so that connections made together
  do not all reconnect together.
* `TCP_USER_TIMEOUT` on Linux.

## Load Balancing

[Blog: gRPC load balancing](https://grpc.io/blog/grpc-load-balancing/)

Supported by the optional library `protobuf-c-grpc-lb`
(`protobuf-c-grpc/protobuf-c-grpc-lb.h`; link `-lprotobuf-c-grpc-lb`, CMake target
`protobuf-c-grpc-lb`, pkg-config module `libprotobuf-c-grpc-lb`). A client made with it
takes its servers from a *resolver* and gives each call to a connection that a *policy*
picks. Everything else about the client (services, deadlines, observers, TLS) is as for
`protobuf_c_grpc_client_new()`.

Do you need it? Not if a proxy or service mesh that understands HTTP/2 sits in front of
the servers: it spreads *calls*, and the client needs only its address. An L4 balancer
(`kube-proxy`, a cloud TCP balancer) spreads *connections*, so one client, with its one
connection, stays on one server: that is what this is for. Use it when the client has to
spread its calls over several servers itself.

**DNS round-robin**: one name that resolves to several servers (a headless
Kubernetes service, a DNS record with many A records), and the calls going to them in
turn.

```c
#include <stdio.h>
#include <stdlib.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-lb.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>
#include "greeter.svc.pb-c.h"

static ProtobufCGrpcIoSystem *io;
static int pending = 4;

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *data)
{
    (void) data;
    if (reply != NULL)
        printf("%s\n", reply->message);
    else
        fprintf(stderr, "failed: %s\n", error->message ? error->message : "?");
    if (--pending == 0)        /* the resolver's timer keeps the loop alive: stop it */
        protobuf_c_grpc_poll_stop(io);
}

int
main(void)
{
    io = protobuf_c_grpc_io_system_new_poll(NULL);
    io->ref(io);               /* ours too: we run it after the client is gone */

    /* the client: what it calls itself (the service's name and port), and its I/O system */
    ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
    co.io = io;
    co.host = "greeter.example.com";
    co.port = 50051;

    /* where the servers are: the A and AAAA records of the name, looked up again every 30 s */
    ProtobufCGrpcLbResolverDnsOptions dns = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;
    dns.host = "greeter.example.com";
    dns.port = 50051;

    /* how a call picks one */
    ProtobufCGrpcLbOptions lo = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;
    lo.client = &co;
    lo.resolver = protobuf_c_grpc_lb_resolver_dns_new(&dns);
    lo.policy = protobuf_c_grpc_lb_policy_round_robin_new();

    ProtobufCError error = PROTOBUF_C_ERROR_INIT;
    ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_try_new(&lo, &error);
    if (client == NULL) {
        /* nothing was taken: they are still ours to free */
        if (lo.resolver) lo.resolver->destroy(lo.resolver);
        if (lo.policy) lo.policy->destroy(lo.policy);
        fprintf(stderr, "cannot make the client: %s\n", error.message);
        protobuf_c_error_clear(&error);
        return 1;
    }

    ProtobufCAsyncSvc *greeter = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
    Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
    req.name = "world";
    for (int i = 0; i < 4; i++)         /* the calls go to the servers in turn */
        example__greeter__async_svc__say_hello(greeter, &req, on_reply, NULL);

    protobuf_c_grpc_poll_run(io);   /* until the last call is done */
    protobuf_c_grpc_client_free(client);
    protobuf_c_grpc_poll_run(io);   /* lets the resolver's lookup thread and the connections finish */
    return 0;
}
```

What to know:

* **`host` and `port` of the client are the service's name, not a server.** They are
  what the client calls itself (`:authority`, and the name that the TLS certificate
  is checked against). The addresses come from the resolver. Give `co.server_name` or
  `co.authority` if they should be other than the name.
* **The first lookup is waited for**, up to 5 seconds (`first_wait_ms`), so that the
  first call has servers. If DNS is slow or down, the client is made anyway and calls
  fail `UNAVAILABLE` until the answer comes, saying why (`name resolution failed:
  looking up greeter.example.com: ...`).
* **The name is looked up again every 30 seconds** (`refresh_ms`), and when a
  connection fails. A server that stays in the list keeps its connection; one that
  leaves finishes its calls and is closed; a new one gets calls as soon as it is ready.
  DNS gives no time to live, so a change is seen within `refresh_ms`.
* **`round_robin`** connects to every address at the first call and spreads calls over
  those that are ready. With `pick_first` the client uses the first address that works
  and stays with it. For a client that must follow the servers as they come and go,
  use `round_robin`.
* **It balances calls, not connections.** A long stream stays where it began. Servers can
  set `max_connection_age_ms` (see [Keepalive](#keepalive)) so that clients reconnect,
  and turn on keepalive on the client so that a server that has died is noticed.
* The I/O adapter needs `post`: `poll`, `epoll`, `uv`, GLib and `uring` have it;
  `dispatch` does not (a static list works with it).
* **Watch it**: each address's state is an event (`subchannel_state`, with the address),
  each new list is another (`lb_addresses`), and the statistics and Prometheus have
  the subchannels in each state; see [EVENTS.md](EVENTS.md) and
  [METRICS.md](METRICS.md).

A fixed list instead of DNS (the addresses of a config file, or of a service registry
that you poll) is `protobuf_c_grpc_lb_resolver_static_new()`, and
`protobuf_c_grpc_lb_resolver_static_set()` to change it later.

How it is made (the subchannel, the resolver and policy interfaces, how an address is
told from another, what it does not do) is in [LOAD_BALANCING.md](LOAD_BALANCING.md).

**To improve**

* Client-side health checking, so that a connected server that is not serving is left
  out; outlier detection (leaving out servers that fail or are slow: [SERVICE_CONFIG.md](SERVICE_CONFIG.md));
  a Kubernetes resolver; weights.

**Connections.** A client says how many connections it has and how many are ready
(`protobuf_c_grpc_client_n_connections()`, `..._n_ready_connections()`), and can tell you when that
changes (`ready_connections_changed`), so that a program can start when "all" or "one" is ready. They are made when a call
needs one, unless `keep_connected` is set, which connects at once and stays connected. A call can wait for a
connection instead of failing: [Wait-for-Ready](#wait-for-ready). Per-method settings (timeouts, retries, wait for ready)
and the policy can come from a [service config](#service-config).

## Metadata

[Guide](https://grpc.io/docs/guides/metadata/)

gRPC metadata is HTTP/2 headers. A call has three sets of them: the request's
headers (sent with the request, in the HEADERS frame that starts the call), and
the response's *initial* headers (before its first message) and *trailers* (the
last thing the server sends: they carry the status and end the call). The
protocol has no request trailers, and nothing can follow the response's
trailers, so there is exactly one moment to send each set and no later one. A
server that has nothing to send before the status (it failed the call at once)
sends the initial headers and the trailers in one frame, "Trailers-Only". Below,
the server's and the client's side of the request headers and of the response's.

Names are lower case, without spaces or `:`, and those starting `grpc-`,
`content-type`, `te` and `user-agent` belong to the library; values have no
control characters. A name that ends in `-bin` holds binary data as base64 text
(`protobuf_c_grpc_header_is_binary()`): the library passes it as it is. Both
ends use `ProtobufCGrpcHeader`, a name and a value, both strings.

### Server-Side Request Headers

A handler finds its call with the request it was given, and reads the headers
from it:

    static void
    say_hello(Greeter__AsyncSvc *s, const HelloRequest *req,
              HelloReply__AsyncSvcClosure closure, void *data)
    {
            ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();
            size_t n;
            const ProtobufCGrpcHeader *h =
                    protobuf_c_grpc_invocation_request_headers(call, &n);

            for (size_t i = 0; i < n; i++)
                    printf("%s: %s\n", h[i].name, h[i].value);
            ...
    }

* **What you get:** every header of the request but the pseudo-headers (`:path`
  and the like), in the order they came, duplicates included, names in lower
  case. That includes `content-type`, `te`, `user-agent`, `grpc-timeout` and what
  the client added. The array lasts as long as the call does.
* **How much:** the most that is kept is `max_request_header_bytes` of
  `ProtobufCGrpcServerOptions` (0: 64 KiB) of names and values; later ones are
  dropped.
* **Where it works:** in the handler and what it calls, on the handler's thread.
  Methods with a stream of requests are no different.
* **Not the same as the authenticator's headers.** A `ProtobufCGrpcServerAuth`
  names the few headers it wants (`header_names`, `authorization` by default),
  and gets them before the handler is invoked; it can turn the call away. The
  handler sees all of them, and the identity the authenticator gave the call with
  `protobuf_c_grpc_invocation_principal(call)`.
* **Where it came from:** `protobuf_c_grpc_invocation_peer_address(call, &addr, &len)`
  gives the `sockaddr` of the connection the call arrived on, and
  `protobuf_c_grpc_invocation_peer_address_string(call)` the same as text
  (`192.0.2.1:5555`, `[2001:db8::1]:5555`, `unix`). Behind a proxy it is the
  proxy's address. An I/O system made by someone else reports none until it
  implements `stream_peer_address`; all the bundled ones do.
* **When you may ask:** inside the handler, or at any time after taking a
  reference (below). Elsewhere the functions return NULL, and nothing happens.
  Any thread, while the handler runs: the call is found by the request's
  address, not by the thread.

### Server-Side Response Headers

The same call sets what the response carries:

    static const ProtobufCGrpcHeader initial[] = { { "x-server", "greeter-3" } };
    ProtobufCGrpcHeader trailer[1] = { { "x-served-for", req->name } };

    protobuf_c_grpc_invocation_set_headers(call, 1, initial);
    protobuf_c_grpc_invocation_set_trailers(call, 1, trailer);
    closure(&reply, NULL, data);        /* ends the call: the trailers go with it */

* **`set_headers(call, n, headers)`** sets the initial headers, all at once.
  They are sent with the first message (the library sends the response's HEADERS
  frame late, not when it accepts the call, so there is time to set them), or when
  you call **`send_headers(call)`**, for a client that should have them before
  there is a first message (a long wait, or a stream that talks back
  only after the client has). With no message at all, they go with the trailers.
* **`set_trailers(call, n, headers)`** sets the trailers, sent after the last
  message with the status, whatever it is, so a failing call can carry them too.
  Set them before the closure is called (a method with one response), or before
  the stream of responses is ended.
* **Once each, and in time.** Every one of the three may be called once for a
  call. A second call, one after the headers have gone out, or one after the status
  is decided, returns `PROTOBUF_C_ERROR_FAILED_PRECONDITION`; a header that is not
  allowed, `INVALID_ARGUMENT` (and then nothing has changed, and the one call is
  still yours); no memory, `RESOURCE_EXHAUSTED`. All return `OK` (0) otherwise.
* **Answering later.** A handler that answers after it has returned (from a
  worker thread, say) takes a reference first, and drops it when done:

        ProtobufCGrpcInvocation *call = protobuf_c_grpc_invocation_ref(
                protobuf_c_grpc_current_invocation());
        ... hand `call` and the closure to the worker ...
        /* on the worker: */
        protobuf_c_grpc_invocation_set_trailers(call, 1, trailers);
        closure(&reply, NULL, data);
        protobuf_c_grpc_invocation_unref(call);

  Every function checks that its caller is in the handler or holds a reference,
  and refuses if not. `ref`, `unref`, `set_headers`, `set_trailers` and the readers
  work from any thread, also for a `thread_safe` server; `send_headers` only on
  the loop thread (it returns `FAILED_PRECONDITION` elsewhere), as it sends
  the frame there and then.

### Client-Side Request Headers

Headers for a call go in the caller, a small settings struct made for the
service handle (the sync client has `ProtobufCGrpcSyncCaller`, the same):

    ProtobufCGrpcClientCaller caller;
    ProtobufCGrpcHeader h[] = { { "x-request-id", "7f3a" }, { "x-tenant", "acme" } };

    protobuf_c_grpc_client_caller_init(&caller, handle);
    caller.request_headers = h;
    caller.n_request_headers = 2;
    example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);

* **Copied as the call is made,** so the array may be on the stack and go away
  at once; the caller may be reused or changed for the next call.
* **After the library's own headers and those of the client's call credentials**
  (see Authentication), in the order given, duplicates included. They are not
  call credentials, so they work over cleartext without
  `allow_insecure_credentials`, but nothing makes them private.
* **A header that is not allowed fails the call at once** with `INVALID_ARGUMENT`,
  naming it, and nothing is sent. The caller's callbacks are told as for any
  call.
* **Only here.** The request cannot be given headers later: gRPC has no request
  trailers. Anything that has to follow goes in a message.
* **`caller.data` is per call:** it is read as the call is made, so it can hold
  that call's state, and `status` (called once for every call, last) is the place
  to free it.

### Client-Side Response Headers

`headers` of the same caller is told of the headers and trailers that arrive:

    static void
    on_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
    {
            for (size_t i = 0; i < info->n_headers; i++)
                    printf("%s: %s\n", info->headers[i].name, info->headers[i].value);
    }
    ...
    caller.headers = on_headers;

* **Each part once, as a batch.** `info->kind` says which: `INITIAL` (before the
  first message), `TRAILING` (after the last), or `TRAILERS_ONLY` (the only one,
  the headers and the trailers in one). `info->call_id` says which call, as a caller
  serves many. A part with nothing in it to tell of does not call you.
* **Always before the end.** Initial headers come before the first response
  message, and trailers before the closure (a method with one response) or the end
  of the stream of responses, and before `status`. Never after the call is over or
  cancelled. A call that ends with no response (reset, deadline, cancel, a lost
  connection) has only the parts that arrived, and none if none did.
* **Not passed on:** `:status` and the other pseudo-headers, and what the library
  reads for the status: `grpc-status`, `grpc-message` and `grpc-status-details-bin`.
  Everything else is, as it came: `content-type`, `server`, `grpc-accept-encoding`,
  `-bin` headers as base64 text. At most 64 KiB of names and values are kept for
  a part; `1xx` responses are ignored.
* **Where it runs:** on the loop thread, where the response closure does. For a
  sync client, on the thread that is running the shared loop, and it must neither
  make calls that wait nor wait (as for `status`). It may cancel the call
  (`protobuf_c_grpc_client_call_cancel()`).
* **The data is valid only during the callback.** Copy what you keep.

**To improve**

* `send_headers()` from another thread of a `thread_safe` server (the other
  functions work from any thread).
* `grpc-status-details-bin` read into the status of a call, and sent from a server
  (the struct and the `-bin` helpers are there: `protobuf-c-grpc-status.h`).

Metadata, deadlines and cancellation all want the same per-call context, so they
should be designed together.

## OpenTelemetry Metrics

[Guide](https://grpc.io/docs/guides/opentelemetry-metrics/)

gRPC's OpenTelemetry metrics (gRFC A66), under their own names (`grpc.server.call.duration`,
`grpc.client.attempt.duration` and so on), come from the Prometheus library's registry with the
`GRPC_OTEL` style, and `libprotobuf-c-grpc-otlp` pushes them to a collector over OTLP/gRPC:

```c
ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;
ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(&po);
/* prom's observers go in the `observers` of the server's or client's options */

ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
co.host = "collector.example.com";      /* port 4317 */
co.io = io;                             /* the loop it runs on */

ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;
oo.registry = prom;
oo.client = &co;
oo.service_name = "my-service";
ProtobufCGrpcOtlpExporter *ex = protobuf_c_grpc_otlp_exporter_new(&oo);
```

See [METRICS.md](METRICS.md) for what is sent, and what happens on a restart. To record into an
OpenTelemetry SDK's own meter instead, write an observer.

**To improve**

* The retries of a call are in the four histograms of gRFC A96 (`grpc.client.call.retries`, `.transparent_retries`,
  `.hedges`, `.retry_delay`), which appear once a call has retried ([METRICS.md](METRICS.md)).
* Tracing: there are no spans. A `traceparent` header can be carried as [metadata](#metadata), and
  an observer sees it, but nothing makes or exports spans.

## Performance Best Practices

[Guide](https://grpc.io/docs/guides/performance/)

* **Reuse the client and its service handles.** A client keeps one connection.
* **Concurrency:** a server accepts 1000 concurrent calls per connection (`max_concurrent_streams` in its
  options; HTTP/2's SETTINGS_MAX_CONCURRENT_STREAMS). A client **queues** the calls that would be over the limit that
  the server announced, and starts them as calls end, as gRPC's own libraries do; their deadlines and
  cancellation go on while they wait. Until it has heard from a server it assumes that the limit is
  100, and queues the rest. A server with a limit below 100 may refuse the first of a burst of calls on a
  new connection (HTTP/2 lets it): such a call is `unprocessed`, and a retry policy tries it again. A queue is not a
  limit on what is waiting: bound what you have in flight (before the first call, the limit was measured:
  of 150 calls at once, a server with the old limit of 100 served 100 and failed 50).
* **Streams** save the per-call cost, but see
  [Flow Control](#flow-control).
* **Event loop:** on Linux use `epoll`, unless your program already has a loop.
* **Do not block** in handlers or closures: they run on the loop. With
  `thread_safe`, a handler can hand work to other threads
  ([THREADS.md](THREADS.md)).
* **One thread:** a server uses one core. For more, run several loops, each with
  its own server, on different ports or in different processes.

**To improve**

* `TCP_NODELAY` in the `uv` adapter, which, unlike the others, does not set it
  *(from the code)*.
* `SO_REUSEPORT`, so that several loops can share a port.

## Reflection

[Guide](https://grpc.io/docs/guides/reflection/)

Supported: set `reflection = true` in the server options, and `grpc.reflection.v1`
and `v1alpha` are served. The descriptors are rebuilt from the generated code, so
file names and oneof names are made up, and comments and custom options are
lost. If the server has an authenticator, it applies to reflection too. Consider
leaving it off on public servers.

**To improve**

* Optionally embed protoc's real descriptors, for full fidelity.

## Request Hedging

[Guide](https://grpc.io/docs/guides/request-hedging/)

Supported, as part of the [retry policy](#retry) (`allow_hedging`), for a call with one request: a unary
call or a stream of responses. The client starts an attempt, then another every `hedging_delay_ms` while none has answered
(all at once if that is 0), up to `max_attempts`. The first to receive response headers wins and the
others are cancelled; to the program there is one call, with one outcome.

    ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

    po.allow_hedging = true;
    po.max_attempts = 3;
    po.hedging_delay_ms = 50;
    /* the statuses that are not the end: the next attempt starts at once. Any other is the call's. */
    po.retryable_codes = PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE);

    ProtobufCGrpcRetryPolicy *hedge = protobuf_c_grpc_retry_policy_new(&po);
    ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

    so.retry = hedge;
    ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, &so);
    protobuf_c_grpc_retry_policy_unref(hedge);	/* the client keeps its own reference */

* Hedge only operations that are safe to run twice: the server may run every copy, even when nothing
  fails, and cancelling does not undo what it has done.
* A hedge is made only if the client's [throttle](#retry) allows it, and the program's cancel or deadline
  ends every attempt.
* Copies help only if they can reach different servers: with
  [load balancing](#load-balancing), `round_robin` spreads them and `pick_first` does not.
* Hedging helps the time to the response headers, not to the first message: a server that sends its
  headers early commits the first attempt at once, and no hedge is made.
* The server is told the number of attempts before each, in `grpc-previous-rpc-attempts`.

## Retry

[Guide](https://grpc.io/docs/guides/retry/)

Supported, and off (and free) unless a **retry policy** is given. A policy is made once and shared, from any thread; it is
reference counted, so the program may drop its own reference as soon as it has given it to a client.
It applies to calls with one request: unary calls and streams of responses. A stream of requests is not retried.

    ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;

    po.max_attempts = 4;		/* the first included */
    po.retryable_codes = PROTOBUF_C_GRPC_RETRY_CODE(PROTOBUF_C_ERROR_UNAVAILABLE);
    po.initial_backoff_ms = 100;	/* a wait is a random share of the backoff, ... */
    po.backoff_multiplier = 2;		/* ... which grows by this, ... */
    po.max_backoff_ms = 2000;		/* ... up to this */

    ProtobufCGrpcRetryPolicy *retry = protobuf_c_grpc_retry_policy_new(&po);
    ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;

    so.retry = retry;			/* for every method of the service; or `method_retries` for each */
    ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, &so);
    protobuf_c_grpc_retry_policy_unref(retry);

A caller's `retry` member gives the calls made through it a policy of their own (a policy with
`max_attempts` 1 turns the service's off for them).

**What is retried.** A call whose attempt ends with a status that the policy lists, before any attempt has received
the response's headers: once there are headers, the call is committed to that attempt, as in gRPC. A
response that is only a status is not a response, and the program hears nothing of it if the call is
tried again. The wait is shorter than the time left to the call's deadline, or the call ends as the last attempt did. There is
no limit to `max_attempts`; the deadline and `max_backoff_ms` bound the time. The server is told how many attempts came
before in `grpc-previous-rpc-attempts`.

**Transparent retry.** Every policy also has this one, which `transparent_only` asks for alone. When the server refused the
stream (`REFUSED_STREAM`), or a `GOAWAY` said that it had not processed it, the call is made again, once and at once, on
the client's next connection: no server ran it, so any method is safe. A request that never left the client
(no connection) is not tried again: it fails at once, as without a policy. `ProtobufCGrpcCallStatus::unprocessed` says which.

**Throttling**, off by default, in the client's options: `retry_max_tokens` above 0 and a positive `retry_token_ratio`.
A failed attempt takes a token, a success gives back the ratio, and no attempt is made after a wait while the
tokens are half the maximum or fewer, so that retries do not pile onto a server that is failing.

**Events and metrics.** `call_started` and `call_ended` and the `grpc.client.attempt.*` metrics are of attempts, with an
`attempt` number in the event; a new `call_finished` event, and `grpc.client.call.duration`, are of the call,
from the first attempt to the end. `on_call_done` and the status callback are told once, of the last.
Each retry, transparent retry, hedge and wait for a connection is told by a `call_retry` event (with the reason, the wait, and the number of
the attempt that follows), `call_finished` says how many of each there were, and the metrics of gRFC A96
(`grpc.client.call.retries`, `.transparent_retries`, `.hedges`, `.retry_delay`) are histograms of them
(see [METRICS.md](METRICS.md)).

* Retry only operations that are safe to repeat, normally on `UNAVAILABLE`.
* Not built: server pushback (`grpc-retry-pushback-ms`) and retrying streams of requests. A call that has no connection
  can wait for one: [wait-for-ready](#wait-for-ready).
* See [RETRY.md](RETRY.md) for the design.

**Also to improve:** jitter in the reconnection backoff, which has none.

## Service Config

[Guide](https://grpc.io/docs/guides/service-config/)

Supported in part, by an optional library (`libprotobuf-c-grpc-service-config`, with protobuf-c 1.5.3 or newer).
`protobuf_c_grpc_service_config_new()` reads a service config in JSON; a typo in it is an error, and what gRPC has and we do not act on
(message size limits) is accepted and reported to a callback. It gives the balancer's policy, the retry
and hedging policy, the timeout and the wait-for-ready setting of each method, and throttling, to put in the options that C code could give:

    ProtobufCGrpcServiceConfig *config = protobuf_c_grpc_service_config_new(len, json);
    ProtobufCGrpcLbOptions lb = PROTOBUF_C_GRPC_LB_OPTIONS_INIT;

    lb.policy = protobuf_c_grpc_service_config_new_lb_policy(config);	/* NULL: the default */
    /* ... the rest of lb: the resolver ... */
    ProtobufCGrpcClient *client = protobuf_c_grpc_lb_client_new(&lb);
    ProtobufCAsyncSvc *svc = protobuf_c_grpc_service_config_add_service(config, client, &example__greeter__svc_descriptor, NULL);

    protobuf_c_grpc_service_config_free(config);	/* the client has its own references */

See [SERVICE_CONFIG.md](SERVICE_CONFIG.md).

**To improve**

Outlier detection; message size limits by method; getting the config from DNS.

## Status Codes

[Guide](https://grpc.io/docs/guides/status-codes/)

The codes are the `ProtobufCErrorCode` enum;
`protobuf_c_grpc_status_name()` names them. A code a server sends that is not
among them becomes `UNKNOWN`.

Codes the library produces include:

| Code | When |
|---|---|
| `CANCELLED` | the peer reset the stream; on a server, the call was abandoned |
| `UNKNOWN` | a handler failed without saying how |
| `DEADLINE_EXCEEDED` | the timeout passed |
| `RESOURCE_EXHAUSTED` | a received message is over `max_message_size` |
| `UNIMPLEMENTED` | no such service or method; wrong number of requests; an unknown `grpc-encoding` |
| `INTERNAL` | a message would not parse, or could not be sent |
| `UNAVAILABLE` | cannot connect, connection lost, backing off, too many streams |
| `UNAUTHENTICATED` and others | credentials, authenticators, HTTP errors from proxies |

**To improve**

* A request too large to *send* gives `INTERNAL`; `RESOURCE_EXHAUSTED` would be
  better.

## Wait-for-Ready

[Guide](https://grpc.io/docs/guides/wait-for-ready/)

By default calls "fail fast": a call that finds no connection (the client is backing off after a failed attempt,
a balancer has no address, or its connection fails before the request is sent) ends `UNAVAILABLE` at once.
With **wait for ready** it is held instead, and made when a connection is ready:

    ProtobufCGrpcClientCaller caller;

    protobuf_c_grpc_client_caller_init(&caller, svc);
    caller.wait_for_ready = PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
    caller.timeout_ms = 10000;		/* the longest it waits (and then it ends DEADLINE_EXCEEDED) */
    example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);

The setting can also be made for a method, or the whole service, in the options of `add_service()`
(`method_wait_for_ready`, `wait_for_ready`), or by a [service config](SERVICE_CONFIG.md) (`waitForReady`); the caller's
own setting wins, then the method's, then the service's, and `DEFAULT` leaves it to the next.

* **It needs a deadline, or it waits for ever** (as in gRPC). The call ends `DEADLINE_EXCEEDED`, with the last connection
  failure in its message, when the time is up; it can be cancelled, and freeing the client ends it `UNAVAILABLE`.
* For a call with **one request** (unary, or a stream of responses), on a client: not for a stream of requests, nor for a
  connection made directly.
* Waiting is **not an attempt**. It counts for no [retry policy](#retry), takes no throttle token, and the attempt
  that goes is the first (no `grpc-previous-rpc-attempts`). The transport-level attempts that failed
  before the request was sent are still seen by observers (`call_started`, `call_ended`).
* It is what makes a balancer's first pick that fails (a name with an address that nobody listens on, say) not
  fail the call: it waits, and goes to the address that works.

To be told when connections are ready (rather than making a call wait), see "Knowing when the connections are
ready" in [USING.md](USING.md): `ready_connections_changed`, the counts, and `keep_connected`.

**To improve:** a wait-for-ready call is not counted in the client's per-attempt statistics until its first attempt,
and a call that waits and ends without one is seen only as `call_finished`.

---

## A suggested order of work

Ordered by risk to a user, then by what unblocks the most.

| | Work | Unblocks |
|--:|---|---|
| 1 | A per-call context: done for metadata, deadline and cancellation; still to do: linking outgoing calls to it | interceptors, tracing, deadline propagation |
| 2 | Backpressure on a server's requests, and a limit on queued data | long uploads |
| 3 | Channelz, and a health service | debugging, Kubernetes |
| 4 | `uv` `TCP_NODELAY` | performance (small) |
| 5 | Outlier detection, backend metrics, health checks for the balancer (resolvers, load balancing, retries, hedging, wait for ready and service config are done: [LOAD_BALANCING.md](LOAD_BALANCING.md), [RETRY.md](RETRY.md)) | large deployments |

### Since the review of November 2026

An earlier comparison with gRPC C++ listed gaps. Done since: server deadlines,
protocol corrections, the client with reconnection and backoff, call
credentials and authentication, TLS peer identity, reflection, statistics,
per-call status and cancellation, handler-chosen status, keepalive, telling
handlers of cancellation and of their deadline, metadata, and client-side name
resolution and load balancing, compression, error details, a log, retries and hedging, wait for ready, a service config,
and connection counts with a hook. Still open: health checking, channelz and
interceptors; see [TODO.md](TODO.md).
