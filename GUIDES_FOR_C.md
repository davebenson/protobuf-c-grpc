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
| [Cancellation](#cancellation) | Clients and streaming handlers |
| [Compression](#compression) | Supported (zlib plugin); not per call |
| [Custom Backend Metrics](#custom-backend-metrics) | Missing |
| [Custom Load Balancing Policies](#custom-load-balancing-policies) | Missing |
| [Custom Name Resolution](#custom-name-resolution) | By hand |
| [Deadlines](#deadlines) | Mostly supported |
| [Debugging](#debugging) | Minimal |
| [Error Handling](#error-handling) | Supported |
| [Flow Control](#flow-control) | Advisory when sending; client only when receiving |
| [Graceful Shutdown](#graceful-shutdown) | Missing |
| [Health Checking](#health-checking) | By implementing the service yourself |
| [Interceptors](#interceptors) | By wrapping services |
| [Keepalive](#keepalive) | Supported (off by default) |
| [Metadata](#metadata) | Supported (headers and trailers, both ends) |
| [OpenTelemetry Metrics](#opentelemetry-metrics) | By writing a stats updater |
| [Performance Best Practices](#performance-best-practices) | See below |
| [Reflection](#reflection) | Supported |
| [Request Hedging](#request-hedging) | Missing |
| [Retry](#retry) | By hand |
| [Service Config](#service-config) | Missing |
| [Status Codes](#status-codes) | Supported |
| [Wait-for-Ready](#wait-for-ready) | Missing |

**If you are deploying now**, the things to know are:

1. A producer that ignores `pause()`, and a server's streams of requests, are
   not held back ([Flow Control](#flow-control)).
2. A handler of a unary or client-streaming method is not told that its caller
   has given up ([Cancellation](#cancellation)).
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
  `protobuf_c_grpc_server_call_principal()`.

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

Clients can cancel a call, and most handlers are told.

* **Clients:** a `ProtobufCGrpcClientCaller`'s `begin_call` tells you the
  call's ID (a single-threaded program can ask first, with
  `protobuf_c_grpc_client_next_call_id()`);
  `protobuf_c_grpc_client_cancel(client, id)` ends it with `CANCELLED`, and
  tells the server. With a `thread_safe` client any thread may do this,
  including to a waiting call. A response stream also has a `cancel`, and an
  `error()` on a request stream cancels its call.
* **Streams of requests:** the handler gets `end()` only if the client sent all
  it meant to, and `error()` if the call was cancelled, timed out or lost its
  connection.
* **Streams of responses:** the handler's `cancel` is called when the call is
  over before it has finished the stream, so a "watch" can be stopped.
* **Unary and client-streaming methods:** a handler that has not answered is
  not told that the call is gone (a client-streaming one is, while requests are
  still coming). Its answer is dropped. It must still call its closure.

**To improve**

* Tell unary handlers, and client-streaming ones after the last request.
* Pass a server's cancellations on to the calls its handlers make.

## Compression

[Guide](https://grpc.io/docs/guides/compression/)

Supported, through a plugin interface (`protobuf-c-grpc-compress.h`) so that
the core does not depend on zlib; `protobuf-c-grpc-zlib` has `gzip` and
`deflate`, `protobuf-c-grpc-zstd` has `zstd`, `protobuf-c-grpc-snappy` has `snappy`
(raw blocks). One plugin serves clients and servers, in both directions.

* **Receiving:** `compressors` in the client and server options are what is
  understood; they go out in `grpc-accept-encoding`. A message in an encoding
  that is not among them is answered with `UNIMPLEMENTED`, as when a message is
  flagged compressed without any `grpc-encoding` (that is `INTERNAL`, as in
  gRPC).
* **Sending:** `send_compression` names the algorithm for requests (client) or
  responses (server, and then only to a client that lists it). Messages under
  `compression_min_size` (64 bytes), and those that do not get smaller, go as
  they are.
* **Safety:** the decompressed size is limited by `max_message_size`, while it
  is being decompressed, so a small message cannot expand without bound.
* gzip is checked against grpc-go, both directions; zstd and snappy only against
  this library (grpc-go has neither without an extra package, and which framing
  gRPC implementations mean by "snappy" varies: this is the raw block).

**To improve**

* A per-call and per-message way to turn it off (compressing secrets beside
  attacker-chosen data leaks them): now it is for a whole client or server.
* A client does not retry with another algorithm when a server answers
  `UNIMPLEMENTED` and lists what it reads in `grpc-accept-encoding`.
* More algorithms are only a plugin away.

## Custom Backend Metrics

[Guide](https://grpc.io/docs/guides/custom-backend-metrics/)

Not supported: this is the ORCA load reports that a load-balancing policy
reads.

**To improve**

Needs trailing [metadata](#metadata) and
[load balancing](#custom-load-balancing-policies) first. Low priority.

## Custom Load Balancing Policies

[Guide](https://grpc.io/docs/guides/custom-load-balancing/)

A client has one connection to one server. It tries the addresses of a name in
order until one connects.

* A proxy or L4 load balancer in front of the servers works. An L4 balancer
  spreads connections, not calls, so one client stays on one server.
* To spread calls yourself, make one client per server and take turns among
  their service handles.

**To improve**

* `round_robin` over all the addresses of a name, then a picker plugin.
* This needs a resolver that returns addresses to the core, which today never
  sees them: the I/O adapter resolves and connects.

## Custom Name Resolution

[Guide](https://grpc.io/docs/guides/custom-name-resolution/)

`host` is a name or address, resolved by the I/O adapter at each connection
attempt. There are no target URIs (`dns:`, `unix:`, `xds:`).

To use your own discovery, look the address up yourself and give it as `host`,
setting `server_name` (for TLS) and `authority` to the name. A client cannot
change address: make a new one.

The `poll`, `epoll`, `uring` and `dispatch` adapters resolve with a blocking
`getaddrinfo()`, which stalls the whole loop. `uv` and GLib do not block.

**To improve**

* Asynchronous resolution in the four blocking adapters.
* Unix-domain sockets.
* A resolver plugin that can report changes.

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

* A handler cannot read its deadline, and so cannot pass it on to calls it
  makes. Whether it is told when the deadline passes depends on the kind of
  method ([Cancellation](#cancellation)).
* A call without credentials is queued as soon as it is made. If the loop is
  held up past the deadline before writing it, the server can still receive it,
  with the full timeout *(from the code)*.
* The loop enforces timeouts: a loop that is not running enforces nothing.

**To improve**

* `protobuf_c_grpc_current_call_deadline()` for handlers, and a way to give an
  outgoing call "what is left" of it.
* Close the queued-call gap.

## Debugging

[Guide](https://grpc.io/docs/guides/debugging/)

* `on_call_done` (client and server options) reports every call's method,
  status and message. Logging it is the first step.
* [Statistics](METRICS.md) count calls and connections.
* With `reflection`, `grpcurl` can call your server.
* Wireshark decodes cleartext (h2c) traffic.

**To improve**

* A log hook for what is now silent: failed connections and their reason, TLS
  errors, protocol errors, a peer's GOAWAY. This is the most useful item here.
* The channelz service, which `grpcdebug` reads.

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

The richer error model (`grpc-status-details-bin`) is not supported.

**To improve**

* Error details, as trailing metadata.

## Flow Control

[Guide](https://grpc.io/docs/guides/flow-control/)

* **Sending:** a producer that sets `pause()` on its stream is told to stop once
  64 KiB wait to be sent for the call, and to go on at 32 KiB: a server's
  responses and a client's requests alike. It is advice: one that writes on, or
  sets no `pause()`, grows the queue without limit, as does the response of a
  unary call. A client's calls that wait take requests only as fast as they go.
* **Receiving:** a client can `pause()` a stream of responses, and the server
  is then made to wait. A server cannot pause a stream of requests.
* The window is HTTP/2's default 64 KiB and cannot be changed, which limits
  throughput to about 64 KiB per round trip on a distant connection
  *(from the code)*.

**To improve**

* Receiving on a server: `pause()` on a stream of requests.
* A hard limit on queued data per connection, as a safety net.
* Configurable windows and water marks.

## Graceful Shutdown

[Guide](https://grpc.io/docs/guides/server-graceful-stop/)

Not supported. `protobuf_c_grpc_server_free()` stops listening and closes every
connection at once: no GOAWAY, and calls in flight fail.

The best you can do is to take the server out of your load balancer, wait until
`pending` in its [statistics](METRICS.md) is 0, then free it. Calls arriving
meanwhile are still accepted.

A client does handle a server's GOAWAY: new calls get a new connection, and
those under way finish on the old one.

**To improve**

* `protobuf_c_grpc_server_shutdown(server, grace_ms, done, data)`: stop
  listening, send GOAWAY, let calls finish, close at the deadline. nghttp2
  provides the GOAWAY calls.
* The pieces for GOAWAY and draining exist (the connection age limit uses
  them); what is missing is a way to ask for it for all connections.

## Health Checking

[Guide](https://grpc.io/docs/guides/health-checking/)

There is no built-in `grpc.health.v1.Health` service. You can compile
`health.proto` and implement it: `Check` can answer, or fail with `NOT_FOUND`
for an unknown service, and `Watch` is told by its response stream's `cancel`
that its client has gone.

Clients do no health checking.

**To improve**

* A built-in service (`o.health = true`) with a call to set each service's
  status.
* Report `NOT_SERVING` automatically during graceful shutdown.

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

## Metadata

[Guide](https://grpc.io/docs/guides/metadata/)

**Clients** can send headers with a call and read those of the response, through
the caller (`ProtobufCGrpcClientCaller`, and the sync one): `request_headers`
(copied as the call is made; sent with the request, after those of the client's
call credentials), and `headers`, a callback told of each part of the response's
headers: the initial headers, before the first message, and the trailers, before
the call ends (or both at once when the server sent only trailers). They never
come after the call is over, and a call that ends without a response (reset,
deadline, cancel, lost connection) has only the parts that arrived. gRPC has no
request trailers, so nothing is sent after the request begins. The status headers
the library reads itself (`grpc-status`, `grpc-message`,
`grpc-status-details-bin`) are not passed on. Values of `-bin` headers are base64
text; `protobuf_c_grpc_header_is_binary()` says which they are.

**Servers** reach the same through the call that the handler asks for with the
request it was given, `protobuf_c_grpc_current_call(request)` (for a method with a
stream of requests, `..._for_requests(stream)`). Through it a handler reads all
the request's headers and the caller's principal, and sets the response's initial
headers and trailers, each once. Response headers are sent lazily, with the first
message, so that the handler can set them (or at once with `send_headers()`); a
call that ends with no message gets one Trailers-Only frame with the headers, the
status and the trailers. The call is reference counted: a handler that answers
later, from another thread, keeps it with `protobuf_c_grpc_server_call_ref()`,
and every function checks that its caller is in the handler or holds a
reference. Trailers can be set until the answer is given.

**To improve**

* `send_headers()` from another thread of a `thread_safe` server (the other
  functions work from any thread).
* `-bin` encoding and decoding helpers, and `grpc-status-details-bin` read into
  the status of a call.

Metadata, deadlines and cancellation all want the same per-call context, so they
should be designed together.

## OpenTelemetry Metrics

[Guide](https://grpc.io/docs/guides/opentelemetry-metrics/)

There is no OpenTelemetry plugin. You can write a *stats updater*
([METRICS.md](METRICS.md)) that records into your OpenTelemetry meter: it is
told when each call starts, sends or receives a message, and ends, with status
and duration. That covers the call-started counters and duration histograms.

**To improve**

* Message sizes in bytes, which the standard instruments want and the updater is
  not given.
* An optional library implementing an updater with the standard instrument
  names (`grpc.client.attempt.duration` and so on).
* Tracing needs [metadata](#metadata), to carry the trace context.

## Performance Best Practices

[Guide](https://grpc.io/docs/guides/performance/)

* **Reuse the client and its service handles.** A client keeps one connection.
* **Concurrency:** a server accepts 100 concurrent calls per connection. Calls
  beyond that **fail** with `UNAVAILABLE`; gRPC's own libraries queue them.
  Bound what you have in flight, or use several clients.
* **Streams** save the per-call cost, but see
  [Flow Control](#flow-control).
* **Event loop:** on Linux use `epoll`, unless your program already has a loop.
* **Do not block** in handlers or closures: they run on the loop. With
  `thread_safe`, a handler can hand work to other threads
  ([THREADS.md](THREADS.md)).
* **One thread:** a server uses one core. For more, run several loops, each with
  its own server, on different ports or in different processes.

**To improve**

* Queue calls over the stream limit; make the limit configurable.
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

Not supported.

**To improve**

Needs [retry](#retry), [cancellation](#cancellation) and, to be worth much,
[load balancing](#custom-load-balancing-policies). Low priority.

## Retry

[Guide](https://grpc.io/docs/guides/retry/)

There are no automatic retries, including gRPC's "transparent" ones for calls
that never reached a server.

To retry yourself:

* Retry only operations that are safe to repeat, normally on `UNAVAILABLE`.
* Retry **from a timer**, with a growing, randomised delay. Do not call again
  directly from the `status` callback: while the client is backing off, a call fails
  inside the call itself, so that would recurse without end.

**To improve**

* A retry policy (attempts, backoff, retryable codes) in the caller or client
  options, with throttling and `grpc-retry-pushback-ms`.
* Transparent retry of unsent calls and refused streams.
* Jitter in the reconnection backoff, which has none.

## Service Config

[Guide](https://grpc.io/docs/guides/service-config/)

Not supported. Timeouts are set in code, per handle or caller.

**To improve**

Only worth doing once retry and load balancing exist. A first step would be
per-method timeouts and retry policy given in a C struct; reading the JSON form
(protobuf-c's JSON parser can) could follow.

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

Not supported; calls "fail fast". A call made while a connection is being set up
waits for it. If the attempt fails, the call fails with `UNAVAILABLE`, and while
the client backs off (1 s at first, up to 2 minutes) new calls fail at once.

**To improve**

* A `wait_for_ready` field in the caller: hold the call through failed attempts,
  until its deadline.
* A way to ask for, and be told of, the connection's state.

---

## A suggested order of work

Ordered by risk to a user, then by what unblocks the most.

| | Work | Unblocks |
|--:|---|---|
| 1 | A per-call context: deadline, metadata, cancellation for unary handlers | interceptors, tracing, deadline propagation |
| 2 | Backpressure on a server's requests, and a limit on queued data | long uploads |
| 3 | Graceful shutdown | safe deployments |
| 4 | A log hook | debugging all of the above |
| 5 | Queue calls over the stream limit; `uv` `TCP_NODELAY` | performance (both small) |
| 6 | Health service; retry and wait-for-ready | |
| 7 | Compression per call, and a retry after UNIMPLEMENTED | (the rest of compression is done) |
| 8 | Resolver, load balancing, service config, hedging, backend metrics | large deployments |

### Since the review of November 2026

An earlier comparison with gRPC C++ listed gaps. Done since: server deadlines,
protocol corrections, the client with reconnection and backoff, call
credentials and authentication, TLS peer identity, reflection, statistics,
per-call status and cancellation, handler-chosen status, keepalive, and telling
streaming handlers of cancellation. Still open: metadata, backpressure, graceful shutdown,
compression, error details, health checking and interceptors.
