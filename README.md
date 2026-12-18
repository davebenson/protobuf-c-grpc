# protobuf-c-grpc

(Formerly protobuf-c-grpc2: the `2` is gone from the names of everything, the
libraries, headers, functions and types, in this repository, which started from
the last state of that one.)

gRPC over HTTP/2 for protobuf-c, built on [nghttp2 version 2][ng2]
(`libnghttp2v2`).

Servers and clients are created from an options struct that names pluggable
event-loop and TLS components, so the core has no dependency on any particular event
loop or TLS library. Unary calls and all three streaming modes are
supported.

## Requirements

* **protobuf-c** and its `protoc-gen-c`: any 1.5.x release works, with less. With
  **1.5.3** or newer (which has the edition features, `FieldDescriptorExt` and
  `PROTOBUF_C_FIELD_FLAG_MAP`; before its release see
  <https://github.com/protobuf-c/protobuf-c/pull/832>) the JSON, text and YAML
  code knows editions, `json_name` and maps, and the **registry**
  (`protobuf-c-registry.h`, with its reflection client) and what is built on it
  (the grpcurl-clone example) are built. With an older one they are left out and
  the rest uses the defaults (open enums, UTF-8 checked, camelCase names, maps as
  repeated messages); the build says which. `protobuf-c-grpc-features.h` has the
  macros (`PROTOBUF_C_GRPC_USE_JSON_NAMES` and its siblings) that code which has to
  work with both tests. The generated code of this package's own .proto files
  is then taken from `legacy/`. Everything else this package uses (the streams,
  errors, `ProtobufCAsyncSvc`, `ProtobufCSyncSvc` and the descriptors of services
  that stream, the JSON parser and printer, and the descriptors-to-messages code of
  the reflection service) is part of it.
* **protoc-gen-c-svc**, built here (it needs a C++ compiler and libprotoc; or pass
  `--with-protoc-gen-c-svc=PATH` to use another), which generates the code of services, `foo.svc.pb-c.[ch]`, next to
  protoc-gen-c's `foo.pb-c.[ch]`.
* **nghttp2 version 2** (`libnghttp2v2`, pkg-config `libnghttp2v2`).
* Optionally libuv, OpenSSL or GnuTLS, for the adapters below.

The libraries build against *installed* copies of these, so this package can
be released and packaged separately from protobuf-c itself.

It builds a number of libraries (those below that are not built into the core one), each with its own pkg-config file and headers, so
distributions can split it into separate packages:

| library                     | needs            | provides |
|-----------------------------|------------------|----------|
| `protobuf-c-grpc`          | protobuf-c, nghttp2-v2 | the HTTP/2+gRPC engine, servers and clients, and the plugin interfaces (no event loop or TLS) |
| (in the core library)      | none             | the text formats, which need no I/O: JSON (`protobuf-c-json.h`, a streaming parser and a printer, with the well-known types and `Any`), the protobuf text format (`protobuf-c-text.h`: `protobuf_c_text_parse()`, `protobuf_c_text_print()`) and YAML output (`protobuf-c-yaml.h`); all have a *secure* mode that wipes what they used |
| (in the core library)      | none             | `protobuf_c_message_unpack_with_options()` (`protobuf-c-message-unpack.h`): unpacking with a limit on how deeply submessages nest (100, so that a small hostile input cannot overflow the stack), a policy for unknown fields (keep, discard or fail), wire types that do not match a field treated as unknown, and the reason for a failure as a `ProtobufCError`. It is protobuf-c PR #830 under the same names, with that code copied here (`protobuf_c_message_unpack()` is unchanged) |
| (in the core library)      | none             | a type registry (`protobuf-c-registry.h`): message, enum and service descriptors made at run time from `.proto` text, descriptor sets, the manifests of generated code (protoc-gen-c's `ProtobufCManifest` for messages and enums, protoc-gen-c-svc's `ProtobufCSvcManifest` for services, both from `manifest-tag=<tag>`) or a server's reflection service (`protobuf-c-registry-reflection.h`) |
| (in the core library, protobuf-c 1.5.3) | none | `ProtobufCGrpcStatus` (`protobuf-c-grpc-status.h`): a `google.rpc.Status` (the `grpc-status-details-bin` of the richer error model) read from binary or base64 and packed again, with its details as messages. The common error detail types, `ErrorInfo`, `RetryInfo`, `DebugInfo`, `QuotaFailure`, `PreconditionFailure`, `BadRequest`, `RequestInfo`, `ResourceInfo`, `Help` and `LocalizedMessage`, are in `<protobuf-c-grpc/google/rpc/error_details.pb-c.h>` (generated from googleapis' `error_details.proto`), and are what the details are read as by default; details of other types are left out unless you give a registry that has them |
| `protobuf-c-grpc-uv`       | libuv            | a libuv I/O system |
| `protobuf-c-grpc-poll.h`   | POSIX            | a small poll(2) event loop and I/O system, for programs without an event loop of their own: built into the core library, which runs the loop of sync clients with it |
| `protobuf-c-grpc-password` | crypt_r(3) and/or libsodium | password checkers for basic authentication (bcrypt via crypt, argon2/scrypt via libsodium) |
| `protobuf-c-grpc-http1`    | none (llhttp is vendored in `third-party/llhttp`) | An HTTP/1.1 client on the I/O and TLS plugins: one request per connection, the whole answer buffered |
| `protobuf-c-grpc-oauth`    | libcurl (optional, for its curl transport) | OAuth 2.0 client credentials: the client-credentials and refresh-token grants, with token caching and renewal |
| `protobuf-c-grpc-epoll`    | Linux            | an epoll event loop and I/O system; the one to use on Linux without an event loop of your own |
| `protobuf-c-grpc-uring`    | Linux 5.6+, liburing | an io_uring event loop and I/O system, for programs without an event loop of their own |
| `protobuf-c-grpc-dispatch` | protobuf-c-rpc (with prepare functions) | an I/O system on protobuf-c-rpc's `ProtobufCRPCDispatch`, to share a main-loop with protobuf-c-rpc services |
| `protobuf-c-grpc-glib`     | GLib >= 2.36, GIO | an I/O system on a `GMainContext`, to run gRPC from a GLib or GTK main-loop |
| `protobuf-c-grpc-openssl`  | OpenSSL          | an OpenSSL secure transport |
| `protobuf-c-grpc-gnutls`   | GnuTLS           | a GnuTLS secure transport |
| `protobuf-c-grpc-zlib`     | zlib             | message compression: `gzip` and `deflate` |
| `protobuf-c-grpc-zstd`     | libzstd          | message compression: `zstd` |
| `protobuf-c-grpc-snappy`   | libsnappy        | message compression: `snappy` (raw blocks) |
| `protobuf-c-grpc-prometheus` | none           | Prometheus metrics (`protobuf-c-grpc-prometheus.h`): counters per method and status, latency and message-size histograms and a `GET /metrics` endpoint, in go-grpc-prometheus' names or gRPC's own OpenTelemetry names (gRFC A66); see [METRICS.md](METRICS.md) |
| `protobuf-c-grpc-lb`       | none             | client-side load balancing (`protobuf-c-grpc-lb.h`): a client over several servers, with a static or DNS resolver and `pick_first` or `round_robin`; see [LOAD_BALANCING.md](LOAD_BALANCING.md) |
| `protobuf-c-grpc-otlp`     | protobuf-c 1.5.3 or newer | an OTLP/gRPC metrics exporter (`protobuf-c-grpc-otlp.h`): pushes the A66 metrics of a Prometheus registry to an OpenTelemetry Collector; see [METRICS.md](METRICS.md) |

Adapters are built when their dependencies are found; `--without-<name>` (or
`-DWITH_<NAME>=OFF`) skips one.

## Building

    autoreconf -i && ./configure && make && make check
    # or
    cmake -S . -B build && cmake --build build && ctest --test-dir build

Tests and examples need `protoc` and an installed `protoc-gen-c`
(`--with-protoc`, `--with-protoc-gen-c` select them).

## Options structs

Servers, clients and adapters are each configured with an options struct.
Initialise it with its `*_INIT` macro, which sets `struct_size` (so that fields
can be added later without breaking callers), then set what you need and leave
the rest zero.

## Building a server

    ProtobufCAsyncSvc *services[] = { &my_service.base };
    ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    o.services = services;
    o.n_services = 1;
    ProtobufCGrpcUvOptions uv = PROTOBUF_C_GRPC_UV_OPTIONS_INIT;
    uv.loop = loop;
    o.io = protobuf_c_grpc_io_system_new_uv(&uv);                        /* -uv */
    ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
    ssl.ctx = ssl_ctx;
    o.secure_transport =                                          /* optional TLS */
        protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);      /* -openssl */
    ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(&o);
    protobuf_c_grpc_server_listen(server, "0.0.0.0", 50051);
    /* ... run the loop ...; then: */
    protobuf_c_grpc_server_free(server);

Without `secure_transport` connections are cleartext HTTP/2 (h2c), which is
what you want behind a TLS-terminating load balancer. With it, TLS is
required and ALPN must negotiate `h2`. On success the server takes its own
references to `io` and `secure_transport` (so either can be shared with other
servers and clients); if `protobuf_c_grpc_server_new()` fails it takes
nothing.

## TLS and event loops

`io` and `secure_transport` are the interfaces in `protobuf-c-grpc-io.h`;
implement them to support another event loop or TLS library. The adapters
provided are:

* **I/O:** libuv, poll(2), epoll, io_uring, GLib and the protobuf-c-rpc dispatch.
* **TLS:** OpenSSL and GnuTLS, including mutual TLS and peer identity.

How to set up each one is in [TRANSPORTS.md](TRANSPORTS.md).

## Building a client

A client is a "channel" to one server: it connects lazily on the first call
(queueing calls until the connection is up), reconnects after a lost
connection, and backs off after failed attempts.

    ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
    o.host = "example.com";
    o.port = 50051;
    o.io = protobuf_c_grpc_io_system_new_uv(&uv);     /* options as for the server */
    o.secure_transport =                                          /* optional TLS */
        protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
    ProtobufCGrpcClient *client = protobuf_c_grpc_client_new(&o);
    ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_get_service(client, &desc);
    /* call through svc with the generated callers */
    protobuf_c_grpc_client_free(client);

For TLS, configure the `SSL_CTX` with the trust roots and
`SSL_VERIFY_PEER` (with GnuTLS, put the trust roots in the credentials); the server name checked (and sent as SNI) is `host` unless
`server_name` says otherwise. The service handle stays valid across
reconnects.

A lost connection fails the calls in flight with `UNAVAILABLE`, and the next
call reconnects. While backing off after a failed attempt, calls fail at once.
There is one connection per client; `ProtobufCGrpcClientOptions` has the
backoff and connection timeouts.

## Timeouts

A client sets a timeout per service handle. Handles are cheap, and each call of
`protobuf_c_grpc_client_get_service()` gives a new one (which lasts as long as
the client), so get one for each timeout you need and keep it:

    ProtobufCAsyncSvc *quick = protobuf_c_grpc_client_get_service(client, &desc);
    protobuf_c_grpc_client_service_set_timeout_ms(quick, 2000);

(`default_timeout_ms` of the client options is what new handles start with.)

Calls made through it get a deadline, sent as `grpc-timeout`. Time spent
waiting for call credentials counts: the server is told what is left, and is not
sent a call whose deadline has already passed. A call past its
deadline is cancelled and completes with `PROTOBUF_C_ERROR_DEADLINE_EXCEEDED`
(see `on_call_done`). A server enforces the client's `grpc-timeout` too
(`ProtobufCGrpcServerOptions` has `default_timeout_ms` for calls without one
and `max_timeout_ms` as a cap); a malformed `grpc-timeout` is ignored. The
handler is not yet told that its call timed out: it can keep running and its
later responses are dropped.

## Per-call status, and waiting calls

A `ProtobufCGrpcClientCaller` is a service handle with settings of its own,
which you allocate yourself and need not clear. It gives calls a timeout and a
status callback, and works with the generated callers:

    ProtobufCGrpcClientCaller caller;
    protobuf_c_grpc_client_caller_init(&caller, svc);
    caller.timeout_ms = 500;
    caller.status = on_status;      /* (const ProtobufCGrpcCallStatus *, data) */
    caller.data = state;
    example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, state);

The `status` callback runs exactly once for every call, after the last invocation of the
response closure, calls that could not be started included. A call copies what
it needs, so the caller may go out of scope while the call is in flight.

To be able to cancel a call, have the caller tell you its ID:

    caller.begin_call = on_begin;   /* (const ProtobufCGrpcBeginCallInfo *, data) */
    ...
    protobuf_c_grpc_client_cancel(client, call_id);   /* ends with CANCELLED */

A program with one thread can instead ask for the ID beforehand, with no
caller at all:

    int64_t id = protobuf_c_grpc_client_next_call_id(client);
    example__greeter__async_svc__say_hello(svc, &req, on_reply, data);

(a `thread_safe` client answers 0: another thread could take the ID first.)

`begin_call` gets the ID as `info->call_id`, and the service and method as
`info->auth`, the `ProtobufCGrpcAuthCallInfo` that call credentials are told;
that has the ID too, so credentials can look up what the program noted about the
call. It comes before any other callback of the call, on the thread making
it. An ID is never reused, and cancelling a call that is over does nothing, so
keep it as long as you like. With a `thread_safe` client, any thread may cancel.
After `cancel`, no more responses are delivered once the loop has acted on it;
the final callbacks come from the loop, never from inside `cancel` itself.

A thread other than the loop's can also simply wait for a unary call; see
[THREADS.md](THREADS.md).

## Keepalive and connection limits

A connection that dies silently is found by HTTP/2 PINGs, which are off unless
asked for:

    co.keepalive_time_ms = 300000;          /* ping after 5 quiet minutes */
    co.keepalive_timeout_ms = 20000;        /* the default */
    co.keepalive_without_calls = false;     /* the default */

gRPC servers by default close a connection that pings more often than every 5
minutes without sending data, so agree on a shorter time with whoever runs the
server. Servers have the same fields, and can limit connections:
`max_connection_idle_ms`, `max_connection_age_ms` and
`max_connection_age_grace_ms`. Such a connection is told to wind down (GOAWAY):
a client of this library makes new calls on a new connection and lets those
under way finish.

## Threads

The library is single-threaded: use it from the thread that runs the event
loop. With the `thread_safe` option, a client's calls may be made, and a
server's responses given, from any thread. See [THREADS.md](THREADS.md), which
also shows how to run gRPC in a background thread.

## HTTP/1.1 and JSON

A server can also answer plain HTTP/1.1, on the same port as gRPC, to call a unary method from `curl`,
a script or a browser:

    o.http1 = true;            /* of ProtobufCGrpcServerOptions */

    curl -d '{"name":"ann"}' -H 'Content-Type: application/json' \
         http://localhost:50051/example.Greeter/SayHello

It is `POST <path>/<Method>`, where the path is the service's (`/example.Greeter`, or what
`ProtobufCGrpcServiceOptions::path` gave to `protobuf_c_grpc_server_add_service()`). The body
is JSON (the canonical mapping) or protobuf (`application/x-protobuf`), by `Content-Type`; the
answer is in the same, unless `Accept` asks for the other. Errors are
`{"code": "not_found", "message": "..."}`, with the HTTP statuses and code names of
[Connect](https://connectrpc.com/docs/protocol/). `grpc-timeout` or `connect-timeout-ms` sets the
deadline, and the other headers are the call's metadata.

It is not a second implementation of calls: each request is made a call of an in-memory client
connection whose other end is the server's own, so authentication, validators, observers,
deadlines and the handler's view of the call (peer, headers) are the same as for gRPC. Streaming methods are
answered with 501, bodies are not compressed, and the connection is off by default because it
is a second front door with a parser of its own (strict: CRLF only, no folded headers, one
framing, sizes limited, one request at a time).

## Server reflection

So that tools such as `grpcurl` can call a server without its `.proto` files:

    o.reflection = true;       /* of ProtobufCGrpcServerOptions */

This serves `grpc.reflection.v1` (and `v1alpha`). The descriptors are rebuilt
from the generated code, so they match the `.proto` files on the wire but not in
every detail (file names and oneof names are made up, and custom options and
comments are lost); `protobuf-c-registry.h` in protobuf-c, which makes them, has
the particulars.

## Authentication

Clients attach *call credentials* to their calls, and servers check them with
an *authenticator*; both are plugins. Bearer tokens, HTTP basic authentication
and (for clients) OAuth 2.0 are provided:

    co.credentials = protobuf_c_grpc_call_credentials_new_bearer(&bc);   /* client */
    so.auth = protobuf_c_grpc_server_auth_new_bearer(&ba);               /* server */

See [AUTH.md](AUTH.md).

## Metrics

Servers and clients count their calls and connections, if you ask them to (give
a stats observer in the `observers` of the options, made before the server with
`protobuf_c_grpc_stats_observer_new_server_default()` for the usual counts, and
freed after it: statistics are opt-in), and hand out a snapshot:

    ProtobufCGrpcObserver *stats = protobuf_c_grpc_stats_observer_new_server_default();
    so.observers = &stats;  so.n_observers = 1;
    ...
    ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);
    char *text = protobuf_c_grpc_stats_to_string(st);
    if (text != NULL)
        fputs(text, stdout);
    free(text);
    protobuf_c_grpc_server_free_stats(server, st);

For Prometheus, `libprotobuf-c-grpc-prometheus` counts per method and status
code, with a latency histogram, in the names of go-grpc-prometheus, and serves
`GET /metrics`:

    ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(NULL);
    ProtobufCGrpcObserver *metrics = protobuf_c_grpc_prometheus_observer_new_server(prom);
    so.observers = &metrics;  so.n_observers = 1;     /* ..._new_client() for a client's options */
    protobuf_c_grpc_prometheus_listen(prom, so.io, "127.0.0.1", 9100, NULL);

(`po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL` writes the names of
gRPC's own OpenTelemetry metrics, gRFC A66, as grpc-go and grpc-java do, and
`libprotobuf-c-grpc-otlp` pushes those to an OpenTelemetry Collector over
OTLP/gRPC: `protobuf_c_grpc_otlp_exporter_new()`.)

See [METRICS.md](METRICS.md).

## Logging and events

A server, client or connection reports what happens to its connections and
calls (opened, closed, GOAWAY, keepalive, calls started and ended with their
status and sizes, rejected requests, stream resets, bad messages, protocol
errors) as *events* to *observers*; the statistics are observers, and a log is
one. With no observer for a kind of event, an event site costs a bit test.

    ProtobufCGrpcLogOptions lo = PROTOBUF_C_GRPC_LOG_OPTIONS_INIT;      /* text, INFO and up */
    ProtobufCGrpcObserver *log = protobuf_c_grpc_log_observer_new(&lo);  /* to stderr */
    so.observers = &log;  so.n_observers = 1;

A callback of the options (`get_optional_tracer`) can pick calls to *trace*, by
their request headers: those, and only those, tell one more observer every event,
messages and response headers included. See [EVENTS.md](EVENTS.md).

## Calls, errors and streaming

The interfaces are this package's (`protobuf-c-grpc-streams.h`, `protobuf-c-grpc-svc.h`, `protobuf-c-grpc-error.h`).

A method with one response gets a closure, which is called once, with the
response or with a `ProtobufCError` (a gRPC status code and message):

    void on_reply(const Example__HelloReply *reply, const ProtobufCError *error,
                  void *data);

Streaming methods use `ProtobufCPushStream`: the producer calls
`protobuf_c_push_stream_message()` any number of times, then
`protobuf_c_push_stream_end()` or `_error()`, which frees the stream. The
consumer fills in what happens (`message`, `end`, `error`).

| method           | handler and caller are given        |
|------------------|-------------------------------------|
| unary            | request, closure                    |
| server streaming | request, response stream            |
| client streaming | request stream, closure             |
| bidirectional    | request stream, response stream     |

The caller allocates the streams (`protobuf_c_push_stream_alloc()`). For a
stream of requests the call fills in the consumer's part before returning; the
caller then writes, and must finish it. Its `error()` cancels the call.

A handler fills in the consumer's part of a request stream before returning.
`end()` means that the client sent all it meant to; a call that is cancelled,
times out or loses its connection gives `error()` instead. For a response
stream, set `cancel` on it to be told that the call is over; the stream must
still be finished, but not from inside `cancel`.

To keep a fast producer from filling memory, set `pause` too: it is called with
true once 64 KiB wait to be sent, and with false when it is time to write again
(from the loop, not from inside `pause`).

A `ProtobufCPullStream` (a file reader, say) can be sent as either kind of
stream with `protobuf_c_grpc_pipe()` (`protobuf-c-grpc-pipe.h`), which reads
it only as fast as it can be sent.

### Files of messages

`protobuf-c-grpc-file.h` reads and writes files of messages as streams:
varint-delimited, TFRecord or JSON lines. A server that sends and receives
them:

    static void
    files_download(Files_Service *s, const Name *name,
                   ProtobufCPushStream *responses)
    {
        protobuf_c_grpc_pipe(
            protobuf_c_grpc_file_reader(path_of(name), &record__descriptor,
                                         NULL),
            responses, protobuf_c_grpc_schedule_post, io);
    }

    static void
    files_upload(Files_Service *s, ProtobufCPushStream *requests,
                 Summary_AsyncSvcClosure closure, void *closure_data)
    {
        /* on_saved() answers: the file is in place, or untouched */
        protobuf_c_grpc_file_writer(requests, path, NULL, on_saved, ...);
    }

(Check the results of those calls, and never make a path from a name a client
sent without checking it.) A client uploads a file with a reader and
a sync client (`files__file_store__sync_svc__upload()`), or `protobuf_c_grpc_pipe()`,
and downloads one with a writer, using `protobuf_c_grpc_copy()` for a call
that waits.

## Examples

`examples/` has a libuv server and client for a small Greeter service:

    ./examples/libuv-server 50051 &
    ./examples/libuv-client 127.0.0.1 50051 world

Add `cert.pem key.pem` to the server's arguments, and a CA file to the
client's, for TLS. `examples/background-rpc.c` runs gRPC in a thread of its own, and
[examples/files/](examples/files/README.md) is a file store, with servers and
clients that stream records both ways, with and without an event loop.

Stress testing against this and other gRPC implementations is described in
[stress/README.md](stress/README.md), and results in
[BENCHMARKS.md](BENCHMARKS.md). Code size, disk, memory and CPU time are
compared in [COMPARISONS.md](COMPARISONS.md).

## The gRPC guides

[GUIDES_FOR_C.md](GUIDES_FOR_C.md) goes through
[gRPC's guides](https://grpc.io/docs/guides/) one by one: what this library
does for each, and what it still lacks.

## Limitations

Message compression is a plugin interface (`protobuf-c-grpc-compress.h`) with a zlib
implementation; a call that a server refuses for its encoding is not retried with another. Clients and servers can send and read headers and trailers (see
the caller and `protobuf_c_grpc_current_call()` in `protobuf-c-grpc.h`), and
handlers are told of cancellation and can read their deadline
(through that call). The client has no retries, load
balancing or name-resolution policies, and uses a single connection. Apart
from thread safe clients and servers, nothing is thread safe.

[ng2]: https://github.com/nghttp2/nghttp2

## License

BSD 2-clause, the same as protobuf-c; see `LICENSE`.
