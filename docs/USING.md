# Using protobuf-c-grpc

Reference notes, by topic. Start with the [README](OLD_README.md).

## Options structs

Servers, clients and adapters are each configured with an options struct.
Initialise it with its `*_INIT` macro, which sets `struct_size` (so that fields
can be added later without breaking callers), then set what you need and leave
the rest zero.

## Building a server

    ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    ProtobufCGrpcUvOptions uv = PROTOBUF_C_GRPC_UV_OPTIONS_INIT;
    uv.loop = loop;
    o.io = protobuf_c_grpc_io_system_new_uv(&uv);                        /* -uv */
    ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
    ssl.ctx = ssl_ctx;
    o.secure_transport =                                          /* optional TLS */
        protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);      /* -openssl */
    ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(&o);
    protobuf_c_grpc_server_add_service(server, &my_service.base, NULL);  /* 0, or -1 */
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
    ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_add_service(client, &desc, NULL);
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

### Knowing when the connections are ready

A client connects when a call needs it, and so a client that has made no call is not
connected. To have connections ready before the first call, set `keep_connected`: the client
connects at once, and again whenever a connection is idle (after a backoff, a lost connection
or a GOAWAY; for a balancer, when it adds an address), whether or not there are calls.

`protobuf_c_grpc_client_n_connections()` and `protobuf_c_grpc_client_n_ready_connections()` say
how many connections the client has (a plain client has one; a balancer one for each address of its
resolver, none until the first answer) and how many are ready, in constant time. To be told when they
change, give `ready_connections_changed` (and its `ready_connections_data`):

    static void connected(ProtobufCGrpcClient *client, size_t n_ready, size_t n_connections, void *data)
    {
            if (n_connections > 0 && n_ready == n_connections)
                    start_work(data);       /* every connection is ready */
    }
    ...
    co.keep_connected = true;
    co.ready_connections_changed = connected;
    co.ready_connections_data = state;

It is called on the loop (never from inside the library's callbacks, so it may call the client or
free it), changes that follow each other may be one call, and it is not called if the counts are
what it was last told or after the client is freed. A program that runs the loop itself can instead
loop until `n_connections() > 0 && n_ready_connections() == n_connections()`.

## Timeouts

A client sets a timeout per service handle. Handles are cheap, and each call of
`protobuf_c_grpc_client_add_service()` gives a new one (which lasts as long as
the client), so get one for each timeout you need and keep it:

    ProtobufCAsyncSvc *quick = protobuf_c_grpc_client_add_service(client, &desc, NULL);
    protobuf_c_grpc_client_service_set_timeout_ms(quick, 2000);

(`default_timeout_ms` of the client options is what new handles start with.)
A method can have a timeout of its own too, in the options of `add_service()`
(`method_timeouts_ms`, one for each method of the service, or from a
[service config](SERVICE_CONFIG.md)): a call's deadline is the sooner of that and its
handle's or caller's.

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
    protobuf_c_grpc_client_call_cancel(client, call_id);   /* ends with CANCELLED */

A program with one thread can instead ask for the ID beforehand, with no
caller at all:

    int64_t id = protobuf_c_grpc_client_call_next_id(client);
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
`ProtobufCGrpcAddServiceOptions::path` gave to `protobuf_c_grpc_server_add_service()`). The body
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
                 Summary__AsyncSvcClosure closure, void *closure_data)
    {
        /* on_saved() answers: the file is in place, or untouched */
        protobuf_c_grpc_file_writer(requests, path, NULL, on_saved, ...);
    }

(Check the results of those calls, and never make a path from a name a client
sent without checking it.) A client uploads a file with a reader and
a sync client (`files__file_store__sync_svc__upload()`), or `protobuf_c_grpc_pipe()`,
and downloads one with a writer, using `protobuf_c_grpc_copy()` for a call
that waits.
