# Events, observers and logging

A server, a client or a connection tells a program what happens to its
connections and calls as *events*; *observers* are what listens. A log is an
observer that writes the events down; the statistics are observers that count
them; your code can be one.

## A log

    ProtobufCGrpcLogOptions lo = PROTOBUF_C_GRPC_LOG_OPTIONS_INIT;
    lo.file = stderr;                    /* or `write`, a function that gets each line */
    ProtobufCGrpcObserver *log = protobuf_c_grpc_log_observer_new(&lo);

    ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    so.observers = &log;  so.n_observers = 1;      /* a client's options have them too */
    ...
    protobuf_c_grpc_server_free(server);
    protobuf_c_grpc_log_observer_free(log);        /* after the server */

One line for each event, as text (the default) or JSON lines
(`lo.format = PROTOBUF_C_GRPC_LOG_JSON`):

    2026-12-16T14:42:51.192Z INFO call_ended side=server conn=1 stream=3 method=example.Greeter/SayHello status=NOT_FOUND dur=38.0us msgs_in=1 msgs_out=0 bytes_in=6 bytes_out=0 msg="no such person"
    2026-12-16T14:42:51.212Z WARN call_rejected side=server conn=1 stream=9 path=/example.Nope/SayHello status=UNIMPLEMENTED msg="unknown service"
    2026-12-16T14:42:51.212Z ERROR message_error side=server conn=1 stream=11 method=example.Greeter/SayHello status=RESOURCE_EXHAUSTED msg="message larger than max_message_size"
    {"time":"2026-12-16T14:42:51.192Z","level":"INFO","event":"call_ended","side":"server","conn":1,"stream":3,"method":"example.Greeter/SayHello","status":"NOT_FOUND","duration_ns":38000,...}

What is not known is left out. `min_level` (INFO unless you set it; DEBUG writes
every message too) and `kinds` (a mask of `PROTOBUF_C_GRPC_EVENT_BIT(kind)`) say
what is written. Use several logs for several purposes: a text one on stderr from
WARN up, a JSON one with everything to a file or a collector.

## The events

| kind | when | fields | level |
|---|---|---|---|
| `conn_opened` | a server accepted, a client connected | `conn_id`, `is_server` | INFO |
| `conn_closed` | the connection is over | `duration_ns`, `bytes_in`/`out`, `n_calls`, `message` (the I/O or TLS failure), `peer` | INFO, WARN if it failed |
| `connect_failed` | a client's attempt to connect failed | `message` | WARN |
| `goaway` | GOAWAY sent or received | `remote`, `http2_error`, `message` | INFO, WARN with an error |
| `keepalive` | a PING was sent (`"ping"`), or went unanswered (`"timeout"`) | `message` | DEBUG, ERROR |
| `drain` | a server connection winds down: `"idle"` or `"age"` | `message` | INFO |
| `protocol_error` | an HTTP/2 error ends the connection (a flood, a bad frame) | `message` | ERROR |
| `call_started` | a server found the method; a client invoked it | `service`, `method_index`, `stream_id` | DEBUG |
| `call_ended` | the call has its status | `status`, `message`, `duration_ns`, `n_messages_in`/`out`, `bytes_in`/`out` (of the messages, as they travelled) | by status: INFO for OK, CANCELLED, INVALID_ARGUMENT, NOT_FOUND, ALREADY_EXISTS, UNAUTHENTICATED; ERROR for UNKNOWN, UNIMPLEMENTED, INTERNAL, DATA_LOSS; else WARN (as go-grpc-middleware) |
| `call_rejected` | a server turned a request away before it was a call of a method: a bad path or content type, an unknown service or method, an unknown encoding | `path`, `status`, `message` | WARN |
| `stream_reset` | RST_STREAM sent or received | `remote`, `http2_error`, `message`, `stream_id` | DEBUG for the peer's CANCEL, else WARN |
| `message_received`, `message_sent` | each message | `message_bytes` (as protobuf), `wire_bytes` | DEBUG |
| `message_error` | a message could not be taken: too large, would not decompress, would not parse, an encoding that is not known | `status`, `message` (the reason) | ERROR |

A call that an authenticator turns down begins and ends like any other, with
its status. `conn_id` is a number counted per server or client, from 1, to tell
connections apart in a log. The peer's address is not in the events (the I/O
systems do not tell it); `peer` is the TLS identity, if there is one.

## Observers

An observer says which kinds it wants (`interest`, bits of
`PROTOBUF_C_GRPC_EVENT_BIT(kind)`) and has a function for them:

    static void on_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
    {
        if (ev->kind == PROTOBUF_C_GRPC_EVENT_GOAWAY && ev->remote)
            count_goaways++;
    }
    static ProtobufCGrpcObserver mine = { PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_GOAWAY),
                                          0, on_event, NULL, NULL };

The library builds an event only if some observer wants its kind, and gives it
only to those that do: with nobody interested, an event site costs one test of
a bit. A server or client takes up to `PROTOBUF_C_GRPC_MAX_OBSERVERS` (8), the
statistics and yours together. Events arrive on the loop thread as things happen,
and the observer must not call into the server, client or connection (it may
note things and act later). The event and its strings are valid during the call
only. For the events of a call, `ev->state` is a pointer of the observer's own,
NULL when the call starts and kept until it ends: how the statistics keep their
cookie. `wants_duration` asks the library to read the clock at the start of each
call, for `duration_ns`; without anybody asking, it does not.

A connection that you drive yourself (the sans-I/O API) has the observers of its
server; a client connection made by `protobuf_c_grpc_conn_client_new()` takes
them from its `ConnOptions::observers`. `conn_opened` and `conn_closed` are for
connections that servers and clients make: you made the others.

## Statistics are observers

The updaters of `protobuf-c-grpc-stats.h` are unchanged, and now they are
observers: the server or client makes one from each factory of `stats_factories`
(or the one `stats_factory`) and tells it of everything. The first one answers
`protobuf_c_grpc_server_get_stats()`. Statistics are opt-in: with no factory,
nothing is counted, there is no observer for the calls, and `get_stats()` returns
NULL. You can count in several ways at once, without one wrapping another:

    ProtobufCGrpcStatsUpdaterFactory *f[2] = {
        protobuf_c_grpc_stats_factory_default_timed(),      /* get_stats() */
        protobuf_c_grpc_prometheus_factory(prom) };
    so.stats_factories = f;  so.n_stats_factories = 2;

## Levels

An observer says the lowest level it wants (`min_level`; 0, DEBUG, wants all).
Events below it are not delivered, and if no observer wants an event's level it
is not built: the status of a call gives the level of its `call_ended` before
anything is made, so a log of warnings and errors costs nothing for the calls
that go well, except one reading of the clock at their start, for the duration.
A level above DEBUG also drops the kinds that are always DEBUG (call starts and
messages) from what the observer is interested in.

## What it costs

In-process unary calls through the sans-I/O connections, 50000 per run, best of
6, on an M-series Mac:

| | ns a call |
|---|---|
| no observers, no statistics (the default) | 2710 |
| with the default statistics (`stats_factory`) | 2750 |
| a log at ERROR | 2735 |
| before this existed (statistics always on) | 2705 |

so statistics cost about 40 ns a call (about 10 ns for each of the four events
of a unary call), and a log at ERROR about 25. A log that writes every call
(INFO) adds about 1.7 us a line, mostly formatting and flushing; write through
`write` and turn `flush` off to cut that.
