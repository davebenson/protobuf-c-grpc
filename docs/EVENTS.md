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

    2026-12-16T14:42:51.192Z INFO call_ended side=server conn=1 call=2 stream=3 method=example.Greeter/SayHello status=NOT_FOUND dur=38.0us msgs_in=1 msgs_out=0 bytes_in=6 bytes_out=0 msg="no such person"
    2026-12-16T14:42:51.212Z WARN call_rejected side=server conn=1 stream=9 path=/example.Nope/SayHello status=UNIMPLEMENTED msg="unknown service"
    2026-12-16T14:42:51.212Z ERROR message_error side=server conn=1 call=6 stream=11 method=example.Greeter/SayHello status=RESOURCE_EXHAUSTED msg="message larger than max_message_size"
    2026-12-16T14:42:52.480Z WARN validation_failed side=server conn=1 call=7 stream=13 method=example.Greeter/SayHello status=INVALID_ARGUMENT of=request msg="name: value length must be at least 3 characters (string.min_len)"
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
| `call_started` | a server found the method; a client made an attempt (the first, when the program invoked it; see `attempt`) | `service`, `method_index`, `stream_id`, and for a client `attempt` (from 1) | DEBUG |
| `call_ended` | the call (on a client: the attempt) has its status | `status`, `message`, `duration_ns`, `n_messages_in`/`out`, `bytes_in`/`out` (of the messages, as they travelled) | by status: INFO for OK, CANCELLED, INVALID_ARGUMENT, NOT_FOUND, ALREADY_EXISTS, UNAUTHENTICATED; ERROR for UNKNOWN, UNIMPLEMENTED, INTERNAL, DATA_LOSS; else WARN (as go-grpc-middleware) |
| `call_rejected` | a server turned a request away before it was a call of a method: a bad path or content type, an unknown service or method, an unknown encoding | `path`, `status`, `message` | WARN |
| `stream_reset` | RST_STREAM sent or received | `remote`, `http2_error`, `message`, `stream_id` | DEBUG for the peer's CANCEL, else WARN |
| `message_received`, `message_sent` | each message | `message_bytes` (as protobuf), `wire_bytes` | DEBUG |
| `message_error` | a message could not be taken: too large, would not decompress, would not parse, an encoding that is not known | `status`, `message` (the reason) | ERROR |
| `validation_failed` | a validator refused a message (protobuf-c-grpc-validator.h): a request that a server received or a client was to send, or a response that a server was to send or a client received. The call ends with the validator's status. | `status`, `message` (the validator's words), `response` (else it was a request) | WARN for a request (the caller's doing), ERROR for a response (a bug) |
| `subchannel_state` | a client's connection to one address (a subchannel; a plain client has one, a load-balancing client one for each address) changed state: `idle`, `connecting`, `ready`, `backoff`, or `gone` (the address left the list, or the client was freed); a new one comes from `gone` | `address`, `subchannel_state`, `subchannel_old_state`, `conn_id` (of the attempt, as on its `conn_opened` and `conn_closed`), `message` (for `backoff`, why) | WARN for `backoff`, INFO for `ready`, else DEBUG |
| `lb_addresses` | a load-balancing client (protobuf-c-grpc-lb.h) has a new list of addresses | `n_addresses`, `n_added`, `n_removed` | INFO |
| `call_finished` | a client's call is over: the program has been told how it ended, after however many attempts. It is not told to a `get_optional_tracer` observer, and has no per-call `state` | `status`, `message`, `duration_ns` (from the first attempt: retry waits included), `attempt` (how many were made), `n_retries`, `n_transparent_retries` and `n_hedges` (how many of the attempts were each: an attempt that never left the client, see wait for ready, is none), `retry_delay_ns` (the time with no attempt under way, in the backoffs of the retries), `service`, `method_index`, `call_id` | by the status, as `call_ended` |
| `call_retry` | a client's call will have another attempt, or waits for a connection to make one: a **retry** (after a wait: the status of a policy), a **transparent** retry (a refused stream, tried again at once), a **hedge** (another attempt started while the others run), or **wait_for_ready** (there is no connection; no attempt, and none counted). One for each | `reason`, `attempt` (the number of the attempt that follows), `retry_delay_ns` (the wait before it: a retry's backoff; 0 for the others), `call_id`, `service`, `method_index`; for a retry and a transparent retry the `status` and `message` of the attempt that ended, for wait_for_ready why there is no connection | INFO |
| `health_changed` | what the health service ([HEALTH.md](HEALTH.md)) says of a service changed, or it was first said (when the table is attached to the server, for each service in it) | `health_service`, `health_old_status` and `health_new_status` (1 SERVING, 2 NOT_SERVING, 3 SERVICE_UNKNOWN: not in the table), `message` (why: for NOT_SERVING the first source that says so: "set by the program", "shutting down", what its probe said, "waiting for the first probe"). A server's | INFO; WARN for a change to NOT_SERVING |
| `health_probe` | a run of a service's health probe is over | `health_service`, `probe_result` (0 passed, 1 failed, 2 took too long and was given up), `duration_ns`, `message` (the probe's reason for failing). A server's | DEBUG for a pass, WARN for the others |
| `lb_resolve_failed` | its resolver could not find the addresses (those it had stay in use) | `status`, `message` | WARN |
| `call_headers` | the response's headers (`"initial"`) or trailers (`"trailers"`) came, or are being sent; only for a traced call, or if an observer asks | `headers`, `message` | DEBUG |

A call that an authenticator turns down begins and ends like any other, with
its status. `conn_id` is a number counted per server or client, from 1, to tell
connections apart in a log; the same number is on the events of the subchannel's attempt that made the connection. A client's connection and call events (and `subchannel_state`) have `address`, the `host:port` that it connected to. The peer's address is not in the events (the I/O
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

The statistics of `protobuf-c-grpc-stats.h` are *stats observers*: observers that also
keep counts and hand out snapshots (they have `get_stats`). You make one before
the server or client, give it in `observers` like any other, and free it after the
server or client:

    ProtobufCGrpcObserver *stats = protobuf_c_grpc_stats_observer_new_server_default_timed();
    ProtobufCGrpcObserver *obs[2] = { stats,          /* the first one that keeps statistics
                                                          answers get_stats() */
                                      protobuf_c_grpc_prometheus_observer_new_server(prom) };
    so.observers = obs;  so.n_observers = 2;

Statistics are opt-in: with no stats observer, nothing is counted, there is no
observer for the calls, and `get_stats()` returns NULL. You can count in several ways
at once, without one wrapping another. An observer's `attached` function, if it has
one, is told which end it is given to, and a stats observer made for servers refuses a
client (the server or client is then not made).

## Tracing

A log of every message of every call is too much for a busy server, and a log
of warnings is too little to see what one call did. Tracing is a log for the
calls that you choose, chosen by their request headers: give the options a
callback that is asked, once for every call, whether to trace it, and with what.

    static ProtobufCGrpcObserver *get_optional_tracer(void *data, const ProtobufCGrpcCallInfo *call)
    {
        for (size_t i = 0; i < call->n_request_headers; i++)
            if (strcmp(call->request_headers[i].name, "x-trace") == 0)
                return (ProtobufCGrpcObserver *) data;    /* a log sink at DEBUG, say */
        return NULL;                                       /* the rest: not traced */
    }
    ...
    so.get_optional_tracer = get_optional_tracer;  so.tracer_data = debug_log;

The answer is the observer for that call alone (or NULL), so it may be one for
every call, made for it (`release_tracer` frees it when the call is done with
it), or the same log sink for all. `call` says who is calling what, with the
request's HTTP headers: a server's as they arrived (without the pseudo-headers),
before authentication; a client's as the caller gave them. A W3C `traceparent`
with its sampled flag set, `grpc-trace-bin`, a header that you add for
debugging, an `x-request-id` from a gateway: all of them are in the headers.

A traced call tells its tracer every event that the tracer asks for
(`interest`, `min_level`), whatever the other observers want, so a log sink at
DEBUG gets each message of the traced calls, and a server whose other observers
want warnings hears nothing of them. The events are those of the call:
`call_started` (with the request's headers), `message_received`, `message_sent`,
`call_headers` (the response's: a server's are those that its handler set, a
client's as they came, `"initial"` and `"trailers"`; a server's trailers follow
its `call_ended`), `stream_reset`, `message_error`, `validation_failed` and `call_ended`. Connection
events are not of a call, and the tracer does not get them.

Without `get_optional_tracer` tracing costs a pointer test for every call; with
one, a call of the function. The log sinks do not write the values of
`authorization`, `proxy-authorization`, `cookie`, `set-cookie` and `x-api-key`
(`<redacted>`); another observer that writes headers should do the same.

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
| with the default statistics (a stats observer) | 2750 |
| a log at ERROR | 2735 |
| before this existed (statistics always on) | 2705 |

so statistics cost about 40 ns a call (about 10 ns for each of the four events
of a unary call), and a log at ERROR about 25. A log that writes every call
(INFO) adds about 1.7 us a line, mostly formatting and flushing; write through
`write` and turn `flush` off to cut that.
