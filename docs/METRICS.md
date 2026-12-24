# Metrics

A server or client counts its calls and connections, and hands out a snapshot
on request, if it is asked to: statistics are opt-in (they cost a little for
every call, and a program that does not read them should not pay), by giving a
stats observer in the `observers` of the options, which you make before the server
(or client) and free after it:

    ProtobufCGrpcObserver *stats = protobuf_c_grpc_stats_observer_new_server_default();
    so.observers = &stats;  so.n_observers = 1;     /* ..._new_client_default() for a client */

Without one, nothing is counted and `protobuf_c_grpc_server_get_stats()` returns
NULL.

## Printing a snapshot

    ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);
    char *text = protobuf_c_grpc_stats_to_string(st);
    if (text != NULL)
        fputs(text, stdout);
    free(text);
    protobuf_c_grpc_server_free_stats(server, st);

`protobuf_c_grpc_stats_to_string()` gives a line of totals, then a line per
method, with the durations if the snapshot has them:

    server: 7 calls (0 pending, 7 completed, 1 failed), 9 in, 8 out; 1 connections opened, 0 closed
      example.Greeter/SayHello: 0 pending, 5 completed (1 failed), 5 in, 4 out, total 1.2 ms, mean 240.0 us, max 600.0 us

The format is meant for people, and may change. Messages that a validator refused
(protobuf-c-grpc-validator.h) are counted in `invalid_inbound` (those received: a
server's requests, a client's responses) and `invalid_outbound` (those that were to be
sent: a server's responses, a client's requests), in total and per method, and the
text adds `, 2 invalid in, 0 invalid out` when there are any. The call fails with the
validator's status, so it is also one of the `failed`.

## Reading the counters

A program that wants the numbers reads them from the snapshot:

    ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);
    printf("%llu calls pending, %llu completed (%llu failed)\n",
           (unsigned long long) st->pending, (unsigned long long) st->completed,
           (unsigned long long) st->failed);
    for (size_t i = 0; i < st->n_methods; i++) {
        const ProtobufCGrpcMethodStats *m = &st->methods[i];
        printf("  %s.%s: %llu in, %llu out\n", m->service->name, m->method->name,
               (unsigned long long) m->inbound, (unsigned long long) m->outbound);
    }
    protobuf_c_grpc_server_free_stats(server, st);

## What is counted

`protobuf_c_grpc_client_get_stats()` and `_free_stats()` are the same for a
client. `pending` calls have begun and are not over, `completed` calls are
over, and `failed` is the part of those that ended with a status other than
OK. `inbound` and `outbound` count messages, from the point of view of whoever
is asked: a server's inbound messages are requests and its outbound ones
responses, a client's the other way round. For a unary method on a server,
`inbound` is therefore about `completed + pending` and `outbound` about
`completed - failed`; streaming methods count every message. The snapshot also
has the numbers of connections made and ended and, for a client, connection
attempts that failed.

A server counts a call from the moment it knows the method (so calls an
authenticator turns down count as failed) and ignores requests for methods it
does not have; a client counts a call when it is invoked, including one that
fails at once. Snapshots list the methods that have had a call, and leave out the
others (which would be all zeros); a client adds up all the handles of a
service and all its connections.

## Stats observers

The counting is done by an observer of events ([EVENTS.md](EVENTS.md)) that also
has `get_stats` and `free_stats` (`ProtobufCGrpcObserver`, in
`protobuf-c-grpc-events.h`): it is told when each call starts, sends or receives a
message (with its bytes, and its bytes on the wire if it was compressed) and ends,
and when connections open and close (a client's connection attempts fail); the
cookie of a call is the pointer in the event's `state`. The observers are for one
side (`_new_server_` or `_new_client_`: a server or client refuses one that is for the
other, in `attached`) and for one server or client. They only increment counters. Of
those that come with the library, `protobuf_c_grpc_stats_observer_new_server_default()`
keeps totals and a breakdown per method; `..._small()` keeps the totals only
(`n_methods` is then 0), a few numbers instead of a table; and `_timed` ones also
measure durations. Write an observer of your own, with `get_stats` if you want
`protobuf_c_grpc_server_get_stats()` to ask it, to feed a metrics system as things
happen: its `attached` function is told the target of a client
(`dns:///host:port`), for a label.

A stats observer is yours: free it with `protobuf_c_grpc_stats_observer_free()` after
the server or client, and a snapshot from `protobuf_c_grpc_stats_observer_get_stats()`
is still good then.

## Timing

Timing is optional too. An observer that sets `wants_duration` gets each call's
duration in nanoseconds in its `call_ended` event; the library reads the clock only
if some observer does. Of the stock observers, the `_timed` ones do (the others
do not, and cost no clock reads): their snapshots have `has_timings` set, and the
total and longest duration of all calls and of every method (`total_duration_ns` with
`completed` gives the mean). A logger should print the durations only when
`has_timings` is true, as they are 0 otherwise.

## Threads

Stats observers run on the loop thread, like everything else in the library, and have
no locking: ask for snapshots on that thread too (post to it from another
thread, with the I/O system's `post`). Clients and servers made only with the
sans-I/O API's connections (`protobuf_c_grpc_conn_client_new()`) have no
statistics to ask for.

## Prometheus

`libprotobuf-c-grpc-prometheus` (`protobuf-c-grpc-prometheus.h`) counts calls
into a registry, in the names that
[go-grpc-prometheus](https://github.com/grpc-ecosystem/go-grpc-prometheus)
uses, so that its dashboards and alerts work, and can serve them to Prometheus.

    ProtobufCGrpcPrometheus *prom = protobuf_c_grpc_prometheus_new(NULL);

    ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    ProtobufCGrpcObserver *metrics = protobuf_c_grpc_prometheus_observer_new_server(prom);
    so.observers = &metrics;  so.n_observers = 1;
    /* ... the same for a client's options, if you want its calls too ... */

    /* on the loop of the server (its `io`): GET http://127.0.0.1:9100/metrics */
    protobuf_c_grpc_prometheus_listen(prom, so.io, "127.0.0.1", 9100, NULL);

For each of server and client (`grpc_server_*`, `grpc_client_*`), and for
each method of the services they have (the labels are `grpc_type` (`unary`,
`client_stream`, `server_stream` or `bidi_stream`), `grpc_service` and
`grpc_method`):

| metric | |
|---|---|
| `_started_total` | calls begun |
| `_handled_total{grpc_code}` | calls ended, by status (`OK` always, the others once they have happened) |
| `_msg_received_total`, `_msg_sent_total` | messages (a server receives requests, a client responses) |
| `_msg_received_invalid_total`, `_msg_sent_invalid_total` | of those, the messages that a validator refused (a server's requests and a client's responses are received; a server's responses and a client's requests are sent) |
| `_handling_seconds` | a histogram of the duration of calls, with `_bucket{le}`, `_sum` and `_count` |
| `_msg_received_bytes`, `_msg_sent_bytes` | histograms of the sizes of messages, as protobuf (after decompression, or before compression); `_sum` is the total bytes |
| `_msg_received_wire_bytes_total`, `_msg_sent_wire_bytes_total` | the bytes of those messages as they travelled: smaller where compression helped, so `1 - wire / sum` is its saving. Without the 5 bytes of gRPC framing |

and, per server or client, `_connections_opened_total` and
`_connections_closed_total`, and for a client `grpc_client_connect_failures_total`.
The durations are measured as for the timed snapshots above (a server's from
the moment the method is found; a client's from the invocation). The buckets
are Prometheus' defaults (5 ms to 10 s) and those of the sizes are 64 B to
4 MiB, in steps of 4; `ProtobufCGrpcPrometheusOptions` sets others. Each
method has three histograms and a dozen counters for a server, as many for a
client: with many methods, that is a lot of series, which Prometheus' relabeling
can drop (`metric_relabel_configs`) where they are not wanted.

**Health.** A server whose health service ([HEALTH.md](HEALTH.md)) is attached also has, for each service in its table (the label
`service`; "" is the server as a whole), from the `health_changed` and `health_probe` events:

| metric | |
|---|---|
| `grpc_server_health_serving{service}` | a gauge: 1 if the health service says SERVING, 0 if NOT_SERVING (none for a service that is taken out of the table) |
| `grpc_server_health_probe_up{service}` | a gauge: whether the last run of its probe passed (only for a service that has a probe, once it has run) |
| `grpc_server_health_probe_duration_seconds{service}` | a gauge: how long the last run took (the time that it was given, if it was given up) |
| `grpc_server_health_probes_total{service,result}` | runs of the probe, by how they went: `passed`, `failed` or `timed_out` |

**Which process is it?** The endpoint does not name its process in the labels, as Prometheus
exporters do not: the server that scrapes it adds `instance` (the address it scraped) and `job` itself. For labels of
your own on every series (`env`, `region`, the name of a replica), give `const_labels` in the options of the registry:
they are written after the labels of gRPC on every sample, including the counters of connections, and are
attributes of every data point that the OTLP exporter sends. A name is a Prometheus label name, is not one of
`grpc_type`, `grpc_service`, `grpc_method`, `grpc_code`, `grpc_target`, `grpc_status` or `le`, and a registry has at most 16
(`protobuf_c_grpc_prometheus_new()` returns NULL for others).

    static const ProtobufCGrpcMetricLabel labels[] = { { "env", "prod" }, { "region", "eu-west" } };
    po.const_labels = labels;
    po.n_const_labels = 2;

### gRPC's OpenTelemetry names (gRFC A66)

grpc-go, grpc-java and gRPC C++ export their own
[OpenTelemetry metrics](https://github.com/grpc/proposal/blob/master/A66-otel-stats.md),
by call and not by message. To have the same names here (as OpenTelemetry's
Prometheus exporter writes them), set the `styles` option:

    po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;   /* or both, ORed with _STYLE_GO_GRPC */

| server | client | |
|---|---|---|
| `grpc_server_call_started_total` | `grpc_client_attempt_started_total` | counters; `grpc_method`, and on a client `grpc_target` |
| `grpc_server_call_duration_seconds` | `grpc_client_attempt_duration_seconds`, `grpc_client_call_duration_seconds` | histograms; `grpc_status` too |
| `grpc_server_call_sent_total_compressed_message_size_bytes`, `..._rcvd_...` | the same, with `grpc_client_attempt_` | histograms of the bytes of all the messages of a call, as they travelled (compressed if they were; no framing) |

`grpc_method` is `package.Service/Method` (only methods that the server has, so
there is no `other`), `grpc_status` the name of the code (`OK`,
`DEADLINE_EXCEEDED`), and `grpc_target` the target as gRPC canonicalizes it:
`dns:///host:port` (an IPv6 literal in brackets), or `unix:path`. A client has
no retries without a retry policy, so its attempt is its call. With one, the attempts are
counted as calls are (the statistics above, and `grpc_client_attempt_*`), and a call, which may
have several, has a duration of its own, `grpc_client_call_duration_seconds`: from the first
attempt to the end, retry waits included, by the status that the program was told. A call with
one attempt has the same number in both histograms. The buckets are those of the proposal, 0 to 100 seconds and 0 to
4 GiB; `otel_buckets` and `otel_size_buckets` change them. These histograms are
by status, so a method has one set of 42 and two of 15 buckets for each status
that has happened. Setting both styles writes both families, which is how to
move dashboards over; the connection counters are there in either.

The retries of a call are in the four histograms of
[gRFC A96](https://github.com/grpc/proposal/blob/master/A96-retry-otel-stats.md) (client only, with `grpc.method` and
`grpc.target`, and not by status), recorded when the call ends:

| Metric | Unit | What | Buckets |
|---|---|---|---|
| `grpc.client.call.retries` | `{retry}` | retries of the call: attempts made after a wait | 1, 2, 3, 4, 5 |
| `grpc.client.call.transparent_retries` | `{transparent_retry}` | attempts made again of a refused stream | 1, 2, 3, 4, 5, 10 |
| `grpc.client.call.hedges` | `{hedge}` | hedged attempts (not the first) | 1, 2, 3, 4, 5 |
| `grpc.client.call.retry_delay` | `s` | time with no attempt under way, in the backoffs | those of A66 |

As the proposal says, **0 is not reported**: a call with no retries adds nothing to `retries`, and the metrics
are not there (not even their headers) until some call has retried; a client with no retry policy never has them. Where the
proposal leaves it open: `retry_delay` is recorded for each call that had a retry, a transparent retry or a hedge (not for
the others, whose delay is 0), and it counts the backoffs of retries only, not the wait for a connection of
[wait for ready](GUIDES_FOR_C.md#wait-for-ready) nor the delays of hedging. A call that waited for a connection and
never left the client made no attempt, so it counts in none of them. A96 calls its metrics experimental and off by
default; here they cost nothing until a call retries. The OTLP exporter sends them with the others.

The same counts are on the `call_finished` event, and each retry is told by `call_retry` (see [EVENTS.md](EVENTS.md)).

### Pushing to an OpenTelemetry collector (OTLP)

`libprotobuf-c-grpc-otlp` (`protobuf-c-grpc-otlp.h`) sends those same A66
metrics over OTLP/gRPC to an OpenTelemetry Collector (or Grafana Alloy, or a
vendor's endpoint), instead of waiting to be scraped:

    po.styles = PROTOBUF_C_GRPC_PROMETHEUS_STYLE_GRPC_OTEL;       /* the registry */
    ...
    ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
    co.host = "collector.example.com";  co.io = io;                /* port 4317 if 0 */
    ProtobufCGrpcOtlpOptions oo = PROTOBUF_C_GRPC_OTLP_OPTIONS_INIT;
    oo.registry = prom;  oo.client = &co;  oo.service_name = "my-service";
    ProtobufCGrpcOtlpExporter *ex = protobuf_c_grpc_otlp_exporter_new(&oo);

It exports every `interval_ms` (60 s by default, OpenTelemetry's), on the loop
of the I/O system in `co`, with the library's own client, so `co` takes TLS
(`secure_transport`), call `credentials` and `compressors` like any client; the
resource has `service.name` (`service_name`, else `unknown_service`), the standard
`service.namespace`, `service.instance.id` and `service.version` if you give `service_namespace`,
`service_instance_id` and `service_version`, and the other `resource_attributes` you give. **Set the
instance id** when you run several replicas of one service (a host or pod name, a UUID): with none, the backend cannot tell them apart,
and may merge their series or let them overwrite each other; `headers` go with every export (an API key).
The temporality is cumulative, so an export that is lost, or skipped because
the last one is still going, costs nothing while the process lives: the next one
has it all (see "Restarts" below). The
metrics are those listed above, with OpenTelemetry's own names (`grpc.server.call.duration`,
unit `s`), as `Sum` and `Histogram` data points with the attributes `grpc.method`,
`grpc.status` and, for a client, `grpc.target`.

`protobuf_c_grpc_otlp_exporter_flush(ex, done, data)` exports now, and tells
when the collector has answered: for a last export at shutdown, free the
exporter in `done`. `protobuf_c_grpc_otlp_exporter_get_stats()` counts the exports
that succeeded and failed, those skipped, and the data points that a collector
rejected (a partial success); `on_export` is told of each. It was checked
against the OpenTelemetry Collector (v0.167), which parsed everything, with and
without gzip.

**Restarts.** The totals are of one run of the process: each data point says
when its count started (`start_time_unix_nano`, when the registry was made).
After a restart they begin again at zero with a new start time, which OTLP takes
for a new count, not for a total that went down. Two things to know:

* What was counted after the last export is lost with the process: up to
  `interval_ms`. Before a planned stop, call
  `protobuf_c_grpc_otlp_exporter_flush()` and wait for it.
* A backend that ignores start times sees a reset only as a value that dropped
  (as Prometheus's `rate()` does without them). If the new count has passed the
  old one by the next sample, it is missed and the increase is under-counted.
  A `service_instance_id` of its own for each run (a UUID) avoids that, at the
  price of a new series at every restart.

It needs protobuf-c 1.5.3 (the OTLP protos have proto3 `optional`, which
protoc-gen-c 1.5.2 cannot make code for), and the OTLP protos are in `otlp/`.
Another exporter can read the same metrics, as values, with
`protobuf_c_grpc_prometheus_visit_otel()`.

The registry may be shared by several servers and clients, which add up, and
must outlive them. The snapshots (`protobuf_c_grpc_server_get_stats()`) go on
working, with timings: the factory wraps the stock timed one. The counters
are atomic, so `protobuf_c_grpc_prometheus_render()` (the text, for a metrics
page of your own) may be called from any thread.

The endpoint speaks HTTP/1.1 on the loop of the I/O system it is given, with
`Connection: close`, and answers `GET` and `HEAD` for its path (`/metrics`),
404 for another path and 405 for another method. It has no TLS and no
authentication: bind it to a local address, or to an interface that only
Prometheus can reach.

## On the server's own port

`ProtobufCGrpcServerOptions::page` answers GET and HEAD requests on the gRPC port, over HTTP/2 and (with `http1`)
HTTP/1.1: for `/healthz`, `/metrics` and the like. See `examples/metrics/metrics-server.c`. These pages are not
authenticated; where others can reach the port, serve them from a second server on a private address instead.
