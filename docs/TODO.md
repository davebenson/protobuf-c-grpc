# TODO

What would make protobuf-c-grpc more useful, from three sources: the tools and
libraries of [awesome-grpc](https://github.com/grpc-ecosystem/awesome-grpc) (read
in December 2026), the gaps of the grpcurl clone, and compression.

Not repeated here: the other languages for the stress test are in
[stress/TODO.md](../stress/TODO.md), and the gaps against gRPC's own guides are
under **To improve** in [GUIDES_FOR_C.md](GUIDES_FOR_C.md). A box is checked
when it is done.

## Fuzzing

`fuzz/README.md` says what is fuzzed (the server and client ends of a
connection, by libFuzzer, with a corpus recorded from real traffic).

- [ ] A clock that the harness sets, so that timers (keepalive, deadlines,
  idle and age limits) are reached; `conn_handle_expiry()` reads the real clock.
- [ ] Harnesses for the rest of the byte-level parsers: the proto text parser
  and the JSON parser/printer (`registry/`, `json/`), the HTTP/1 adapter
  (`http1/`), the gRPC-Web and base64 `-bin` header paths.
- [ ] Run them in CI for a few minutes on each push (with Linux ASan and LSan),
  and keep a longer run going elsewhere.
- [ ] Structure-aware mutation (valid HTTP/2 frames with mutated fields,
  using nghttp2 to build them) to get past the HPACK and flow-control
  checks sooner.

## Compression

Done: the algorithms are ranked (the order of `compressors`); each end sends in
the best the other has listed; a client learns the server's list from a response
that has one; `FORCE_FIRST` for a first request, `FORCE` for always the first
compressor; `NONE` for a client, a server, one call and one handler's responses
(`ProtobufCGrpcCompressionMode`); `protobuf_c_grpc_stream_write()` with
`PROTOBUF_C_GRPC_WRITE_NO_COMPRESS` / `_COMPRESS` for one message of a stream
(requests of a client, responses of a handler); what a client has learned of its
server is kept across reconnections.

Not wanted: retrying a call that was refused for its `grpc-encoding` (it would
mean keeping a copy of the request): the modes negotiate instead.

- [ ] Write flags for the requests of a *sync* client's call (its stream of
  requests is a pull stream that the library reads).
- [ ] The learned list is kept for the life of the client; forget it if the
  server's list changes (it changes only when a response lists others, which is
  done), or after a time, if servers behind one address differ.
- [x] **Levels**: a compressor is made with its settings (`protobuf_c_grpc_compressor_zlib_new()`
  and the others) and owned by the server or client. Left: a minimum size per algorithm, and a
  reusable stream or context in a compressor, to save the setup of each message.
- [ ] Check zstd and snappy (and gzip, again) against implementations that read
  them; only gzip has been checked, against grpc-go.

## The grpcurl clone

What [grpcurl](https://github.com/fullstorydev/grpcurl) has and
`examples/grpcurl-clone` does not (its README says what it does):

- [x] `grpc-status-details-bin`: `ProtobufCGrpcStatus` (`protobuf-c-grpc-status.h`) is a
  `google.rpc.Status` as a struct, its details messages of the types of a registry (the standard
  `google.rpc.error_details` ones by default; of the others the type names are kept, in `left_out`). Calls
  use it: a handler's error with the status as a detail is sent, and a client's error has it
  (`status_registry` in its options, sync clients too). grpcurl-clone prints it as grpcurl does.
- [ ] An observer event for a status.
- [ ] `-format-error`: errors in the output format.
- [ ] `-protoset-out FILE`: write the descriptors of what was asked about (it
  has them, from reflection, as a descriptor set).
- [ ] `-expand-headers`: `${VAR}` in header values.
- [ ] `-vv`, and what `-v` prints in grpcurl and here does not: "Request metadata
  to send", "Estimated response size", "Sent N requests and received M
  responses".
- [ ] `-alts` and its flags (Google's ALTS handshake), if a use turns up.
- [x] Stream the requests from standard input as they are typed, while
  responses arrive (`-d @` for a stream of requests reads standard input on a thread, on both APIs).
  Left: the text format for a stream of requests.
- [x] Retries, hedging, throttling, timeouts, a balancer, a service config and wait for ready as flags
  (`-retry-attempts`, `-hedge-attempts`, `-retry-throttle`, `-timeout`, `-lb`, `-service-config`,
  `-wait-for-ready`), several requests and several methods in one run, `-repeat` and `-parallel`
  (the README has them all).
- [ ] `list` and `describe` through `grpc.reflection.v1alpha` for servers that
  have only that (the fetch for a call has it already).
- [ ] Sample values in `-msg-template`, not the defaults; the template of a
  message that reflection described.
- [ ] A smoke test of `Any` through the registry.
- [ ] Name resolution in the address: several addresses are done (`-lb` with `host:port,host:port`, and a
  name that has several, by DNS); the `dns:///` target syntax is not.
- [ ] Try what the others do with the same server: grpcurl itself, `grpc_cli`,
  [Evans](https://github.com/ktr0731/evans), [grpc-client-cli](https://github.com/vadimi/grpc-client-cli),
  [gWhisper](https://github.com/IBM/gWhisper), and [buf curl](https://buf.build);
  keep a table of what differs.

## Tools to run against this library

From awesome-grpc: they find what a server or a client gets wrong, and they are
how people will first meet it.

- [ ] **Reflection clients**: [grpcui](https://github.com/fullstorydev/grpcui),
  Postman, [Kreya](https://kreya.app), [Wombat](https://github.com/rogchap/wombat),
  [gRPCox](https://github.com/gusaul/grpcox): call `libuv-server` from each,
  check what they need (reflection v1 and v1alpha, `file_containing_extension`,
  `all_extension_numbers_of_type`).
- [ ] **Load testers**: [ghz](https://github.com/bojand/ghz),
  [fortio](https://github.com/fortio/fortio),
  [strest-grpc](https://github.com/BuoyantIO/strest-grpc): numbers in
  BENCHMARKS.md, and what a slow client does to a server.
- [ ] **[grpc_bench](https://github.com/LesnyRumcajs/grpc_bench)**: add this
  library, to be compared with the others on their terms.
- [ ] **Debugging proxies and capture**:
  [grpc-tools](https://github.com/bradleyjkemp/grpc-tools),
  [grpcdump](https://github.com/rmedvedev/grpcdump), Wireshark (its HTTP/2 and
  protobuf dissectors): a page on reading this library's traffic.
- [ ] **[grpcdebug](https://github.com/grpc-ecosystem/grpcdebug)** wants channelz,
  health and (for xDS clients) the admin services: see Observability below.
- [ ] **Mock servers** ([gripmock](https://github.com/tokopedia/gripmock),
  [Microcks](https://github.com/microcks/microcks),
  [camouflage](https://github.com/testinggospels/camouflage)): their clients are
  ours to test against, and a mock built on the registry (answers from
  descriptors and canned text-format messages) would be a short example.
- [ ] **API linting** of this repository's own `.proto` files
  ([buf](https://buf.build) lint, [api-linter](https://github.com/googleapis/api-linter))
  and breaking-change detection for the generated API.

## Behind proxies, gateways and meshes

- [ ] **Envoy**, **nginx** (`grpc_pass`), **HAProxy**, **Traefik**, **APISIX**:
  run the server and the client behind each, and write down the settings that
  matter: `max_concurrent_streams`, idle timeouts and our keepalive, GOAWAY on
  drain, Trailers-Only, `grpc-timeout`, header size limits. The notes in
  [gRPC with a load balancer or proxy](https://gist.github.com/bojand/6a604f7e369d7c7d8c39eb77878a42c2)
  are the checklist.
- [ ] **gRPC-Web** ([grpc-web](https://github.com/grpc/grpc-web), and what
  Envoy's filter does): a server that speaks `application/grpc-web` and
  `application/grpc-web-text` itself, for browsers, with the trailers in the body.
- [x] **HTTP/JSON** on the server's own port ([grpc-gateway](https://github.com/grpc-ecosystem/grpc-gateway),
  [grpc-http-proxy](https://github.com/mercari/grpc-http-proxy),
  [cmux](https://github.com/soheilhy/cmux) for the one port): `http1` in the server's options.
  `POST <path>/<Method>` with a JSON or a protobuf body, answered in either by `Accept`; unary
  methods only (README: "HTTP/1.1 and JSON"). Left:
  - [ ] server streaming (an enveloped stream, as Connect does), and compressed bodies
  - [ ] `google.api.http` mappings ([AIP-127](https://google.aip.dev/127)): REST paths and
        query parameters, for [grpc-gateway](https://github.com/grpc-ecosystem/grpc-gateway)'s users
  - [ ] a test over TLS (the adapters offer ALPN `http/1.1`; the path is not exercised yet)
- [ ] **OpenAPI** for a service, from its descriptors
  ([grpc-swagger](https://github.com/grpc-swagger/grpc-swagger)): a page served
  next to reflection, or a generator.
- [ ] **Rate limiting and external authorization**: clients of Envoy's rate limit
  service ([lyft/ratelimit](https://github.com/lyft/ratelimit),
  [limitador](https://github.com/Kuadrant/limitador)) and `ext_authz`, as
  examples, and as an authenticator of ours.

## Observability

- [x] Events, observers and a log (`protobuf-c-grpc-events.h`,
  `protobuf-c-grpc-log.h`, `EVENTS.md`), with the statistics as observers, and
  opt-in (no stats observer: nothing is counted).
- [ ] Logging, more: a syslog/journald sink; a TLS handshake event (version,
  cipher, ALPN, peer name); the peer's address in the events (the I/O systems
  need to give it); a sampling or rate limit for the logs of busy servers;
  request metadata (a request ID, `user-agent`, `:authority`) in `call_started`
  and `call_ended`; a faster formatter (time and `snprintf` dominate: about 1.7 us
  a line); logging from a handler with the call's context.

- [x] Retries are visible: the `call_retry` event, the counts on `call_finished`, and gRFC A96's
  `grpc.client.call.retries`, `.transparent_retries`, `.hedges` and `.retry_delay` (A96 is still experimental).
- [ ] **Health**: a ready-made `grpc.health.v1.Health` (with `Watch`), and the
  client side, for [grpc_health_probe](https://github.com/grpc-ecosystem/grpc-health-probe)
  and Kubernetes.
- [ ] **Channelz** (`grpc.channelz.v1`) over the statistics the server and the
  client keep, for [grpcdebug](https://github.com/grpc-ecosystem/grpcdebug) and
  [go-grpc-channelz](https://github.com/rantav/go-grpc-channelz).
- [x] **Prometheus** (`protobuf-c-grpc-prometheus.h`, `METRICS.md`): counters per
  method and status code, a latency histogram, message sizes (and the bytes on
  the wire, for compression), in go-grpc-prometheus' names where it has them,
  for servers and clients, with an HTTP `/metrics` endpoint.
- [x] gRPC's OpenTelemetry metric names (gRFC A66), in the Prometheus plugin
  (`styles`); not OpenTelemetry's older `rpc.server.duration` family.
- [x] An OTLP/gRPC exporter for the A66 metrics (`protobuf-c-grpc-otlp.h`,
  `METRICS.md`), checked against the OpenTelemetry Collector.
- [ ] OTLP, more: OTLP/HTTP (protobuf over HTTP/1.1); retry with backoff on
  UNAVAILABLE (cumulative data makes it matter little); the go-grpc-prometheus
  style's metrics as well; logs and traces (see Tracing); the A66 attributes
  `grpc.lb.*`, `grpc.disconnect_error` and the per-channel metrics (A78, A94) that
  need a load balancer.
- [ ] Prometheus, more: TLS and Basic auth for the endpoint; keep-alive
  connections and gzip in the endpoint; in-flight gauges; exemplars (trace ids,
  with Tracing); the message sizes in the stock snapshots too (the events
  have them; `ProtobufCGrpcStats` has no bytes yet).
- [x] **Tracing** as a log of chosen calls: `get_optional_tracer` (server and
  client options) is asked for every call, with its request headers, which
  observer is to hear of it and of nothing else (`EVENTS.md`); `call_headers`
  events for the response's headers and trailers.
- [ ] **Distributed tracing**: spans. Carry `traceparent` (W3C) and
  `grpc-trace-bin` from a request into the calls a handler makes (a helper that
  continues a trace, given the handler's call), spans for calls as an observer
  (`call_started` and `call_ended` are the start and end of one), and an OTLP/gRPC
  export of them with the exporter that is there for metrics.
- [x] **A log hook** (as [rk-grpc](https://github.com/rookie-ninja/rk-grpc) logs
  every call): the log sink, for servers and clients (`protobuf-c-grpc-log.h`).
- [ ] **Interceptors**
  ([go-grpc-middleware](https://github.com/grpc-ecosystem/go-grpc-middleware)'s
  logging, auth, retry, rate limit, recovery, validation): a real interceptor
  chain, instead of wrapping services by hand.
- [x] **Validation** of messages: the hook is here (`protobuf-c-grpc-validator.h`: the factory in
  the options of a server or client makes a validator for each method's requests and responses;
  write one by hand for your own checks). The rules of
  [protovalidate](https://github.com/bufbuild/protovalidate), CEL included, are a separate package,
  `protobuf-c-protovalidate` (the protoc plugin, its runtime and the conformance run); if it is installed,
  `libprotobuf-c-grpc-protovalidate` (`protobuf-c-grpc-protovalidate.h`) makes the factory from the code
  that its plugin generates, and checks everything by default. A request that is
  refused is answered with a `BadRequest` detail too (a `FieldViolation` for each violation, with the
  field path, the sentence and the rule id), by the protovalidate adapter (`bad_request` in its options;
  protobuf-c 1.5.3).

## Before benchmarking again (found while updating the guides, December 2026)

What is still missing from the gRPC guides that a deployment would meet, and that is worth settling before the
code is refined and measured again. In the order of work agreed (December 2026):

1. [x] **Calls over a server's stream limit.** A server allowed 100 concurrent streams per connection (fixed, not an
   option), which is too low. **Measured** (December 2026, one client, 150 calls at once to a handler that holds them):
   the server held 100, and the other 50 ended `UNAVAILABLE` at once; gRPC's own libraries queue them. Done:
   - [x] The default is 1000, and the limit is an option of the server (`max_concurrent_streams`).
   - [x] A client **queues** the calls that would be over the server's limit and starts them as streams end; their
     deadlines, cancellation and credentials go on while they wait (`t/stream-limit.c`). The HTTP/2 library had clamped
     whatever a server announced to the client's own setting (100), so a limit above 100 was never seen: the
     client's cap is raised, and 100 is assumed only until the server's SETTINGS arrive.
   - Left: a server with a limit **below 100** may refuse the first of a burst on a new connection (the
     client has sent before it heard); the refused call is `unprocessed` and a retry policy tries it again, but without
     one it fails. The client could hold its first calls until the SETTINGS arrive, at the cost of a round trip.
   - Left: a GOAWAY ends the queued calls as refused (so a retry policy takes them on a new connection) rather than
     moving them.
2. [ ] **A limit on buffered data, and the call is cancelled if it is passed** (`RESOURCE_EXHAUSTED`), where now a
   producer that ignores `pause()` grows the queue without limit, and a server's streams of requests are not held
   back at all.
   - [x] What a call has queued to send (a handler's responses, a client's requests, a unary response): `max_buffered_bytes`
     (16 MiB by default) in the options of a server and of a client, and the call ends `RESOURCE_EXHAUSTED` (`t/buffer-limit.c`).
   - [x] What a call has received and not yet given to the program: checked, and nothing is held that is not bounded.
     A message being put together is at most `max_message_size`; data that waits for the authenticator is capped
     (1 MiB, `RESOURCE_EXHAUSTED`); data for a consumer that has paused is held back by HTTP/2's window; a sync client's
     queue of responses is bounded by count and then by the window. Left: a limit in bytes on that queue.
   - [x] A limit for a connection as a whole, besides the one for each call: `max_connection_buffered_bytes` (64 MiB).
   - [x] Backpressure on a server's requests: the handler can `pause()` them (`t/buffer-limit.c`).
3. [x] **Graceful shutdown**, by the protocol (`protobuf_c_grpc_server_shutdown()`, `t/shutdown.c`): stop accepting, send
   GOAWAY twice (RFC 9113: first with the highest stream ID, so that streams in flight are not refused, then with the last one
   that was accepted), let the calls finish, and close what is left after a grace period. It is over when the server's
   number of connections is none: `protobuf_c_grpc_server_n_connections()`, and a `connections_changed` option that tells
   it, as the client's `ready_connections_changed` does; `done` is called then.
   Left: a health service answering `NOT_SERVING` by itself meanwhile (`protobuf_c_grpc_server_is_shutting_down()` is there for
   it); a shorter notice than 500 ms as an option; an HTTP/1.1 connection (`http1`) is only closed at the end of the grace period.
4. [ ] **Health**, `grpc.health.v1` (`Check` and `Watch`), a ready-made service with a status for each service
   name, in a separate module. Designed in [HEALTH.md](HEALTH.md): the status is the AND of shutdown, a manual
   status, an asynchronous probe (one outstanding, timeout counts as failure, flap control) and, only when configured,
   the recent calls (server-fault error rate, calls that do not finish). It only reports. The client side that the
   balancer wants is a separate point (load balancing).
   - [x] **The table**: `protobuf-c-grpc-health` (`t/health.c`): `Check`/`Watch` over names the program sets, `NOT_SERVING` for
     all of it when the server's graceful shutdown begins (a server shutdown hook), a `changed` callback. Protobuf-c 1.5.3 only
     for now (its generated code is not checked against 1.5.2: ungate when the Linux host has run it).
   - [x] **The probe** (`protobuf_c_grpc_health_set_probe()`): asynchronous, one outstanding per service, a timeout is a failure and a late
     answer is ignored, flap control, the first success is enough to begin; stops at the shutdown.
   - [x] **The recent calls** (opt-in, `protobuf_c_grpc_health_set_stats()`): the server's failures over a window, calls that do not
     finish (the oldest running call that is not a stream, to the second; none ending while many run); hysteresis; `recover_needs_probe`.
     Left: a gauge for the window's error rate; figures for each service, and which methods count as long-running.
   - [x] `health_changed` and `health_probe` events, their log lines, and gauges in the Prometheus exporter (`t/health.c`, `t/health-metrics.c`).
   - [x] **ORCA, the server side** ([ORCA.md](ORCA.md); `t/orca.c`, `t/load.c`): opt-in per-call report in the trailers,
     `OpenRcaService`, recorders for the server and for a call, built-in `application_utilization`/rps/eps from
     `protobuf_c_grpc_server_get_load()` (the figures that health will share). Needs protobuf-c 1.5.3.
   - [x] **ORCA, the policy interface**: `call_finished` (status and the parsed report of the trailers), the subchannel's
     `n_calls`, and `oob_interval_ms`/`oob_report`, with the client running the out-of-band streams (`t/lb-orca.c`).
   - [x] **ORCA, `weighted_round_robin`** (A58): `lb/protobuf-c-grpc-lb-wrr.c`, `t/wrr.c`; the service config selects it.
   - [x] **`least_request`** (A48): `lb/protobuf-c-grpc-lb-least-request.c`, `t/least-request.c`; needs no ORCA.
   - [ ] **Load shedding / back-pressure** from finer stats (queue depth, wait time, per method): health is a first source,
     not the mechanism.
5. [ ] **Channelz**, `grpc.channelz.v1`, over the statistics that the server and the client keep, for
   `grpcdebug`. (4 and 5 are separate: health first.)
6. [ ] **Interceptors**: low priority. A chain would do; so would helper service-wrappers (logging, a deadline,
   metadata, recovery) in the style of `protobuf-c-grpc-validator.h`. The per-call context that links a
   handler's outgoing calls to its own deadline and cancellation goes with it.

Separate points, each its own piece of work:

- [ ] Retries: server pushback (`grpc-retry-pushback-ms`).
- [ ] Retries: a stream of requests (the client would have to keep what it has sent).
- [ ] Load balancing: outlier detection (gRFC A50), and the same from a service config.
- [ ] Service config: message size limits by method (`maxRequestMessageBytes`, `maxResponseMessageBytes`).
- [ ] Service config: getting it from DNS (a `TXT` record), and applying a new one to a running client.
- [ ] The per-attempt statistics do not count a call that waited for a connection until its first attempt.

## Name resolution and balancing

From the resolvers and balancers of awesome-grpc
([kuberesolver](https://github.com/sercand/kuberesolver),
[grpc-consul-resolver](https://github.com/mbobakov/grpc-consul-resolver),
[jawlb](https://github.com/joa/jawlb)); see also the guides' sections on name
resolution, load balancing and service config.

- [x] A resolver interface and a client over several connections
  (`protobuf-c-grpc-lb.h`, library `protobuf-c-grpc-lb`): the resolver tells the
  whole list each time, and an address that stays in the list keeps its
  connection (the key is the IP, the port and the TLS name); a static resolver,
  a DNS resolver (`getaddrinfo` on a thread, refreshed, retried with a backoff,
  asked again when a connection fails, and waited for at start so that the first
  call has addresses); `pick_first` and `round_robin`; subchannel and resolver
  events, statistics and Prometheus gauges. The core pays for it only with the
  `Subchannel` that the client's connection code was moved into (about 650
  bytes of a stripped client program).
- [ ] More of it: a Kubernetes endpoints resolver; client-side health checks (a
  subchannel that is connected but not serving); weights for `round_robin`
  (`ProtobufCGrpcLbAddress::weight` is kept and not used); calls made before the
  first list of a resolver that cannot be waited for fail UNAVAILABLE instead of
  waiting (the DNS resolver's first lookup is waited for, so only a resolver
  of another kind meets it); per-address Prometheus labels, if anyone wants
  them (left out for their cardinality).
- [x] Retries and hedging ([RETRY.md](RETRY.md)): policies by service, method or caller, throttling,
  transparent retry, events and the metrics of gRFC A96, in the async and the sync client. Left: server pushback
  (`grpc-retry-pushback-ms`), and retrying a stream of requests.
- [x] Wait for ready, per call, method or service (`wait_for_ready`): a call that finds no connection waits for
  one, until its deadline. Left: its calls are not in the per-attempt statistics until their first attempt.
- [x] Connection counts and a hook (`ready_connections_changed`, `n_connections`, `keep_connected`).
- [x] Service config (JSON) for clients ([SERVICE_CONFIG.md](SERVICE_CONFIG.md), `libprotobuf-c-grpc-service-config`,
  with protobuf-c 1.5.3): the balancer's policy, and by method the timeout, wait for ready, retry or hedging policy,
  and throttling. Left: `maxRequestMessageBytes` and `maxResponseMessageBytes` (accepted, not acted on), outlier
  detection, getting the config from DNS (a `TXT` record) and applying a new one to a running client.
- [ ] Load balancing: notice servers that are struggling (errors, slowness) and give them fewer calls
  (outlier detection, gRFC A50), and client-side health checking. It would make retries and hedging
  spread better.
- [ ] xDS, if there is a deployment that needs it.

## Other transports

- [ ] **In-process**: a client and a server in one program with no socket (as
  [grpchan](https://github.com/fullstorydev/grpchan) does), for tests and for
  programs that embed both; the loopback tests do it by hand now.
- [ ] **ttrpc** ([containerd's](https://github.com/containerd/ttrpc), "gRPC for
  low-memory environments"): the same services over a lighter framing, for
  small systems, with the Unix socket that exists. Worth it only if C programs
  in that world ask for it.
- [ ] gRPC over a WebSocket, to cross a firewall
  ([grpc-boomerang](https://github.com/glerchundi/grpc-boomerang)); over NATS
  ([nrpc](https://github.com/rapidloop/nrpc)). Low.

## Security

- [ ] Work through [gRPC Goat](https://github.com/rootxjs/grpc-goat) and the
  [grpc-pentest-suite](https://github.com/nxenon/grpc-pentest-suite) against the
  server, and record what each does.
- [ ] Fuzz the server's input (HTTP/2 frames into `protobuf_c_grpc_conn_read()`, the
  gRPC framing, headers), the client's, and the JSON, text and `.proto` parsers
  (the `.proto` parser has a small fuzz test; the rest have none), under ASan
  and UBSan.
- [ ] Check the limits against the known attacks: decompression bombs (a limit
  exists), many tiny HEADERS and rapid reset (nghttp2's), huge headers, slow
  readers and writers, reflection that tells too much.
- [ ] Reflection as an option that is easy to leave off in production (it is an
  option now; say so in the docs next to the example).

## Examples, and being found

- [ ] An entry for C under Language-Specific in
  [awesome-grpc](https://github.com/grpc-ecosystem/awesome-grpc) (it has C++ and
  none for C), once the repository has a release.
- [ ] A C server and client in [hello-grpc](https://github.com/feuyeux/hello-grpc)
  (many languages, proxies and Kubernetes).
- [ ] Examples of real services other than etcd: the OpenTelemetry collector
  (OTLP), the Kubernetes CRI over its Unix socket, Cloud Storage (done, over
  the metadata server and service accounts), Envoy's access log and rate limit
  services.
- [ ] More languages for the stress test than the ones in
  [stress/TODO.md](../stress/TODO.md): awesome-grpc also lists Swift, PHP,
  Objective-C, Ballerina and Qt (`qtgrpc`), and C++ over Asio (`asio-grpc`).
- [ ] Documentation generators that read the `.proto` files
  ([protoc-gen-doc](https://github.com/pseudomuto/protoc-gen-doc),
  [sabledocs](https://github.com/markvincze/sabledocs)): a page for the
  examples' services, and a way to put comments of a service into its manifest
  for reflection-based tools.
