# Health

**Status:** the table and the probe are implemented, in the separate library `protobuf-c-grpc-health`
(`protobuf-c-grpc-health.h`, `t/health.c`; for now with protobuf-c 1.5.3, like the service-config one): `Check` and
`Watch` answer from a table of names and statuses that the program keeps with `set_status()`, the server's
graceful shutdown says `NOT_SERVING` for all of it before the first GOAWAY, and the program may be told of every
change. The events and the gauges are there too, and the recent calls. See [TODO.md](TODO.md), item 4.

    ProtobufCGrpcHealth *health = protobuf_c_grpc_health_new(NULL);   /* "" starts as NOT_SERVING */
    protobuf_c_grpc_health_attach(health, server, NULL);               /* the server answers Health from it */
    protobuf_c_grpc_health_set_status(health, "", PROTOBUF_C_GRPC_HEALTH_SERVING);   /* when it can do its job */
    protobuf_c_grpc_health_set_status(health, "example.Greeter", PROTOBUF_C_GRPC_HEALTH_NOT_SERVING);
    protobuf_c_grpc_health_free(health);     /* whenever: the server's own service outlives it, answering UNAVAILABLE */

`initial_status` of the options chooses what `""` says before the program has said anything (`NOT_SERVING`
by default: see "Start unhealthy", below). Everything is for the loop's thread.

A server answers `grpc.health.v1.Health` (`Check`, and `Watch` for a stream of
changes) so that a load balancer, Kubernetes, or `grpc_health_probe` can decide
whether to send it traffic. This page is about making that answer *mean*
something: a health check that always says `SERVING` is worse than none, and one
that says `NOT_SERVING` too eagerly takes a working server out of rotation.

Health only **reports**. It never refuses calls or stops the server; what to do
about an unhealthy server is the balancer's decision.

## What the answer is

Health is kept for each *service name*. `""` (the empty string) is the server as a whole; the others
are full service names (`example.Greeter`). `Check` of a name that was never
registered answers `NOT_FOUND`, as the protocol says; `Watch` of it says
`SERVICE_UNKNOWN` and then waits.

A service is `SERVING` only when **every source** below agrees. Any one of them
can make it `NOT_SERVING`. The first one to disagree is remembered, and it is
what the `health` event and the log say (`"probe timed out"`, `"error rate 42%"`,
`"shutting down"`), so an unhealthy answer can be explained.

| Source | What it knows | Configured how |
|--------|---------------|----------------|
| Shutdown | the server is going away (`protobuf_c_grpc_server_shutdown()`) | nothing: always on |
| Manual | your program said so (`set_status`) | by the program, any time |
| Probe | your own check says it works (the database answers) | `probe`, `probe_interval_ms`, `probe_timeout_ms` |
| Recent calls | the calls it served lately failed, or did not finish | `stats` (off by default) |

**Shutdown wins at once.** `NOT_SERVING` is sent to every `Watch` as soon as a
graceful shutdown starts, *before* the first GOAWAY, so the balancer takes the
server out of rotation while it can still finish what it has.

## Making it meaningful

Good health checks are about **the things that this server needs to do its
job**, tested the way the job uses them.

* **Check what you depend on, not that the process runs.** A server whose
  database connection is gone is up and useless. Probe the dependency (a cheap
  query), through the same pool or client that real calls use.
* **Keep the probe cheap and bounded.** It runs forever, on every instance.
  It should take a few milliseconds and must not load a dependency that is
  already struggling. Do not run the real work.
* **Do not make an outage of a dependency into an outage of everything.** If
  every instance probes the same database and the database is slow, every
  instance goes `NOT_SERVING` and the balancer has nowhere to send anything.
  Probe what only this instance can break (its connection, its disk, its
  queue). Count a shared dependency as a *degraded* signal for your own
  metrics, not as unhealthy, unless the server is really useless without it.
* **Use per-service names** when parts fail independently: a server that has
  `Greeter` and `Admin` should not drop `Greeter` because `Admin`'s cache is cold.
  Clients and balancers that name a service get that service's answer.
* **Start unhealthy, become healthy.** Until the first probe has succeeded
  the answer is `NOT_SERVING` (the default; `initial_status` changes it). A
  server that has not shown it works should not be given traffic.
* **Prefer a probe over a flag.** A flag that your program sets when it
  starts and clears when it fails says what the program *believes*. A probe
  says what is *true now*.

## The probe

**Implemented** (`protobuf_c_grpc_health_set_probe()`, `t/health.c`). The program supplies an **asynchronous** function, which is
given the *run* that it is to answer:

    void probe(ProtobufCGrpcHealth *health, const char *service,
               ProtobufCGrpcHealthProbeRun *run, void *probe_data);

and tells how it went with `protobuf_c_grpc_health_probe_done(run, ok, reason)`, once, whenever it knows (before `probe`
returns, or later, on the loop's thread). It does not return a value, because a check that waits on a socket must not block the loop,
and a check that hangs must not hang the server.

    ProtobufCGrpcHealthProbeOptions po = PROTOBUF_C_GRPC_HEALTH_PROBE_OPTIONS_INIT;
    po.probe = check_database;
    po.interval_ms = 5000;            /* the defaults: 5 s between runs, a run may take 2 s, 2 failures to go and 2 successes to return */
    protobuf_c_grpc_health_set_probe(health, "example.Greeter", &po);

* **At most one run is outstanding for a service.** The next one is started `interval_ms` after the last one *ended* (its outcome,
  or its timeout), so runs never pile up behind a slow dependency. The first is at once, when the table is on a server.
* **A run that does not finish is a failure.** After `timeout_ms` the run counts as failed ("probe timed out"), `abandoned` is
  called (so that what `probe_data` held for it can be freed), and the next run is scheduled. If its `done` comes later, it is
  ignored (it is not a success, and not a second failure): that is why `done` is given the run, and not the service, which could
  not tell a late answer from the answer of the run that is under way. Call it once for every run all the same, as it frees the run.
* **Flap control.** It takes `failures_to_unhealthy` failures in a row to go `NOT_SERVING` (default 2) and `successes_to_healthy`
  in a row to go back (default 2), so one dropped packet changes nothing, and a server that is half-working does not alternate
  for every probe. Until the service has worked once the **first success** is enough to begin.
* **Before the first success the service is `NOT_SERVING`** ("waiting for the first probe"), and while the probe fails the reason
  (`protobuf_c_grpc_health_get_reason()`, and what `changed` is told) is the probe's own words.
* **With what the program says:** both must say `SERVING`. A service that has a probe and that the program has not set is `SERVING` as far
  as the program goes, so the probe decides; for `""` set `initial_status` to `SERVING`, or the program's `NOT_SERVING` keeps it down.
* **A slow success is a success.** Latency is yours to judge: make the probe say `ok = false` when the answer took too long to be useful.
* **The probes stop when the server's shutdown begins** (and everything says `NOT_SERVING`); `protobuf_c_grpc_health_remove()` takes the
  probe away with the name, and `set_probe(..., NULL)` takes only the probe.

Defaults: interval 5 s, timeout 2 s (it should be well under the interval).
Choose a timeout below the balancer's own health check timeout, or the balancer
will give up first and mark the server down without the reason.

## Recent calls

**Implemented** (`protobuf_c_grpc_health_set_stats()`, `t/health.c`), and off unless it is asked for. A probe tells you the
dependencies work *now*; the recent calls tell you what the callers are *experiencing*. It catches what no probe thinks of: a bug in one
method, a full thread pool, a deadlock.

    ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    so.track_load = true;                       /* the server keeps the figures: protobuf_c_grpc_server_get_load() */
    ...
    ProtobufCGrpcHealthStatsOptions st = PROTOBUF_C_GRPC_HEALTH_STATS_OPTIONS_INIT;
    protobuf_c_grpc_health_set_stats(health, "", &st);      /* after the table is attached */

It looks at the load figures of the server every `interval_ms` (1 s), which count the calls that ended in a sliding window (by default 10
seconds, in one-second buckets: a window of a second or two is coarse, as a burst that is split by a second's end is counted in two), and trips on either:

* **Errors.** The share of calls that ended with a **server-side** status:
  `INTERNAL`, `UNKNOWN`, `UNAVAILABLE`, `DATA_LOSS`, `DEADLINE_EXCEEDED`.
  Codes that say the *caller* was wrong or gave up (`INVALID_ARGUMENT`,
  `NOT_FOUND`, `PERMISSION_DENIED`, `CANCELLED`, ...) are not counted:
  a client that sends bad requests does not make the server sick.
  `max_error_percent` (default 50), and only with `min_calls` (20) calls in the window: an idle server is not an unhealthy one.
* **Not finishing.** Calls come in but do not come out: a call that is not a stream has been running for more than `max_call_age_ms`
  (30 s; to the second), or none ended in the window while `min_pending` (10) or more are running. This is the failure that an
  error rate cannot see, because a stuck call never reports an error. **Streams are left out**: they may run as long as they like.
  (Which methods count is not yet a setting of its own; a unary method that is meant to run long, a long poll, should be a stream.)

It goes unhealthy **at once**. It comes back only when the calls have been fine, with the error share under half of the limit,
for the whole of `recover_ms` (10 s): without that `Watch` would flap with every window. The reason (`"error rate 80% (20 of
25 calls)"`, `"a call has been running for 31 s"`, `"no call ended in 10 s while 12 are running"`) is the first source's, as ever.

A server that has been marked `NOT_SERVING` gets less traffic, which makes the
window empty, which makes it healthy again, which brings the traffic back. If
this oscillation is a risk (it is, for a server that is slow rather than broken),
use the **probe** to confirm recovery: `recover_needs_probe` requires the
probe to have passed since the trip, in addition to the quiet window.

The figures are the server's as a whole, for whatever service the setting is on (for `""` that is what it means; a figure for each
service is a later thing). It needs a server with `track_load`; the table must be attached to it first.

## Manual status

`protobuf_c_grpc_health_set_status(health, service, status)` sets what your
program knows that nothing else can: "warming up", "draining for a
deploy", "disk 95% full". It lasts until you change it. It joins the other
sources by the same rule (`SERVING` only if all agree), so setting `SERVING`
does not override a failing probe.

## Observing it

**Implemented.** The server's observers ([EVENTS.md](EVENTS.md)) are told:

* `health_changed`: each change of what a service says, with the source that is to blame ("set by the program", "shutting down", what its
  probe said, "waiting for the first probe"); and, when the table is attached to the server, what each service says to begin with. WARN
  for a change to `NOT_SERVING`: log these; they are how you find out *why* the balancer stopped sending you traffic.
* `health_probe`: each run of a probe, how it went and how long it took (DEBUG for a pass, WARN for the others).

The text log writes them as
`WARN health_changed side=server service=example.Db was=serving now=not_serving msg="the database does not answer"` and
`WARN health_probe side=server service=example.Db result=timed_out dur=2.000s msg="probe timed out"`. The Prometheus exporter ([METRICS.md](METRICS.md))
makes gauges from them for each service: `grpc_server_health_serving`, `grpc_server_health_probe_up`,
`grpc_server_health_probe_duration_seconds` and a counter of runs by result. (The window's error rate will join them with the recent calls.)

## What it is not

* **It is not back-pressure.** A server that is overloaded needs to *shed* load
  (refuse some calls with `RESOURCE_EXHAUSTED`) before it reports unhealthy;
  by then the balancer's reaction (all traffic to the others) can overload
  them too. The recent-calls figures here are a first source for that, and a
  finer one (queue depth, time spent waiting, per method) is wanted: see
  [TODO.md](TODO.md), "Load shedding". Health will not refuse calls.
* **It is not liveness.** A restart is a decision for the supervisor,
  and a hung process cannot answer a health check at all (which is itself the
  signal). Do not wire this into a "kill me if unhealthy" probe: an
  unreachable *dependency* would restart every instance. Use it for *readiness*
  (whether to route traffic), not *liveness*.

## The client side

A client can run `Watch` against each backend and take the unhealthy ones out of
its pick list (gRFC A17), instead of finding out by failed calls. That is a
separate improvement of the load balancing; see
[LOAD_BALANCING.md](LOAD_BALANCING.md) and [TODO.md](TODO.md).
