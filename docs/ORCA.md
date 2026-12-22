# ORCA: telling clients how loaded a server is

**Status: design.** Nothing here is implemented yet. It is read from gRFC A51
(custom backend metrics) and A58 (weighted round robin), and from the protos
`xds/data/orca/v3/orca_load_report.proto` and `xds/service/orca/v3/orca.proto`.
See [TODO.md](TODO.md), and [HEALTH.md](HEALTH.md) for the other half.

[Health](HEALTH.md) answers *should I send traffic here at all?* and answers it
with a cliff: `SERVING` or not. ORCA (Open Request Cost Aggregation) answers
*how much?* A server reports numbers about its own load, and the client's balancer
sends it a share of the calls that follows its spare capacity. A server that is
busy, but not broken, gets less, and nothing trips.

It has two sides, built in this order:

1. **The server reports** (this library, as a server). Useful alone: Envoy and the
   gRPC clients of other languages read the reports.
2. **The client uses the reports** (this library, as a client): a
   `weighted_round_robin` balancing policy.

## The report

One message, `xds.data.orca.v3.OrcaLoadReport`:

| Field | Meaning |
|-------|---------|
| `cpu_utilization` | fraction of the CPU in use (may be over 1.0) |
| `mem_utilization` | fraction of memory in use, 0 to 1 |
| `application_utilization` | the application's own measure of how full it is, as a fraction of what it can do (may be over 1.0): *its bottleneck* |
| `rps_fractional` | requests served per second, over all services of the endpoint |
| `eps` | errors per second |
| `utilization` | a map of named resources to a fraction, 0 to 1 |
| `request_cost` | a map of names to an absolute cost of *a request* (bytes stored, rows read) |
| `named_metrics` | a map of names to numbers that the application understands |

(`rps`, an integer, is deprecated.)

## How it travels

* **With every call (per call).** The server puts the report in the **trailing
  metadata** of the call, as the binary header `endpoint-load-metrics-bin`. It
  describes the server as the call ended, and can include costs of that call. There is
  no request for it: the server sends it if it has something to say. It only
  reaches a client that makes calls, so a server that gets no calls from a client
  says nothing to it.
* **Out of band (OOB).** The client calls `xds.service.orca.v3.OpenRcaService/StreamCoreMetrics`
  with a `report_interval`, and the server streams a full snapshot at the start and
  every interval after it, whether or not anything changed. These carry utilization,
  **not** request costs. They keep a client's picture current when it sends little or
  nothing. The server has a minimum interval (the spec's default is **30 s**; a shorter
  request gets the minimum). To change the interval a client ends the call and begins
  another. A client that gets `UNIMPLEMENTED` does not ask that connection again.

## The server

Opt in, as everything that costs something here: **nothing is sent, and the
OOB service is not registered, unless the options ask for it.**

    ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    o.orca = &orca_options;              /* NULL: none of this */

    ProtobufCGrpcOrcaOptions orca_options = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
    orca_options.per_call_reports = true;          /* the trailer, when there is something to say */
    orca_options.oob_service = true;               /* register OpenRcaService */
    orca_options.oob_min_interval_ms = 30000;      /* the floor of what a client may ask for; default 30000 */
    orca_options.builtin_utilization = true;       /* see below; default true once `orca` is set */

### Recording

Two recorders, as A51 has them:

* **The server's** (`protobuf_c_grpc_server_orca(server)`): what is true of the
  server now. `set_cpu_utilization`, `set_mem_utilization`,
  `set_application_utilization`, `set_rps`, `set_eps`, and `set_utilization(name, v)`;
  each has a `clear`. A value stays until it is changed or cleared. It is what the
  OOB stream sends, and what a per-call report starts from. Call it from the loop's
  thread (from any thread if the server is `thread_safe`).
* **The call's** (`protobuf_c_grpc_invocation_orca(call)`, from a handler): costs and
  figures of this call: `record_request_cost(name, v)`, `record_utilization(name, v)`,
  `record_named(name, v)`, and the same setters as above. Recording a name again
  replaces it. It is sent with the call's trailers. **A value of the call overrides
  the server's** for that call.

Out-of-range values are rejected (and counted in `warn` events), not sent: a
fraction above 1 for `mem_utilization` or a named utilization, a negative number.

### What the library knows without being told

With `builtin_utilization` the server fills in what it measures anyway, so that a
program that only turns ORCA on gets reports that mean something:

* **`application_utilization`** is the **greatest of**
  * streams in use over `max_concurrent_streams` (per connection, then the most
    loaded connection; or the total over the limit times connections),
  * bytes queued to send over the connection's limit (`max_connection_buffered_bytes`),
  * calls pending over a limit that the program sets (`orca.max_pending`; unset: not
    counted). A handler pool, a queue, anything the program can bound.
  It is the bottleneck, as the spec means it: the resource that fills first. The
  program may set its own, which replaces this one.
* **`rps_fractional`** and **`eps`** from the calls the server finished (the same
  events as [METRICS.md](METRICS.md)), smoothed over a window (default 10 s). Errors
  are the server-side codes of [HEALTH.md](HEALTH.md), not the caller's mistakes.
* **`cpu_utilization`** is *not* measured by default: the process's CPU time over wall
  time is not a fraction of anything the balancer can compare between hosts. A
  program that has a number (cgroup limits, a container's quota) sets it.

The measurements are the ones that the [health](HEALTH.md) stats window uses: they
are taken once, by a module that both read.

### Cost

A per-call report is one small protobuf in the trailers (tens of bytes), made only if
there is something to put in it. Each OOB subscriber is a timer and a stream. Neither
is on the path of a call that does not use ORCA.

## The client: weighted round robin

A `weighted_round_robin` policy (gRFC A58), next to `pick_first` and `round_robin`
in the [balancer](LOAD_BALANCING.md). The weight of each backend:

    utilization = application_utilization if set, else cpu_utilization
    if (utilization > 0 && rps > 0)
            utilization += eps / rps * error_utilization_penalty
    weight = utilization == 0 ? 0 : rps / utilization

So a backend gets calls in proportion to the work it does per unit of load: one that
is at 50% and serves 100 a second counts for twice one at 50% serving 50. Errors
count as load, so a backend that fails fast is not rewarded for it. The spec's
settings and defaults:

| Setting | Default | Meaning |
|---------|---------|---------|
| `enable_oob_load_report` | off | use the OOB stream instead of the reports of calls |
| `oob_reporting_period` | 10 s | the interval asked for (a server's floor may raise it) |
| `blackout_period` | 10 s | a new backend, or one whose weight went stale, counts as weight 0 until it has reported for this long |
| `weight_expiration_period` | 3 min | with no report for this long the weight is dropped |
| `weight_update_period` | 1 s (not below 100 ms) | how often the picker is rebuilt |
| `error_utilization_penalty` | 1.0 (not negative) | the factor on `eps / rps` |

A backend with no weight yet is still used, with the average weight, so a new
backend gets traffic; if fewer than two have weights, all are equal and it is
`round_robin`. The picker is "earliest deadline first": each backend has a
deadline that moves on by a period inversely proportional to its weight, and the
earliest is picked. It is rebuilt every `weight_update_period` from `READY`
subchannels.

The service config selects it, as for the other policies
([SERVICE_CONFIG.md](SERVICE_CONFIG.md)): `loadBalancingConfig:
[{"weighted_round_robin": {"blackoutPeriod": "10s", ...}}]`.

### What the policy interface needs

Today a policy "is not told when a call ends, only which subchannel it picked"
([LOAD_BALANCING.md](LOAD_BALANCING.md)), and a policy cannot see the trailers
of a call. Both are needed, and are the first of the work:

* a call-finished notice to the policy: the subchannel, the status, and the
  trailing metadata (the per-call report is read there, once, and parsed once, however
  many policies want it);
* a way for a policy to subscribe a subchannel to the OOB stream (start it when the
  subchannel is ready; stop on GOAWAY or loss; back off on errors; not again after
  `UNIMPLEMENTED`; the shortest interval of those that ask, and restart to change it).

Both are also what `least_request` (below) wants.

### Other ways to use the same information

WRR is the one that ORCA was made for, and the one that Envoy and the gRPC clients of
other languages are tested against. There are other uses of the same knowledge, and
the same two additions to the policy interface make them possible:

* **`least_request`** (gRFC A48): "power of two choices": pick two backends at random
  and take the one with fewer calls under way. It needs **no cooperation from the
  server**, only the call-finished notice (to count calls in flight), so it works
  against any server, ORCA or not. It reacts at once, where WRR waits for a report; it
  cannot see what the server's work costs, which WRR can.
* **Custom policies.** `named_metrics` and `utilization` carry what only the
  application knows (a queue, a cache's state); a program's own policy can read them.

Neither replaces WRR if the point is a mixed fleet with Envoy and other languages,
which is why it is wanted anyway; `least_request` is the cheap complement and could be
built first, as it only needs the call-finished notice.

## Order of work

1. The shared measurements (a window of finished calls, streams and bytes against their
   limits), used by [health](HEALTH.md) and by this.
2. The server side: the recorders, the per-call trailer, the OOB service,
   `builtin_utilization`. Tested against a gRPC client of another language, or
   Envoy's own tools, where one is at hand.
3. The two additions to the policy interface (call-finished with trailers; OOB
   subscription).
4. `weighted_round_robin`, and its service-config parsing.
5. `least_request`, if wanted.

## What it is not

* **Not a replacement for health.** A server that is broken says so with health
  (`NOT_SERVING`); ORCA is for *shifting* load, not for taking it away. Both are
  wanted: ORCA moves traffic before anything breaks, and health is the backstop.
* **Not load shedding.** A server that is over its capacity still has to refuse some
  calls itself (`RESOURCE_EXHAUSTED`); ORCA only lets clients send less. (See "Load
  shedding" in [TODO.md](TODO.md).) The utilization it reports is the signal that
  shedding would act on, which is why the two share the measurements.
* **Not authenticated.** The report is whatever the server says. A client that
  trusts it trusts the server not to lie to attract (or avoid) traffic; a balancer in
  front of untrusted backends should not use it.
