# ORCA: telling clients how loaded a server is

**Status:** the server side is implemented (`protobuf-c-grpc-orca.h`, `t/orca.c`; needs protobuf-c 1.5.3, as
the registry does), and so is what a policy is given to use it: the call-finished notice, the call count and the
out-of-band reports (`t/lb-orca.c`). `weighted_round_robin` (`t/wrr.c`) is built on it. It is read from gRFC A51 (custom backend metrics) and A58
(weighted round robin), and from the protos
`xds/data/orca/v3/orca_load_report.proto` and `xds/service/orca/v3/orca.proto`, which are in `orca/` (without
their validation annotations, which do not change the wire format). See [TODO.md](TODO.md), and
[HEALTH.md](HEALTH.md) for the other half.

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

    ProtobufCGrpcOrcaOptions orca = PROTOBUF_C_GRPC_ORCA_OPTIONS_INIT;
    orca.per_call_reports = true;           /* the report goes with the trailers of every call */
    orca.oob_service = true;                /* register OpenRcaService */
    orca.oob_min_interval_ms = 30000;       /* the floor of what a client may ask for; 0 is this */
    orca.builtin_utilization = true;        /* see below; on in the INIT */

    ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
    so.orca = &orca;                        /* NULL: none of this; turns on track_load */
    so.max_pending_calls = 64;              /* optional: the calls under way that count as full */

Without protobuf-c 1.5.3 a server given `orca` is refused (`UNIMPLEMENTED`).

### Recording

Two recorders, as A51 has them:

* **The server's** (`protobuf_c_grpc_server_orca(server)`): what is true of the
  server now. `protobuf_c_grpc_orca_set(orca, metric, v)` with a metric
  (`PROTOBUF_C_GRPC_ORCA_CPU_UTILIZATION`, `_MEM_UTILIZATION`, `_APPLICATION_UTILIZATION`, `_RPS`, `_EPS`),
  `protobuf_c_grpc_orca_set_in(orca, map, name, v)` for the maps (`_UTILIZATION`, `_NAMED`), and
  `_clear()` and `_remove()` to take one back. A value stays until it is changed or cleared. It is what the OOB
  stream sends, and what a per-call report starts from. Any thread.
* **The call's**: `protobuf_c_grpc_invocation_orca_set()` and `..._set_in()` from a handler (any thread, until the
  call's status is decided). The call's maps include `PROTOBUF_C_GRPC_ORCA_REQUEST_COST`, which the server's
  do not. Recording a name again replaces it. It is sent with the call's trailers. **A value of the call overrides
  the server's** for that call.

Values that are not allowed (negative, not a number; above 1 for the memory figure and the `utilization` map) are
refused with `PROTOBUF_C_ERROR_INVALID_ARGUMENT`, and the figure stays as it was.
`protobuf_c_grpc_orca_n_streams()` says how many OOB streams are under way.

### What the library knows without being told

With `builtin_utilization` the server fills in what it measures anyway
([`protobuf_c_grpc_server_get_load()`](../protobuf-c-grpc/protobuf-c-grpc-server.h), the figures that
[health](HEALTH.md) shares), so that a program that only turns ORCA on gets reports that mean something:

* **`application_utilization`** is the **greatest of**
  * streams in use over `max_concurrent_streams` (the fullest connection),
  * bytes queued to send over the connection's limit (`max_connection_buffered_bytes`),
  * calls under way over `max_pending_calls` (when the program set it: a handler pool, a queue, anything it can bound).
  It is the bottleneck, as the spec means it: the resource that fills first. The
  program may set its own, which replaces this one.
* **`rps_fractional`** and **`eps`** from the calls the server finished, over a window (10 s; `load_window_s`). Errors
  are the server's fault (`INTERNAL`, `UNKNOWN`, `UNAVAILABLE`, `DATA_LOSS`, `DEADLINE_EXCEEDED`), not the caller's mistakes.
* **`cpu_utilization`** is *not* measured by default: the process's CPU time over wall
  time is not a fraction of anything the balancer can compare between hosts. A
  program that has a number (cgroup limits, a container's quota) sets it.

(The utilizations are looked at once a second at most, so they may be a second old.)

### Cost

A per-call report is one small protobuf in the trailers (tens of bytes), made only if
`per_call_reports` is on. Each OOB subscriber is a timer and a stream. Neither is on the path of a
call that does not use ORCA, and a server that is not given `orca` has none of it.

## The client: weighted round robin

**Implemented** (`protobuf_c_grpc_lb_policy_weighted_round_robin_new()`, `lb/protobuf-c-grpc-lb-wrr.c`, `t/wrr.c`):
`weighted_round_robin` (gRFC A58), next to `pick_first` and `round_robin` in the [balancer](LOAD_BALANCING.md). The
weight of each backend:

    utilization = application_utilization if set, else cpu_utilization
    if (utilization > 0 && rps > 0)
            utilization += eps / rps * error_utilization_penalty
    weight = utilization == 0 ? 0 : rps / utilization

So a backend gets calls in proportion to the work it does per unit of load: one that
is at 50% and serves 100 a second counts for twice one at 50% serving 50. Errors
count as load, so a backend that fails fast is not rewarded for it. A report that gives no weight (no requests,
no load) leaves the weight as it was. The settings, in `ProtobufCGrpcLbWeightedRoundRobinOptions`
(`PROTOBUF_C_GRPC_LB_WEIGHTED_ROUND_ROBIN_OPTIONS_INIT` has the defaults):

| Setting | Default | Meaning |
|---------|---------|---------|
| `enable_oob_load_report` | off | use the OOB stream instead of the reports of calls (then those are not read) |
| `oob_reporting_period_ms` | 10 s | the interval asked for (a server's floor may raise it) |
| `blackout_period_ms` | 10 s | a new backend, or one whose weight went stale, counts as the average until it has reported for this long |
| `weight_expiration_period_ms` | 3 min | with no report for this long the weight is dropped |
| `weight_update_period_ms` | 1 s (not below 100 ms) | how often the order of the picks is made again from the weights |
| `error_utilization_penalty` | 1.0 (not negative) | the factor on `eps / rps` |

A backend with no weight yet (not heard from, in its blackout, or stale) is still used, with the average
weight of those that have one, so a new backend gets traffic; with fewer than two weights, all are equal and
it is `round_robin`. A subchannel that becomes ready again starts its blackout again. The order of the picks is "earliest deadline
first": each ready backend has a deadline that moves on by the inverse of its weight each time it is picked, and the
earliest is picked. It is made again every `weight_update_period`; a backend whose weight has not changed keeps its
deadline (starting again at random each time would make the shares wander by a pick or two at every rebuild), and one whose weight
changed starts again near the others'. Without protobuf-c 1.5.3 there are no reports, and it is `round_robin`.

The service config selects it, as for the other policies ([SERVICE_CONFIG.md](SERVICE_CONFIG.md)):
`"loadBalancingConfig": [{"weighted_round_robin": {"enableOobLoadReport": true, "blackoutPeriod": "10s", ...}}]`
with `enableOobLoadReport`, `oobReportingPeriod`, `blackoutPeriod`, `weightExpirationPeriod`, `weightUpdatePeriod`
(durations as strings: `"0.5s"`) and `errorUtilizationPenalty`. `protobuf_c_grpc_lb_policy_weighted_round_robin_weight()` says
what weight a subchannel is being given, for metrics and tests.

### What the policy interface needs

Today a policy "is not told when a call ends, only which subchannel it picked"
([LOAD_BALANCING.md](LOAD_BALANCING.md)), and it cannot see the trailers of a call.
Two additions are needed, both optional (a policy that sets neither, such as `pick_first`
and `round_robin`, is unchanged), and they are the first of the client-side work.

#### 1. A call-finished notice

`call_finished(self, subchannel, status, report)`: told when a call that the policy picked a
subchannel for is over. `report` is the call's ORCA report from its trailers, **already
parsed** (once, however many policies want it), or NULL if the server sent none. It is
what weighted round robin reads from the calls, and, with `status`, all that `least_request`
needs (it counts the calls in flight: +1 at `pick`, -1 here).

#### 2. The out-of-band subscription

The per-call report only arrives when a call finishes. A backend that the balancer
has stopped sending to finishes no calls, so nothing arrives, and the balancer's picture of it
goes stale. The **out-of-band (OOB) stream** fixes that: the client keeps a long-lived call
`OpenRcaService/StreamCoreMetrics` open to each backend, and the backend pushes a fresh report
every interval whether or not it has calls (the server side is `oob_service`, above).

That call is not something a policy can run for itself, because it has to live and die with the
subchannel. So the library runs it, for a policy that asks:

* **Asking.** The policy sets `oob_interval_ms` (a field of the policy, which it may change at any time; 0 stops).
  Nothing is opened for a policy that does not ask.
* **One stream for each subchannel**, opened when the subchannel is `READY`, and ended when it is
  lost or the server sends GOAWAY (it is then opened again on the next connection).
* **Failures.** Other errors are retried with exponential backoff (1 s to 2 minutes), which starts again after any
  report has arrived. `UNIMPLEMENTED` means the backend does not offer ORCA: **not asked again on that
  connection**.
* **The interval.** The server may raise it to its own minimum (30 s unless it was set). To change the interval the library
  ends the call and starts another.
* **Delivery.** Each report is given to the policy as `oob_report(self, subchannel, report)`, which also says which
  subchannel it is from, so that the policy can keep a weight for each.

A report from either source updates the same weight, so a policy does not care which one it was: a backend that is busy with
calls is heard from through them, and an idle one through the stream.

(Two policies cannot ask at once: a client has one policy. If that changes, the shortest interval is the one to use.)

#### How it is tested

`t/lb-orca.c`: a small policy of the test's own, two servers with the `orca` option and one without. It is told of each
call's end with the status and the server's figure; hears the idle backends at its interval, each in its own figures;
counts calls under way; changes its interval (the streams start again) and stops asking (none are left, and no report comes);
a server without ORCA is asked once on a connection (`UNIMPLEMENTED`) and not again; and the stream is made again when a
new server takes the place of one that went. Not covered: that the backoff starts again after a report.

### Other ways to use the same information

WRR is the one that ORCA was made for, and the one that Envoy and the gRPC clients of
other languages are tested against. There are other uses of the same knowledge, and
the same two additions to the policy interface make them possible:

* **`least_request`** (gRFC A48, **implemented**: `protobuf_c_grpc_lb_policy_least_request_new()`,
  `t/least-request.c`): "power of two choices": draw `choiceCount` (2 by default, 10 at most) of the
  ready backends at random and take the one with the fewest calls under way. It needs **no cooperation from the
  server**, only the count of calls under way, so it works against any server, ORCA or not. It reacts at once, where WRR
  waits for a report; it cannot see what the server's work costs, which WRR can.
* **Custom policies.** `named_metrics` and `utilization` carry what only the
  application knows (a queue, a cache's state); a program's own policy can read them.

`least_request` does not replace WRR if the point is a mixed fleet with Envoy and other languages, which is why both are
there; it is the cheap complement, and the one to use against backends that do not report.

## Order of work

1. The shared measurements (a window of finished calls, streams and bytes against their
   limits), used by [health](HEALTH.md) and by this.
2. The server side: the recorders, the per-call trailer, the OOB service,
   `builtin_utilization`. Tested against a gRPC client of another language, or
   Envoy's own tools, where one is at hand.
3. The two additions to the policy interface (call-finished with trailers; OOB
   subscription).
4. `weighted_round_robin`, and its service-config parsing.
5. `least_request` (done).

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
