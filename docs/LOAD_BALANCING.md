# Client-side load balancing

`libprotobuf-c-grpc-lb` (`protobuf-c-grpc/protobuf-c-grpc-lb.h`) makes a client
that talks to **several servers**: the addresses come from a *resolver* (a fixed
list, or a DNS name that is looked up again and again), and each call goes to the
connection that a *policy* picks (`pick_first`, `round_robin`, or your own).

It is the same client as `protobuf_c_grpc_client_new()` makes, with the same
services, callers, observers, statistics and options; only where its calls go is
different. A program that has a balancer of its own (a proxy, a service mesh,
Kubernetes' `Service`, an L4 balancer) does not need any of this: see
[When you do not need it](#when-you-do-not-need-it).

For a short guide to setting up DNS round-robin, see
[GUIDES_FOR_C.md](GUIDES_FOR_C.md#load-balancing); this file describes how it is
made and what it promises.

- [The parts](#the-parts)
- [Which address is which](#which-address-is-which)
- [Resolvers](#resolvers): static, DNS, and writing one
- [Policies](#policies): `pick_first`, `round_robin`, and writing one
- [What a call sees](#what-a-call-sees)
- [Watching it](#watching-it)
- [Threads](#threads)
- [What it does not do](#what-it-does-not-do)
- [How it is built](#how-it-is-built)

## When you do not need it

* A proxy or service mesh in front of the servers: give the client its address,
  with `protobuf_c_grpc_client_new()`.
* An L4 balancer (a cloud load balancer, `kube-proxy`, IPVS) spreads
  *connections*, not calls. A client that keeps one HTTP/2 connection stays on one
  server for as long as it lives. That is what client-side balancing is for, or
  for a server's `max_connection_age_ms`, which makes clients reconnect.
* DNS that returns one address (or whose first address is a good one) with
  `pick_first`: this is what `protobuf_c_grpc_client_new()` does already.

## The parts

```
  resolver ──── the whole list, again whenever it changes ───▶ balancer ───▶ policy
     ▲                                                          │   ▲          │
     │ resolve_now()                                            │   └─ pick() ─┘
     │ (a connection failed)                                    ▼
     └──────────────────────────────────────────────  subchannel A, B, C ...
                                                      (connect, backoff, GOAWAY, keepalive)
  client ── "a connection for this call" ──▶ balancer ──▶ the subchannel the policy picked
```

* **Client.** Takes calls, as always. To start a call it asks its *provider* for
  a connection; with `protobuf_c_grpc_client_new()` the provider is its own single
  subchannel, and with `protobuf_c_grpc_lb_client_new()` it is the balancer.
* **Subchannel** (`protobuf-c-grpc-subchannel.[ch]`, in the core library). One
  address's connection and everything that goes with it: connecting with a
  timeout, the backoff after a failure, the connection being ready, GOAWAY, idle
  and keepalive handling. A subchannel is `IDLE`, `CONNECTING`, `READY` or
  `BACKOFF`, and finally `GONE`. It connects when a call needs it, and again, after
  the backoff, when it fails.
* **Resolver.** Finds the addresses. It tells the balancer the **whole list**
  whenever it knows it, and again whenever it changes. It does not say what changed.
* **Policy.** Chooses the subchannel of each call, from the list the balancer
  gives it.
* **Balancer** (`lb/protobuf-c-grpc-lb.c`). Joins the three: compares each new
  list with the one before, keeps the subchannels of the addresses that are still
  there, makes new ones, retires those that left, and gives the policy the list.

## Which address is which

The balancer compares addresses by **host, port and TLS name**: two addresses of
a list are the same if they have all three. An IPv4 or IPv6 literal is compared by
its canonical form (`::1` and `0:0:0:0:0:0:0:1` are the same address); a host name is compared without regard to case. A list with
an address twice is the list with it once.

When a list arrives:

| the address is | what happens |
|---|---|
| in the old list and the new | its subchannel stays, with its connection (and its backoff). Nothing reconnects. |
| only in the new list | a subchannel is made; it connects when the policy picks it (or, for `round_robin`, at the first call) |
| only in the old list | the subchannel is *retired*: it gets no new calls, the calls on it finish, and its connection is closed once they are done |

The order of the list is kept and given to the policy, which may use it (the
first address is the best, for `pick_first`). A change of order alone reconnects
nothing.

`weight` of an address is kept for the policies that will use it; none does.

## Resolvers

```c
struct ProtobufCGrpcLbResolver {
    const char *target;                       /* for the metrics label; may be NULL */
    int  (*start)(self, io, watcher);         /* begin telling the watcher; 0 or -1 */
    void (*resolve_now)(self);                /* optional: look again now */
    void (*destroy)(self);                    /* stop and free */
};
```

A resolver reports to the *watcher* that `start` gave it:

* `protobuf_c_grpc_lb_watcher_update(watcher, n, addresses)`: **all** the addresses
  now (copied; the call may be made from any depth of your own callbacks, on the
  loop thread). An empty list is a list: calls fail until there is another.
* `protobuf_c_grpc_lb_watcher_error(watcher, code, message)`: it could not find
  out. The addresses that there were stay in use. (Told to observers as an
  `lb_resolve_failed` event.)

The client owns the resolver from the moment that `protobuf_c_grpc_lb_client_new()`
succeeds (it is destroyed with the client). If that function fails, nothing was
taken: free the resolver and the policy yourself.

### Static

```c
ProtobufCGrpcLbAddress addrs[] = { { "10.0.0.1", 50051 }, { "10.0.0.2", 50051 } };
ProtobufCGrpcLbResolver *r = protobuf_c_grpc_lb_resolver_static_new(2, addrs);
```

A fixed list (copied). `protobuf_c_grpc_lb_resolver_static_set(r, n, addrs)`
replaces it later, on the loop thread: that is how a program with its own source of
addresses (a service registry's callback, a file that it watches, a config reload)
feeds the balancer. Nothing needs to be written to give it that: the balancer
diffs the new list against the old.

### DNS

```c
ProtobufCGrpcLbResolverDnsOptions d = PROTOBUF_C_GRPC_LB_RESOLVER_DNS_OPTIONS_INIT;
d.host = "greeter.example.com";
d.port = 50051;
ProtobufCGrpcLbResolver *r = protobuf_c_grpc_lb_resolver_dns_new(&d);
```

Looks up all the A and AAAA records of `host` with `getaddrinfo()`, as the
system's own programs see them (so `/etc/hosts`, search domains and mDNS are as
usual). Each address becomes `ip:port`, in the order that `getaddrinfo()` gave
them, without repeats.

| option | meaning | default (`..._INIT`) |
|---|---|---|
| `host` | the name to look up (an IP address is no lookup) | required |
| `port` | the port that the addresses are given | 0 |
| `refresh_ms` | the time between lookups | 30000 |
| `first_wait_ms` | how long the creation of the client waits for the first lookup; 0: not at all | 5000 |
| `resolve_now_interval_ms` | the least time between two lookups that the client asks for; 0: no limit | 5000 |

* **How it looks up.** `getaddrinfo()` blocks, so each lookup runs on a thread of
  its own (a detached `pthread`, one at a time) and the answer is posted to the
  loop. The loop is never blocked, and the I/O adapters are given IP literals, so
  they have nothing to resolve (the `poll`, `epoll`, `uring` and `dispatch` adapters
  would block the loop on a name). It needs an I/O system with `post`, `ref` and
  `destroy`: `poll`, `epoll`, `uv`, GLib and `uring` have them; `dispatch` has no
  `post`, so with it `protobuf_c_grpc_lb_client_new()` fails (a static resolver works).
* **The first lookup is waited for.** With no list yet, the first call of the client
  would fail. So `protobuf_c_grpc_lb_client_new()` waits up to `first_wait_ms` for the
  first answer (blocking the thread that makes the client, normally at start-up). If it
  is late, or fails, the client is made anyway, and the answer arrives through the loop
  as the later ones do; calls made until then fail with `UNAVAILABLE`.
* **Refreshing.** A list is asked for again every `refresh_ms`, and also when a
  connection fails or is lost (the balancer calls the resolver's `resolve_now`), but
  not within `resolve_now_interval_ms` of the last lookup, and not while one is
  running. DNS has no time to live that `getaddrinfo()` reports, hence the fixed
  period.
* **When it fails.** The old list stays in use, the failure is told to the observers
  (`lb_resolve_failed`), and it is tried again after a backoff, which starts at one
  second and grows up to `refresh_ms`.
* **TLS.** The addresses carry the DNS name as their TLS name (unless `host` is
  an IP address), so the certificate is verified against the name, not the IP.
* **Freeing the client.** The client does not wait for a lookup that is running. The
  lookup holds a reference on the I/O system until it has posted its answer, so the
  loop must run once more to let it finish.

### Writing one

A resolver is a struct with the three functions (a Kubernetes endpoints watcher,
Consul, etcd, a file). A sketch of one that reads a file every few seconds:

```c
typedef struct {
    ProtobufCGrpcLbResolver base;            /* first */
    ProtobufCGrpcLbWatcher *watcher;
    ProtobufCGrpcIoSystem *io;
    void *timer;
} FileResolver;

static void on_timer(void *arg)
{
    FileResolver *r = arg;
    ProtobufCGrpcLbAddress addrs[64];
    size_t n = read_addresses("addresses.txt", addrs, 64);   /* yours */
    protobuf_c_grpc_lb_watcher_update(r->watcher, n, addrs);  /* all of them */
    r->io->timer_start(r->io, r->timer, 5000);
}

static int file_start(ProtobufCGrpcLbResolver *self, ProtobufCGrpcIoSystem *io,
                      ProtobufCGrpcLbWatcher *watcher)
{
    FileResolver *r = (FileResolver *) self;
    r->io = io; r->watcher = watcher;
    r->timer = io->timer_new(io, on_timer, r);
    on_timer(r);                                 /* a first list at once, if you can */
    return 0;
}
```

The rules:

* Call the watcher **on the loop thread** (from a timer, a socket callback, or a
  function that you `post()` to the loop). A thread of your own must hand its result
  over with `io->post()`.
* Give the first list before `start` returns if you can: it is what lets the first call
  work. If you cannot, calls made before it fail `UNAVAILABLE`.
* `destroy` stops everything and must not call the watcher afterwards.
* Set `target` ("dns:///host:port", "static:..."), which is the `grpc.target` label of
  the metrics; or leave it NULL ("lb:").

## Policies

```c
struct ProtobufCGrpcLbPolicy {
    const char *name;
    void (*update)(self, subchannels, n);     /* the list, in the resolver's order */
    ProtobufCGrpcLbSubchannel *(*pick)(self); /* the subchannel for a new call, or NULL */
    void (*destroy)(self);
};
```

* `update` is given the subchannels of the current list, in order. Those that were
  there before are the same objects. The array is valid until the next `update`.
* `pick` is called for every call. Return the subchannel for it, or NULL, which
  fails the call `UNAVAILABLE`. A subchannel that is `IDLE` is connected by being
  picked; a call given to one that is `CONNECTING` waits for it.
* Look at a subchannel with `protobuf_c_grpc_lb_subchannel_state()` and
  `..._address()`; start connecting one that is idle, without a call, with
  `protobuf_c_grpc_lb_subchannel_connect()`.

### `pick_first`

`protobuf_c_grpc_lb_policy_pick_first_new()`. Uses the first address of the list that
is not backing off, and **keeps using it** for as long as it stays in the list and
does not fail. If it fails (it goes to `BACKOFF`), the next address that is not
backing off is used. (gRPC's `pick_first`.) One connection; the others wait. This is
the right policy for a name with a primary and spares.

### `round_robin`

`protobuf_c_grpc_lb_policy_round_robin_new()`. Spreads calls over **all** the
addresses, one after the other, in the order of the list, skipping those that are not
ready. (gRPC's `round_robin`.)

* The first call connects **every** subchannel (so that the others are ready by the
  time that they are wanted).
* Calls go to the subchannels that are `READY`, in turn. One that is lost is skipped
  until it is ready again; an address that leaves the list leaves the turns.
* While none is ready, a call waits on one that is `CONNECTING`. If every subchannel is
  backing off, the call fails `UNAVAILABLE`.

It balances *calls*, so a long-lived stream stays where it started. It does not know
how loaded a server is.

### `least_request`

`protobuf_c_grpc_lb_policy_least_request_new(&options)`. For each call, `choice_count` (2 to 10; 2 by default) of
the ready subchannels are drawn at random, and the call goes to the one with the fewest calls under way (the first
drawn, if they are equal): "the power of two choices". A backend that calls pile up on gets fewer, and it needs
nothing from the backend, so it works against any server. (gRPC's `least_request`, gRFC A48; in a service config
`least_request_experimental` with `choiceCount`.) While none is ready it waits for one that is connecting, as `round_robin`
does.

### `weighted_round_robin`

`protobuf_c_grpc_lb_policy_weighted_round_robin_new(&options)`. Like `round_robin`, but each ready subchannel gets a share
that follows the weight that its backend's [ORCA](ORCA.md) reports give it (the requests it serves a second over how loaded it
is), so a busy backend gets less than an idle one and a failing one less than a working one. The reports come with the
calls or, with `enable_oob_load_report`, from a stream that the client keeps to each backend, which also reaches those that get
no calls. A backend that has not reported yet is given the average. The backends need the `orca` server option. (gRPC's
`weighted_round_robin`, gRFC A58; the settings and the formula are in [ORCA.md](ORCA.md#the-client-weighted-round-robin).)

### Writing one

The structure is that of `round_robin` (`lb/protobuf-c-grpc-lb.c`, about 60 lines):
keep the array in `update`, choose in `pick`.

### Knowing how loaded a backend is

A policy that spreads calls by load needs more than `pick`. Three optional parts of the
policy give it that; a policy that leaves them out is as it was.

* **`protobuf_c_grpc_lb_subchannel_n_calls(subchannel)`**: the calls under way on the subchannel's
  connections. (What a `least_request` policy compares: take the one of two with fewer.)
* **`call_finished(self, subchannel, status, report)`**: told when a call is over, once for each *attempt*
  (a retried call is told for every attempt, with that attempt's status). `report` is the backend's
  [ORCA](ORCA.md) report from the call's trailers (`endpoint-load-metrics-bin`), parsed, or NULL if there
  was none; include `xds/data/orca/v3/orca_load_report.pb-c.h` to read it. It is valid during the call only.
* **`oob_interval_ms`** and **`oob_report(self, subchannel, report)`**: a policy that sets the interval gets a
  report from every ready subchannel that many milliseconds apart (or more: a server has its own minimum), even
  from those that get no calls. The client keeps one
  `OpenRcaService/StreamCoreMetrics` call to each ready subchannel: it is made when the subchannel is ready, made
  again (after a backoff of 1 s, doubling to 2 minutes, starting again once a report has arrived) if it fails or the
  connection is lost, and not made again on a connection whose server says `UNIMPLEMENTED`. A policy may change
  `oob_interval_ms` at any time: the streams are started again with the new one; 0 ends them. These calls are
  not counted by `n_calls` and not told to `call_finished`. The client works on them at the iterations of the loop.

None of these needs protobuf-c 1.5.3, but the reports do: older, `report` is always NULL and no
stream is made.

## What a call sees

* The client's `host` is **the name of the service**, not a server: it is what the
  client calls itself, in `:authority` (as `host:port`, or whatever `authority` says)
  and as the name of TLS sessions (`server_name`). Set `port` to the service's port, or
  set `authority`; it is not where to connect.
* A call with no address to go to fails `UNAVAILABLE`, and its message says why:
  `name resolution has not finished: no addresses yet` (before the first list),
  `name resolution failed: looking up greeter.example.com: <the resolver's words>` (the
  resolver reported a failure, and has no list yet), `name resolution found no
  addresses` (the list is empty), and, if there are addresses and all of them are backing
  off, the last connection failure (`could not connect to 10.0.0.1:50051: ... (backing off)`).
* A call that has been given a connection stays on it. A subchannel that goes away
  (its address left the list) finishes the calls it has, and then closes.
* A subchannel that the server has told to wind down (GOAWAY) or that has been idle
  too long is replaced by a new connection to the same address, as with a plain client.
* Everything else (deadlines, cancellation, compression, validators, authentication,
  statistics) is the client's, as usual, and the same for every address.

## Watching it

These events (see [EVENTS.md](EVENTS.md)) are told to the client's observers:

| event | when |
|---|---|
| `subchannel_state` | a subchannel changed state: `idle`, `connecting`, `ready`, `backoff`, `gone`; `address`, and the `conn_id` of the attempt |
| `lb_addresses` | a list came: `n_addresses`, how many are new, how many left |
| `lb_resolve_failed` | the resolver could not find out: `message` |

and the events of connections and calls carry `address` (`host:port`), so a log can say
which server a call went to or which connection failed.

`protobuf_c_grpc_client_get_stats()` has, for a balancing client, the subchannels now
in each state, the addresses of the last list, and the counts of lists and of failed
lookups; Prometheus has `grpc_client_subchannels{state="…"}`,
`grpc_client_lb_addresses`, `grpc_client_lb_updates_total` and
`grpc_client_lb_resolve_failures_total` (see [METRICS.md](METRICS.md)). Addresses are not
used as labels: for pods they would be unbounded; they are in the logs.

`protobuf_c_grpc_lb_client_n_subchannels()` and `protobuf_c_grpc_lb_client_subchannel()`
let a program look at the current ones (a status page, a test).

## Threads

The balancer, the policies and the resolvers all run on **the loop's thread**, as the
client does. The exception is the DNS resolver's lookups, which are done on helper
threads and handed over with `post()`. Nothing that you write for a resolver or a
policy needs a lock if it is only touched from the loop.

The client options `thread_safe` is not tested with a balancing client.

## What it does not do

* **Service config.** No per-method retry, timeout or wait-for-ready policy from a
  service config, and no `grpclb`/xDS: only what the options say.
* **Health checking.** A subchannel that is connected is ready, whether or not the
  server is serving. There is no client-side health check (the health service is the
  program's to implement).
* **Static weights.** `ProtobufCGrpcLbAddress::weight` is stored and not used (`weighted_round_robin` weighs by what the backends report).
* **A Kubernetes resolver.** Write one (it is a watch, a list and a call of the watcher).
* **Queueing before the first list.** A resolver that cannot give a list at `start()` and
  whose first answer is late leaves the first calls failing `UNAVAILABLE`; the DNS
  resolver avoids this by waiting.
* **Subsetting and outlier detection.** None.

## How it is built

| file | what |
|---|---|
| `protobuf-c-grpc/protobuf-c-grpc-lb.h` | the public API |
| `lb/protobuf-c-grpc-lb.c` | the balancer: the diff of lists, the provider the client calls, `pick_first` and `round_robin` |
| `lb/protobuf-c-grpc-lb-static.c`, `lb/protobuf-c-grpc-lb-dns.c` | the resolvers |
| `protobuf-c-grpc/protobuf-c-grpc-subchannel.[ch]` | **in the core**: the subchannel, which the client's own connection code was moved into |
| `t/lb.c` | the tests |

The core library pays for balancing only with the subchannel, which a plain client
needs anyway: the client has one `ClientProvider` (`acquire`, `flush`, `shutdown`, `busy`,
`last_failure`, `unavailable_reason`, `destroy`), by default its own subchannel, and
`protobuf_c_grpc__client_new_with_provider()` makes a client with another. A program that
does not link `-lprotobuf-c-grpc-lb` does not have any of the balancer (the stripped client
program of the size check grew by 648 bytes, 0.17%, for the move).

Build and link: the library is `protobuf-c-grpc-lb` (CMake target and pkg-config module
`libprotobuf-c-grpc-lb`), without dependencies of its own; CMake option `WITH_LB`
(default on).

The tests (`t/lb.c`, on the `poll` backend) run two servers and check: the first
address is used; a list in another order reconnects nothing; duplicates collapse; an
address that leaves stops getting calls and one that returns gets a new connection; an
empty list fails calls; `round_robin` alternates and drops a removed address; the DNS
resolver waits for its first lookup, refreshes by its timer, retries after a failed
lookup, and asks again when a connection is lost (and not too soon); the events and
statistics of all of it.
