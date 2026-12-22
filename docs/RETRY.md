# Retries and hedging: design note

Status: built, for a call that has one request: the policy object
(`protobuf-c-grpc-retry.h`) and the policies in the options of `add_service()` and
in a caller, transparent retry of a refused stream, retry after a listed status with
the wait between attempts, throttling (off by default), hedging, and the events and
metrics of attempts and of the call. Not built: server pushback, retry of streams of
requests, and the load balancer's outlier detection. The events `call_started` and
`call_ended`, and the attempt metrics, are those of attempts (with an `attempt`
number), and `call_finished` and `grpc.client.call.duration` those of the call; `call_retry` tells of each retry,
transparent retry, hedge and wait for a connection, and `call_finished` and the A96 metrics
(`grpc.client.call.retries`, `.transparent_retries`, `.hedges`, `.retry_delay`) count them. It
follows gRPC's retry design,
[gRFC A6](https://github.com/grpc/proposal/blob/master/A6-client-retries.md),
where it can.

## Summary

* Everything is **off by default and costs nothing then**: with no retry
  policy, a call goes as it does today and no bytes are kept.
* A **retry policy** is a shared, reference-counted object. It asks for
  **transparent retry only** (calls that no server processed), or for retries,
  or, with `allow_hedging`, for hedged attempts.
* Retrying is a layer above today's call. Each attempt is an ordinary call.
* The load balancer's handling of struggling servers comes first: see
  "Before this".
* The layer keeps the packed request until the call is **committed** to one
  attempt. After that there is one call, and nothing more is retried.

## Words

* **Call:** what the program makes: one set of callbacks, one ID, one deadline,
  one outcome.
* **Attempt:** one HTTP/2 stream made for a call.
* **Committed:** an attempt has won. The others are cancelled, the kept bytes
  are freed, and its outcome is the call's.

## When a call is committed

* An attempt's **response headers** arrive. Its messages and status are the
  call's from then on, whatever they are.
* An attempt ends in a way that is not retried: success, a code that the policy
  does not list, or no attempts left.
* The kept request bytes pass the buffer limit (streams of requests).

A response that is only a status ("trailers-only") with a retryable or
non-fatal code does **not** commit. Otherwise one quick `UNAVAILABLE` would
cancel the attempts that might succeed.

The program sees nothing of the attempts that lost: no headers, no messages, no
status.

## Transparent retry

For a call that the server's application cannot have seen:

| What happened | Retried |
|---|---|
| The server refused the stream (`REFUSED_STREAM`), or sent `GOAWAY` naming an earlier stream | once, at once |
| The request never left the client (no connection, stream not opened) | not: see below |

A request that never left the client because there is no connection fails at
once, as it does without a policy. Retrying it until the deadline would make
every call wait for a server that is down, whatever its deadline, or for ever if
it has none: that is a different thing, gRPC's "wait for ready", which a call
asks for by itself (`wait_for_ready`: see the guide, "Wait-for-Ready") and which
counts for no policy. It is `NOT_SENT` in `ProtobufCGrpcCallStatus::unprocessed`,
so that a program can tell.

It is safe for any method, and every policy does it. A policy can ask for
nothing else (`transparent_only`). It does not count towards `max_attempts`.
The second attempt is made as soon as the first has ended, on the connection that
the client has then (a new one, after a `GOAWAY`); if there is none, the first
attempt's end is the call's.
Like any retrying it keeps the request until the response headers, as a refusal
can come at any time before them.

Done: `ProtobufCGrpcCallStatus::unprocessed` says so, as `NOT_SENT` (the request
never left the client) or `REFUSED` (the server refused the stream, or sent a
`GOAWAY` that names an earlier one; the HTTP/2 library does not close such
streams, so the connection's `shutdown_cb` ends their calls).

## The retry policy

One object holds everything, made from an options struct. It does not change
once made, so calls, methods, services and clients can share it, on any thread.

```c
typedef struct ProtobufCGrpcRetryPolicyOptions {
	size_t struct_size;
	bool transparent_only;		/* the rest below is then not used */
	unsigned max_attempts;		/* the first included */
	uint32_t retryable_codes;	/* bits: 1u << PROTOBUF_C_ERROR_... */
	size_t buffer_limit;		/* bytes of requests kept; 0: 256 KiB */

	/* between retries (not used when hedging) */
	uint64_t initial_backoff_ms;
	uint64_t max_backoff_ms;
	double backoff_multiplier;

	/* hedging: attempts that run at the same time */
	bool allow_hedging;
	uint64_t hedging_delay_ms;	/* between their starts; 0: all at once */
} ProtobufCGrpcRetryPolicyOptions;

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_retry_policy_new(const ProtobufCGrpcRetryPolicyOptions *options);
/* and _try_new(options, error), as for the other constructors */
ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_retry_policy_ref(ProtobufCGrpcRetryPolicy *policy);
void protobuf_c_grpc_retry_policy_unref(ProtobufCGrpcRetryPolicy *policy);
```

Whoever is given a policy takes a reference, so the program can drop its own as
soon as it has handed it over.

**Retry.** After a failure with a listed code, wait a random share of the
backoff (which starts at `initial_backoff_ms` and grows by the multiplier up to
`max_backoff_ms`), then try again.

**Hedging** (`allow_hedging`). Start an attempt every `hedging_delay_ms` while
none has won. A failure with a listed code starts the next at once; any other
ends the call and cancels the rest. A hedged request may run on several servers
even when nothing fails, and cancelling does not undo it.

A policy with retries or hedging is only for methods that are safe to repeat;
the library cannot tell which those are.

**Throttling.** Off by default. A client counts tokens if its options have a
`retry_max_tokens` above 0 (and a positive `retry_token_ratio`): it starts with
that many; an attempt of a call that has a policy takes one when it ends with a
status that the policy lists, and gives back `retry_token_ratio` when it ends OK
(never above `retry_max_tokens`, or below 0). No attempt is made after a wait while
the count is at half or less. This stops retries from multiplying the load on a
server that is already failing. A refused stream, tried again at once, is not
counted and not held back.

**Deadline.** One for the call, over all its attempts and the waits between
them. Each attempt sends what is left as `grpc-timeout`.

## Where a policy is given

**To a service**, in the options of the client's `add_service()`: one policy for
all the methods, or one for each method. The options exist, with `path`; these
members are added to them.

```c
typedef struct ProtobufCGrpcClientAddServiceOptions {
	size_t struct_size;
	const char *path;	/* as now */
	/* a policy for every method ... */
	ProtobufCGrpcRetryPolicy *retry;
	/* ... or by method, in the order of the service's descriptor;
	 * NULL entries are not retried.  Set one of the two. */
	size_t n_method_retries;
	ProtobufCGrpcRetryPolicy *const *method_retries;
} ProtobufCGrpcClientAddServiceOptions;

svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor,
                                         &options);	/* or NULL */
```

**To a caller**, which overrides the handle's for the calls made through it:

```c
ProtobufCGrpcClientCaller caller;

protobuf_c_grpc_client_caller_init(&caller, svc);
caller.retry = policy;	/* NULL: the handle's */
example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);
```

To make one call without the handle's policy, a caller is given a policy with
`max_attempts` 1 (it still has the transparent retry of a refused stream). A call
takes a reference to the policy as it is made, also when it is handed to the loop
from another thread, so the program may drop its own at once. There is no default
for a whole client. A sync client's caller has the same member.

## Kind of method

| Method | Retry | Hedging |
|---|---|---|
| Unary | yes | yes |
| Server streaming | yes, until headers | yes, until headers |
| Client or bidirectional streaming | later, up to `buffer_limit` | no |

A server-streaming call has one request, so retrying or hedging it is as cheap as
a unary one, and the commit point is the same: the first attempt to receive
response headers wins, and the others are cancelled. Hedging helps the time to
headers, not the time to the first message: a server that sends its headers
early commits the first attempt at once, and no hedge is started.

A stream of requests has to be kept message by message; past the limit the call
is committed to the attempt it is on. We propose to leave request streams out
until there is a use for them.

## The request bytes

The request is packed once, when the call is made, so the program may free its
message at once, as now. The packed bytes are kept in one buffer that the
attempts share: an attempt takes them as bytes (`request_bytes` of the internal
call target), so a message is not packed again, only framed, which copies it
into the attempt's output until that has gone out. The buffer is freed when the
call is committed, or when every attempt that can still be made has sent it.

Compression is chosen per attempt, as two servers may accept different
algorithms, so what is kept is uncompressed.

## The layer and the call

The layer owns the program's callbacks, the public call ID, the deadline, the
timers and the kept bytes (it is the `ClientCall`). An attempt is a
`CallAttempt`, the client's stream, with the layer's own callbacks. The stream
needed two things, which it now has:

1. To send bytes that are already packed, and shared.
2. To say that no server processed it.

It already tells the layer when headers arrive and whether they are
trailers-only.

## What else it touches

* **Cancel and IDs.** `protobuf_c_grpc_client_call_cancel()` takes the call's ID
  and cancels every attempt and timer. `begin_call` runs once. Attempts are not
  visible by ID.
* **Validators** run once, on the call, not on each attempt.
* **Credentials** are asked for each attempt, as for any call, with the call's
  ID.
* **Events and metrics.** Each attempt is reported as calls are now, with a new
  `attempt` number in `ProtobufCGrpcEvent`.
  `grpc.client.attempt.*` then mean what they say.
  `grpc.client.call.duration` needs an event for the call itself, as today it
  takes one attempt to be one call. Retries delayed by a backoff are to be
  counted from the first attempt.
* **Server.** It sees `grpc-previous-rpc-attempts` among the request headers,
  which the library adds from the second attempt on.
* **Load balancing.** Each attempt is picked anew. `round_robin` spreads hedges
  over servers; `pick_first` sends them all to one.
* **Sync clients** get the same through their callers.

## Before this

The load balancer should first get better at servers that are struggling:
today it picks among the connections that are ready, however they are doing.
Retries and hedges add load, and should not add it to a server that is in
trouble.

## Stages

Sizes are rough, tests included.

1. The policy object, the policies in `add_service()`'s options, the layer, and
   `transparent_only`: 600 to 900 lines.
2. Retry for unary and server-streaming methods, with throttling and the
   events: 700 to 1,000 lines.
3. `allow_hedging`: a few hundred more.
4. Later: server pushback, and retry of request streams.

Each can ship alone.

**Pushback**, when it comes: a server answers with the trailer
`grpc-retry-pushback-ms`, a number to wait that long instead of the backoff, a
negative or unreadable one not to try again. A server needs a function to send
it, as `set_trailers` refuses names that start with `grpc-`, and the client's
attempt has to hand it to the layer.

## Not proposed

* Service config (the JSON form of these policies). The structs come first; see
  [TODO.md](TODO.md).
* Choosing a different server for each hedge. gRPC does not either.
* Retrying after headers, or resuming a stream part way: the application knows
  what it has had, the library does not know what that meant.

## Open questions

1. Should hedging be part of the retry policy? As one object there is one thing
   to share and to set per method. The cost: a policy shared by many methods
   turns hedging on for all of them, and some members mean nothing in one mode
   or the other.
