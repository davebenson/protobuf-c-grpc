# Retries and hedging: design note

Status: proposed. Nothing here is implemented. It follows gRPC's retry design,
[gRFC A6](https://github.com/grpc/proposal/blob/master/A6-client-retries.md),
where it can.

## Summary

* Three things, in order of risk: **transparent retry** of calls that no server
  processed (on by default), **retry** under a policy, and **hedging** under a
  policy (both off unless a policy is given).
* They are a layer above today's call. Each attempt is an ordinary call, and a
  call that cannot be retried does not go through the layer.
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
| The request never left the client (no connection, stream not opened) | until the deadline, subject to the connection's backoff |
| The server refused the stream (`REFUSED_STREAM`), or sent `GOAWAY` naming an earlier stream | once, at once |

It needs no policy and is safe for any method. It is on by default; a client
option turns it off. It does not count towards a policy's `max_attempts`.

What is missing for it: `shutdown_cb` ignores the last stream ID of a `GOAWAY`,
and a call does not record whether its request was written.

## Policies

```c
typedef struct ProtobufCGrpcRetryPolicy {
	size_t struct_size;
	unsigned max_attempts;		/* the first included; at most 5 */
	uint64_t initial_backoff_ms;
	uint64_t max_backoff_ms;
	double backoff_multiplier;
	uint32_t retryable_codes;	/* bits: 1u << PROTOBUF_C_ERROR_... */
	size_t buffer_limit;		/* bytes of requests kept; 0: 256 KiB */
} ProtobufCGrpcRetryPolicy;

typedef struct ProtobufCGrpcHedgingPolicy {
	size_t struct_size;
	unsigned max_attempts;		/* the first included; at most 5 */
	uint64_t delay_ms;		/* between attempts; 0: all at once */
	uint32_t non_fatal_codes;	/* bits, as above */
} ProtobufCGrpcHedgingPolicy;
```

They are members of the client's caller, next to its timeout; at most one of the
two may be set. The call copies what it needs, as it does the rest of a caller.

```c
ProtobufCGrpcClientCaller caller;

protobuf_c_grpc_client_caller_init(&caller, service);
caller.retry = &retry;
example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, data);
```

**Retry.** After a failure with a listed code, wait a random share of the
backoff (which starts at `initial_backoff_ms` and grows by the multiplier up to
`max_backoff_ms`), then try again.

**Hedging.** Start an attempt every `delay_ms` while none has won. A non-fatal
failure starts the next at once. Any other failure ends the call and cancels the
rest. With `delay_ms` 0 all are sent together.

A hedged request may run on several servers, and cancelling does not undo it.
Retry and hedging policies are only for methods that are safe to repeat; the
library cannot tell which those are.

**Pushback.** A server may answer with the trailer `grpc-retry-pushback-ms`: a
number to wait that long instead, a negative or unreadable one not to try again.

**Throttling.** Each client counts tokens, from a `max_tokens` option: a failed
attempt takes one, a success gives back `token_ratio`. No retry or hedge is
started while the count is at half or less. This stops retries from multiplying
the load on a server that is already failing.

**Deadline.** One for the call, over all its attempts and the waits between
them. Each attempt sends what is left as `grpc-timeout`.

## Kind of method

| Method | Retry | Hedging |
|---|---|---|
| Unary | yes | yes |
| Server streaming | yes, until headers | no |
| Client or bidirectional streaming | later, up to `buffer_limit` | no |

A server-streaming call has one request, so retrying it is as cheap as a unary
one. A stream of requests has to be kept message by message; past the limit the
call is committed to the attempt it is on. We propose to leave request streams
out until there is a use for them.

## The request bytes

The request is packed once, when the call is made, so the program may free its
message at once, as now. The packed bytes are kept in one buffer that the
attempts share: no copy per attempt, with or without a delay. It is freed when
the call is committed, or when every attempt that can still be made has sent it.

Compression is chosen per attempt, as two servers may accept different
algorithms, so what is kept is uncompressed.

## The layer and the call

The layer owns the program's callbacks, the public call ID, the deadline, the
timers and the kept bytes. An attempt is a `Call` with the layer's own
callbacks. `Call` needs:

1. To send bytes that are already packed, and shared.
2. To say that no server processed it.
3. To hand over `grpc-retry-pushback-ms` with its status.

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
  which the library adds from the second attempt on. It needs a function to send
  pushback, as `set_trailers` refuses names that start with `grpc-`.
* **Load balancing.** Each attempt is picked anew. `round_robin` spreads hedges
  over servers; `pick_first` sends them all to one.
* **Sync clients** get the same through their callers.

## Stages

Sizes are rough, tests included.

1. Transparent retry: a few hundred lines.
2. Retry for unary and server-streaming methods, with pushback and throttling,
   the events and the server function: 1,000 to 1,500 lines. The bulk.
3. Hedging for unary methods: a few hundred more.
4. Retry of request streams: not proposed for now.

Each can ship alone.

## Not proposed

* Service config (the JSON form of these policies). The structs come first; see
  [TODO.md](TODO.md).
* Choosing a different server for each hedge. gRPC does not either.
* Retrying after headers, or resuming a stream part way: the application knows
  what it has had, the library does not know what that meant.

## Open questions

1. Transparent retry on by default?
2. Policies on the caller only, or also a default for a whole client or method?
   A caller covers per-call and per-method use, but code that calls through a
   plain service handle would get no retries.
3. Is 256 KiB the right buffer limit, and should there be a limit for the whole
   client too?
4. Server pushback now, or with a later stage?
