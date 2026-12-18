# Config server: what is next

What exists: Get, Set, Watch of one table (`config-service.h`), values as files (`--data-dir`), `main()` helpers,
`gen-services.py`. This file is the plan beyond that. Decisions made so far are first, because they shape the rest.

## Decisions

1. **The generated API may change now** (nothing depends on it). So the changes that alter it come first.
2. **Signing is not a requirement, but it is designed for**: a signed write carries a nonce and a timestamp, and
   the data model must not make signing impossible later (see "Versions", and "Signing").
3. **High availability is: readers load-balance, the writer sends to ALL nodes.** There is no leader and no consensus.
   This makes a write an *idempotent, commutative set-if-newer*, and so the version of a value is chosen by the
   writer, not by a server (see "Versions" and "High availability").

## The service, redesigned

Today: `Get(K) -> V`, `Watch(K) -> stream V`, `Set(KV) -> OptionalValue`. Proposed, with **Meta** = `{version, modified_time, size}`
(`writer` too, once there is authentication):

| method | |
|---|---|
| `Get(K) -> GetReply {optional V value, Meta meta}` | the value with its metadata; `NOT_FOUND` if the key never had one. A deleted key answers with `meta` and no value (a tombstone). |
| `GetMeta(K) -> Meta` | version, time and size without the value: cheap polling, ETags, and "is my copy current?" (this is the `GetVersion` that was asked for) |
| `Set(SetRequest {K key, V value, optional uint64 version, optional uint64 expected_version}) -> SetReply {Meta meta, optional V replaced}` | `version`: the writer's version of this value (see below); the server accepts it only if it is newer than what it has (otherwise `ALREADY_EXISTS` with the current meta in the details, and it is not an error to a writer that is sending to all nodes). `expected_version`: compare-and-set. |
| `Delete(K, optional expected_version) -> SetReply` | leaves a tombstone with a version, so that a delete can be replicated and a late old Set cannot bring the key back |
| `Watch(K, optional since_version) -> stream WatchEvent {Meta meta, optional V value}` | an event with no value is a deletion. The first event is the current state (unless `since_version` is current). A level-triggered stream: a slow watcher is sent the latest state and never a queue (see "Backpressure"). |
| `List(ListRequest {optional prefix?, page_token, page_size}) -> stream ListEntry {K key, Meta meta}` | enumeration; needs the key to be recoverable from the file name (below). What a "prefix" of a message key is, is open: probably none at first. |
| `WatchAll(optional since_version) -> stream ChangeEvent {K key, Meta meta, optional V value}` | every change, in order of arrival on this node, with a resume position. For mirrors, backups, the web UI, and for catching a restarted node up. |
| `GetVersion` of the *table* | the highest version seen, for "are two nodes the same?" |
| (later) `ListVersions(K)`, `GetAtVersion(K, v)`, `Revert` | history, see below |

* `config_service_implement()` accepts a service that has the **required** methods (Get, Set, Watch) and any of the optional ones;
  `gen-services.py` writes the methods that the `config_server` line asks for (`config_server X K -> V with history 10, list;`).
* The generated messages are all of the form `NAME_...`, so a table can have a key and value type of its own and still a fixed shape.
* Open: should Get keep returning a bare V for the common case? (`GetReply` is more honest and costs one nested message.)

## Versions: the thing everything else depends on

A version is a `uint64` that **orders the writes of one key** and is chosen by the writer, so that it is the same on every
node that is sent the write:

* the default: milliseconds since the epoch of the writer's clock, bumped so that it is always above the version of the
  last value that the writer *read* (a hybrid logical clock, so a slow clock cannot lose to an older value);
* a node keeps the highest version of each key (with the value, or the tombstone), and **ignores a Set that is not newer**:
  last-writer-wins by version, with the writer's id to break ties. Every node, in any order of arrival, ends up with the same value.
* a server may also *assign* the version (`version` absent): the next of its own counter. That is for a single node, and for
  tests; it is not for sending to all nodes.
* `modified_time` is the server's clock when it stored the value (for people); the version is what orders.
* A signed write includes the version, a **nonce** and a timestamp, so that a replay of an old signed Set is refused by the same rule
  (not newer), and a node can say how old a write may be (`max_clock_skew`).

## Backpressure and limits (a correctness fix, first)

* [ ] **Conflation.** A watcher has at most one pending value: if it is slow (`pause()`, or its connection's write queue is full),
  the newer value replaces the pending one. Dropping the intermediate values is correct for a watch of state. Today a slow watcher can
  make the server queue every update.
* [ ] A watcher that stays paused for too long is ended (`RESOURCE_EXHAUSTED`). Counters: conflated, ended.
* [ ] Limits: value size, key size, keys per table, watchers per connection and in all.
* [ ] **Rate limiting of writes**: a token bucket per principal, per table, per key; `RESOURCE_EXHAUSTED` with `RetryInfo` (the library
  has `google.rpc.RetryInfo`). Also *debounce*: watchers hear of a key at most every N ms, the latest value.

## Storage

* [ ] The key must be recoverable from the file name for `List` and for catching up: the default base64 name is; a custom
  `key_to_filename` then needs `filename_to_key`, or the file holds the key (a small header: then a file is no longer a naked Value; decide).
* [ ] Meta must be stored with the value (version, time, tombstone): a header or a sidecar file. The "naked Value" file stays an option for
  tables that need no versions (a read-only table), or the Value can be read with `protoc --decode`.
* [ ] Clean up `.tmp-*` files left by a crash, at startup. `--check-config`: read every file, report the ones that are not values.
* [ ] Reload: SIGHUP, or noticing a changed mtime, so a file that is changed by hand or by a deploy tool is seen. An optional text format
  (text or JSON) so the files diff well.
* [ ] fsync policy (always, interval, never).

## History and audit

* [ ] **Retain N old versions** of each key (or by age or size) and `ListVersions` / `GetAtVersion` / `Revert` (Revert is a Set of an old
  value with a new version, so it is replicated like any other write).
* [ ] **Audit log, separate from the history**: who (principal), when, which table and key, old and new version, whether it was refused
  and why. As events (`config_set`, `config_set_refused`) so that the library's log and Prometheus observers carry them; a file of its own too.
* [ ] **Per-table logging**: each table has its own log file and level.

## Authentication and authorization

* [ ] `--cert`, `--key`, `--client-ca` (TLS and mutual TLS) in the main helpers.
* [ ] **Authorize by operation and table**: who may read, who may write, who may delete, set in a file (principal -> tables and operations).
  Principals: the certificate's name, a bearer token, or the **Unix-domain peer** (`SO_PEERCRED`: authentication with no crypto, for local readers).
  A per-key rule is a callback `authorize(principal, op, key)`; there is no pattern language, since a key is a message.
* [ ] `--listen unix:/path` with the file's own permissions as the first line of defence.
* [ ] **Signing** (not required; the design keeps it possible):
  * the signature covers the *bytes* of a canonical envelope `{table, key bytes, value bytes, version, timestamp, nonce, signer id}`; protobuf's
    serialization is not canonical, so the bytes that were signed are what is stored and sent, never re-serialized;
  * Ed25519 (small; a vendored implementation of a few hundred lines avoids a dependency); trust anchors in a file; key rotation and revocation by that file;
  * the server verifies a Set before it stores it (it is the writer's authorization), and *keeps the signature* so that a Get, a Watch and a mirror
    can pass it on: a reader can then verify the writer **without trusting the server**, which is what makes untrusted mirrors possible;
  * a nonce is kept for the `max_clock_skew` window to refuse a replay of a message whose version is the current one.
* [ ] Secret fields (an option in the value's .proto): redacted in logs, the UI and audit events; optionally encrypted at rest.

## Validation

* [ ] Wire the library's **validator** option (`protobuf-c-grpc-validator.h`) and the **protovalidate** adapter into `config_server_main`, so
  rules in the value's .proto (CEL) are checked on every Set. Document it with an example.
* [ ] **Strict mode**: unpack a Set's value with `PROTOBUF_C_UNKNOWN_FIELDS_FAIL`: a typo, or a client on a newer schema, is refused.
* [ ] A `validate(key, new, old)` callback for rules that need the old value ("not more than 20 degrees at a time").
* [ ] `dry_run` on Set; validation of every file at startup (with `--check-config`), for a schema that changed under stored values.

## High availability: readers balance, the writer sends to all

* [ ] **Readers**: the `protobuf-c-grpc-lb` client (DNS or a static list, `round_robin`). A reader that wants to see its own write uses
  `GetMeta` and the version it got back, or `Watch(since_version)`.
* [ ] **A writer client library** that sends a Set (or Delete) to every node: with one version for all; in parallel; waiting for a configurable
  number of acknowledgements (`all`, `majority`, `any`); a write to a node that is down is **remembered and retried** (the node is behind, not wrong).
  It reports which nodes took it.
* [ ] **Anti-entropy** so that a node that missed writes catches up: at start, and every so often, a node compares its table version and
  `WatchAll`/`List` with its peers (a list of peers: `--peer HOST:PORT`) and takes whatever is newer. Because a write is set-if-newer, this is safe in any order.
  Also a `Digest` (a hash of every key and version) to compare cheaply.
* [ ] **Tombstones** are kept for a time, so that a node that missed a delete does not bring the key back; then forgotten (`--tombstone-ttl`).
* [ ] A read-only **mirror** (a node that has only peers to take from and refuses Set), for regions and caches.
* [ ] Not planned: leader election, quorum writes with ordering, consensus (Raft). If it is wanted, it is a different server.
* Things to think through: a writer that crashes half way (some nodes have the new value: that is fine, the next write or the anti-entropy finishes it);
  two writers at once (last version wins on all nodes, the other is told `ALREADY_EXISTS` with the winning meta); clock skew between writers (the
  hybrid clock bounds it; the server may refuse a version far in the future: `max_clock_skew`).

## Interfaces

* [ ] Register **reflection** and the **health** service in `config_server_main`, so `grpcurl` works. (Small; first.)
* [ ] **Web interface**, optional: a static page served by the server (`/ui`), read-only by default, listing tables and keys (`List`), showing values
  as JSON (the library's JSON printer) with their meta and history, and live (Watch by long-poll or server-sent events, since the HTTP/1.1
  gateway is unary only). Needs authentication first. Writes from the UI are a later, separate flag.
* [ ] A **typed client** generated like `main()`: a local cache, a reconnecting Watch, and a **last-known-good file** so that a program starts when
  the server is down. (The counterpart of what is here for servers.)
* [ ] **Prometheus**: keys, bytes, sets and deletes, refusals by reason, watchers, conflations, load errors, anti-entropy rounds and what they fetched,
  seconds since the last change of each table.
* [ ] Introspection: who is watching what; and a **rollout view**: a client says which version it applied (`Ack`), and the server can show who has not yet.
* [ ] `gen-services.py` writing a **`main()`** that adds every table of a `services` file (today the program lists them).
* [ ] A `config_server` option file instead of flags only; systemd socket activation.

## Out of scope (for now)

TTLs and expiring keys, scheduled activation, per-client overrides and gradual rollouts (feature flags), consensus.

## Suggested order

1. Reflection and health in `main()` (small), and **conflation + limits** (a fix).
2. **The API redesign**: versions, Meta, `GetMeta`, `Delete`, `WatchEvent`, `List`, `WatchAll`; storage with Meta; the key recoverable from the file name.
3. Validation wiring; TLS flags; authorization; audit log; history.
4. The writer-to-all client library and anti-entropy (they need 2).
5. Rate limiting; the web interface; signing; mirrors.

## Open questions

* Is a version a `uint64` with the writer's clock in it (as above), or a `(timestamp, writer_id)` pair? The pair avoids collisions between
  writers by construction and costs a message; a `uint64` is simpler to compare, store and sign.
* What does Watch tell a reader that reconnects? The current state only (conflated, simplest), or every change since `since_version` (needs a
  log per table; `WatchAll` wants one anyway)?
* Do tombstones need their own `Delete` method, or is "a Set of an absent value" enough (`Set` with no value)?
* `List` of a key that is a message: a page token and no prefix; or may a table declare which field of the key is the "prefix" part?
