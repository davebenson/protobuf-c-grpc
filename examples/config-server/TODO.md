# Config server: what is next

What exists: Get, Set, Watch of one table (`config-service.h`), values as files (`--data-dir`), `main()` helpers,
`gen-services.py`. This file is the plan beyond that. Decisions made so far are first, because they shape the rest.

## Status

Done (the API is as in "The service, redesigned", for the first six methods):

* `config-meta.proto` (`Meta`, and the time messages), and `gen-services.py` writing, for each table, `NAME_Entry`, `NAME_SetRequest`, `NAME_DeleteRequest`,
  `NAME_SetReply` and the service with `Get`, `GetMeta`, `Set`, `Delete`, `Watch` and `GetTime`.
* Per-key versions that are times, with the order (version, delete over value, the bytes), the refusal of older writes and of a clock too far ahead,
  server-assigned versions, compare-and-set, tombstones, and `stored_time_us`.
* Files that are the serialized Entry (the tombstone too), read when a key is first used, written before the table changes.
* A watcher is given the current entry (a tombstone as one that is deleted) and each change.

Not done: `List`, `WatchAll`; the key recoverable from the file name; conflation and limits; everything under the headings below.
(`config_service_implement()` takes exactly the six methods for now; it will take the required ones and any of the optional ones when `List` and
`WatchAll` come.)

## Decisions

1. **The generated API may change now** (nothing depends on it). So the changes that alter it come first.
2. **A version is a timestamp: microseconds since the epoch, a `uint64`, chosen by the writer.** A per-key counter does not work when there
   is no leader (two writers, several nodes), so the version *is* the time of the write; ties are broken in favour of a delete, then by the bytes
   of the value (see "Versions"). **A server may assign the version itself** (a write with none), which is for a single node. Beside the version,
   the metadata has the size of the value, and a **server-local modified time**: when *this node* stored the entry. That one is not
   replicated, not the same on every node, and not part of the ordering, the digest or a signature.
3. **A reconnecting watcher is given only the current state** of what it watches, and then the changes. There is no resume position.
4. **A watcher is given an entry, not the bare value**: a generated message with the value and its metadata. The same message is
   what a Get answers and what a file holds (see "The entry").
5. **Signing is not a requirement, but it is designed for**: a signed write carries a nonce and a timestamp.
6. **High availability is: readers load-balance, the writer sends to ALL nodes.** There is no leader and no consensus.

## The entry

Two generated messages, the same on the wire, in memory and in the files:

```proto
// examples/config-server/config-meta.proto: one for all the tables (package config_server)
message Meta {
  uint64 version = 1;              // the time of the write, in microseconds since the epoch: what orders the writes of a key
  uint32 value_size = 2;           // the serialized size of the value (0 for a deletion)
  bool   deleted = 3;              // a tombstone: the key had a value, and has none
  uint64 stored_time_us = 4;       // when THIS node stored the entry (its clock): for people; differs between nodes; never compared or signed
}

// gen-services.py writes one for each table
message LocationConfig_Entry {
  required config_server.Meta meta = 1;
  optional LocationMetadata value = 2;       // absent exactly when meta.deleted
}
```

* **A file is a serialized `NAME_Entry`** (this replaces "a naked Value"; there is nothing to migrate that anyone depends on).
  Unknown fields in it are kept, so a newer server can add metadata and an older one does not lose it.
* The table holds Entries; Get, Watch, WatchAll and List all deal in them.

## The service, redesigned

| method | |
|---|---|
| `Get(K) -> Entry` | the current entry. `NOT_FOUND` if the key has no value (never set, or deleted: `GetMeta` tells which). |
| `GetMeta(K) -> Meta` | the metadata only: version (the time), size, deleted, when this node stored it. Cheap polling, "is my copy current?"; this is the `GetVersion`. `NOT_FOUND` if the key was never set. |
| `Set(SetRequest {K key, V value, optional uint64 version, optional uint64 expected_version}) -> SetReply {Meta meta, optional Entry replaced}` | `version`: the writer's time of the write, which is what a writer that sends to every node gives (absent: the server's `max(now, current + 1)`). `expected_version`: compare-and-set (`FAILED_PRECONDITION` if the key is not at that version). `meta` is the new metadata; `replaced` the entry that it replaced. A write that does not order after the current entry is refused (`ALREADY_EXISTS`, with the current meta), see "Versions". |
| `Delete(DeleteRequest {K key, optional uint64 version, optional uint64 expected_version}) -> SetReply` | a tombstone, which has a version (a time) like any write, so that the delete can be sent to every node and a late old Set does not bring the key back |
| `Watch(K) -> stream Entry` | the current entry (a tombstone, if the key was deleted; nothing if it was never set), and then every change, *conflated*: a slow watcher is given the latest, not a queue. No resume position: a reconnecting client is given the current entry again, which is the whole state. |
| `WatchAll(()) -> stream KeyEntry {K key, Entry entry}` | a snapshot of every key (tombstones too), then each change; the same on a reconnect. For mirrors, backups and the web UI. |
| `List({page_token, page_size}) -> ListReply {repeated KeyMeta {K key, Meta meta}, next_page_token}` | every key, with metadata but not values, in pages, in the order of their serialized bytes; the page token is the last key's bytes, so a page is stable while keys come and go (for the web UI). No filter yet: see "Filtering, later". |
| `GetTime(()) -> {uint64 time_us}` | the node's clock, so that a writer can see how far its own is from a node's before it writes (see "Versions"). |
| (later) `ListVersions(K)`, `GetAtVersion(K, v)`, `Revert` | history, see below |

* `config_service_implement()` takes a service with the **required** methods (Get, Set, Watch) and any of the optional ones; `gen-services.py`
  writes the methods that the `config_server` line asks for (`config_server X K -> V with list, watch_all, delete;`).
* **One kind of watcher, or two?** The question was whether to also have a watcher of bare values. Both are the same machinery (one
  conflated pending entry for each watcher), so a `WatchValue(K) -> stream V` is cheap to add. But it cannot say that a key was deleted: it
  would have to end the stream (`NOT_FOUND`) or stay silent. **Suggestion: start with `Watch -> Entry` only**, and add `WatchValue` if
  readers want it, with the end-of-stream on delete (never silent).

## Versions: the thing everything else depends on

A version is the time of the write in **microseconds** (`uint64`), chosen by the writer. Every node applies one rule, on its own, with
no coordination: **the entry of a key is the greatest one that it has seen, where entries are ordered by**

      (version, then "is a delete" (a delete is greater), then the bytes of the serialized value, as unsigned bytes, lexicographically)

* So **every node, whatever order the writes arrive in, ends up with the same entry** (a last-writer-wins register), and a node that missed
  writes catches up by taking any entry that is greater than its own, in any order. A write that is not greater than the current entry is
  refused with `ALREADY_EXISTS` and the current meta; to a writer that sends to every node that is not an error (the node is ahead).
  The same entry again (same version, same bytes) is a success that changes nothing, so a retry is safe.
* **Ties** need two writes in the same microsecond, to the same key: **a delete beats a value** (decided: it is better to delete a value than to bring one
  back), and between two values the bytes decide, identically everywhere.
* **The writer's clock.** A writer chooses `max(now_us, v + 1)`, where `v` is the highest version it has read or written for that key
  (`GetMeta`, or the reply to its last Set): its writes to one key always increase, even if its clock steps back, and it never loses to a
  value that it has seen. It cannot do that for a value that it has not seen: **a writer whose clock is behind loses to newer values, and
  its write is refused**, which is correct (it is not the latest) but can surprise. A writer should know how far behind it is: a
  node's `GetMeta` of any key gives versions to compare with its own clock, and a server could offer `GetTime`.
  Nodes need synchronized clocks (NTP) for "latest" to mean what people mean.
* **A clock that is far ahead is the danger**: its writes would win until everyone else's clocks catch up, and with a corrupt version (a bug, or
  an attack) *forever*. A node refuses a version more than `--max-clock-skew` (default 5 minutes?) ahead of its own clock (`OUT_OF_RANGE`), and
  it does so *before* it stores or forwards anything. The server's own clock is only used to refuse; it never orders.
* **One node** (no writer to all): the server may assign the version, `max(now_us, current + 1)` (a Set or Delete that gives none). The write is
  then the latest on that node, and the same rule makes the nodes agree if the entries are later copied between them. `expected_version`
  makes a Set a compare-and-set (compared for equality). A server that is one of several should refuse a write that has no version.
* **`stored_time_us` is not the version.** It is this node's clock when it stored the entry (a write, or an entry copied from another node), kept for
  people ("when did this node last change this key?"). Two nodes that agree on an entry have different `stored_time_us`, so it is never in the
  digest, the order or a signature.
* **The bytes that are compared are the bytes the writer sent.** Serialization of the same message can differ between library versions or
  languages (the order of unknown fields, packed or not), and two nodes that re-serialize a value differently would break a tie differently.
  Within one build the encoding is deterministic, so this is only a risk across mixed versions, for entries that tie to the microsecond.
  To close it, an entry keeps the value's bytes as received (and forwards them as they are): needed anyway for signing.
* A **signed** write includes the version, the key, the value's bytes and the signer; replaying an old one is refused by the same rule (it is
  not greater than the current entry), and replaying the current one changes nothing, so **a nonce is not needed for safety**, only to make
  each message unique in an audit log (optional).

## Filtering, later

`List` has no filter for now (decided). Two things were considered, and are deferred:

* **A filter by example** (an optional `K` in the request: every field that is set must equal the key's): simple, needs no order, and can be added to
  `List` later without breaking it, since an absent filter means everything. It does not make anything faster: it is a scan.
* **Prefixes** (a range of keys, such as every key whose name begins with `tile-`): only worth doing if the table keeps its keys in a **sorted
  structure** (a skip list, a B-tree, or a sorted array), so that a prefix is a range scan and `List` need not sort every time. Today the table is a hash
  table and a directory of files, so a prefix would cost a scan and a sort, and buy nothing over a filter. If keys turn out to be path-like strings
  (`games/chess/timeout`), this is where to start: a sorted index, and then prefixes and ranges for `List`, `WatchAll` and authorization rules together.
  (A prefix of a message key would also need a definition: a prefix of the *serialized bytes* is wrong for a string, which is written length first.)

## Backpressure and limits (a correctness fix, first)

* [ ] **Conflation.** A watcher has at most one pending value: if it is slow (`pause()`, or its connection's write queue is full),
  the newer value replaces the pending one. Dropping the intermediate values is correct for a watch of state. Today a slow watcher can
  make the server queue every update.
* [ ] A watcher that stays paused for too long is ended (`RESOURCE_EXHAUSTED`). Counters: conflated, ended.
* [ ] Limits: value size, key size, keys per table, watchers per connection and in all.
* [ ] **Rate limiting of writes**: a token bucket per principal, per table, per key; `RESOURCE_EXHAUSTED` with `RetryInfo` (the library
  has `google.rpc.RetryInfo`). Also *debounce*: watchers hear of a key at most every N ms, the latest value.

## Storage

* [ ] The file of a key is the serialized `NAME_Entry` (see above): value, version, time, size, deletion. Written as now (temporary file, fsync,
  rename) *before* the table changes.
* [ ] The key must be recoverable from the file name, for `List`, `WatchAll` and catching up: the default base64 name is; a custom
  `key_to_filename` then needs `filename_to_key` (or: the Entry file also holds the key; decide when `List` is built).
* [ ] **Tombstones** are kept (they are Entries with `deleted`) for `--tombstone-ttl`, then the file is removed.
* [ ] Clean up `.tmp-*` files left by a crash, at startup. `--check-config`: read every file, report the ones that are not Entries or whose value is not a V.
* A file that a person edits by hand is **not supported** and nothing special is done about it (decided). `--check-config` and the validation
  of files at startup may notice a file that is not an Entry, or whose value is not valid; they may not.
* [ ] An optional text format (text or JSON) for the files, so that they diff well. fsync policy (always, interval, never).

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
  * a replay is harmless (see "Versions"), so no nonce list is kept; an optional nonce makes messages unique in the audit log.
* [ ] Secret fields (an option in the value's .proto): redacted in logs, the UI and audit events; optionally encrypted at rest.

## Validation

* [ ] Wire the library's **validator** option (`protobuf-c-grpc-validator.h`) and the **protovalidate** adapter into `config_server_main`, so
  rules in the value's .proto (CEL) are checked on every Set. Document it with an example.
* [ ] **Strict mode**: unpack a Set's value with `PROTOBUF_C_UNKNOWN_FIELDS_FAIL`: a typo, or a client on a newer schema, is refused.
* [ ] A `validate(key, new, old)` callback for rules that need the old value ("not more than 20 degrees at a time").
* [ ] `dry_run` on Set; validation of every file at startup (with `--check-config`), for a schema that changed under stored values.

## High availability: readers balance, the writer sends to all

* [ ] **Readers**: the `protobuf-c-grpc-lb` client (DNS or a static list, `round_robin`). A reader that wants to see its own write uses
  `GetMeta` and compares the version with the one its write returned, or `Watch`es the key (a watcher is given the current entry first).
* [ ] **A writer client library** that sends a Set (or Delete) to every node: with one version for all; in parallel; waiting for a configurable
  number of acknowledgements (`all`, `majority`, `any`); a write to a node that is down is **remembered and retried** (the node is behind, not wrong).
  It reports which nodes took it.
* [ ] **Anti-entropy** so that a node that missed writes catches up: at start, and every so often, a node compares its table and
  `WatchAll`/`List` with its peers (a list of peers: `--peer HOST:PORT`) and takes every entry that orders after its own (version, then time, then
  value bytes: see "Versions"). Because every node applies the same order, this is safe in any order and converges. Also a `Digest` (a hash of every
  key with its version, its deleted flag **and a hash of its value**, since two entries can have the same version) to compare cheaply, so that a node
  that is up to date asks for nothing. (Not `stored_time_us`.)
* [ ] **Tombstones** are kept for a time, so that a node that missed a delete does not bring the key back; then forgotten (`--tombstone-ttl`).
* [ ] A read-only **mirror** (a node that has only peers to take from and refuses Set), for regions and caches.
* [ ] Not planned: leader election, quorum writes with ordering, consensus (Raft). If it is wanted, it is a different server.
* Things to think through: a writer that crashes half way (some nodes have the new value: that is fine, the next write or the anti-entropy finishes it);
  two writers at once (the order of "Versions" picks the same winner on every node, and the other is told `ALREADY_EXISTS` with the winning meta);
  a writer whose clock is far ahead (a bug, or an attack: a node refuses a version more than `--max-clock-skew` ahead of its own clock, since a version
  far in the future would win every comparison until then).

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
2. **The API redesign**: the Entry and Meta messages, per-key versions, `GetMeta`, `Delete`, `Watch` of entries, `List`, `WatchAll`; files that are Entries; the key recoverable from the file name.
3. Validation wiring; TLS flags; authorization; audit log; history.
4. The writer-to-all client library and anti-entropy (they need 2).
5. Rate limiting; the web interface; signing; mirrors.

## Settled

* A delete beats a value at the same microsecond. A server may assign versions (single node). `stored_time_us` is server-local metadata.
* `--max-clock-skew` default 5 minutes; `GetTime` is offered.
* `Get` of a deleted key is `NOT_FOUND` (`GetMeta` tells deleted from never-set).
* `Watch` of Entries only (no `WatchValue`); a reconnecting watcher gets the current entry.
* `List` has no prefix and no filter for now; a filter by example may be added later, prefixes only with a sorted index (see "Filtering, later").
* Hand-edited files are not supported.

## Open questions

* None that block the Entry and Meta generator and the storage format. (`List`'s filter and `optional` key fields for proto3 come back if a filter is added.)
