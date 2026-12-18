# Config server: what is next

What exists: Get, Set, Watch of one table (`config-service.h`), values as files (`--data-dir`), `main()` helpers,
`gen-services.py`. This file is the plan beyond that. Decisions made so far are first, because they shape the rest.

## Decisions

1. **The generated API may change now** (nothing depends on it). So the changes that alter it come first.
2. **A version is an incrementing `uint64`, kept per key.** The first value of a key is version 1; each Set or Delete is the next.
   The timestamp and the size of the value are *metadata*, beside the version.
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
  uint64 version = 1;              // of this key: 1, 2, 3...
  uint64 modified_time_ms = 2;     // when it was written, ms since the epoch (the writer's clock if the writer gave it, else the server's)
  uint32 value_size = 3;           // the serialized size of the value (0 for a deletion)
  bool   deleted = 4;              // a tombstone: the key had a value, and has none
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
| `GetMeta(K) -> Meta` | the metadata only: version, time, size, deleted. Cheap polling, "is my copy current?"; this is the `GetVersion`. `NOT_FOUND` if the key was never set. |
| `Set(SetRequest {K key, V value, optional uint64 version, optional uint64 modified_time_ms, optional uint64 expected_version}) -> SetReply {Meta meta, optional Entry replaced}` | `expected_version`: compare-and-set (`FAILED_PRECONDITION` if the key is not at that version). `version`, `modified_time_ms`: for a writer that sends to every node (see "Versions"). `meta` is the new metadata; `replaced` the entry that it replaced. |
| `Delete(DeleteRequest {K key, optional uint64 version, optional uint64 modified_time_ms, optional uint64 expected_version}) -> SetReply` | a tombstone, which is itself a version, so that the delete can be sent to every node and a late old Set does not bring the key back |
| `Watch(K) -> stream Entry` | the current entry (a tombstone, if the key was deleted; nothing if it was never set), and then every change, *conflated*: a slow watcher is given the latest, not a queue. No resume position: a reconnecting client is given the current entry again, which is the whole state. |
| `WatchAll(()) -> stream KeyEntry {K key, Entry entry}` | a snapshot of every key (tombstones too), then each change; the same on a reconnect. For mirrors, backups and the web UI. |
| `List({page_token, page_size}) -> ListReply {repeated KeyMeta {K key, Meta meta}, next_page_token}` | enumeration with metadata but not values, in pages (for the web UI). |
| (later) `ListVersions(K)`, `GetAtVersion(K, v)`, `Revert` | history, see below |

* `config_service_implement()` takes a service with the **required** methods (Get, Set, Watch) and any of the optional ones; `gen-services.py`
  writes the methods that the `config_server` line asks for (`config_server X K -> V with list, watch_all, delete;`).
* **One kind of watcher, or two?** The question was whether to also have a watcher of bare values. Both are the same machinery (one
  conflated pending entry for each watcher), so a `WatchValue(K) -> stream V` is cheap to add. But it cannot say that a key was deleted: it
  would have to end the stream (`NOT_FOUND`) or stay silent. **Suggestion: start with `Watch -> Entry` only**, and add `WatchValue` if
  readers want it, with the end-of-stream on delete (never silent).

## Versions: the thing everything else depends on

* **One node.** The server assigns: the next version of the key (`current + 1`, or 1). `expected_version` makes a Set a compare-and-set.
* **Several nodes, one writer that sends to all** (the high-availability plan). The writer reads the highest version it can (`GetMeta` on the
  nodes), and sends **version = that + 1, and its own `modified_time_ms`**, to every node. A node accepts a write if it *orders after* what it has:

      order of two entries of a key:  by version, then by modified_time_ms, then by the bytes of the serialized value

  so that **every node, whatever order the writes arrive in, ends up with the same entry**, and a node that missed writes can catch up by
  taking whatever is greater. A write that does not order after the current entry is refused with `ALREADY_EXISTS` and the current meta; to a
  writer that is sending to every node that is not an error (the node is ahead or has the same).
* Two writers at once can choose the same version: the order above decides, identically everywhere. (The loser's write is simply gone; the
  loser sees it from the refusals or with `GetMeta`.) A writer that cares uses `expected_version` on every node, and retries.
* Versions of a key need not be consecutive across nodes (a node may skip those it missed); they only increase.
* A **signed** write includes the version, `modified_time_ms`, a nonce and a signer; a replay of an old one does not order after the current
  entry and is refused by the same rule.
* The server's own clock is used for `modified_time_ms` only when the writer gives none; the order never depends on a server's clock
  (only on what the writer sent), so it is the same on every node.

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
* [ ] The key must be recoverable from the file name, for `List` and `WatchAll` and for catching up: the default base64 name is; a custom
  `key_to_filename` then needs `filename_to_key` (or: the Entry file also holds the key; decide when `List` is built).
* [ ] **Tombstones** are kept (they are Entries with `deleted`) for `--tombstone-ttl`, then the file is removed.
* [ ] Clean up `.tmp-*` files left by a crash, at startup. `--check-config`: read every file, report the ones that are not Entries or whose value is not a V.
* [ ] Reload: SIGHUP, or noticing a changed mtime, so that a file that is changed by hand or by a deploy tool is seen (its version must then
  be bumped by the server, or the edit refused: a hand edit that does not raise the version is not a newer entry).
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
  `GetMeta` and compares the version with the one its write returned, or `Watch`es the key (a watcher is given the current entry first).
* [ ] **A writer client library** that sends a Set (or Delete) to every node: with one version for all; in parallel; waiting for a configurable
  number of acknowledgements (`all`, `majority`, `any`); a write to a node that is down is **remembered and retried** (the node is behind, not wrong).
  It reports which nodes took it.
* [ ] **Anti-entropy** so that a node that missed writes catches up: at start, and every so often, a node compares its table version and
  `WatchAll`/`List` with its peers (a list of peers: `--peer HOST:PORT`) and takes every entry that orders after its own (version, then time, then
  value bytes: see "Versions"). Because every node applies the same order, this is safe in any order and converges. Also a `Digest` (a hash of every
  key and its version) to compare cheaply, so that a node that is up to date asks for nothing.
* [ ] **Tombstones** are kept for a time, so that a node that missed a delete does not bring the key back; then forgotten (`--tombstone-ttl`).
* [ ] A read-only **mirror** (a node that has only peers to take from and refuses Set), for regions and caches.
* [ ] Not planned: leader election, quorum writes with ordering, consensus (Raft). If it is wanted, it is a different server.
* Things to think through: a writer that crashes half way (some nodes have the new value: that is fine, the next write or the anti-entropy finishes it);
  two writers at once (the order of "Versions" picks the same winner on every node, and the other is told `ALREADY_EXISTS` with the winning meta);
  a writer that picks a version far above the others (a bug, or an attack: a node may refuse a version more than N above its own, `--max-version-jump`,
  since a huge version would make every later write lose).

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

## Open questions

* The tie-break after the version is `modified_time_ms`, then the value's bytes. Is that enough, or should a Set carry a `writer_id` that
  comes before the bytes (so that two writers never tie on time)?
* Should `Get` of a deleted key be `NOT_FOUND` (suggested: simple clients) or an Entry with `deleted`?
* `WatchValue` as well as `Watch`, or only `Watch`? (Suggested: only `Watch` first.)
* Does `List` need a prefix, if the key is a message? (Suggested: no; pages only.)
* A file that a person edits by hand: refused, or the server bumps the version on reload?
