# A configuration server, as a code generator

A table from keys to values, served over gRPC, with **Get**, **Set** and **Watch** (a
stream of the value of a key, now and each time it changes). It is not a fixed program: you
say which tables you want, and the pieces here make the service for each.

```
services  ──gen-services.py──▶  services.output.proto  ──protoc, protoc-gen-c, protoc-gen-c-svc──▶  C
                                                                                                      │
                                    config_service_implement(&..._svc_descriptor)  ◀──────────────────┘
                                                │
                                                ▼   a ProtobufCAsyncSvc, to give to a server
```

1. **Write `services`** by hand:

   ```
   // a comment
   import "mygame.proto"          // the file(s) that define the key and value messages
   package "mygame"               // the package of the generated file: that of those messages

   config_server LocationConfig XY -> LocationMetadata;
   ```

   Each `config_server NAME KEY -> VALUE;` is one table, from the message KEY to the message
   VALUE. There may be several lines. (The `;` after `import` and `package` is optional.)

2. **Generate the `.proto`**: `gen-services.py services -o services.output.proto`. For each table
   it writes the service and the two messages that it needs (`NAME_KeyValue`, which Set takes,
   and `NAME_OptionalValue`, which it answers with):

   ```proto
   service LocationConfig {
     rpc Get(XY) returns (LocationMetadata);
     rpc Watch(XY) returns (stream LocationMetadata);
     rpc Set(LocationConfig_KeyValue) returns (LocationConfig_OptionalValue);
   }
   ```

3. **Generate the C** with `protoc` as for any service (`protoc-gen-c` for the messages,
   `protoc-gen-c-svc` for the service).

4. **Make the service**, once for each table, and give it to a server:

   ```c
   ProtobufCAsyncSvc *locations =
       config_service_implement(&mygame__location_config__svc_descriptor, NULL, &error);
   ```

   See [config-service.h](config-service.h).

## Making a server of it

`config-server-main.h` has the pieces of a `main()`:

```c
#include "config-server-main.h"
#include "services.output.svc.pb-c.h"

int main(int argc, char **argv)
{
    config_server_main_add_svc_descriptor(&mygame__location_config__svc_descriptor);
    int rc = config_server_main_parse_command_line(argc, argv);
    if (rc != CONFIG_SERVER_MAIN_CONTINUE)
        return rc;                      /* --help (0), or a mistake in the arguments (2) */
    return config_server_main_run();    /* serves until SIGINT or SIGTERM; 0, or 1 if it could not start */
}
```

That is `main.c` here, which `cmake` builds as `location-config-server` from `services` and `mygame.proto`.
`--listen HOST:PORT` (default `127.0.0.1:50051`), `--data-dir DIR`, `--verbose` and `--help` are the options.
There is no authentication or encryption yet: listen where only your own programs can reach.

## The service

Each table is a gRPC service with these methods (`gen-services.py` writes the `.proto`; see `config-service.h` for the rules):

| | |
|---|---|
| `Get(key)` | the **entry** of the key: its value and its metadata. `NOT_FOUND` if the key has no value (never set, or deleted). |
| `GetMeta(key)` | the metadata only. `NOT_FOUND` only if the key was never set: a deleted key has a tombstone. |
| `Set(key, value, [version], [expected_version])` | stores the value. Answers with the metadata of the new entry and the entry that it replaced. |
| `Delete(key, [version], [expected_version])` | leaves a tombstone. The same answer. |
| `Watch(key)` | the entry that the key has now (a tombstone, if it was deleted; nothing, if it never had one), and then each change, until the caller cancels. A reconnecting caller is given the current entry again. |
| `GetTime()` | this node's clock, in microseconds. |

An **entry** is the value and its metadata (`config-meta.proto`): the **version**, the size of the value, whether it is deleted, and when *this node* stored
it (`stored_time_us`: for people; not the same on every node).

**The version is a time**, in microseconds since the epoch. A write can give it (a writer that sends its writes to every node of a group does); without one the server
uses its clock, and never a version that is not above the key's (`max(now, version + 1)`). Of two entries of a key the greater version wins; at the same version a
delete beats a value; then the greater serialized value. A node keeps the greatest entry that it is given, in whatever order the writes arrive, so
nodes that are given the same writes agree. A write that is not greater than the entry that the key has is refused (`ALREADY_EXISTS`), unless it is that
entry, which succeeds and changes nothing. A version more than five minutes ahead of the server's clock is refused (`OUT_OF_RANGE`).
`expected_version` makes a write conditional (`FAILED_PRECONDITION`; 0 means "the key has no entry").

Keys are told apart by what they serialize to. A key is deleted, not removed: its tombstone stays, so that a late old write cannot bring it back.

## Persistence

With `--data-dir DIR` (or `ConfigServiceOptions::directory`, if you call `config_service_implement()` yourself)
every key is a file: `DIR/<service name>/<name of the key>`, which holds the table's **Entry message** (version, size, deleted, the time stored, and the
value) as protobuf, and nothing else. The name of the key is by default the key as it serializes, in base64 with `-` and `_`
and no padding (`CgFh` for a key whose bytes are `0a 01 61`; `_` for the empty key); the program may
give `key_to_filename`, a function from the key message to a name, for names that people read
(`x_3`). The files are read when a key is first used, so a server that starts again has what the last one stored, tombstones included; a write makes
the file (a temporary one, synced and renamed) before it changes the table, and fails, with nothing
changed, if it cannot. A file that is not an Entry (garbage, or one that is not consistent) is reported (`DATA_LOSS`) by Get, GetMeta and Watch and
replaced by a write. One server to a directory: there is no locking. Editing a file by hand is not supported.

## What is here

| file | |
|---|---|
| `gen-services.py` | `services` → the `.proto` (python 3, no dependencies); `--check` says whether a `.proto` is still what `services` makes |
| `config-meta.proto` | `Meta` and the time messages, which every table shares |
| `config-server-main.[ch]`, `main.c` | the functions of a `main()`, and an example of one |
| `config-service.[ch]` | `config_service_implement()`: checks that a descriptor is a config service (the six methods, with the messages of the right shape), and makes the service: a hash table from the serialized key to an entry, and a list of the open `Watch` streams of each key |
| `t/config-service.c` | the tests, in-process: every method, many keys, watchers, cancelling, destroying the service with watchers, and the descriptors that are refused |
| `t/config-service-net.c` | the same service in a real server, with real clients, cancelling and closing connections |
| `t/config-server-main.c` | a server started as a program would (a process of its own), used, stopped with SIGTERM, and started again on the same directory; the command line, and what makes it refuse to start |
| `t/config-service/` | the key and value messages and the `services` file that the tests use |

## Not done yet

See [TODO.md](TODO.md): `List` and `WatchAll`, conflation of slow watchers and limits, authorization and TLS flags, history and an audit log, validation, the
writer that sends to every node and anti-entropy between nodes, a web interface, and a generated `main()`.
