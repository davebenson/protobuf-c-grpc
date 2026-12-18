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
       config_service_implement(&mygame__location_config__svc_descriptor, &error);
   ```

   See [config-service.h](config-service.h).

## What the methods do

| | |
|---|---|
| `Get(key)` | the value of the key, or `NOT_FOUND` |
| `Set(key, value)` | stores the value, and answers with the value that it replaced (absent if there was none). The watchers of the key are told, unless the value is the one that was there already. |
| `Watch(key)` | sends the value that the key has now, if it has one, and then each value that it is given. It does not end by itself: the caller cancels it (or the service is destroyed, which ends it with `UNAVAILABLE`). A key that has no value yet can be watched. |

Keys are told apart by what they serialize to. There is no way to remove a key yet.

## What is here

| file | |
|---|---|
| `gen-services.py` | `services` → the `.proto` (python 3, no dependencies) |
| `config-service.[ch]` | `config_service_implement()`: checks that a descriptor is a config service (the three methods, with the signatures above, and the messages `NAME_KeyValue` and `NAME_OptionalValue` of the right shape), and makes the service: a hash table from the serialized key, and a list of the open `Watch` streams of each key |
| `t/config-service.c` | the tests, in-process: every method, many keys, watchers, cancelling, destroying the service with watchers, and the descriptors that are refused |
| `t/config-service-net.c` | the same service in a real server, with real clients, cancelling and closing connections |
| `t/config-service/` | the key and value messages and the `services` file that the tests use |

## Not done yet

* The generation of `main()`: the code that makes the servers and registers every table.
* Removing a key; persistence; a `Watch` of all keys, or of a range.
* A `Set` that is only made if the key has the value that the caller saw (compare-and-set).
