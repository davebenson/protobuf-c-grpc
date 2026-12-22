# grpcurl-clone

A command line tool in the manner of [grpcurl](https://github.com/fullstorydev/grpcurl):
it calls gRPC services with JSON (or the protobuf text format) and asks servers
what they serve. It was written to find what protobuf-c-grpc lacks for such a
tool, so the part that matters most is [the gaps](#gaps) below.

    grpcurl-clone [flags] [address] list [service]
    grpcurl-clone [flags] [address] describe [symbol]
    grpcurl-clone [flags] address service/method [-d DATA]... [service/method [-d DATA]...]...

* **Where the descriptors come from,** as in grpcurl, in this order:
  1. the `.proto` files and descriptor sets of `-proto` and `-protoset` (more
     than one of each; `-import-path` says where to look for a file that is not
     there as given). With any, `list` and `describe` do not ask the server;
  2. for a call, the services compiled into the program (Greeter, etcd's KV,
     Watch, Lease and Auth, the file store, the reflection service), unless
     `-use-reflection`;
  3. the server's reflection service, which fills a registry
     (`protobuf-c-registry.h`) with message and service descriptors made at run
     time, streaming included: for a service the program does not have, for every
     call with `-use-reflection`, and for `list` and `describe` of an address.
     With no address, `list` and `describe` show the compiled-in services.
* **`list`, `describe`:** `list` shows the services, or the methods of one;
  `describe` prints a service, method, message or enum as `.proto` text (all
  the services without a symbol, with `-proto` or `-protoset`).
* **A call:** `-d` is the request, as JSON (any number of values, or `@` for standard
  input) or, with `-format text`, as the protobuf text format (one message per
  `-d`); the responses are written the same way. Unary, server streaming, client
  streaming and bidirectional methods all work. `Any` is resolved from the messages
  of the registry in use and the compiled-in ones.
* **Several calls:** for a method with one request, **each request is a call of its
  own**, in order (`-d '{"name":"a"} {"name":"b"}'`, several `-d`, or JSON values on
  standard input), one connection serving them all. `-repeat N` makes each N times,
  and `-parallel N` runs up to N at once (on either API: the asynchronous client
  has them in flight on its loop, the synchronous one on N threads); with calls at
  once each call's responses are written as a block, when it is over. **Several
  methods** can be named after the address, each with `-d` of its own (`-d` before the
  address is for the methods that have none): `address pkg.S/One -d '{...}' pkg.S/Two
  -d '{...}'`. A call that fails is reported (as `Call: 2 (pkg.S/One)` when there are
  several) and the others go on; the exit status is that of the first to fail.
* **Streams of requests** (client streaming and bidirectional) take all the values
  of the `-d` as the stream, and with `-d @` **read standard input as it arrives**:
  each JSON value is sent as soon as it is read, and the responses are written as
  they come, so that a call can be driven from a pipe or typed. The stream ends at
  the end of standard input. (`-format text` reads it all first.)
* **`-api sync|async`:** which of the library's client APIs makes the calls and
  the reflection requests of `list` and `describe`: `ProtobufCGrpcSyncClient`
  (calls that wait, with `ProtobufCSyncSvc` and pull streams) or
  `ProtobufCGrpcClient` on the poll loop (callbacks and push streams). The two
  give the same results; the [smoke test](smoke-test.sh) runs everything on
  both. (Getting the descriptors for a call from reflection always uses the
  asynchronous client: that is what the registry's fetch is made with.)
* **Exit status:** as grpcurl's, 64 plus the gRPC status of a failed call (so
  `UNAVAILABLE`, 14, is 78); 2 for bad usage, 1 for other failures.

## Flags

| grpcurl flag | here |
| --- | --- |
| `-plaintext`, `-insecure`, `-cacert`, `-cert`, `-key`, `-servername`, `-authority` | yes (needs OpenSSL for TLS) |
| `-d` (including `@`), `-H`, `-rpc-header` | yes: the headers go with each call (`request_headers` of the caller), in the clear too |
| `-reflect-header` | yes: for reflection only, as call credentials of the client that asks |
| `-emit-defaults`, `-allow-unknown-fields` | yes |
| `-msg-template` | yes, for `describe` of a message of the program or of a `-proto` or `-protoset` file (the template has the defaults, not sample values); not for what reflection describes |
| `-max-time`, `-connect-timeout`, `-keepalive-time`, `-max-msg-sz` | yes |
| `-timeout`, `-deadline` | (not in grpcurl) the same as `-max-time`: the deadline of the call, over all its attempts |
| `-retry-attempts N`, `-retry-codes`, `-retry-initial-backoff`, `-retry-max-backoff`, `-retry-multiplier` | (not in grpcurl) a [retry policy](../../docs/RETRY.md): up to N attempts, after a growing wait, on the listed statuses (names or numbers; default `UNAVAILABLE`). `-v` shows each attempt as it ends. Both APIs. A request that never reached a connection is not tried again (it fails at once), as in the library |
| `-hedge-attempts N`, `-hedge-delay S` | (not in grpcurl) hedging: up to N attempts, one every S seconds (all at once if 0), and the first to answer wins; `-retry-codes` lists the statuses that start the next at once. For a call with one request. Both APIs |
| `-retry-transparent` | (not in grpcurl) try again only what no server processed (a refused stream); alone, or with the above |
| `-wait-for-ready` | (not in grpcurl) a call that finds no connection (a server that is not up yet, a balancer's address that fails) waits for one, for `-max-time` (then `DEADLINE_EXCEEDED`, with the last connection failure) or for ever without it. Both APIs. Not for reflection. A service config's `waitForReady` does the same, per method |
| `-retry-throttle MAX,RATIO` | (not in grpcurl) gRPC's `retryThrottling`: a budget for retries. `-api async` only: the synchronous client has no throttling |
| `-service-config FILE\|JSON` | (not in grpcurl) a [gRPC service config](../../docs/SERVICE_CONFIG.md), as JSON given here or in a file: the balancing policy (`-api async`), per method the retry or hedging policy and the `timeout` (where it is sooner than `-max-time`), and `retryThrottling` (`-api async`). Settings that are known and not acted on (`waitForReady`, message size limits) are named under `-v`; a typo is an error. The flags win over the config (`-retry-attempts 1` turns its retries off). Needs a build with the service config library (protobuf-c 1.5.3) |
| `-lb pick_first\|round_robin` | (not in grpcurl) balance over the addresses of a name (DNS), or over a list `host:port,host:port`. `-api async` only: the synchronous client has no balancer |
| `-v` | says what it resolved, and shows the response headers and trailers as the library passes them on (not `grpc-status` and the like); `libuv-server` sets `x-greeter` and `x-greeted` for it to show |
| `-version`, `-help` | yes |
| `-proto`, `-protoset`, `-import-path` | yes, imports followed; with the registry's limits (see below) |
| `-use-reflection` | yes: the descriptors of a call come from the server's reflection, compiled in or not |
| `-unix` | yes (the address is a socket path) |
| `-format json\|text` | yes |
| `-user-agent` | yes (`ProtobufCGrpcClientOptions::user_agent`) |
| `-use-compression` | yes: the request is sent in gzip, whatever the server lists (`FORCE`); needs a build with zlib. Every algorithm built in (gzip, deflate, zstd, snappy) is always read, and answered to |
| `-compression NAME\|none` | (not in grpcurl) `FORCE`, in that algorithm, ranked first; `none` sends as it is |
| `-expand-headers` | no (not done: it is no gap of the library) |

`-proto` is read by the registry's own `.proto` parser
(`protobuf_c_registry_parse_proto_file()` in `protobuf-c-registry.h`), which
follows `import` as grpcurl does: a file is looked for as `<dir>/<name>` in each
`-import-path` directory in order (with none given, in the working directory),
a path under a directory is the same file as the import of it, and a file is
read once however many import it. `google/protobuf/*.proto` need not be found:
the well-known types are taken to be built in where the registry has them. The
parser has its limits otherwise (no editions or groups, options mostly
ignored); a descriptor set that `protoc --include_imports --descriptor_set_out`
wrote has everything and is the way for those.

## Gaps

What writing it showed that protobuf-c-grpc (or protobuf-c) does not have, most
important first:

1. **Unknown status details.** The details of a `grpc-status-details-bin` are
   printed as grpcurl prints them, if their types are known: the standard error
   details, the messages of the server (by reflection) or of `-proto`, and those
   compiled in. Of any other only the type name is shown, as the library does not
   keep its bytes.
2. **Not gaps of the library, but simplifications:**
   a server that refuses `-use-compression` (UNIMPLEMENTED) is not retried
   without it (a client that goes on learns, but this makes one call); `list` and `describe` ask for `grpc.reflection.v1`
   only (the fetch for a call tries `v1alpha` too); a message template has
   defaults rather than sample values; a request in the text format is one
   message, so it cannot feed a stream of requests; `Any` through the registry
   is wired but not covered by the smoke test.

## Building and testing

It is built with the examples (CMake and autotools), needs the poll adapter, and
uses OpenSSL for TLS if there is any. `smoke-test.sh` runs `libuv-server` (which
serves reflection and a Server header) and calls it with both APIs: in
cleartext, over a unix-domain socket, over TLS with a throwaway certificate, by
the compiled-in descriptors, by reflection, and by a `.proto` file and a
descriptor set (protoc is used if there is one); and, if docker is there, runs
the bidirectional calls against etcd (`etcdserverpb.Watch/Watch`).
