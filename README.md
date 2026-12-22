# protobuf-c-grpc

gRPC for C: servers and clients for [protobuf-c](https://github.com/protobuf-c/protobuf-c), over HTTP/2 using
[nghttp2 version 2][ng2].

* Unary and all three kinds of streaming calls.
* You need not choose an event loop: there is a default one (epoll on Linux, `poll(2)` elsewhere). Others, and
  TLS libraries, are plugins.
* One port can serve gRPC, unary calls as JSON over HTTP/1.1, and ops pages such as `/healthz` and `/metrics`.
* Deadlines, metadata, authentication, compression, reflection, load balancing and Prometheus metrics.

**[API reference](https://davebenson.github.io/protobuf-c-grpc/reference.html)**

## A server

Write a `.proto`:

```proto
syntax = "proto3";
package demo;

message Note { string text = 1; }

service Echo {
  rpc Say(Note) returns (Note);
}
```

implement its method, and listen:

```c
#include <stdlib.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "echo.svc.pb-c.h"	/* generated from echo.proto */

static void
say(Demo__Echo__AsyncSvc         *svc,
    const Demo__Note             *req,
    Demo__Note__AsyncSvcClosure   closure,
    void                         *closure_data)
{
	Demo__Note reply = DEMO__NOTE__INIT;

	reply.text = req->text;
	closure(&reply, NULL, closure_data);
}

static Demo__Echo__AsyncSvc echo = { DEMO__ECHO__ASYNC_SVC_BASE_INIT, say };

int main(int argc, char **argv)
{
	unsigned port = argc > 1 ? atoi(argv[1]) : 50051;
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);

	protobuf_c_grpc_server_add_service(server, &echo.base, NULL);
	protobuf_c_grpc_server_listen(server, "127.0.0.1", port);
	protobuf_c_grpc_main_run();
	return 0;
}
```

## A client

A client can wait for its answer:

```c
#include <stdio.h>

#include "protobuf-c-grpc/protobuf-c-grpc-synchronous.h"
#include "echo.svc.pb-c.h"

int main(void)
{
	ProtobufCGrpcSyncClientOptions co = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;

	co.host = "127.0.0.1";
	co.port = 50051;
	ProtobufCGrpcSyncClient *client = protobuf_c_grpc_sync_client_new(&co);
	ProtobufCSyncSvc *service =
		protobuf_c_grpc_sync_client_add_service(client, &demo__echo__svc_descriptor, NULL);

	Demo__Note note = DEMO__NOTE__INIT;
	note.text = "hello";

	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	Demo__Note *reply = demo__echo__sync_svc__say(service, &note, &error);
	if (reply == NULL) {
		fprintf(stderr, "error: %s\n", error.message);
		return 1;
	}
	puts(reply->text);
	demo__echo__sync_svc__say__free_response(service, reply);
	return 0;
}
```

or be called back from the event loop, here once a second:

```c
#include <stdio.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-main.h"
#include "echo.svc.pb-c.h"

static void
on_reply(const Demo__Note *reply, const ProtobufCError *error, void *data)
{
	puts(error == NULL ? reply->text : error->message);
}

static void
send_note(void *service)
{
	Demo__Note note = DEMO__NOTE__INIT;

	note.text = "hello";
	demo__echo__async_svc__say(service, &note, on_reply, NULL);
}

int main(void)
{
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	co.host = "127.0.0.1";
	co.port = 50051;

	ProtobufCGrpcClient *client = protobuf_c_grpc_client_new(&co);
	ProtobufCAsyncSvc *service =
		protobuf_c_grpc_client_add_service(client, &demo__echo__svc_descriptor, NULL);
	protobuf_c_grpc_main_add_periodic(1000, send_note, service);
	protobuf_c_grpc_main_run();
	return 0;
}
```

The three programs are in [examples/minimal/](examples/minimal/README.md), with their error handling and cleanup.

## Building

You need [protobuf-c](https://github.com/protobuf-c/protobuf-c) 1.5.x with its `protoc-gen-c`, `libnghttp2v2`,
and, for the service code generator, a C++ compiler and libprotoc.

    cmake -S . -B build && cmake --build build && ctest --test-dir build
    # or
    autoreconf -i && ./configure && make && make check

A newer protobuf-c, with edition features, manifests and the map flag, adds editions, `json_name` and map
support and the type registry. Those are not released yet. The build says what it found.

Optional dependencies (libuv, GLib, liburing, OpenSSL, GnuTLS, zlib, zstd, snappy, libsodium, libcurl) are used
if found.

## Libraries

Each has its own pkg-config file, so they can be packaged separately.

| library | what it adds |
|---|---|
| `protobuf-c-grpc` | HTTP/2 and gRPC engine, clients, servers, epoll and poll(2) loops; JSON, text and YAML formats; type registry |
| `-uv`, `-glib`, `-uring`, `-dispatch` | other event loops |
| `-openssl`, `-gnutls` | TLS |
| `-zlib`, `-zstd`, `-snappy` | message compression |
| `-lb` | load balancing: static or DNS resolver, `pick_first` or `round_robin` |
| `-prometheus`, `-otlp` | metrics |
| `-password`, `-oauth` | password checking, OAuth 2.0 client credentials |
| `-http1` | a small HTTP/1.1 client |

## Documentation

| | |
|---|---|
| [API reference](https://davebenson.github.io/protobuf-c-grpc/reference.html) | every header, type and function |
| [USING.md](docs/USING.md) | options, timeouts, streaming, errors, threads, HTTP/1.1, reflection, authentication, metrics, logging |
| [GUIDES_FOR_C.md](docs/GUIDES_FOR_C.md) | gRPC's guides one by one: what is here and what is missing |
| [TRANSPORTS.md](docs/TRANSPORTS.md) | event loops and TLS |
| [AUTH.md](docs/AUTH.md), [METRICS.md](docs/METRICS.md), [EVENTS.md](docs/EVENTS.md) | authentication, metrics, events |
| [LOAD_BALANCING.md](docs/LOAD_BALANCING.md), [THREADS.md](docs/THREADS.md) | load balancing, threads |
| [BENCHMARKS.md](docs/BENCHMARKS.md), [COMPARISONS.md](docs/COMPARISONS.md) | speed and size |

More programs are in [examples/](examples/), including a [file store](examples/files/README.md) that streams
both ways and a [configuration server](examples/config-server/README.md).

## Status

New and changing: expect API changes. Retries and request hedging exist, and are off unless a retry policy is given (see [the guide](docs/GUIDES_FOR_C.md#retry)).

This was formerly `protobuf-c-grpc2`; the `2` is gone from all names.

## License

BSD 2-clause, the same as protobuf-c; see `LICENSE`.

[ng2]: https://github.com/nghttp2/nghttp2
