# Examples

| program | what it shows |
|---|---|
| [minimal](minimal/README.md) | the smallest server, synchronous client and asynchronous client: start here |
| [metrics-server](metrics/metrics-server.c) | a server with `/healthz` and `/metrics` on the gRPC port |
| [libuv-server, libuv-client](libuv-server.c) | a Greeter service and its client on libuv, with optional TLS ([client](libuv-client.c)) |
| [background-rpc](background-rpc.c) | gRPC in a thread of its own, that the rest of the program can ignore |
| [files](files/README.md) | a file store that streams records both ways, with and without an event loop |
| [config-server](config-server/README.md) | a configuration server made by a code generator, with Get, Set and Watch |
| [etcd-client](etcd/README.md) | a command line client of a real etcd server |
| [grpcurl-clone](grpcurl-clone/README.md) | calls any server that has reflection, with JSON or text messages |
| [cloud-auth-client](cloud-auth-client.c) | calls that carry an access token from Google Cloud or another cloud |
| [gcp-service-account](gcp-service-account.c) | a Google Cloud service account key as credentials |

CMake builds them where what they need is installed; `make` does too, except for `metrics-server`. The programs' options are in the comment
at the top of each source file, or in its README.
