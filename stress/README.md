# Stress testing

Paths such as `stress/...` are from the top of the source tree.

`driver.cc` forks a server and N clients on one machine. Each client
keeps a fixed number of requests in flight and stops after a given number of
them have been answered; the program prints throughput and latency and exits
nonzero if any call failed or went missing. It is built once per I/O backend
(`stress-uv`, `stress-poll`, `stress-dispatch`, `stress-dispatch-embed`, `stress-glib`) by CMake and by `make check`, which also runs a
short run of every method (`stress/smoke.sh`).

    stress-poll -n 8 -p 50 -r 5000 -m mixed -d 1

* `-n` clients (default 1), `-p` requests in flight per client (10),
  `-r` responses each client waits for (1000), `-P` port (50099).
* `-m` picks the method: `noop` (answers at once), `spin` (the server
  busy-waits `-d` milliseconds), `delay` (the server answers after `-d`
  milliseconds from a timer), `echo` (a bidirectional stream of `-c`
  messages, each answered: bidirectional streaming), `collect` (client
  streaming: `-c` messages, one response that names the call and counts the
  messages, which the client checks), `lookup` (server streaming: a small
  address book: the request is a first and last name, the response is a stream
  of that person's address records; see below), or `mixed` (all of them in
  turn). `-c` is the number of messages of `echo` and `collect` calls.
* `-S` and `-C` pick the implementation of the server and of the clients:
  `c` (this library, the default) or `cpp` (gRPC C++). They are separate, so
  `-S cpp -C c` runs this library's clients against a gRPC C++ server (and
  `-S c -C cpp` the reverse), which checks the two against each other. The C++
  side (`stress/impl-cpp.cc`, written with the callback API) is built if
  pkg-config finds `grpc++` (perhaps with `PKG_CONFIG_PATH`; its `protoc` and
  `grpc_cpp_plugin` must be those of the same installation as libgrpc++), and
  can be turned off with `-DWITH_GRPCPP=OFF` / `--without-grpcpp`; `smoke.sh`
  then runs every method for each combination. If libgrpc++ is in a directory
  that is not on the linker's path, give Autotools
  `LDFLAGS=-Wl,-rpath,<dir>`.
* `-S` and `-C` also take a program in any language, as a path (or
  `exec:` and a path), for instance `-S exec:stress/rust/target/release/stress-rust`.
  The driver starts it with `server` or `client` and the options (`--port`,
  `--method`, `--pending`, `--requests`, `--duration-ms`, `--echo-count`,
  `--book`) and talks to it in lines on its standard input and output (the
  protocol is described in `stress/common.h`): a server says `ready` once it
  listens; a client connects (with one call that is not counted), says
  `ready`, and waits for `go`; the driver sends `go` to all of the clients
  at once when every one is ready, so the time reported leaves out all of
  the setup, and a client ends with one `result ...` line. The implementations
  written in C and C++ use the same protocol. `stress/rust` is a tonic
  implementation: CMake builds it with cargo (`-DWITH_RUST=OFF` to skip) and
  `smoke.sh` runs it against the others; with Autotools, run `cargo build
  --release` in `stress/rust` (with `PROTOC` set) and `smoke.sh` will find the
  binary, or set `STRESS_RUST`. `stress/go` is a grpc-go implementation, built
  the same way (`-DWITH_GO=OFF` to skip; otherwise run `stress/go/build.sh`,
  which needs `go` and `protoc`; `STRESS_GO` names the binary). An
  interpreter works the same way if the script has a `#!` line.
* `-g` the C server's flood protection (`glitch_ratelim_burst` and
  `glitch_ratelim_rate` of the server options). The default bucket is too small
  for a gRPC C++ client at full speed: it sends a WINDOW_UPDATE for every
  response, which arrives after the stream has closed, and the HTTP/2 library
  counts each of those against the bucket and closes the connection when it is
  empty. A run of `-S c -C cpp` at tens of thousands of calls per second needs
  something like `-g 100000000`.
* `-f` the address book for `lookup` and `mixed`: `stress/addresses.tsv` is
  100 invented records, tab separated (first name, last name, street, city,
  state, zip, phone). The server answers from it, and each client checks every
  record it receives against the file and the number of records per call. Some
  queries give a person with two addresses, some only a last name (so several
  people), and every seventh asks for somebody who is not in the book (an empty
  stream).

The program is split so that the implementations are parallel:
`common.h`/`common.c` (the options, the address book, the checks, the latency
log), `impl-c.c` (this library's server and client, on the event loop backend
the binary is linked with), `impl-cpp.cc` (gRPC C++) and `driver.cc` (options,
forking, the report).
