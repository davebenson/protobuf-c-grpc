# Fuzzing the connections

Two [libFuzzer](https://llvm.org/docs/LibFuzzer.html) harnesses drive the
sans-I/O API of `protobuf-c-grpc-conn.h` (`conn_read`, `conn_write`,
`conn_handle_expiry`), so no sockets are involved:

| harness | the bytes are | what is running |
|---|---|---|
| `fuzz-server-conn` | what a client sends | a server connection with a service that has every method of `t/loopback.proto` (unary, both kinds of stream, errors, early finish) |
| `fuzz-client-conn` | what a server sends | a client connection with one call of each of those methods in progress (stream 1 is the unary call, 3 the next, ...) |

The harness gives the server the HTTP/2 client preface, so the fuzzer starts
at frames; a flag in the first byte of an input turns that off. The first byte
also says how big the reads are (the whole input at once, or 1 to 64 bytes
at a time, which is how partial frames reach the parser). See `fuzz-common.h`.
Output of the connection is drained and dropped between reads.

Both harnesses build with the zlib plugin when it is there, so compressed
messages (and bombs) are read.

## Corpus

`fuzz/corpus/{server,client}` holds seeds made by `fuzz-gen-seeds`: a real
client connection and a real server connection talk, and each direction is
saved (plain, with one call cancelled, with compressed messages; each whole and
in 32-byte reads). They are also a regression test: every build with
`BUILD_TESTS` runs them through the harness logic (`fuzz-replay-*-conn`, tests
`fuzz-corpus-server` and `fuzz-corpus-client`), with any compiler, without
libFuzzer. Add an input that once crashed to the corpus to keep it fixed.

Regenerate the seeds (after a change of `t/loopback.proto` or of
`fuzz_issue_calls()`): `fuzz-gen-seeds fuzz/corpus`.

## Running

libFuzzer needs clang, and the library must be built with the same
instrumentation (Apple's clang has no libFuzzer: use Homebrew's `llvm`):

```sh
CC=clang cmake -S . -B build-fuzz -DWITH_FUZZ=ON \
  -DCMAKE_C_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize=function -g -O1"
cmake --build build-fuzz --target fuzz-server-conn fuzz-client-conn
mkdir -p work/server work/client
cp fuzz/corpus/server/* work/server/
build-fuzz/fuzz-server-conn -max_len=8192 work/server
```

`-fno-sanitize=function` is there because the generated code calls a
handler through the generic closure type of `ProtobufCAsyncSvc`, which clang's
function-type check reports.

To keep what a run found: `fuzz-server-conn -merge=1 fuzz/corpus/server work/server`
(this adds only inputs that reach new code; keep the corpus small).

## Not covered (yet)

* Timers: `conn_handle_expiry()` is called after every read, but only does
  something if the real clock says so, and the inputs do not wait.
  Keepalive, deadlines and the connection age/idle limits are not reached.
  A clock that the harness sets would fix that (see `TODO.md`).
* The framing of requests is fuzzed through HTTP/2; the messages inside a
  gRPC frame are the generated unpacker's, which has its own fuzzers upstream.
* Memory leaks: LeakSanitizer does not run on macOS (use Linux, or valgrind
  on the replay binaries).
