# Benchmarks

protobuf-c-grpc against gRPC C++, tonic (Rust), grpc-go, grpc-java, grpcio
(Python), grpc-js (Node) and .NET gRPC (C#), with the stress test (`stress/`):
calls of the address book lookup, a server streaming call whose answer is on
average 2.27 address records. Each combination makes one million calls, except
those with Python, which make 100,000.

"C" is this library (the epoll backend); "Other" is one of the rest. "Client C
/ Server Other" is the C client against the other server, and so on. Each
combination was run three times, and every number for it is from the run with
the median throughput. The first row of each summary table is the C client with
the C server.

## Summary

Latency, in microseconds, from sending a call to the arrival of each of its
replies. Smaller is better.

**Median**

| Other  | Client C / Server Other | Client Other / Server C | Client Other / Server Other |
|--------|------------:|------------:|------------:|
| (C)    | 926 | 926 | 926 |
| C++    | 1580 | 3239 | 5110 |
| Rust   | 1817 | 2002 | 3074 |
| Go     | 1916 | 2647 | 3975 |
| Java   | 2592 | 3802 | 6319 |
| Python | 41147 | 16291 | 62478 |
| Node   | 5390 | 8186 | 11652 |
| C#     | 1462 | 2566 | 3098 |

**Mean ± standard deviation**

| Other  | Client C / Server Other | Client Other / Server C | Client Other / Server Other |
|--------|------------:|------------:|------------:|
| (C)    | 927 ± 54 | 927 ± 54 | 927 ± 54 |
| C++    | 2668 ± 3082 | 3456 ± 1522 | 5639 ± 2737 |
| Rust   | 1909 ± 765 | 2117 ± 913 | 3246 ± 1431 |
| Go     | 2179 ± 1158 | 2874 ± 1312 | 4408 ± 2292 |
| Java   | 3513 ± 3711 | 5808 ± 7572 | 9229 ± 11561 |
| Python | 41051 ± 2293 | 18119 ± 6667 | 62267 ± 3326 |
| Node   | 6326 ± 3045 | 9740 ± 4088 | 13317 ± 6601 |
| C#     | 1877 ± 1244 | 3229 ± 2745 | 4062 ± 3556 |

## Throughput

Calls per second, the whole run (4 clients). Larger is better.

| Other  | Client C / Server Other | Client Other / Server C | Client Other / Server Other |
|--------|------------:|------------:|------------:|
| (C)    | 136400 | 136400 | 136400 |
| C++    | 41000 | 33200 | 19400 |
| Rust   | 63700 | 48600 | 32900 |
| Go     | 58100 | 43800 | 28700 |
| Java   | 36500 | 20700 | 13400 |
| Python | 3100 | 6100 | 2000 |
| Node   | 13900 | 13000 | 7000 |
| C#     | 67500 | 39100 | 31200 |

## Details

| Server | Client | Time | Calls/s | Mean ± stddev | Median | p99 | Max | Errors |
|--------|--------|-----:|--------:|--------------:|-------:|----:|----:|-------:|
| C | C | 7.33 s | 136372 | 927 ± 54 | 926 | 1025 | 3087 | 0 |
| C | C++ | 30.13 s | 33192 | 3456 ± 1522 | 3239 | 8268 | 21147 | 0 |
| C++ | C | 24.39 s | 41009 | 2668 ± 3082 | 1580 | 15583 | 47034 | 0 |
| C++ | C++ | 51.45 s | 19436 | 5639 ± 2737 | 5110 | 14194 | 25704 | 0 |
| C | Rust | 20.58 s | 48592 | 2117 ± 913 | 2002 | 4821 | 12778 | 0 |
| Rust | C | 15.70 s | 63708 | 1909 ± 765 | 1817 | 4163 | 9267 | 0 |
| Rust | Rust | 30.35 s | 32945 | 3246 ± 1431 | 3074 | 7512 | 22570 | 0 |
| C | Go | 22.86 s | 43750 | 2874 ± 1312 | 2647 | 7572 | 18295 | 0 |
| Go | C | 17.20 s | 58145 | 2179 ± 1158 | 1916 | 5873 | 16336 | 0 |
| Go | Go | 34.89 s | 28659 | 4408 ± 2292 | 3975 | 12052 | 27023 | 0 |
| C | Java | 48.27 s | 20716 | 5808 ± 7572 | 3802 | 33638 | 336247 | 0 |
| Java | C | 27.39 s | 36511 | 3513 ± 3711 | 2592 | 15367 | 113796 | 0 |
| Java | Java | 74.72 s | 13384 | 9229 ± 11561 | 6319 | 49667 | 628102 | 0 |
| C | Python | 16.28 s | 6143 | 18119 ± 6667 | 16291 | 40706 | 125937 | 0 |
| Python | C | 32.16 s | 3109 | 41051 ± 2293 | 41147 | 44081 | 54037 | 0 |
| Python | Python | 48.85 s | 2047 | 62267 ± 3326 | 62478 | 67442 | 78227 | 0 |
| C | Node | 77.06 s | 12976 | 9740 ± 4088 | 8186 | 26454 | 108109 | 0 |
| Node | C | 72.10 s | 13869 | 6326 ± 3045 | 5390 | 16422 | 83037 | 0 |
| Node | Node | 142.22 s | 7031 | 13317 ± 6601 | 11652 | 34586 | 160977 | 0 |
| C | C# | 25.55 s | 39133 | 3229 ± 2745 | 2566 | 15119 | 55648 | 0 |
| C# | C | 14.81 s | 67526 | 1877 ± 1244 | 1462 | 7007 | 19156 | 0 |
| C# | C# | 32.03 s | 31217 | 4062 ± 3556 | 3098 | 20198 | 70856 | 0 |

Latencies are in microseconds. Every run answered all of its calls with the
expected number of replies (2,274,256 per million calls) and no errors.

## Memory

Peak resident set size (MB) of each process, as the driver's `wait4()` reports
it: the server, and one of the 4 clients (the mean of the four). Smaller is
better. The server is one process and each client is one process, so the
whole run is the server plus four clients. A client keeps the latency of every
reply, so its figure depends on the number of calls: compare the Python rows
(a tenth as many) with care.

| Server | Client | Server MB | Client MB (each) |
|--------|--------|----------:|-----------------:|
| C | C | 4.3 | 8.4 |
| C | C++ | 4.0 | 24.4 |
| C++ | C | 29.9 | 8.4 |
| C++ | C++ | 39.9 | 23.7 |
| C | Rust | 4.2 | 20.2 |
| Rust | C | 7.0 | 8.4 |
| Rust | Rust | 7.7 | 20.2 |
| C | Go | 4.3 | 28.0 |
| Go | C | 23.2 | 8.5 |
| Go | Go | 23.0 | 28.0 |
| C | Java | 4.2 | 295.9 |
| Java | C | 300.0 | 8.4 |
| Java | Java | 350.3 | 295.1 |
| C | Python | 4.1 | 40.0 |
| Python | C | 41.4 | 4.5 |
| Python | Python | 41.6 | 39.9 |
| C | Node | 4.4 | 165.2 |
| Node | C | 144.2 | 8.3 |
| Node | Node | 147.3 | 162.8 |
| C | C# | 4.3 | 78.4 |
| C# | C | 85.1 | 8.3 |
| C# | C# | 82.6 | 77.9 |

This is the peak of the whole process, including the runtime (and the Java and
.NET heaps with their default settings, the gRPC C++ thread pool) and the code
and libraries that are mapped in, not only what the calls use. The C++ server's
peak varied from run to run (29 to 36 MB with the C client).
[COMPARISONS.md](COMPARISONS.md) measures memory more closely.

## How it was measured

* Machine: Intel Core i3-10110U (2 physical cores, 4 hardware threads), 16 GB,
  Linux 6.12.94, `powersave` governor, in a Debian 13 Docker container.
  Everything ran on it, over the loopback interface: the server, and 4 client
  processes, none of them pinned to a CPU, so they compete for the cores.
* `stress-epoll -n 4 -p 32 -r 250000 -m lookup -g 100000000 -S <server> -C <client>`:
  4 clients, each keeping 32 calls in flight until it has had 250,000 answered
  (25,000 where either side is Python).
  The data is `stress/addresses.tsv` (100 records); a lookup finds a person
  (both names), or everybody with a last name, or nobody (every 7th call).
  Every reply is checked against the book, and so is the number of replies.
* The time is from the moment the driver tells all of the clients to start,
  which it does when every one of them is connected, to the last result, so
  process start and the first connection are not in it.
* Each client records the latency of every reply and reports the mean and
  standard deviation (two passes over the samples: the deviations from the
  mean, which does not lose digits or overflow as sum of squares does), the
  median and the 99th percentile. The driver combines the clients' means and
  standard deviations as one set of samples, so the mean and standard
  deviation above are those of all 2.27 million latencies of the run. The
  median, p99 and max are the average of the clients' medians, and the worst
  p99 and maximum of any client.
* The standard deviation is within one run. Throughput of the three runs of a
  combination agreed within 6 percent (most within 2); for the C++ server with
  the C client the median latency ranged from 1406 to 2402.
* Java and .NET compile as they run, and every run starts fresh processes, so
  their warming up is in the time and the latencies.
* The C server was started with `-g 100000000`, a very large flood protection
  bucket: gRPC C++ clients (and others) make the default one run dry at this
  speed, see `glitch_ratelim_burst` in the server options.
* Versions: gRPC C++ 1.51.1 (callback API), tonic 0.14.9 on tokio 1.x (rustc
  1.98), grpc-go 1.85.0 (Go 1.27.1), grpc-java 1.86.0 (OpenJDK 21), grpcio
  1.86.0 (asyncio, Python 3.13), `@grpc/grpc-js` 1.14.7 (Node 22), Grpc.AspNetCore
  and Grpc.Net.Client 2.85.0 (.NET 9), protobuf-c-grpc and nghttp2-v2 as in
  this tree. Release builds.

## What to read from it

* The C client and server together have about twice the throughput of the next
  pair (the C client with the C# server), or more, for this call. These runs do
  not say why; I have not profiled any of them. CPU time per call is in
  [COMPARISONS.md](COMPARISONS.md).
* None of the other implementations was tuned (thread counts, window sizes,
  batching, connection count, runtime settings), so their numbers are what a
  straightforward implementation of the service gives, not the best they can
  do. The C server is a single thread and does not use the other cores; Python
  and Node are one process each.
* The C server needs 4 MB; the others 7 to 350 MB. The C client needs 8 MB for
  a million calls; the others 20 to 296 MB. Part of that is the runtime and the
  libraries rather than per call state, and I have not separated them.
* All of the implementations answered every call correctly (the clients check
  each reply and the reply count).

## Reproducing

`stress/bench.sh` does these runs in the Docker image of the comparisons (it
takes about 50 minutes on this machine):

    stress/compare/run-docker.sh --check    # builds the image
    docker run --rm --network host --ulimit nofile=8192:8192 grpc-compare stress/bench.sh

With `--host NAME`, `run-docker.sh` builds the image on another machine over
ssh; run the second command there. The driver is described in
[stress/README.md](../stress/README.md).
