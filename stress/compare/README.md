# Making COMPARISONS.md

`compare.py` builds the implementations, measures them and writes
[COMPARISONS.md](../../docs/COMPARISONS.md). It is for Linux, and runs in Docker:

    stress/compare/run-docker.sh                  # on this machine
    stress/compare/run-docker.sh --host NAME      # on one reached by ssh NAME
    stress/compare/run-docker.sh --quick          # one short run, to try it

That needs only Docker where it runs; the `Dockerfile` pins what is built and
measured with. The sources of protobuf-c and nghttp2-v2 are
taken from checkouts beside this one. A full run
takes an hour or more; leave the machine otherwise idle.

## The pieces

| file | what it is |
|------|------------|
| `min-c/`, `min-cpp/`, `../go/min-*`, `../rust/src/bin/min-*` | minimal servers and clients, for code and disk size |
| `stress-main.c` | the stress test's C and C++ implementations as programs |
| `load.c` | load for a server: many connections, full speed or a fixed rate |
| `compare.py` | builds, measures, writes the report |
| `Dockerfile`, `run-docker.sh` | where it runs |

The C programs use the `epoll` adapter; the report has the server on `poll` and
`io_uring` too.

The programs measured for memory and CPU time speak the stress test's line
protocol (see `../common.h`), so another language is added by implementing it
there, adding its minimal server and client, and listing it in `compare.py`.
