# A file store

A server keeps files of address records (`files.proto`) and clients list,
download and upload them, as streams from one end to the other: no file is
ever held in memory whole (but see the note on `-t` below).

    mkdir store
    ./files-server 50051 store &
    ./files-client-sync 50051 put addresses.json people.pb
    ./files-client-async 50051 list get people.pb copy.json

A name's ending says the format: `.pb` (varint-delimited), `.tfrecord` or
`.json` (JSON lines). So putting and getting also converts.

| program | what it shows |
|---|---|
| `files-server PORT DIR` | one thread; downloads with `protobuf_c_grpc_pipe()`, uploads into `protobuf_c_grpc_file_writer()` |
| `files-server -t PORT DIR` | a `thread_safe` server with a thread reading and sending each download, obeying `pause()` and `cancel()` |
| `files-client-async PORT OP...` | an event loop; all the operations at once |
| `files-client-sync PORT OP...` | calls that wait (a ProtobufCGrpcSyncClient), with no loop of its own |
| `files-client-sync -j 4 ...` | four threads sharing that client |

The operations are `list`, `get NAME FILE` and `put FILE NAME`.

What to know:

* An upload sends the name as its first message, as a call has nowhere else to
  carry it. `common.c` has the stream that adds it, and `server.c` the one that
  takes it off.
* A file appears in the store only if the whole of it arrived.
* With `-t`, flow control is loose: what a thread has sent that the loop has not
  yet taken up is not counted, so a thread that reads faster than the loop can
  keep up with may queue much of a large file.
* The server listens on 127.0.0.1 only, and checks nothing about who calls.

`smoke-test.sh` runs every program against both servers.
