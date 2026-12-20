# Threads

The library is single-threaded: everything is done from the thread that runs
the event loop. A client can opt out of that for its calls. With
`ProtobufCGrpcClientOptions.thread_safe` set, a service handle obtained from
`protobuf_c_grpc_client_get_service()` may be invoked from any thread:

    o.thread_safe = true;
    client = protobuf_c_grpc_client_new(&o);       /* on the loop's thread */
    svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);
    ...
    /* from any thread */
    example__greeter__async_svc__say_hello(svc, &req, on_reply, data);

The thread that creates the client is taken to be the loop thread. A call made
from there goes straight through. A call from another thread packs the request
(so the message may be freed or reused as soon as the call returns), posts it
to the loop with the I/O system's `post` function, which wakes the loop, and
returns; the loop starts the call. A request stream is ready to be written as
soon as the call returns, and what is written is queued behind the call. Its
`cancel`, if you set one, is called on the loop thread, possibly while you are
writing, so it should do no more than set an atomic flag. Everything the client
reports, namely closures, `on_call_done` and the messages of streams, is
delivered on the loop thread. Failures to start a call arrive through the
closure or the response stream, as always.

`protobuf_c_grpc_client_new()`, `_get_service()`, `_free()` and
`_service_set_timeout_ms()` stay on the loop thread; stop the other threads
before freeing the client. The I/O system must have a `post` function (the uv,
poll, uring and GLib adapters do; the dispatch adapter cannot, because a
`ProtobufCRPCDispatch` cannot be woken from another thread), or
`protobuf_c_grpc_client_new()` fails. Posted calls do not keep the loop
running, so keep it alive as you would to wait for a network event. A
connection accepts only a limited number of concurrent calls (the server's
`MAX_CONCURRENT_STREAMS`); calls beyond that fail with `UNAVAILABLE` rather
than wait, so many threads should bound what they have in flight.

## Waiting for a call

A `ProtobufCGrpcSyncClient` makes calls that wait, with no callbacks and no
event loop of yours (`protobuf-c-grpc-synchronous.h`). It mirrors the
asynchronous client: `ProtobufCGrpcSyncClientOptions`, `_sync_client_new()`,
`_sync_client_get_service()` (which gives a `ProtobufCSyncSvc`, the waiting
counterpart of `ProtobufCAsyncSvc`), and `ProtobufCGrpcSyncCaller` for per-call
settings. Call the methods with the helpers protoc-gen-c generates, named for
the method and ending `__sync`:

    ProtobufCGrpcSyncClientOptions o = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;
    o.host = "example.com";
    o.port = 50051;
    ProtobufCGrpcSyncClient *client = protobuf_c_grpc_sync_client_new(&o);
    ProtobufCSyncSvc *svc = protobuf_c_grpc_sync_client_get_service_or_die(
        client, &example__greeter__svc_descriptor);

    ProtobufCError error;
    Example__HelloReply *reply =
        example__greeter__sync_svc__say_hello(svc, &req, &error);
    if (reply != NULL)
        use(reply);
    else
        fprintf(stderr, "%s: %s\n", protobuf_c_grpc_status_name(error.code),
                error.message ? error.message : "");
    protobuf_c_sync_svc_free_message(svc, reply);
    protobuf_c_error_clear(&error);

Each service allocates its responses its own way, so release one only with
`protobuf_c_sync_svc_free_message()`, or with the method's generated
`..__sync_svc__<method>__free_response(svc, reply)`, which also checks the type. These are copies in one allocation: do
not free parts of them, and `protobuf_c_message_free_unpacked()` (or a
generated `__free_unpacked()`) of one stops the program. A `ProtobufCGrpcSyncCaller` sets a
timeout (a `status` callback, request headers, and a `headers` callback for the
response's) for the calls made through it.

There is one event loop in the process, which every sync client shares. No
thread runs it all the time: whichever threads are waiting take turns, so a
program with one thread simply runs it while it waits. Nothing happens while no
thread is in a call: pings go unanswered, and a lost connection goes unnoticed
until the next call. Callbacks that run with the loop (`on_call_done`, a
caller's `status` and `headers`) run on the waiting thread that has it, and must not make a
call that waits: it fails with `FAILED_PRECONDITION`.

Streams work as in the other sort of service: a method with a stream of
responses gives a `ProtobufCPullStream` whose `get_message()` waits, and one
with a stream of requests takes a pull stream of yours, read only on your
threads and only as fast as they can be sent. For a bidirectional call that
means while you are reading responses.

To make some other asynchronous call wait, say one on a `thread_safe` client
whose loop runs on a thread of its own, allocate a
`ProtobufCGrpcSyncWakeup`, call `protobuf_c_grpc_sync_wakeup()` from the
callback that ends the call (from any thread), and wait with
`protobuf_c_grpc_wait_sync()`, which runs the shared loop, or sleeps while
another thread does.

## Deferring work, and blocking work

Two optional members of the I/O system, with helpers that work on any system:

- `protobuf_c_grpc_io_defer(io, func, data)` runs `func(data)` once on the loop
  thread, at the next iteration hook (after the callbacks of the current
  iteration, before the loop waits again). It is a one-shot prepare handle: it
  never runs inside the call, and a function that defers again runs one
  iteration later. Loop thread only; the order of several deferrals is not
  specified.
- `protobuf_c_grpc_io_run_in_background(io, run, data, done, done_data)`
  calls `run(data)` on another thread, then `done(output, done_data)` on the
  loop thread, with what `run` returned. Use it for work that would block the
  loop (a lookup, a slow file). The libuv and GLib systems run it on their own
  thread pools (`uv_queue_work`, `GThreadPool`). The poll, epoll and io_uring
  systems have a `ProtobufCGrpcThreadPool` each, made when first needed, whose
  size is the `thread_pool_size` of their options (default 4). Any other
  system with `post` gets the process-wide pool of
  `protobuf-c-grpc-threadpool.h`. The password checkers and the libcurl
  token transport run on it.

`ProtobufCGrpcThreadPool` (`_thread_pool_new`, `_submit`, `_free`) is available
for your own use too: threads start when work arrives, up to a limit (default
4), and exit after being idle (default 10 s).

## Answering from other threads

A server can do the same for its answers. With
`ProtobufCGrpcServerOptions.thread_safe` set (and an I/O system with `post`),
handlers are still invoked on the loop thread, but the response closure they
are given may be called from any thread, so a handler can pass the request to a
thread pool and answer from there:

    o.thread_safe = true;
    ...
    /* in the handler (loop thread): queue_job(req_copy, closure, closure_data); */
    /* in a worker thread: */
    closure(&reply, NULL, closure_data);   /* packed, posted, sent there */
    /* or, for a method with a response stream: */
    protobuf_c_push_stream_message(responses, &reply.base);
    protobuf_c_push_stream_end(responses);

A response given from another thread is copied, so the message may go as soon
as the call returns. A closure is called once, and a response stream is finished
once; calls on one must not overlap. Both stay usable if the connection or the
server is freed in the meantime (what is written is dropped), and the I/O system
is kept until the last has been finished: a handler that parks one for ever
keeps the I/O system alive. A response stream's `cancel` is called on the loop
thread, possibly while another thread is writing, so it should do no more than
set an atomic flag.

## Running RPC in a thread you can ignore

Most programs would rather not run an event loop at all. With the thread-safe
options, gRPC can live in one background thread that the rest of the program
treats as a handle, as `examples/background-rpc.c` does:

    main()                          RPC thread
    ------                          ----------
    latch_init(&ready);
    pthread_create(rpc_thread_main) loop = protobuf_c_grpc_poll_loop_new();
    latch_wait(&ready);             io   = protobuf_c_grpc_io_system_new_poll(&poll_options);
                                    sts  = ..._secure_transport_system_new_openssl(&ssl_options);
                                    server = protobuf_c_grpc_server_new(&so);  /* thread_safe */
                                    client = protobuf_c_grpc_client_new(&co);  /* thread_safe */
                                    latch_signal(&ready);
    ...any number of threads call   protobuf_c_grpc_poll_loop_run(loop);
    the client's service handle...
    io->post(io, shutdown, ...);    /* shutdown() frees the client and server */
    pthread_join(rpc_thread);

The thread that creates the client and the server must be the one that runs
the loop, which is why they are created in the RPC thread and not in `main()`;
the latch (a semaphore would do) is how `main()` knows the handle is usable.
Callers wait for a reply by having their closure hand the result to a mutex and
condition variable (the closure runs on the RPC thread). To stop, post a
function to the loop with the I/O system's `post`, which is safe from any
thread: it frees the client and the server, the loop has nothing left to wait
for and returns, and `main()` joins the thread. The example is built (and run
as a test) with the poll adapter, so it needs nothing but this library; any
adapter whose I/O system has `post` works the same way. Give it a certificate
and key to run the same thing over TLS.
