# TLS and event loops

Details of the adapters; see [README.md](OLD_README.md) for how they fit into a
server or client.

## TLS with OpenSSL

`protobuf-c-grpc-openssl.h` makes a secure transport system from an
`SSL_CTX` (given in a `ProtobufCGrpcOpensslOptions`). It works with any I/O system (it uses memory BIOs, never sockets):

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());          /* a server */
    SSL_CTX_use_certificate_chain_file(ctx, "cert.pem");
    SSL_CTX_use_PrivateKey_file(ctx, "key.pem", SSL_FILETYPE_PEM);
    ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
    ssl.ctx = ctx;
    o.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
    SSL_CTX_free(ctx);                                        /* it keeps its own reference */

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());         /* a client */
    SSL_CTX_set_default_verify_paths(cctx);                   /* or load_verify_locations */
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    ssl.ctx = cctx;
    co.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
    SSL_CTX_free(cctx);

Configure certificates, keys, trust roots, verification and the protocol
versions on the context as usual. The system takes its own reference to the
context, so you may free yours; it modifies the context in two ways: it
installs an ALPN callback that accepts `h2` (replacing any you set), and it
raises the minimum protocol version to TLS 1.2 if it was lower, as gRPC
requires. Client sessions offer only `h2`, and verify the server (against the
client's `server_name`, by default its `host`) when the context has
`SSL_VERIFY_PEER` set. The system is created floating: the first server or
client to take it claims the creation reference, and further ones share it.

## TLS with GnuTLS

`protobuf-c-grpc-gnutls.h` is the same thing for GnuTLS. Either adapter
works with any I/O system, and a server and a client in one program may use
different ones:

    gnutls_certificate_credentials_t cred;
    gnutls_certificate_allocate_credentials(&cred);
    gnutls_certificate_set_x509_key_file(cred, "cert.pem", "key.pem",
                                         GNUTLS_X509_FMT_PEM);   /* a server */
    gnutls_certificate_set_x509_system_trust(cred);              /* a client */
    ProtobufCGrpcGnutlsOptions to = PROTOBUF_C_GRPC_GNUTLS_OPTIONS_INIT;
    to.credentials = cred;
    o.secure_transport = protobuf_c_grpc_secure_transport_system_new_gnutls(&to);

Two differences from the OpenSSL adapter. GnuTLS credentials are not
reference counted, so the system takes *ownership* of `credentials` (and frees
them with its last reference, also if creating the system fails); make
credentials for each system. And a client always verifies the server's
certificate chain and name, so it needs trust roots in its credentials; there
is no way to switch verification off. Like the other options structs it has a
`struct_size`, so options can be added later. `policy` is a GnuTLS priority
string (protocol versions, ciphers), which most programs leave NULL for
"NORMAL" limited to TLS 1.2 and later, as gRPC requires; `client_auth` and
`peer_identity` are for mutual TLS, below.

## Mutual TLS and peer identity

Both TLS adapters can make a server ask its clients for a certificate, and
tell the core who the other end proved to be. Set `client_auth` in the options
to `PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED` (clients without a valid
certificate are refused during the handshake) or `_OPTIONAL` (clients without
one are let in anonymously; one with a bad certificate is not). The
certificate must chain to the trust roots you configured: on the `SSL_CTX` for
OpenSSL (`SSL_CTX_load_verify_locations()` or its store), in the credentials
for GnuTLS (`gnutls_certificate_set_x509_trust_file()`). A client presents the
certificate and key that its context or credentials hold, when asked:

    /* server (OpenSSL): trust the CA that signs client certificates */
    SSL_CTX_load_verify_locations(ctx, "clients-ca.pem", NULL);
    SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file("clients-ca.pem"));
    ssl.client_auth = PROTOBUF_C_GRPC_CLIENT_AUTH_REQUIRED;
    /* client (OpenSSL): SSL_CTX_use_certificate_chain_file(), _use_PrivateKey_file() */

The identity of a verified peer certificate is what `peer_identity` selects
(`ProtobufCGrpcPeerIdentity`): by default the first URI subject alternative
name (a SPIFFE ID, say), else the first DNS name, else the first e-mail
address, else the common name; or `_SUBJECT`, the subject's distinguished
name; or `_FINGERPRINT`, the certificate's SHA-256 in hex, for pinning. A
certificate that did not verify gives no identity. On the server it reaches
the authenticator as `ProtobufCGrpcAuthCallInfo::peer` (NULL for cleartext
connections and anonymous clients), which can accept or refuse the call and
return it as the principal that handlers read with
`protobuf_c_grpc_server_call_principal()` (of the call that
`protobuf_c_grpc_current_call()` finds); a client's secure transport
reports its server's identity the same way (through the transport's
`peer_identity`, which the core does not otherwise use). A custom TLS
transport supports this with the optional `peer_identity` member of its
session vtable.

### Why a connection failed

A call that ends because its connection could not be made or broke says why in
the same way: its error carries a `ProtobufCGrpcIoFailure`
(`protobuf_c_grpc_io_failure_key`) with the adapter ("poll", "uv"...), what it
was doing (`PROTOBUF_C_GRPC_IO_RESOLVE`, `_CONNECT` or `_READ`), the adapter's
`code`, the `os_errno` it stands for (ECONNREFUSED, ECONNRESET...; 0 for a
resolver failure), a `message` and the server's `host` and `port`; and the
call's message says it too: "could not connect to 127.0.0.1:2379: Connection
refused". That holds for the calls queued behind a connection attempt and for
those made while the client backs off after a failure (their message ends
"(backing off)"). An adapter describes its own codes with the optional
`describe_error` member of its `ProtobufCGrpcIoSystem`, which is how the core
gets this from every event loop without knowing their conventions; one that
has none is reported without details.

### Why a TLS connection failed

A call that ends because its connection failed in TLS is told so: its error is
`UNAVAILABLE`, its message says "connection closed: TLS handshake failed:
certificate verify failed: unable to get local issuer certificate" (or
similar), and the error carries a `ProtobufCGrpcTlsFailure` as a detail, which
the call's callbacks (`on_call_done` through `ProtobufCGrpcCallStatus::error`,
a unary call's closure, a stream's `error`) read with

    const ProtobufCGrpcTlsFailure *f = protobuf_c_error_get_detail(
        error, &protobuf_c_grpc_tls_failure_key);
    if (f != NULL)
        fprintf(stderr, "%s: %s (code %ld, alert %d)\n",
                f->library, f->message, f->library_code, f->alert);

All adapters fill in the same struct: `library` ("openssl" or "gnutls"),
`library_code` (OpenSSL's `ERR_get_error()` value, GnuTLS's negative
`GNUTLS_E_*`), `message`, the TLS `alert` the peer sent to say why it ended the
session (RFC 8446: 42 bad certificate, 48 unknown CA, 116 certificate
required, or -1) and whether it happened `during_handshake`. A TLS 1.3 client
whose certificate the server refuses finishes its own handshake first, so
this shows up as an alert after it. The data is valid only during the callback.
A session that only ended (close_notify) is no failure, a peer that just closes
the connection in the middle of the handshake is reported as library "tls"
with no code, and a client without TLS talking to a TLS server learns nothing
more than "connection closed". A custom TLS transport reports a failure with
the optional `failure` member of its session vtable (see
`protobuf-c-grpc-io.h`).

## Without an event loop: the poll adapter

`protobuf-c-grpc-poll.h` provides a single-threaded loop that you run
yourself. The loop is separate from the I/O systems on it, so a server and a
client can share one:

    ProtobufCGrpcPollLoop *loop = protobuf_c_grpc_poll_loop_new();
    ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
    po.loop = loop;
    o.io = protobuf_c_grpc_io_system_new_poll(&po);
    ...
    protobuf_c_grpc_poll_loop_run(loop);   /* until idle or _stop(loop) */

`protobuf_c_grpc_poll_loop_run_once(loop, timeout_ms)` runs one iteration, to
drive the loop from another one, and `protobuf_c_grpc_poll_loop_close()` frees
it (failing if anything created on it is still alive). Host names given to
`connect` are resolved with a blocking `getaddrinfo()`; numeric addresses
never block. `poll(2)` is linear in the number of descriptors, which is fine
for thousands of connections but not for far more.

## The default: no choice to make

A server or client whose `io` is NULL uses the program's default I/O system, epoll on Linux and poll(2) elsewhere,
and `protobuf_c_grpc_main_run()` (`protobuf-c-grpc-main.h`) runs it until it is idle or
`protobuf_c_grpc_main_stop()` is called. `protobuf_c_grpc_main_set_io()` names another, before the default is first
used. `protobuf_c_grpc_main_add_periodic()` calls a function at a fixed interval on that loop.

## On epoll: the epoll adapter

`protobuf-c-grpc-epoll.h` is the poll adapter's loop on Linux's `epoll`, with
the same functions under `epoll` names:

    ProtobufCGrpcEpollLoop *loop = protobuf_c_grpc_epoll_loop_new();
    ProtobufCGrpcEpollOptions eo = PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT;
    eo.loop = loop;
    o.io = protobuf_c_grpc_io_system_new_epoll(&eo);
    ...
    protobuf_c_grpc_epoll_loop_run(loop);

Use it where there are many connections: what the loop does on its own account
does not grow with their number, as it does for `poll(2)`.

## On io_uring: the uring adapter

`protobuf-c-grpc-uring.h` is the same kind of loop as the poll adapter (you
run it yourself, and a server and a client can share it) on Linux's io_uring,
through liburing. Accepting, connecting and receiving are ring operations, and
what an iteration of the loop queues is submitted with a single system call, so
the cost per connection does not grow with the number of connections the way
`poll(2)`'s does. It needs Linux 5.6 or later:

    ProtobufCGrpcUringLoop *loop = protobuf_c_grpc_uring_loop_new(NULL);
    if (loop == NULL)
        ...                 /* no io_uring (too old, or blocked: Docker's
                               default seccomp profile does): use poll */
    ProtobufCGrpcUringOptions uo = PROTOBUF_C_GRPC_URING_OPTIONS_INIT;
    uo.loop = loop;
    o.io = protobuf_c_grpc_io_system_new_uring(&uo);
    ...
    protobuf_c_grpc_uring_loop_run(loop);

`_run_once()`, `_stop()` and `_close()` are as for the poll adapter, and the I/O
system has `post`, so it serves thread safe clients and servers. Output is sent
with `send(2)` straight away, and only what the socket will not take is
handed to the ring. Host names given to `connect` are resolved with a blocking
`getaddrinfo()`, as with the poll adapter.

## With protobuf-c-rpc: the dispatch adapter

A program that already runs `protobuf-c-rpc` services has a
`ProtobufCRPCDispatch`; `protobuf-c-grpc-dispatch.h` puts gRPC servers and
clients on the same one, so a single main-loop serves both:

    ProtobufCGrpcDispatchOptions dopt = PROTOBUF_C_GRPC_DISPATCH_OPTIONS_INIT;
    ProtobufCRPCDispatch *d = protobuf_c_rpc_dispatch_default();
    dopt.dispatch = d;                                   /* NULL: the default */
    o.io = protobuf_c_grpc_io_system_new_dispatch(&dopt);
    ...
    for (;;)
      protobuf_c_rpc_dispatch_run(d);

The dispatch is not owned by the I/O system and must outlive it. It needs a
protobuf-c-rpc with *prepare functions* (`protobuf_c_rpc_dispatch_add_prepare()`),
which is where the core sends the output that callbacks have produced, right
before the dispatch waits. A program that drives the dispatch from its own
loop through `protobuf_c_rpc_dispatch_dispatch()` gets them at the end of each
dispatch, and should call `protobuf_c_rpc_dispatch_run_prepares()` once before
its first wait. Like the poll adapter it resolves host names with a blocking
`getaddrinfo()`.

## With GLib: the GLib adapter

`protobuf-c-grpc-glib.h` runs servers and clients on a `GMainContext`, so a
GLib or GTK program serves and calls gRPC from its ordinary main-loop:

    ProtobufCGrpcGlibOptions gopt = PROTOBUF_C_GRPC_GLIB_OPTIONS_INIT;
    gopt.context = NULL;                                /* the default context */
    o.io = protobuf_c_grpc_io_system_new_glib(&gopt);
    ...
    g_main_loop_run(loop);

Sockets are `GSource`s with their descriptors added by `g_source_add_unix_fd()`,
timers and deferred completions are sources too, and the core's iteration hook
is a source whose `prepare` function runs at the start of every iteration. All
callbacks arrive from the thread that iterates the context, never from inside a
call into the library, and the I/O system, servers and clients must only be used
from that thread. The I/O system holds a reference to the context. Unlike the
poll and dispatch adapters it resolves host names without blocking: it uses
GIO's `GResolver`, whose lookups run in worker threads and report to the loop
(so the library needs GIO, which comes with GLib).

The tests under `t/` that need an event loop (`endpoints`, `client`, `bulk`)
run once on each backend, through the small shim in `t/loop-backend.h`; the
dispatch adapter is tested both with `protobuf_c_rpc_dispatch_run()` and with
an embedding loop of its own (`dispatch-embed`), and the GLib adapter on a
context of its own that the test iterates step by step.
The endpoint test (a server and a client, with and without TLS) also runs once
per TLS library, through `t/tls-backend.h`, and `t/tls-interop.c` connects the
OpenSSL and GnuTLS adapters to each other in every combination.
