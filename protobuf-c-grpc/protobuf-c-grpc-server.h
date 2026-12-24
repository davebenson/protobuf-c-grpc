/**
 * @file
 * gRPC servers, and the calls that their handlers see.
 *
 * Services are described with the standard ProtobufCAsyncSvc interface;
 * streaming methods use ProtobufCPushStream. See protobuf-c-grpc.h for what
 * holds for servers and clients alike, thread safety among it.
 *
 * **The call object.** Most servers do not need it: a handler is given the
 * request, and answers, or fails the call, through its closure or its stream of
 * responses. A handler that needs to know more about the call, or to do more
 * with it, asks for its ProtobufCGrpcInvocation with
 * protobuf_c_grpc_current_invocation() (see protobuf-c-grpc-invocation.h). With it,
 * a handler can:
 *
 *  - see what was called, and get an ID for its logs that the call's events
 *    carry too (members of the call object);
 *  - see who is calling: the request's headers (metadata), the identity that
 *    the authenticator gave, and the peer's address and TLS identity;
 *  - send metadata of its own, as response headers or trailers;
 *  - see how much time the call has left (to give a deadline to a call it makes
 *    itself);
 *  - stop working for a caller that has gone: ask whether the call is
 *    cancelled, or be told when it ends;
 *  - turn compression of the responses on or off.
 *
 * A handler that answers after it has returned, and still wants the call then,
 * must take a reference with protobuf_c_grpc_invocation_ref() while it is in
 * the handler.
 */
#ifndef PROTOBUF_C_GRPC_SERVER_H
#define PROTOBUF_C_GRPC_SERVER_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>
#include <protobuf-c-grpc/protobuf-c-grpc-invocation.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A set of services that connections can serve. */
typedef struct ProtobufCGrpcServer ProtobufCGrpcServer;

/*
 * The server type serves two uses. Without I/O components (options NULL,
 * or no `io`) it is just a registry of services that you attach to
 * connections you drive yourself. With an I/O system (see
 * ProtobufCGrpcServerOptions below) it also listens and runs its own
 * connections.
 */
typedef struct ProtobufCGrpcServerOptions ProtobufCGrpcServerOptions;

/* The answer to a GET or HEAD of a server's `page` function. */
typedef struct ProtobufCGrpcPage {
	int status;			/* preset to 200 */
	const char *content_type;	/* a constant string; preset to "text/plain; charset=utf-8" */
	size_t body_len;
	char *body;			/* from malloc(); the library frees it */
} ProtobufCGrpcPage;

/**
 * Pages on the server's own port, for operators (health checks, metrics): see
 * ProtobufCGrpcServerOptions::page. `path` has no query string. Return true
 * after filling in `page`, or false if there is no such page (then the request
 * is refused as it would have been without this function).
 */
typedef bool (*ProtobufCGrpcPageFunc)(void *page_data, const char *path,
				      ProtobufCGrpcPage *page);

/**
 * Create a server from `options` (which may be NULL for the default
 * settings). It has no services: give it each with
 * protobuf_c_grpc_server_add_service(). Stops the program if it cannot (see
 * protobuf_c_grpc_server_try_new()). The server takes its own references to
 * `io` and `secure_transport` (see ProtobufCGrpcIoSystem::ref).
 */
ProtobufCGrpcServer *protobuf_c_grpc_server_new(
	const ProtobufCGrpcServerOptions *options);
/** protobuf_c_grpc_server_new(), but a failure is returned: NULL, with the
 *  reason in `error` (which holds nothing before, and may be NULL; release it
 *  with protobuf_c_error_clear()). Nothing has been taken then. */
ProtobufCGrpcServer *protobuf_c_grpc_server_try_new(
	const ProtobufCGrpcServerOptions *options, ProtobufCError *error);
void protobuf_c_grpc_server_free(ProtobufCGrpcServer *server);

/**
 * How loaded a server is: what protobuf_c_grpc_server_get_load() gives. The utilizations are fractions (1.0: at the
 * limit); each is the highest over the connections, as a server is as full as its fullest, since the limits are
 * those of a connection.
 */
typedef struct ProtobufCGrpcLoad {
	/** sizeof(ProtobufCGrpcLoad) in the library: fields are added at the end; read one only if this covers it. */
	size_t struct_size;
	/** The time that the rates are over, in seconds: the window, or less just after the server was made. */
	double window_s;
	/** Calls of methods that ended in the window, and those among them that ended with a status that is the
	 *  server's fault (`INTERNAL`, `UNKNOWN`, `UNAVAILABLE`, `DATA_LOSS`, `DEADLINE_EXCEEDED`: not those that the caller
	 *  caused, such as `INVALID_ARGUMENT`, `NOT_FOUND` or `CANCELLED`). */
	uint64_t calls, errors;
	/** `calls` and `errors` a second. */
	double rps, eps;
	/** Calls under way now. */
	uint64_t pending;
	size_t n_connections;
	/** Streams in use over the limit of the connection (`max_concurrent_streams`); bytes queued to send over its limit
	 *  (`max_connection_buffered_bytes`; 0 if there is none); calls under way over `max_pending_calls` (0 if not set). */
	double streams_utilization, buffer_utilization, pending_utilization;
	/** The greatest of those three: the resource that fills first. */
	double utilization;
	/** Calls under way that are not streams (a stream may run for as long as it likes: no sign that something is stuck), and
	 *  how long the oldest of them has been running, in milliseconds, to the second: at least this, and less than a second more
	 *  (0 if there is none). (Added after `utilization`.) */
	uint64_t pending_unary, oldest_call_age_ms;
} ProtobufCGrpcLoad;

/**
 * The server's load, if its options say `track_load` (else -1 and `*out` is untouched). The rates and `pending` are as
 * they are; the utilizations are looked at once a second at most (a pass over the connections), so they may be a
 * second old. On the loop's thread.
 */
int protobuf_c_grpc_server_get_load(ProtobufCGrpcServer *server, ProtobufCGrpcLoad *out);

/** The I/O system that the server runs on (NULL for a server without one); the server's own, not a new reference. */
ProtobufCGrpcIoSystem *protobuf_c_grpc_server_io(const ProtobufCGrpcServer *server);

/**
 * Have `func(server, data)` called when protobuf_c_grpc_server_shutdown() begins, before the first GOAWAY is sent: for what is
 * to say that the server is going away first (a health service answers NOT_SERVING). Any number of hooks, called in the order
 * that they were added, and kept as long as the server; `data` must live as long as the server does (give a service that the
 * server owns, if it is the service's). Not called by protobuf_c_grpc_server_free(). 0, or -1 if out of memory.
 */
int protobuf_c_grpc_server_add_shutdown_hook(ProtobufCGrpcServer *server,
					     void (*func)(ProtobufCGrpcServer *server, void *data), void *data);

/** The number of connections that the server has now (accepted, and not yet closed). O(1); on the loop's thread. */
size_t protobuf_c_grpc_server_n_connections(const ProtobufCGrpcServer *server);

/** Told when a server's graceful shutdown is over: it has no connection. See protobuf_c_grpc_server_shutdown(). */
typedef void (*ProtobufCGrpcServerShutdownFunc)(ProtobufCGrpcServer *server, void *data);

/**
 * Shut the server down gracefully, as HTTP/2 has it, instead of closing at once as protobuf_c_grpc_server_free() does:
 * stop accepting connections, and wind each one down: a GOAWAY that warns the client, a final one 500 ms later that
 * names the last call that was accepted (a client sends new calls on a new connection; the calls that are under
 * way are not refused), then the connection waits for its calls to finish and closes shortly after the last. A
 * client of this library does that without any effort. Connections that an HTTP/1.1 client made (`http1`) are not
 * wound down: they are closed when the grace period is over.
 *
 * `grace_ms` is the longest to wait for the calls: when it has passed, the connections that are still open are
 * closed, and their calls fail (the clients see `UNAVAILABLE`). 0 waits for ever.
 *
 * It is over when the server has no connection, which is what protobuf_c_grpc_server_n_connections() says (and
 * `connections_changed` tells): then `done` is called, once, on the loop, never from inside the library's own
 * callbacks, and the grace timer is cancelled. The server then still exists: free it. (If it is freed before that,
 * `done` is not called.) A second call does nothing. Call it on the loop's thread. `done` may be NULL.
 */
void protobuf_c_grpc_server_shutdown(ProtobufCGrpcServer *server, uint64_t grace_ms,
				     ProtobufCGrpcServerShutdownFunc done, void *data);

/** Has protobuf_c_grpc_server_shutdown() been called? (A health service says `NOT_SERVING` while it is true.) */
bool protobuf_c_grpc_server_is_shutting_down(const ProtobufCGrpcServer *server);

/**
 * Options for protobuf_c_grpc_server_add_service(); see the note about options
 * structs above.
 */
typedef struct ProtobufCGrpcAddServiceOptions {
	/** sizeof(ProtobufCGrpcAddServiceOptions). */
	size_t struct_size;
	/**
	 * The URL prefix that the service's methods are under: a method is at
	 * `path` + "/" + its name, for gRPC (the `:path` of the request) and for
	 * the HTTP/1.1 requests of a server with `http1`. Default: "/" and the
	 * descriptor's full name, "/example.Greeter", which is what gRPC clients
	 * send, so a different one is for the callers that you tell of it. It begins
	 * with "/", does not end with one, has no "?", "#", space or control character,
	 * and may have several segments ("/api/v1/greeter"). Copied.
	 */
	const char *path;
	/**
	 * The server takes the service over: it calls the service's `destroy` (see ProtobufCAsyncSvc) when the server is
	 * destroyed, which for a server with an I/O system is some time after protobuf_c_grpc_server_free(), when its
	 * connections are closed and it uses the service no more. For a service that a library makes for the program (a
	 * health service), which must live as long as the server and has no one to free it. Only if the service is
	 * registered: if protobuf_c_grpc_server_try_add_service() fails it is still the caller's. Its `destroy` must be set.
	 * (Added after `path`.)
	 */
	bool take_ownership;
} ProtobufCGrpcAddServiceOptions;

#define PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcAddServiceOptions), NULL, false }

/**
 * Register a service, which is looked up by its descriptor's full name, and
 * by its path (`options->path`, which `options` may leave out, or be NULL).
 * The server does not own the service, which must outlive it, unless `options->take_ownership` says it does.
 *
 * What a handler is given:
 *  - a stream of requests is finished with end() only if the client sent all
 *    it meant to, and otherwise with error(): for a call that was reset, timed
 *    out or lost its connection. If the handler answers first, the stream is
 *    finished when the client stops (or when the connection goes).
 *  - for a stream of responses, if the call is over before the handler
 *    finishes the stream, its cancel() is called, once, if it set one. The
 *    handler must still finish the stream. Messages written meanwhile are
 *    dropped.
 *
 * A handler can hold a client back with protobuf_c_push_stream_pause() on its stream of requests
 * (true to stop, false to go on): the client is made to wait by HTTP/2's window, and nothing is lost.
 * Called on the loop thread.
 *
 * Sending is flow controlled for a producer that sets pause() on the stream:
 * it is called (true) once 64 KiB wait to be sent, and (false) when no more
 * than 32 KiB do, or when the call is over, after any cancel(). Nothing is
 * refused or lost if it writes on regardless. As protobuf-c-streams.h says,
 * do not write from inside pause(): have the loop do it (a timer, or the I/O
 * system's post()). Both are called on the loop thread, so a producer on
 * another thread should only set a flag or signal from them, and what it has
 * written that the loop has not yet taken is not counted.
 * A handler of a unary method is not told that its call is over (a deadline
 * passed, say): it can go on running, and its response is ignored.
 *
 * Stops the program if the descriptor has no name (CODE_SIZE), the name or the
 * path is already registered, or the path is not one.
 */
void protobuf_c_grpc_server_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
					const ProtobufCGrpcAddServiceOptions *options);
/** protobuf_c_grpc_server_add_service(), but a failure is returned: 0, or -1
 *  with the reason in `error` (which may be NULL). */
int protobuf_c_grpc_server_try_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
					   const ProtobufCGrpcAddServiceOptions *options,
					   ProtobufCError *error);

/**
 * Options for protobuf_c_grpc_server_new(). Everything is optional except
 * `struct_size` (see the note about options structs above), but a server
 * that listens needs `io`.
 *
 *   ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
 *   o.io = protobuf_c_grpc_io_system_new_uv(&uv_options);    // -uv library
 *   o.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl_options);
 *   ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(&o);
 *   protobuf_c_grpc_server_add_service(server, &my_service.base, NULL);
 *   protobuf_c_grpc_server_listen(server, "0.0.0.0", 50051);
 */
struct ProtobufCGrpcServerOptions {
	/** sizeof(ProtobufCGrpcServerOptions). */
	size_t struct_size;
	/**
	 * The event loop (see protobuf-c-grpc-io.h). Ownership passes to the
	 * server on success, which calls its `destroy` at the end. Without it
	 * the server cannot listen.
	 */
	ProtobufCGrpcIoSystem *io;
	/**
	 * Optional TLS. With it, connections use TLS and must negotiate ALPN
	 * "h2"; without it they are cleartext HTTP/2 (h2c), which is right
	 * behind a TLS-terminating proxy. Ownership as for `io`.
	 */
	ProtobufCGrpcSecureTransportSystem *secure_transport;
	/** Largest accepted message in bytes; 0 means 4 MiB. */
	size_t max_message_size;
	/** Deadline (ms) for calls whose client sent no `grpc-timeout`; 0 =
	 *  none. */
	uint64_t default_timeout_ms;
	/** The longest deadline (ms) a client may ask for; 0 = unlimited. */
	uint64_t max_timeout_ms;
	/** Optional; see ProtobufCGrpcCallDoneFunc. */
	ProtobufCGrpcCallDoneFunc on_call_done;
	void *user_data;
	/**
	 * Nonzero: a service handler may call its response closure from any
	 * thread, so it can hand a request to a thread pool and answer from
	 * there. The thread that creates the server is taken to be the loop
	 * thread. A response given from another thread is packed (the message
	 * is copied, and may be freed when the closure returns) and posted to
	 * the loop with the I/O system's `post` function (so `io` is required,
	 * and must have one); the loop then sends it. Everything else stays
	 * on the loop thread: the handlers themselves are invoked there, and so
	 * are the `send` of the input stream a handler returns, `on_call_done`
	 * and protobuf_c_grpc_server_new(), _listen() and _free().
	 *
	 * The usual rule for closures holds, and is what releases the call: the
	 * final call (the NULL message, or the one response of a method without
	 * a response stream) must be made exactly once, after which the closure
	 * is not used again. Calls to one closure must not overlap.
	 */
	bool thread_safe;
	/**
	 * Optional authenticator (see protobuf-c-grpc-auth.h): every call to a
	 * known method is checked before its handler runs, and refused with
	 * the status it gives. Ownership as for `io`. Works without an I/O
	 * system too, for connections you drive yourself.
	 */
	ProtobufCGrpcServerAuth *auth;
	/**
	 * The flood protection of the HTTP/2 library: frames that are legal
	 * but suspect (an empty DATA frame, a PING, a WINDOW_UPDATE for a
	 * stream that has just closed, ...) each take a token from a bucket
	 * that holds `glitch_ratelim_burst` tokens and refills at
	 * `glitch_ratelim_rate` tokens per second; when it is empty the
	 * connection is closed. 0 keeps the library's default for each
	 * (10000 and 330). A busy server may need much more: a client such as
	 * gRPC C++ sends a WINDOW_UPDATE for every response it reads, and that
	 * reaches the server after the stream has closed whenever the response
	 * was quick; at tens of thousands of calls per second the default
	 * bucket runs dry in a second, and every call in flight is lost. Very
	 * large values (UINT64_MAX / 2) effectively turn the protection off.
	 * Applies to every connection.
	 */
	uint64_t glitch_ratelim_burst;
	uint64_t glitch_ratelim_rate;
	/**
	 * Serve gRPC server reflection, as grpc.reflection.v1 and
	 * grpc.reflection.v1alpha, so that tools such as grpcurl can call the
	 * server without its .proto files. It describes the services that are
	 * registered with the server when a reflection call makes its first
	 * request (including the reflection services). `auth` applies to it
	 * as to any service. protobuf_c_grpc_server_add_service()
	 * refuses a service of the name of the v1 one; one of the name of the
	 * v1alpha service is served instead of the library's.
	 *
	 * The descriptors are rebuilt from the generated code, so they are
	 * not those of the .proto files in every detail: see
	 * protobuf_c_file_descriptor_set_new() in protobuf-c-grpc-describe.h.
	 * grpc-reflection.pb-c.h has the
	 * messages, for clients of the service.
	 */
	bool reflection;
	/**
	 * Keepalive: after `keepalive_time_ms` with nothing received (0: no
	 * keepalive, the default), send an HTTP/2 PING; if it is not
	 * answered within `keepalive_timeout_ms` (0: 20000), and nothing else
	 * arrives either, the connection is dead and is closed. Pings are sent
	 * only while calls are in progress, unless `keepalive_without_calls`.
	 * Note that gRPC servers by default close a connection that pings more
	 * often than every 5 minutes without sending data, so ask before using
	 * a short time.
	 */
	uint64_t keepalive_time_ms;
	uint64_t keepalive_timeout_ms;
	bool keepalive_without_calls;
	/**
	 * Close a connection that has had no call for `max_connection_idle_ms`,
	 * or is `max_connection_age_ms` old (0: no limit). The client is told
	 * (GOAWAY) and calls in progress are left to finish, but for no longer
	 * than `max_connection_age_grace_ms` after the age limit (0: as long as
	 * they take).
	 */
	uint64_t max_connection_idle_ms;
	uint64_t max_connection_age_ms;
	uint64_t max_connection_age_grace_ms;
	/**
	 * The value of the `server` header that is sent with every response
	 * (copied); NULL, the default, sends none. gRPC itself does not use it, but
	 * proxies, load balancers and tools that show headers do.
	 */
	const char *server_header;
	/**
	 * Message compression (see protobuf-c-grpc-compress.h; protobuf-c-grpc-zlib.h
	 * has "gzip" and "deflate"). `compressors`, best first, are the algorithms
	 * understood for what is received, announced in `grpc-accept-encoding` (a
	 * message in another one is refused: UNIMPLEMENTED), and, of those the other
	 * end accepts, the first is what is sent. The array is copied; the
	 * compressors are the server's from then on (its `destroy` is called when it is freed:
	 * see ProtobufCGrpcCompressor), so one is not given to two servers or clients, and
	 * nothing is taken if protobuf_c_grpc_server_new() fails. Two with the same
	 * name are refused (NULL). `compression` says
	 * when to send compressed (AUTO if 0); for a server it is the responses, only to a client that has
	 * listed one in `grpc-accept-encoding` (FORCE is AUTO). Messages shorter than
	 * `compression_min_size` (0: 64 bytes) are sent as they are, as are those
	 * that compression would not make smaller.
	 */
	size_t n_compressors;
	ProtobufCGrpcCompressor *const *compressors;
	ProtobufCGrpcCompressionMode compression;
	size_t compression_min_size;

	/**
	 * Server: the most that is kept of the request headers of a call, for
	 * protobuf_c_grpc_invocation_request_headers(), in bytes of names and
	 * values; the rest are dropped. 0: 64 KiB.
	 */
	size_t max_request_header_bytes;
	/**
	 * Observers of events (protobuf-c-grpc-events.h): connections, calls,
	 * errors, and the statistics, which a stats observer keeps (see
	 * protobuf-c-grpc-stats.h; with none, nothing is counted, and
	 * protobuf_c_grpc_server_get_stats() returns NULL; the first observer that keeps
	 * statistics is the one it asks). At most PROTOBUF_C_GRPC_MAX_OBSERVERS. The array
	 * is copied and the observers stay yours: they must outlive the server, and you free
	 * them after it.
	 */
	size_t n_observers;
	ProtobufCGrpcObserver *const *observers;
	/**
	 * Tracing: asked once for every call, after the request's headers are in
	 * (before authentication), whether to trace it. The answer is the observer that
	 * is to hear of that call only, or NULL: not to trace it. That tracer is
	 * told of every event of the call that it asks for, whatever level and kinds
	 * the other observers want (so a log sink with `min_level` DEBUG, given for
	 * calls that carry a header such as `x-trace: 1`, logs those calls message
	 * by message and the rest not at all). `call` has the request headers. Without
	 * this, calls cost nothing for tracing; with it, one call of the function each.
	 * The tracer is not owned: it must be there until `release_tracer` (or, without
	 * one, for ever).
	 */
	ProtobufCGrpcGetTracerFunc get_optional_tracer;
	/** Optional: told when a call is done with the tracer that it was given (its
	 *  last event has been delivered), to free one that was made for the call. */
	void (*release_tracer)(void *tracer_data, ProtobufCGrpcObserver *tracer);
	void *tracer_data;
	/**
	 * A factory of validators (protobuf-c-grpc-validator.h), asked for each method of each
	 * service as it is added: the requests of a method that it makes a validator for are
	 * checked after the caller is authenticated and before the handler is called, and one
	 * that fails is answered with the validator's status. NULL: nothing is checked. It stays
	 * yours and must outlive the server.
	 */
	ProtobufCGrpcValidatorFactory *validator_factory;
	/**
	 * Also answer plain HTTP/1.1 requests, which call a unary method with a
	 * protobuf or a JSON body. Off by default: it is a second front door onto the
	 * same handlers, with its own parser.
	 *
	 * A request is `POST <path>/<Method>`, where `path` is the service's
	 * (ProtobufCGrpcAddServiceOptions::path; "/example.Greeter" by default), with a
	 * `Content-Type` that says how the body is written: `application/json`
	 * (the canonical JSON mapping), or `application/x-protobuf` (also
	 * `application/protobuf`, `application/proto` and `application/vnd.google.protobuf`:
	 * the wire format). The response is in the same, unless `Accept` names another
	 * of them (the first it lists that this server has, `*` /`*` or none: the
	 * request's; none that it has: 406). An error is a JSON body
	 * `{"code": "not_found", "message": "..."}` (the codes of Connect, with its HTTP
	 * statuses). `grpc-timeout` and `connect-timeout-ms` set the deadline, and the other
	 * headers (but those of the HTTP/1.1 protocol itself, `grpc-*` and the
	 * `-bin` ones) are the call's metadata, so authentication, validators and
	 * observers work as they do for gRPC, and the handler sees the same peer.
	 *
	 * Only unary methods: a streaming one is answered with 501. Bodies are
	 * not compressed (`Content-Encoding` other than identity is 415). The connection
	 * is told apart from gRPC's by its first bytes, so the same port serves both. With
	 * TLS, the adapters accept the ALPN protocol "http/1.1" as well as "h2" (but
	 * the server then does not close a connection that has neither).
	 *
	 * Requests are answered one at a time, in order; a request that has not been
	 * received in full within a minute, or a connection that is idle for two, is
	 * closed.
	 */
	bool http1;
	/**
	 * Answers GET and HEAD requests, over HTTP/2 and (with `http1`) over
	 * HTTP/1.1; gRPC and unary HTTP/1.1 calls are POSTs and are not affected.
	 * It is called on the loop's thread and must not block. NULL: none.
	 *
	 * These pages are NOT authenticated: whoever can reach the port can read
	 * them. Put what is private on a server of its own, on a private address.
	 */
	ProtobufCGrpcPageFunc page;
	void *page_data;
	/**
	 * The most calls that a client may have under way at one time on one connection
	 * (HTTP/2's SETTINGS_MAX_CONCURRENT_STREAMS): 0 means
	 * PROTOBUF_C_GRPC_DEFAULT_MAX_CONCURRENT_STREAMS (1000). A stream over it is refused. A
	 * client of this library queues its calls over the limit that it was told (and starts them as calls
	 * end), as gRPC's own libraries do, so a limit makes them wait rather than fail; it bounds
	 * what a connection can ask of the server. (Added after the members above: 0 for a program built before.)
	 */
	size_t max_concurrent_streams;
	/**
	 * The most that a call may have queued to send (a handler's responses, a client's requests) and not yet written to
	 * the connection. A producer should stop when told to (`pause()`); one that does not, or is too fast to be
	 * stopped in time, would grow the queue without limit, so the call that passes this is ended with
	 * RESOURCE_EXHAUSTED instead: a handler's with that status, a client's cancelled. 0 means
	 * PROTOBUF_C_GRPC_DEFAULT_MAX_BUFFERED_BYTES (16 MiB); SIZE_MAX, no limit. A message larger than this cannot be sent.
	 */
	size_t max_buffered_bytes;
	/** The same for all the calls of a connection together. 0 means
	 *  PROTOBUF_C_GRPC_DEFAULT_MAX_CONNECTION_BUFFERED_BYTES (64 MiB); SIZE_MAX, no limit. */
	size_t max_connection_buffered_bytes;
	/**
	 * Told, on the loop, when the number of the server's connections changes: `n_connections` is
	 * protobuf_c_grpc_server_n_connections() as it is when this runs. It is never called from inside the library's
	 * own callbacks, so it may call the server (even free it); changes that follow each other may be one call, and it is
	 * not called if the number is what it was last told. NULL: not told. (A server without an I/O system has none.)
	 */
	void (*connections_changed)(ProtobufCGrpcServer *server, size_t n_connections, void *data);
	void *connections_data;
	/**
	 * Keep the figures that protobuf_c_grpc_server_get_load() gives: the calls finished lately, and how full the
	 * connections are. Off by default: it costs an observer, a clock reading when a call ends, and a pass over
	 * the connections a second at most when asked. (Health checking and ORCA reports turn it on for themselves.)
	 */
	bool track_load;
	/** The window of the rates, in seconds, up to 60. 0 means 10. */
	unsigned load_window_s;
	/** The number of calls under way that the program counts as the server being full (its handler pool, a queue):
	 *  `pending_utilization` is the calls under way over this. 0: not counted. */
	size_t max_pending_calls;
	/**
	 * Tell clients how loaded the server is (protobuf-c-grpc-orca.h, docs/ORCA.md): NULL, the default, does nothing
	 * of the kind. Copied. Turns on `track_load`. Needs protobuf-c 1.5.3; the server is refused without it.
	 */
	const struct ProtobufCGrpcOrcaOptions *orca;
};

#define PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcServerOptions) }

/** Start accepting connections, on the default I/O system if the server was
 *  given none. May be called more than once. Stops the program if it cannot
 *  listen. */
void protobuf_c_grpc_server_listen(ProtobufCGrpcServer *server,
				    const char *host, unsigned port);
/** protobuf_c_grpc_server_listen(), but a failure is returned: 0, or -1 with
 *  the reason in `error` (which may be NULL). */
int protobuf_c_grpc_server_try_listen(ProtobufCGrpcServer *server,
				       const char *host, unsigned port,
				       ProtobufCError *error);

/*
 * protobuf_c_grpc_server_free() on a server with an I/O system closes the
 * listeners and connections; the memory goes once the event loop has
 * finished closing them.
 */

/* ------------------------------------------------------------------ */
/* The call, as its handler sees it */

/**
 * A snapshot of what the server has counted: calls and messages in total and
 * (with a "default" stats observer) for every method of its services that has had a
 * call, and its connections. A server counts a call from the moment it knows the method, so
 * calls an authenticator turns down count as failed; requests for services or
 * methods it does not have are not counted. Give the snapshot back with
 * protobuf_c_grpc_server_free_stats(), or with the observer's own
 * protobuf_c_grpc_stats_observer_free_stats() (the observer is what frees it, so
 * do that before the observer is).
 *
 * Like everything else about a server, to be called on the loop thread. NULL
 * if out of memory, or if the server was given no stats observer (statistics are
 * opt-in).
 */
ProtobufCGrpcStats *protobuf_c_grpc_server_get_stats(
	ProtobufCGrpcServer *server);
void protobuf_c_grpc_server_free_stats(ProtobufCGrpcServer *server,
					ProtobufCGrpcStats *stats);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_SERVER_H */
