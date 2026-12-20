/**
 * @file
 * protobuf-c-grpc: gRPC over HTTP/2 for protobuf-c, built on nghttp2-v2.
 *
 * Servers and clients are both described using the standard ProtobufCAsyncSvc
 * interface; streaming methods use ProtobufCPushStream (see
 * protobuf-c-streams.h). Most programs give a server or client an I/O system and
 * let it run its own connections (see docs/USING.md).
 *
 * Two parts have headers of their own:
 *  - protobuf-c-grpc-synchronous.h: calls that wait for their answers;
 *  - protobuf-c-grpc-conn.h: the protocol without I/O, for a caller that
 *    owns the sockets itself.
 *
 * Nothing in this library is thread safe unless it says so: a connection, and
 * every call made through it, must be used from one thread (or with external
 * locking). The exceptions are a client created with `thread_safe` (see
 * ProtobufCGrpcClientOptions), which can be called from any thread, and a
 * server created with `thread_safe` (see ProtobufCGrpcServerOptions), whose
 * handlers can answer from any thread.
 */
#ifndef PROTOBUF_C_GRPC_H
#define PROTOBUF_C_GRPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <protobuf-c/protobuf-c.h>
#include <protobuf-c-grpc/protobuf-c-grpc-svc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-streams.h>

#include "protobuf-c-grpc-io.h"
#include "protobuf-c-grpc-stats.h"
#include "protobuf-c-grpc-events.h"
#include "protobuf-c-grpc-auth.h"
#include "protobuf-c-grpc-compress.h"
#include "protobuf-c-grpc-validator.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * How a call ended, as callbacks are told; the codes are gRPC's
 * (ProtobufCErrorCode). The library fills these in, and may add members at the
 * end: `struct_size` says how many it knows of.
 */
typedef struct ProtobufCGrpcCallStatus {
	size_t struct_size;
	ProtobufCErrorCode code;
	const char *message;		/* may be NULL */
	/** The error the call ended with, with its details (see
	 *  protobuf_c_error_get_detail()), or NULL if it has none: only a
	 *  struct_size that covers this member says there is one. Valid only
	 *  during the callback. */
	const ProtobufCError *error;
} ProtobufCGrpcCallStatus;

/** Upper-case name of a status code, e.g. "NOT_FOUND". */
const char *protobuf_c_grpc_status_name(ProtobufCErrorCode status);

struct ProtobufCRegistry;

/** A set of services that connections can serve. */
typedef struct ProtobufCGrpcServer ProtobufCGrpcServer;

/**
 * Called when a call finishes, on the client and the server alike.
 * `status` is only valid during the callback. `method` is NULL on the server when the request
 * named no known method (or was not gRPC).
 */
typedef void (*ProtobufCGrpcCallDoneFn)(const ProtobufCSvcMethodDescriptor *method,
					 const ProtobufCGrpcCallStatus *status,
					 void *user_data);

/*
 * About all the options structs in this library: set `struct_size` to
 * sizeof the struct (the *_INIT macros do this) and leave every other field
 * you do not use zeroed. The library reads only as many bytes as
 * `struct_size` says, so a program built against an older version of a
 * struct keeps working when fields are added at its end. A struct with
 * `struct_size` 0 is rejected.
 */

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
 * Create a server from `options` (which may be NULL for an empty registry
 * with default settings). Services are not owned by the server; they must
 * outlive it. Returns NULL on failure, and then nothing has been taken. On
 * success the server takes its own references to `io` and `secure_transport`
 * (see ProtobufCGrpcIoSystem::ref).
 */
ProtobufCGrpcServer *protobuf_c_grpc_server_new(
	const ProtobufCGrpcServerOptions *options);
void protobuf_c_grpc_server_free(ProtobufCGrpcServer *server);

/**
 * Options for protobuf_c_grpc_server_add_service(); see the note about options
 * structs above.
 */
typedef struct ProtobufCGrpcServiceOptions {
	/** sizeof(ProtobufCGrpcServiceOptions). */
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
} ProtobufCGrpcServiceOptions;

#define PROTOBUF_C_GRPC_SERVICE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcServiceOptions) }

/**
 * Register a service, which is looked up by its descriptor's full name, and
 * by its path (`options->path`, which `options` may leave out, or be NULL).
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
 * Returns 0, or -1 if the descriptor has no name (CODE_SIZE), the name or the
 * path is already registered, or the path is not one.
 */
int protobuf_c_grpc_server_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
				       const ProtobufCGrpcServiceOptions *options);

/* ------------------------------------------------------------------ */
/* Servers and clients that run their own connections */

/**
 * Options for protobuf_c_grpc_server_new(). Everything is optional except
 * `struct_size` (see the note about options structs above), but a server
 * that listens needs `io`.
 *
 *   ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
 *   ProtobufCAsyncSvc *services[] = { &my_service.base };
 *   o.services = services;
 *   o.n_services = 1;
 *   o.io = protobuf_c_grpc_io_system_new_uv(&uv_options);    // -uv library
 *   o.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl_options);
 *   ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(&o);
 *   protobuf_c_grpc_server_listen(server, "0.0.0.0", 50051);
 */
struct ProtobufCGrpcServerOptions {
	/** sizeof(ProtobufCGrpcServerOptions). */
	size_t struct_size;
	/** The services to serve, looked up by full name; the array is copied
	 *  but the services are not and must outlive the server. */
	size_t n_services;
	ProtobufCAsyncSvc *const *services;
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
	/** Optional; see ProtobufCGrpcCallDoneFn. */
	ProtobufCGrpcCallDoneFn on_call_done;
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
	 * as to any service. protobuf_c_grpc_server_new() fails if
	 * `services` has one of the name of the v1 service; one of the name
	 * of the v1alpha service is served instead of the library's.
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
	 * protobuf_c_grpc_server_call_request_headers(), in bytes of names and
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
	ProtobufCGrpcGetTracerFn get_optional_tracer;
	/** Optional: told when a call is done with the tracer that it was given (its
	 *  last event has been delivered), to free one that was made for the call. */
	void (*release_tracer)(void *tracer_data, ProtobufCGrpcObserver *tracer);
	void *tracer_data;
	/**
	 * A factory of validators (protobuf-c-grpc-validator.h), asked for each method of each
	 * service as it is added: the requests of a method that it makes a validator for are
	 * checked after the caller is authenticated and before the handler is called, and one
	 * that fails is answered with the validator's status. NULL: nothing is checked. It stays
	 * yours and must outlive the server. A service added before this server was made
	 * (`services`) is covered too.
	 */
	ProtobufCGrpcValidatorFactory *validator_factory;
	/**
	 * Also answer plain HTTP/1.1 requests, which call a unary method with a
	 * protobuf or a JSON body. Off by default: it is a second front door onto the
	 * same handlers, with its own parser.
	 *
	 * A request is `POST <path>/<Method>`, where `path` is the service's
	 * (ProtobufCGrpcServiceOptions::path; "/example.Greeter" by default), with a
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
};

#define PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcServerOptions) }

/** Start accepting connections; the server must have an I/O system. May be
 *  called more than once. Returns 0, or -1. */
int protobuf_c_grpc_server_listen(ProtobufCGrpcServer *server,
				   const char *host, unsigned port);

/*
 * protobuf_c_grpc_server_free() on a server with an I/O system closes the
 * listeners and connections; the memory goes once the event loop has
 * finished closing them.
 */

/*
 * A client is a "channel" to one server (host and port). It connects lazily
 * on the first call and queues calls until the connection is ready. If the
 * connection is lost, calls in flight fail with UNAVAILABLE and the next
 * call reconnects. If a connection attempt fails (or the connection is
 * lost before the server ever answered, e.g. a failed TLS handshake), the
 * client backs off: calls made during the backoff fail at once with
 * UNAVAILABLE, and the delay grows exponentially up to a maximum. There is
 * one connection per client.
 */
typedef struct ProtobufCGrpcClient ProtobufCGrpcClient;

/**
 * Options for protobuf_c_grpc_client_new(); `struct_size`, `host`, `port`
 * and `io` are required.
 *
 *   ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
 *   o.host = "example.com";
 *   o.port = 50051;
 *   o.io = protobuf_c_grpc_io_system_new_uv(&uv_options);
 *   o.secure_transport = protobuf_c_grpc_secure_transport_system_new_openssl(&ssl_options);
 *   ProtobufCGrpcClient *client = protobuf_c_grpc_client_new(&o);
 *   ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_get_service(client, &desc);
 */
typedef struct ProtobufCGrpcClientOptions {
	/** sizeof(ProtobufCGrpcClientOptions). */
	size_t struct_size;
	/** The server to talk to; `host` may be a name (copied). */
	const char *host;
	unsigned port;
	/** The name used for TLS (SNI and certificate verification); default:
	 *  `host`. */
	const char *server_name;
	/** Value of the `:authority` header; default "host:port". */
	const char *authority;
	/** The event loop; ownership passes to the client on success. */
	ProtobufCGrpcIoSystem *io;
	/** Optional TLS (the server must negotiate ALPN "h2"); ownership as
	 *  for `io`. Configure trust roots and verification on the TLS
	 *  library's context. */
	ProtobufCGrpcSecureTransportSystem *secure_transport;
	/** Largest accepted message in bytes; 0 means 4 MiB. */
	size_t max_message_size;
	/** Timeout (ms, 0 = none) that service handles start with; see
	 *  protobuf_c_grpc_client_service_set_timeout_ms(). */
	uint64_t default_timeout_ms;
	/** Reconnection backoff: first delay and maximum, in ms (0 = 1000 and
	 *  120000), growing by x1.6. */
	uint64_t initial_backoff_ms;
	uint64_t max_backoff_ms;
	/** How long a connection attempt may take, in ms (0 = 20000). */
	uint64_t connect_timeout_ms;
	/** Optional; see ProtobufCGrpcCallDoneFn. */
	ProtobufCGrpcCallDoneFn on_call_done;
	void *user_data;
	/**
	 * Nonzero: service handles of this client may be invoked from any
	 * thread (and their input streams used from any thread). The thread
	 * that creates the client is taken to be the one that runs the event
	 * loop. A call made from another thread is packed, queued with the
	 * I/O system's `post` function (so `io` must have one) and started by
	 * the loop; the message is copied, so the caller keeps ownership of
	 * it. Everything the client reports, namely `closure`s, `on_call_done`
	 * and the messages of streaming calls, is delivered on the loop thread.
	 * Calls made from the loop thread are not queued.
	 *
	 * Calls from other threads cannot report a failure to start through
	 * the return value (an input stream is returned at once, and what
	 * is sent on it is queued): failures arrive as for any call, through
	 * the closure. Not thread safe, and to be done on the loop thread:
	 * protobuf_c_grpc_client_new(), _get_service(), _free() and
	 * protobuf_c_grpc_client_service_set_timeout_ms(). Stop all other
	 * threads before freeing the client.
	 */
	bool thread_safe;
	/**
	 * Optional call credentials (see protobuf-c-grpc-auth.h): asked for
	 * the headers of every call, which waits for the answer before it is
	 * sent. Ownership as for `io`. Credentials are only attached to
	 * connections that use TLS: protobuf_c_grpc_client_new() fails if
	 * they are given without `secure_transport`, unless
	 * `allow_insecure_credentials` is set (for a TLS-terminating proxy on
	 * localhost, say).
	 */
	ProtobufCGrpcCallCredentials *credentials;
	bool allow_insecure_credentials;
	/**
	 * Keepalive: after `keepalive_time_ms` with nothing received (0: no
	 * keepalive, the default), send an HTTP/2 PING; if it is not
	 * answered within `keepalive_timeout_ms` (0: 20000), and nothing else
	 * arrives either, the connection is dead and is closed. Pings are sent
	 * only while calls are in progress, unless `keepalive_without_calls`.
	 * Note that gRPC servers by default close a connection that pings more
	 * often than every 5 minutes without sending data, so ask before using
	 * a short time.
	 * It starts once the connection is made (see `connect_timeout_ms` for
	 * before that).
	 */
	uint64_t keepalive_time_ms;
	uint64_t keepalive_timeout_ms;
	bool keepalive_without_calls;
	/**
	 * Who the client says it is, in the `user-agent` header (copied). As gRPC
	 * does, it is put in front of the library's own name: "myapp/1.2" is sent
	 * as "myapp/1.2 protobuf-c-grpc"; NULL sends just "protobuf-c-grpc".
	 */
	const char *user_agent;
	/**
	 * Message compression (see protobuf-c-grpc-compress.h; protobuf-c-grpc-zlib.h
	 * has "gzip" and "deflate"). `compressors`, best first, are the algorithms
	 * understood for what is received, announced in `grpc-accept-encoding` (a
	 * message in another one is refused: UNIMPLEMENTED), and, of those the other
	 * end accepts, the first is what is sent. The array is copied; the
	 * compressors are the client's from then on (its `destroy` is called when it is freed:
	 * see ProtobufCGrpcCompressor), so one is not given to two clients or servers, and
	 * nothing is taken if protobuf_c_grpc_client_new() fails. Two with the same
	 * name are refused (NULL). `compression` says
	 * when to send compressed (AUTO if 0); for a client it is the requests, with a caller able to
	 * say otherwise for a call (`compression`). Messages shorter than
	 * `compression_min_size` (0: 64 bytes) are sent as they are, as are those
	 * that compression would not make smaller.
	 */
	size_t n_compressors;
	ProtobufCGrpcCompressor *const *compressors;
	ProtobufCGrpcCompressionMode compression;
	size_t compression_min_size;
	/** As for the server's: observers of events, and, if one of them keeps statistics,
	 *  what protobuf_c_grpc_client_get_stats() answers from. */
	size_t n_observers;
	ProtobufCGrpcObserver *const *observers;
	/**
	 * The types of the details of the status that a server sends with an error
	 * (`grpc-status-details-bin`, protobuf-c-grpc-status.h): a registry
	 * (protobuf-c-registry.h) that has them. The error that a call ends with has the status
	 * as a detail (protobuf_c_grpc_status_key), with the details that are of those types;
	 * the others are left out. NULL: the standard error details
	 * (<protobuf-c-grpc/google/rpc/error_details.pb-c.h>). The registry stays yours and must
	 * outlive the client. Needs protobuf-c 1.5.3: with an older one the header is not read.
	 */
	const struct ProtobufCRegistry *status_registry;
	/** As for the server's: whether to trace a call, asked as it is invoked, with
	 *  the request headers that the caller gave. */
	ProtobufCGrpcGetTracerFn get_optional_tracer;
	void (*release_tracer)(void *tracer_data, ProtobufCGrpcObserver *tracer);
	void *tracer_data;
	/**
	 * A factory of validators (protobuf-c-grpc-validator.h), asked for each method of each
	 * service that protobuf_c_grpc_client_get_service() returns: a request that a validator
	 * refuses fails the call at once, without being sent (its closure or stream gets the
	 * validator's status), and a response that one refuses ends the call with the
	 * validator's status. NULL: nothing is checked. It stays yours and must outlive the client.
	 */
	ProtobufCGrpcValidatorFactory *validator_factory;
} ProtobufCGrpcClientOptions;

#define PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcClientOptions) }

/**
 * Create a client; no connection is made until the first call. Returns NULL
 * on failure, and then nothing has been taken. On success the client takes
 * its own references to `io` and `secure_transport`.
 */
ProtobufCGrpcClient *protobuf_c_grpc_client_new(
	const ProtobufCGrpcClientOptions *options);

/**
 * A ProtobufCAsyncSvc for `descriptor` that talks to the server through this
 * client. The handle stays valid across reconnects and is owned by the
 * client (do not free it). Use protobuf_c_grpc_client_service_set_timeout_ms()
 * on it for deadlines.
 *
 * A stream of responses also gets a pause(), which makes the server wait
 * once what the HTTP/2 window allows has arrived.
 *
 * Every call has exactly one outcome. For a method with one response, the
 * closure gets the response, once the server has reported OK, or else an
 * error. A stream of responses is finished with end() after OK, or else with
 * error(). Its cancel() (set by this library) cancels the call.
 *
 * For a stream of requests: writing to it queues the message; end()
 * half-closes the call; error() cancels it, and the call ends with that
 * error's code and message (the server is only told that it was cancelled).
 * The stream must be finished even if the outcome has arrived. If the call
 * finishes first, the stream's cancel(), if the caller set one before the call,
 * is called to say that no more is wanted; what is written after that is
 * dropped.
 *
 * Set pause() on a stream of requests, before the call, to be told when to
 * stop writing: see protobuf_c_grpc_server_add_service(), whose rules for a
 * stream of responses apply to it too.
 */
ProtobufCAsyncSvc *protobuf_c_grpc_client_get_service(
	ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor);

/**
 * Set the timeout for calls made through this client service handle from now
 * on (0 = no deadline). The deadline runs from the moment the call is
 * started and covers the whole call, streaming included; it is also sent to
 * the server as `grpc-timeout`. Handles are cheap and independent, so for
 * different timeouts, get one handle per timeout from
 * protobuf_c_grpc_client_get_service(). Returns -1 if `service` is not a
 * client service of this library.
 */
int protobuf_c_grpc_client_service_set_timeout_ms(ProtobufCAsyncSvc *service,
						   uint64_t timeout_ms);

/**
 * Close the connection and free the client. Calls in flight complete with
 * UNAVAILABLE, which may be reported after this returns, while the event
 * loop finishes closing the connection; the service handles become invalid
 * immediately.
 */
void protobuf_c_grpc_client_free(ProtobufCGrpcClient *client);

/* ------------------------------------------------------------------ */
/* Per-call settings and status */

/** The final status of one call; `status` is only valid during it. */
typedef void (*ProtobufCGrpcStatusFn)(const ProtobufCGrpcCallStatus *status,
				       void *data);

/**
 * What a program is told of a call it is making. The library fills it in, and
 * may add members at the end: `struct_size` says how many it knows of.
 */
typedef struct ProtobufCGrpcBeginCallInfo {
	size_t struct_size;
	/** Positive, and not used again by the same client (0: no call). */
	int64_t call_id;
	/** The call as its call credentials will be told of it (never NULL):
	 *  its service and method. (`peer` is only filled in on servers.) */
	const ProtobufCGrpcAuthCallInfo *auth;
} ProtobufCGrpcBeginCallInfo;

/** See ProtobufCGrpcClientCaller; `info` is only valid during the call. */
typedef void (*ProtobufCGrpcBeginCallFn)(
	const ProtobufCGrpcBeginCallInfo *info, void *data);

/**
 * The ID that the next call made through the client will have, so that a
 * program with one thread need not set `begin_call` to learn it:
 *
 *   int64_t id = protobuf_c_grpc_client_next_call_id(client);
 *   example__greeter__async_svc__say_hello(svc, &req, on_reply, data);
 *   ... protobuf_c_grpc_client_cancel(client, id);
 *
 * Every call takes an ID, those that fail at once included. Not for a
 * `thread_safe` client, where another thread could take it first: this
 * returns 0 (which cancels nothing), as it does for NULL.
 */
int64_t protobuf_c_grpc_client_next_call_id(
	const ProtobufCGrpcClient *client);

/**
 * Cancel a call of a client: it ends with CANCELLED. No further responses are
 * delivered; the last closure call (if one is due) and the caller's `status`
 * come from the event loop, never from inside this function. Does nothing if
 * the call is already over or cancelled, so an ID may be kept, and used, for
 * as long as the client lasts.
 *
 * On the loop thread, or, for a `thread_safe` client, on any thread. From
 * another thread the cancellation is passed to the loop: unless the call had
 * not been taken up yet, it may finish normally first. (If there is no memory
 * to pass it on, it is lost.)
 */
void protobuf_c_grpc_client_cancel(ProtobufCGrpcClient *client,
				    int64_t call_id);

/**
 * Which part of a response a set of headers is. gRPC (over HTTP/2) has two: the
 * headers that come before the first message, and the trailers, the last
 * thing the server sends, which end the call and hold its status. A server
 * that has nothing to send before the status (it failed the call at once, say)
 * sends only that: one set of headers that is both.
 */
typedef enum {
	/** Before the first message (or, for a call without messages, before
	 *  the trailers). */
	PROTOBUF_C_GRPC_HEADERS_INITIAL = 0,
	/** After the last message; the call is over right after. */
	PROTOBUF_C_GRPC_HEADERS_TRAILING = 1,
	/** The only headers of the call, the trailers of a call that has no
	 *  messages: the headers and the trailers in one. */
	PROTOBUF_C_GRPC_HEADERS_TRAILERS_ONLY = 2
} ProtobufCGrpcHeadersKind;

/**
 * The headers of a response, as ProtobufCGrpcClientCaller::headers is told of
 * them. The library fills it in, and may add members at the end: `struct_size`
 * says how many it knows of.
 */
typedef struct ProtobufCGrpcHeadersInfo {
	size_t struct_size;
	/** The call, as its caller's `begin_call` was told (or as
	 *  protobuf_c_grpc_client_next_call_id() said). */
	int64_t call_id;
	ProtobufCGrpcHeadersKind kind;
	/** The headers of this part of the response, in the order they came
	 *  and with their names in lower case: NOT the pseudo-headers (`:status`),
	 *  and not `grpc-status`, `grpc-message` and `grpc-status-details-bin`,
	 *  which the library reads (the first two are the call's status). Names
	 *  that end in "-bin" hold base64 (see protobuf_c_grpc_header_is_binary()).
	 *  Valid only during the callback. */
	size_t n_headers;
	const ProtobufCGrpcHeader *headers;
} ProtobufCGrpcHeadersInfo;

/**
 * The headers of a response: see ProtobufCGrpcClientCaller::headers. `data` is
 * the caller's `data`; `info` is valid only during the call.
 */
typedef void (*ProtobufCGrpcHeadersFn)(const ProtobufCGrpcHeadersInfo *info,
					void *data);

/**
 * Does the header of that name hold binary data? By gRPC's convention (not
 * HTTP/2's, which has no such thing) a name that ends in "-bin" does, as the
 * base64 of it (which senders write without the `=` padding, and receivers
 * accept either way).
 */
int protobuf_c_grpc_header_is_binary(const char *name);

/**
 * A service handle with settings of its own, which the program allocates
 * (on the stack, say) and need not clear. Initialise it from a handle of
 * protobuf_c_grpc_client_get_service(), set the
 * fields, and call through `service` with the generated callers:
 *
 *   ProtobufCGrpcClientCaller caller;
 *   protobuf_c_grpc_client_caller_init(&caller, handle);
 *   caller.status = on_status;
 *   caller.data = state;
 *   example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, state);
 *
 * A call takes what it needs from the caller as it is made, so the caller may
 * go away (or be changed) while the call is in flight. Several threads may use
 * one caller (of a `thread_safe` client) as long as none changes it.
 */
typedef struct ProtobufCGrpcClientCaller {
	ProtobufCAsyncSvc service;	/* call through this */
	size_t struct_size;
	/** Timeout (ms, 0 = none); starts as that of the handle. */
	uint64_t timeout_ms;
	/**
	 * Optional. Called once for every call made through this caller,
	 * before any other callback of that call (calls that fail at once
	 * included), with its ID (in `info`), for
	 * protobuf_c_grpc_client_cancel(). It
	 * runs on the thread making the call, before the function that makes
	 * it returns, and may itself cancel the call.
	 */
	ProtobufCGrpcBeginCallFn begin_call;
	/**
	 * Optional. Called exactly once for every call made through this
	 * caller, after the last invocation of its response closure, calls
	 * that could not be started included. It runs where the closure does.
	 */
	ProtobufCGrpcStatusFn status;
	void *data;			/* passed to the callbacks */
	ProtobufCAsyncSvc *handle;	/* private */
	/**
	 * Optional: headers to send with the request, that is, in the HEADERS
	 * frame that starts the call: the metadata of gRPC. Only there: gRPC has
	 * no request trailers, and the call cannot be changed once it is made,
	 * so a program that must send something later sends it as a message.
	 * The array is copied as the call is made (it may go away at once),
	 * and may be NULL if `n_request_headers` is 0.
	 *
	 * A name is in lower case, with no space or `:`, and is none of those that
	 * the library sets itself, `content-type`, `te` and `user-agent`, or
	 * starts with `grpc-`, which gRPC keeps for itself; a value has no
	 * control characters. A header that breaks that fails the call at once
	 * with INVALID_ARGUMENT. The same name may be given more than once. They go
	 * after those of the client's call credentials. Binary values: see
	 * protobuf_c_grpc_header_is_binary().
	 */
	size_t n_request_headers;
	const ProtobufCGrpcHeader *request_headers;
	/**
	 * Optional: told of the headers of the response, as each part of it
	 * arrives, with `data` (see ProtobufCGrpcHeadersInfo for what it gets):
	 *
	 *  - Only parts that have headers to tell of. By the protocol that is at
	 *    most twice for a call (initial headers, then trailers), or once
	 *    when the server sent only trailers, and never if the call ends
	 *    without a response (connection lost, reset, deadline, cancelled).
	 *  - Always before the call is over: before the first response message
	 *    for initial headers, and before the closure or the end of the
	 *    stream of responses for trailers, and before `status`. Not at all
	 *    once the call is over or cancelled.
	 *  - On the loop thread, where the response closure runs (so it must not
	 *    wait, as for `status`); it may cancel the call.
	 *
	 * `data` is the caller's `data` as the call was made, so a call that
	 * keeps state in it frees it in `status`, which is called once for
	 * every call, last.
	 */
	ProtobufCGrpcHeadersFn headers;
	/**
	 * Compression of this call's requests, overriding the client's
	 * (ProtobufCGrpcClientOptions::compression) if not DEFAULT: NONE to send
	 * them as they are, say when they are compressed already, or FORCE to
	 * compress them though the client does not know yet what the server
	 * accepts. See ProtobufCGrpcCompressionMode.
	 */
	ProtobufCGrpcCompressionMode compression;
} ProtobufCGrpcClientCaller;

/**
 * Returns -1, leaving `caller` unusable, if `handle` is not a client's service
 * handle. The handle must outlive the caller's use.
 */
#define protobuf_c_grpc_client_caller_init(caller, handle) \
	protobuf_c_grpc_client_caller_init_sized((caller), sizeof *(caller), \
						  (handle))
int protobuf_c_grpc_client_caller_init_sized(
	ProtobufCGrpcClientCaller *caller, size_t struct_size,
	ProtobufCAsyncSvc *handle);

/* ------------------------------------------------------------------ */
/* The call, as its handler sees it */

/**
 * A call that a server is handling, as the handler sees it: the request's
 * headers, who the authenticator said the caller is, and the headers and
 * trailers of the response. Handlers get no such argument (their signatures
 * are the generated ones), so they ask for it, with the request they were
 * given, in protobuf_c_grpc_current_call().
 *
 * The call is reference counted. A handler that is done before the call is
 * (it answers later, from another thread, say) takes a reference with
 * protobuf_c_grpc_server_call_ref() while it is still inside the handler, and
 * drops it with protobuf_c_grpc_server_call_unref(). Every function here
 * checks that its caller is inside the handler or holds a reference, and does
 * nothing, and says so, if not.
 *
 * Servers send the response's headers lazily: with the first response message,
 * or at once with protobuf_c_grpc_server_call_send_headers(), or, for a call
 * that ends with no message, together with the trailers, in one HEADERS frame
 * (gRPC's "Trailers-Only"). The trailers are sent with the status that ends the
 * call, whether it is OK or an error. So initial headers can only be given
 * before the first response message goes out (or send_headers() is called), and
 * trailers before the closure is called or the stream of responses is ended.
 */
typedef struct ProtobufCGrpcServerCall ProtobufCGrpcServerCall;

/**
 * The call whose handler is running, found by the request that the handler was
 * given (the `input` of a unary or server streaming method), from any thread,
 * as long as the handler has not returned. NULL if there is none: the request
 * is not that of a handler that is running. No reference is taken.
 */
ProtobufCGrpcServerCall *protobuf_c_grpc_current_call(
	const ProtobufCMessage *request);

/**
 * The same for a method with a stream of requests, found by that stream (the
 * `requests` the handler was given).
 */
ProtobufCGrpcServerCall *protobuf_c_grpc_current_call_for_requests(
	const ProtobufCPushStream *requests);

/** Take a reference to the call: to be used after the handler has returned.
 *  Any thread. Returns `call`. */
ProtobufCGrpcServerCall *protobuf_c_grpc_server_call_ref(
	ProtobufCGrpcServerCall *call);
/** Drop a reference taken with protobuf_c_grpc_server_call_ref(). Any thread. */
void protobuf_c_grpc_server_call_unref(ProtobufCGrpcServerCall *call);

/**
 * The identity that the authenticator gave the call, or NULL (there is no
 * authenticator, or it gave none, or the caller is neither in the handler nor
 * holds a reference). Valid as long as the call is.
 */
const char *protobuf_c_grpc_server_call_principal(
	const ProtobufCGrpcServerCall *call);

/**
 * The address the call's connection came from: stores it in `*addr` and its
 * length in `*len` and returns true. False if it is not known (the I/O system
 * does not tell: see ProtobufCGrpcIoSystem::stream_peer_address), or the caller
 * is neither in the handler nor holds a reference. A Unix-domain peer has the
 * family AF_UNIX and usually no path. It is the address of the socket the
 * server accepted: behind a proxy or load balancer that is the proxy's, not the
 * client's. Valid for the call's life, copied into `*addr`.
 */
bool protobuf_c_grpc_server_call_peer_address(
	const ProtobufCGrpcServerCall *call, struct sockaddr_storage *addr,
	socklen_t *len);

/**
 * The same, as text: "192.0.2.1:5555", "[2001:db8::1]:5555" (an IPv4 client of
 * a server that listens on "::" shows as IPv4), "unix:/path" or "unix". NULL
 * if it is not known. Valid as long as the call is.
 */
const char *protobuf_c_grpc_server_call_peer_address_string(
	const ProtobufCGrpcServerCall *call);

/**
 * The headers of the request, in the order they came, duplicates and all, with
 * their names in lower case: all of them but the pseudo-headers (`:path` and
 * the like). Their number is stored in `*n` (not NULL). NULL (and 0) if there is
 * none, or the caller is neither in the handler nor holds a reference. Names
 * ending in "-bin" hold base64 (see protobuf_c_grpc_header_is_binary()). The
 * array is valid as long as the call is. At most
 * ProtobufCGrpcServerOptions::max_request_header_bytes of them are kept.
 */
const ProtobufCGrpcHeader *protobuf_c_grpc_server_call_request_headers(
	const ProtobufCGrpcServerCall *call, size_t *n);

/**
 * Set the initial headers of the response (copied). It may be called once for
 * a call, with all of them, before they are sent (see above). The names follow
 * the rules of ProtobufCGrpcClientCaller::request_headers. Returns
 * PROTOBUF_C_ERROR_OK, or an error and then nothing changed:
 * FAILED_PRECONDITION (it was called before, the headers have been sent, the
 * call is over, or the caller is neither in the handler nor holds a reference),
 * INVALID_ARGUMENT (a header is not allowed), RESOURCE_EXHAUSTED.
 */
ProtobufCErrorCode protobuf_c_grpc_server_call_set_headers(
	ProtobufCGrpcServerCall *call, size_t n_headers,
	const ProtobufCGrpcHeader *headers);

/**
 * Send the initial headers of the response now (without a message), so that
 * the client has them before the first response, or when there will be a long
 * wait for it. Once for a call; on the loop thread (also for a thread_safe
 * server: there is no way yet to do it from another thread, which gets
 * FAILED_PRECONDITION); and before anything has been sent. Returns as
 * protobuf_c_grpc_server_call_set_headers() does.
 */
ProtobufCErrorCode protobuf_c_grpc_server_call_send_headers(
	ProtobufCGrpcServerCall *call);

/**
 * Set the trailers of the response (copied): sent after the last message, with
 * the status of the call. Once for a call, until the status has been decided,
 * that is, before the handler's closure is called, or its stream of responses
 * ended. Any thread. Returns as protobuf_c_grpc_server_call_set_headers() does.
 */
ProtobufCErrorCode protobuf_c_grpc_server_call_set_trailers(
	ProtobufCGrpcServerCall *call, size_t n_headers,
	const ProtobufCGrpcHeader *headers);

/**
 * The time the call has left, in milliseconds (0 once it is up): the client's
 * `grpc-timeout`, cut down to the server's `max_timeout_ms`, or the server's
 * `default_timeout_ms` if the client sent none. Returns 1 and stores it in
 * `*ms`, or returns 0, and stores 0, if the call has no deadline (or the caller
 * may not use the call). Any thread. For work for the call that has a deadline
 * of its own, a call to another service, say: give that the time that is left.
 *
 * When the deadline passes, the library ends the call with DEADLINE_EXCEEDED;
 * the handler's answer after that is ignored (see protobuf_c_grpc_server_call_on_end()).
 */
int protobuf_c_grpc_server_call_remaining_ms(const ProtobufCGrpcServerCall *call,
					      uint64_t *ms);

/**
 * Has the call been ended from outside: the client cancelled it (or went
 * away), its deadline passed, or the connection or the server was closed? Then
 * nobody is waiting for the answer, and work for it can stop. False while the
 * call goes on, and once the handler has answered. Any thread; false too if the
 * caller may not use the call.
 */
bool protobuf_c_grpc_server_call_is_cancelled(const ProtobufCGrpcServerCall *call);

/**
 * What can be said of one message of a stream that is written with
 * protobuf_c_grpc_stream_write(). The call's compression (mode and algorithm) is
 * set once, for all its messages, in its headers: these only change what is
 * done with a message of a call that has an algorithm; in a call that has none
 * they do nothing.
 */
typedef enum {
	PROTOBUF_C_GRPC_WRITE_DEFAULT = 0,
	/** Send this message as it is, though the call compresses the others
	 *  (gRPC requires that a message can be sent so). */
	PROTOBUF_C_GRPC_WRITE_NO_COMPRESS = 1,
	/** Compress this message, though it is shorter than
	 *  `compression_min_size`, or would not get smaller. */
	PROTOBUF_C_GRPC_WRITE_COMPRESS = 2
} ProtobufCGrpcWriteFlags;

/**
 * As protobuf_c_push_stream_message(), with `flags` (ProtobufCGrpcWriteFlags) for
 * the message: for the stream of requests of a client call, and the stream of
 * responses of a handler's call (also from another thread of a thread_safe client
 * or server). On any other stream the flags are ignored. Returns what
 * protobuf_c_push_stream_message() does. (A sync client's stream of requests is
 * read by the library, from a pull stream: no flags for its messages yet.)
 */
int protobuf_c_grpc_stream_write(ProtobufCPushStream *stream,
				  const ProtobufCMessage *msg, unsigned flags);

/**
 * Compress the responses of this call, or not, as asked, instead of what the
 * server's options say (ProtobufCGrpcServerOptions::compression): NONE for
 * a response that is compressed already, or must not be (see
 * ProtobufCGrpcCompressionMode). The algorithm is the first, of the server's
 * `compressors`, that the client accepts. Once for a call; before the response's
 * headers have gone out (see protobuf_c_grpc_server_call_set_headers()); from
 * inside the handler or with a reference. Returns OK or FAILED_PRECONDITION.
 */
ProtobufCErrorCode protobuf_c_grpc_server_call_set_compression(
	ProtobufCGrpcServerCall *call, ProtobufCGrpcCompressionMode mode);

/**
 * Be told when the call is over, however it ends: `fn(status, data)` is called
 * once, with the status it ends with: OK or the handler's own error when the
 * handler answered, CANCELLED when the client cancelled it or the connection was
 * lost, DEADLINE_EXCEEDED when its deadline passed. The status is valid only
 * during the call. So a handler that works for a call after it has returned stops
 * on a cancellation, and `data` is freed here (it is called exactly once for
 * every call that registered, also for a call that is over already: then at
 * once, before this returns).
 *
 * It runs on the loop thread, and may run inside the handler's own call of its
 * closure or the ending of its stream of responses; so it must not wait or take
 * a lock that the handler holds. A handler with a stream of responses is told
 * also through the stream (its cancel()), and one with a stream of requests
 * through that (its error()).
 *
 * Once for a call; on the loop thread (a thread_safe server's other threads get
 * FAILED_PRECONDITION, as for protobuf_c_grpc_server_call_send_headers()); and
 * from inside the handler or with a reference. Returns OK, or FAILED_PRECONDITION.
 */
ProtobufCErrorCode protobuf_c_grpc_server_call_on_end(
	ProtobufCGrpcServerCall *call, ProtobufCGrpcStatusFn fn, void *data);

/* ------------------------------------------------------------------ */
/* Statistics (see protobuf-c-grpc-stats.h) */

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

/**
 * The same for a client. Its per-method counters cover the services it has
 * handed out handles for with protobuf_c_grpc_client_get_service(), adding
 * up all the handles of a service and all its connections. A call counts from
 * the moment it is invoked, including one that fails at once, as when the
 * client is backing off after a failed connection attempt (with a
 * `thread_safe` client, calls made on other threads count when the loop
 * thread takes them up).
 */
ProtobufCGrpcStats *protobuf_c_grpc_client_get_stats(
	ProtobufCGrpcClient *client);
void protobuf_c_grpc_client_free_stats(ProtobufCGrpcClient *client,
					ProtobufCGrpcStats *stats);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_H */
