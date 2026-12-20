/**
 * @file
 * gRPC clients: a channel to one server, and calls made through it.
 *
 * Services are described with the standard ProtobufCAsyncSvc interface;
 * streaming methods use ProtobufCPushStream. See protobuf-c-grpc.h for what
 * holds for servers and clients alike, thread safety among it.
 * protobuf-c-grpc-synchronous.h has calls that wait for their answers.
 */
#ifndef PROTOBUF_C_GRPC_CLIENT_H
#define PROTOBUF_C_GRPC_CLIENT_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ProtobufCRegistry;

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
	/** Optional; see ProtobufCGrpcCallDoneFunc. */
	ProtobufCGrpcCallDoneFunc on_call_done;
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
	ProtobufCGrpcGetTracerFunc get_optional_tracer;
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
typedef void (*ProtobufCGrpcBeginCallFunc)(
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
typedef void (*ProtobufCGrpcHeadersFunc)(const ProtobufCGrpcHeadersInfo *info,
					void *data);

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
	ProtobufCGrpcBeginCallFunc begin_call;
	/**
	 * Optional. Called exactly once for every call made through this
	 * caller, after the last invocation of its response closure, calls
	 * that could not be started included. It runs where the closure does.
	 */
	ProtobufCGrpcStatusFunc status;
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
	ProtobufCGrpcHeadersFunc headers;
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

#endif /* PROTOBUF_C_GRPC_CLIENT_H */
