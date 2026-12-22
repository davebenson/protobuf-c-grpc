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

#include <protobuf-c-grpc/protobuf-c-grpc-client-call.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ProtobufCRegistry;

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
 *   ProtobufCAsyncSvc *svc = protobuf_c_grpc_client_add_service(client, &desc, NULL);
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
	 * protobuf_c_grpc_client_new(), _add_service(), _free() and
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
	 * service that protobuf_c_grpc_client_add_service() returns: a request that a validator
	 * refuses fails the call at once, without being sent (its closure or stream gets the
	 * validator's status), and a response that one refuses ends the call with the
	 * validator's status. NULL: nothing is checked. It stays yours and must outlive the client.
	 */
	ProtobufCGrpcValidatorFactory *validator_factory;
	/**
	 * Retry throttling (docs/RETRY.md; gRPC's `retryThrottling`): a budget, so
	 * that retries do not multiply the load on a server that is failing. A
	 * `retry_max_tokens` above 0 turns it on: the client starts with that many
	 * tokens; an attempt of a call that has a retry policy takes one when it
	 * ends with a status that the policy lists (down to 0), and gives back
	 * `retry_token_ratio` when it ends OK (up to `retry_max_tokens`); while the
	 * tokens are half of `retry_max_tokens`, or fewer, no attempt is made after
	 * a wait. A refused stream, tried again at once, is neither counted nor
	 * held back. 0, the default: no throttling.
	 */
	unsigned retry_max_tokens;
	/** Positive, when `retry_max_tokens` is above 0. */
	double retry_token_ratio;
	/**
	 * Told when the number of connections, or the number that are ready, changes: `n_connections` is
	 * protobuf_c_grpc_client_n_connections() and `n_ready` protobuf_c_grpc_client_n_ready_connections(), as
	 * they are when this runs. Compare them to tell "one is ready" from "all are". It runs on the loop, never
	 * from inside the library's own callbacks, so it may call the client (even free it); changes that
	 * follow each other may be one call. It is first called when the client's first connection exists (an
	 * unconnected address counts: 0 of 1), never if the counts are what it was last told, and never after
	 * protobuf_c_grpc_client_free() was called. An I/O system without `post` calls it from where the change
	 * is made instead. NULL: not told.
	 */
	void (*ready_connections_changed)(ProtobufCGrpcClient *client, size_t n_ready, size_t n_connections,
					  void *data);
	void *ready_connections_data;
	/**
	 * Connect at once, and stay connected: whenever a connection is idle (after a failed attempt's backoff, a
	 * lost connection, a GOAWAY, or when a balancer adds an address), connect again, whether or not there are calls.
	 * The attempts are spaced by the backoff, as for calls. Without it a connection is made when a call needs one,
	 * and a client that makes no calls never connects. Default: false.
	 */
	bool keep_connected;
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
} ProtobufCGrpcClientOptions;

#define PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcClientOptions) }

/**
 * Create a client; no connection is made until the first call. Stops the
 * program if it cannot (bad options; a server that is not there is found by the
 * calls, not here). The client takes
 * its own references to `io` and `secure_transport`.
 */
ProtobufCGrpcClient *protobuf_c_grpc_client_new(
	const ProtobufCGrpcClientOptions *options);
/** protobuf_c_grpc_client_new(), but a failure is returned: NULL, with the
 *  reason in `error` (which holds nothing before, and may be NULL; release it
 *  with protobuf_c_error_clear()). Nothing has been taken then. */
ProtobufCGrpcClient *protobuf_c_grpc_client_try_new(
	const ProtobufCGrpcClientOptions *options, ProtobufCError *error);

/**
 * Options for protobuf_c_grpc_client_add_service(); see the note about options
 * structs in protobuf-c-grpc.h.
 */
typedef struct ProtobufCGrpcClientAddServiceOptions {
	/** sizeof(ProtobufCGrpcClientAddServiceOptions). */
	size_t struct_size;
	/**
	 * The path that the service's methods are under on the server: a method is
	 * called at `path` + "/" + its name. Default: "/" and the descriptor's full
	 * name, which is what gRPC servers serve; give the server's
	 * ProtobufCGrpcAddServiceOptions::path if it has another. Copied.
	 */
	const char *path;
	/**
	 * A retry policy (protobuf-c-grpc-retry.h) for every method of the
	 * service, or NULL for none. Give this or `method_retries`, not both. A
	 * reference is taken.
	 */
	ProtobufCGrpcRetryPolicy *retry;
	/**
	 * Or one for each method, in the order of the descriptor's methods (so
	 * `n_method_retries` is its `n_methods`); a NULL entry has none. A
	 * reference is taken to each, and the array is copied.
	 */
	size_t n_method_retries;
	ProtobufCGrpcRetryPolicy *const *method_retries;
	/**
	 * A timeout in milliseconds for each method, in the order of the
	 * descriptor's methods (so `n_method_timeouts_ms` is its `n_methods`);
	 * 0 means none. The array is copied. A call's deadline is the sooner of
	 * its method's timeout and the one of the handle or caller that it is
	 * made through (protobuf_c_grpc_client_service_set_timeout_ms(),
	 * ProtobufCGrpcClientCaller::timeout_ms), where 0 is none.
	 */
	size_t n_method_timeouts_ms;
	const uint64_t *method_timeouts_ms;
	/**
	 * Whether the calls of the service wait for a connection (see ProtobufCGrpcWaitForReady), unless the
	 * caller says, or the method's entry of `method_wait_for_ready` does. DEFAULT: no.
	 */
	ProtobufCGrpcWaitForReady wait_for_ready;
	/** One for each method of the descriptor (so `n_method_wait_for_ready` is its `n_methods`),
	 *  or NULL: the setting of each method. The array is copied. */
	size_t n_method_wait_for_ready;
	const ProtobufCGrpcWaitForReady *method_wait_for_ready;
} ProtobufCGrpcClientAddServiceOptions;

#define PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcClientAddServiceOptions) }

/**
 * Add a service to the client: the ProtobufCAsyncSvc for `descriptor` that
 * talks to the server through it. Each service is added once: it is an error to
 * add one with the name, or the path (`options->path`, which `options` may
 * leave out, or be NULL), of one that the client has.
 * protobuf_c_grpc_client_get_service() finds it again. The handle stays valid
 * across reconnects and is owned by the client (do not free it). Use protobuf_c_grpc_client_service_set_timeout_ms()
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
 *
 * Stops the program if it cannot.
 */
ProtobufCAsyncSvc *protobuf_c_grpc_client_add_service(
	ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options);
/** protobuf_c_grpc_client_add_service(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCAsyncSvc *protobuf_c_grpc_client_try_add_service(
	ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options, ProtobufCError *error);

/** The retry policy of a method of a service that
 *  protobuf_c_grpc_client_add_service() made, or NULL if it has none. It is
 *  not a reference of the caller's; `method_index` is the index in the
 *  descriptor. */
ProtobufCGrpcRetryPolicy *protobuf_c_grpc_client_service_retry_policy(
	const ProtobufCAsyncSvc *service, unsigned method_index);

/** The timeout of a method of a service that protobuf_c_grpc_client_add_service()
 *  made, as it was given (`method_timeouts_ms`), or 0 if it has none.
 *  `method_index` is the index in the descriptor. */
uint64_t protobuf_c_grpc_client_service_method_timeout_ms(
	const ProtobufCAsyncSvc *service, unsigned method_index);

/** The wait-for-ready setting of a method of a service that protobuf_c_grpc_client_add_service() made:
 *  its own, else the service's (DEFAULT if neither says). `method_index` is the index in the descriptor. */
ProtobufCGrpcWaitForReady protobuf_c_grpc_client_service_wait_for_ready(
	const ProtobufCAsyncSvc *service, unsigned method_index);

/** The handle that protobuf_c_grpc_client_add_service() made for the
 *  service of this name, or NULL if the client has none. */
ProtobufCAsyncSvc *protobuf_c_grpc_client_get_service(
	ProtobufCGrpcClient *client,
	const ProtobufCSvcDescriptor *descriptor);

/**
 * Set the timeout for calls made through this client service handle from now
 * on (0 = no deadline). The deadline runs from the moment the call is
 * started and covers the whole call, streaming included; it is also sent to
 * the server as `grpc-timeout`. It is one setting for all who call through the
 * handle: for calls that need their own, use a ProtobufCGrpcClientCaller
 * (protobuf-c-grpc-client-call.h). Returns -1 if `service` is not a
 * client service of this library.
 */
int protobuf_c_grpc_client_service_set_timeout_ms(ProtobufCAsyncSvc *service,
						   uint64_t timeout_ms);

/**
 * The number of connections of the client, and how many of them are ready: for a client that connects to
 * one address, 1 and 0 or 1; for a balancer, an address each (its resolver's list: 0 until the first
 * answer). A connection that is not ready may be connecting, backing off, or idle (see
 * ProtobufCGrpcClientOptions::keep_connected). O(1); on the loop's thread only. A program that wants
 * to wait for its servers can run the loop until
 * `n_connections() > 0 && n_ready_connections() == n_connections()`.
 */
size_t protobuf_c_grpc_client_n_connections(const ProtobufCGrpcClient *client);
size_t protobuf_c_grpc_client_n_ready_connections(const ProtobufCGrpcClient *client);

/**
 * Close the connection and free the client. Calls in flight complete with
 * UNAVAILABLE, which may be reported after this returns, while the event
 * loop finishes closing the connection; the service handles become invalid
 * immediately.
 */
void protobuf_c_grpc_client_free(ProtobufCGrpcClient *client);

/**
 * The same for a client. Its per-method counters cover the services it has
 * handed out handles for with protobuf_c_grpc_client_add_service(), adding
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
