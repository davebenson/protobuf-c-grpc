/**
 * @file
 * "Sans-I/O": connections for a caller that owns the sockets
 * (and TLS) itself, as tests do. Most programs do not need this: they give a
 * server or client an I/O system and let it run its own connections (see
 * protobuf-c-grpc.h).
 *
 *  - server: protobuf_c_grpc_server_new(NULL) and
 *    protobuf_c_grpc_server_add_service(), then
 *    protobuf_c_grpc_conn_server_new() for each accepted connection;
 *  - client: protobuf_c_grpc_conn_client_new() (its options are
 *    initialised with PROTOBUF_C_GRPC_CONN_OPTIONS_INIT), then
 *    protobuf_c_grpc_conn_client_service() for a ProtobufCAsyncSvc to use
 *    with the generated callers;
 *  - both: feed the bytes received to protobuf_c_grpc_conn_read(), send
 *    what protobuf_c_grpc_conn_write() gives, and call
 *    protobuf_c_grpc_conn_handle_expiry() when
 *    protobuf_c_grpc_conn_get_timeout_ns() says to.
 *
 * A connection, and every call made through it, must be used from one thread
 * (or with external locking).
 */
#ifndef PROTOBUF_C_GRPC_CONN_H
#define PROTOBUF_C_GRPC_CONN_H

#include <protobuf-c-grpc/protobuf-c-grpc-server.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One HTTP/2 connection, either the client or the server end. */
typedef struct ProtobufCGrpcConn ProtobufCGrpcConn;

/**
 * Options for a connection; see the note about options structs in
 * protobuf-c-grpc.h. Those fields that servers and clients also have mean the
 * same here: see the documentation of ProtobufCGrpcServerOptions and
 * ProtobufCGrpcClientOptions (`glitch_ratelim_*`, `keepalive_*`,
 * `max_connection_*`).
 */
typedef struct ProtobufCGrpcConnOptions {
	/** sizeof(ProtobufCGrpcConnOptions). */
	size_t struct_size;
	/** Largest accepted message in bytes; 0 means 4 MiB. */
	size_t max_message_size;
	/** Client only: value of the `:authority` header; default "localhost". */
	const char *authority;
	/** Client only: `:scheme` header, "http" (default) or "https". */
	const char *scheme;
	/**
	 * Client: the timeout (ms, 0 = none) that service handles start with;
	 * see protobuf_c_grpc_client_service_set_timeout_ms().
	 * Server: the deadline (ms, 0 = none) applied to calls whose client
	 * sent no `grpc-timeout`.
	 */
	uint64_t default_timeout_ms;
	/**
	 * Server: the longest deadline (ms, 0 = unlimited) a client may ask
	 * for; longer `grpc-timeout` values are cut down to this. Calls with
	 * no deadline are not affected (use default_timeout_ms for those).
	 */
	uint64_t max_timeout_ms;
	/** Optional; see ProtobufCGrpcCallDoneFunc. */
	ProtobufCGrpcCallDoneFunc on_call_done;
	void *user_data;
	/** Flood protection; 0 keeps the default. */
	uint64_t glitch_ratelim_burst;
	uint64_t glitch_ratelim_rate;
	/** Keepalive. protobuf_c_grpc_conn_handle_expiry() fails when the
	 *  connection is found dead. */
	uint64_t keepalive_time_ms;
	uint64_t keepalive_timeout_ms;
	bool keepalive_without_calls;
	/** Server connections: idle and age limits. */
	uint64_t max_connection_idle_ms;
	uint64_t max_connection_age_ms;
	uint64_t max_connection_age_grace_ms;
	/** Client only: the `user-agent` header, as it is sent (NULL: just
	 *  "protobuf-c-grpc"). */
	const char *user_agent;
	/** Server only: the `server` header of every response (NULL: none). */
	const char *server_header;
	/**
	 * Message compression (see protobuf-c-grpc-compress.h; protobuf-c-grpc-zlib.h
	 * has "gzip" and "deflate"). `compressors`, best first, are the algorithms
	 * understood for what is received, announced in `grpc-accept-encoding` (a
	 * message in another one is refused: UNIMPLEMENTED), and, of those the other
	 * end accepts, the first is what is sent. The array is copied; the
	 * compressors themselves stay yours and must outlive the connection (unlike those of a
	 * server or client, which own theirs). `compression` says
	 * when to send compressed (AUTO if 0); a client's requests, or a server's responses (see
	 * ProtobufCGrpcClientOptions and ProtobufCGrpcServerOptions). Messages shorter than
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
	 * Observers of the events (protobuf-c-grpc-events.h) of a connection that
	 * has no server or client to say who observes it, which is a client
	 * connection made here (a server's connections have the server's). The array
	 * is copied; the observers stay yours, to free after the connection.
	 */
	size_t n_observers;
	ProtobufCGrpcObserver *const *observers;

	/** Client: as ProtobufCGrpcClientOptions::status_registry. */
	const struct ProtobufCRegistry *status_registry;
	/** Server: as ProtobufCGrpcServerOptions::max_concurrent_streams. */
	size_t max_concurrent_streams;
	/** As ProtobufCGrpcServerOptions::max_buffered_bytes and ::max_connection_buffered_bytes. */
	size_t max_buffered_bytes;
	size_t max_connection_buffered_bytes;
} ProtobufCGrpcConnOptions;

/** What a call may have queued to send, and what a connection may have in all its calls, unless told otherwise. */
#define PROTOBUF_C_GRPC_DEFAULT_MAX_BUFFERED_BYTES ((size_t) 16 * 1024 * 1024)
#define PROTOBUF_C_GRPC_DEFAULT_MAX_CONNECTION_BUFFERED_BYTES ((size_t) 64 * 1024 * 1024)

/** What a server allows a client at one time on a connection, unless told otherwise. */
#define PROTOBUF_C_GRPC_DEFAULT_MAX_CONCURRENT_STREAMS 1000

#define PROTOBUF_C_GRPC_CONN_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcConnOptions) }

/** Create the server end of a connection. Returns NULL on failure. */
ProtobufCGrpcConn *protobuf_c_grpc_conn_server_new(ProtobufCGrpcServer *server,
				 const ProtobufCGrpcConnOptions *options);

/** Create the client end of a connection. Returns NULL on failure. */
ProtobufCGrpcConn *protobuf_c_grpc_conn_client_new(const ProtobufCGrpcConnOptions *options);

/**
 * Free a connection. Pending client calls are completed with
 * PROTOBUF_C_ERROR_UNAVAILABLE. On the server, streams of requests not yet
 * complete are finished with an error, and streams of responses are cancelled.
 * A server handler may go on using its response closure or stream; that is
 * ignored, but the closure must still be called, and the stream finished, to
 * release the call's memory.
 * Streams of requests held by a client application stay valid (what is written
 * to them is dropped) until the application finishes them.
 */
void protobuf_c_grpc_conn_free(ProtobufCGrpcConn *conn);

/**
 * Process bytes received from the peer. Application callbacks and service
 * handlers run from inside this call. Returns 0, or a negative value when
 * the connection is broken and must be closed.
 */
int protobuf_c_grpc_conn_read(ProtobufCGrpcConn *conn, size_t len, const uint8_t *data);

/**
 * Produce bytes to send to the peer, at most `len` (16384 is a good size).
 * Returns the number of bytes written (0 when there is nothing to send, so
 * call it repeatedly until it returns 0) or a negative value when the
 * connection must be closed.
 */
ssize_t protobuf_c_grpc_conn_write(ProtobufCGrpcConn *conn, size_t len, uint8_t *buf);

/**
 * Absolute time (CLOCK_MONOTONIC ns) at which
 * protobuf_c_grpc_conn_handle_expiry() must next be called, or UINT64_MAX
 * for none. Covers protocol timers and the deadlines of calls.
 */
uint64_t protobuf_c_grpc_conn_get_expiry(const ProtobufCGrpcConn *conn);
/**
 * Nanoseconds until protobuf_c_grpc_conn_handle_expiry() must be called: 0 if that is
 * already due, or -1 if there is no pending timer. Use this (rather than
 * protobuf_c_grpc_conn_get_expiry()) to arm an event loop timer, since the clock
 * behind the absolute time may differ from the loop's.
 */
int64_t protobuf_c_grpc_conn_get_timeout_ns(const ProtobufCGrpcConn *conn);
/**
 * Handle expired timers, including call deadlines: a client call past its
 * deadline is cancelled (RST_STREAM CANCEL) and completes with
 * PROTOBUF_C_ERROR_DEADLINE_EXCEEDED; a server call is answered with
 * DEADLINE_EXCEEDED. (A server's handler of a unary method is not told: it can
 * keep running and its response is ignored. For streaming methods see
 * protobuf_c_grpc_server_add_service().) Returns a negative value if the
 * connection must be closed. Must not free the connection from the
 * callbacks it triggers.
 */
int protobuf_c_grpc_conn_handle_expiry(ProtobufCGrpcConn *conn);

/**
 * A ProtobufCAsyncSvc for `descriptor` that makes its calls on this client
 * connection. Calls behave as those of any client: see
 * protobuf_c_grpc_client_add_service().
 *
 * The service is owned by the connection and is freed with it; calling
 * protobuf_c_async_svc_destroy() on it is a no-op.
 */
ProtobufCAsyncSvc *protobuf_c_grpc_conn_client_service(
	ProtobufCGrpcConn *conn,
	const ProtobufCSvcDescriptor *descriptor);

/* The next ID, and cancellation, for calls made through
 * protobuf_c_grpc_conn_client_service(): as
 * protobuf_c_grpc_client_call_next_id() and _client_call_cancel(). Each
 * connection numbers its own calls. */
int64_t protobuf_c_grpc_conn_call_next_id(const ProtobufCGrpcConn *conn);
void protobuf_c_grpc_conn_call_cancel(ProtobufCGrpcConn *conn, int64_t call_id);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_CONN_H */
