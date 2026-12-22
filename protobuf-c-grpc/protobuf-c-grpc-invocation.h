/**
 * @file
 * An invocation: a call as the server's handler sees it. Who is calling, the
 * headers and trailers of the response, deadlines and cancellation.
 *
 * Most handlers need none of this: see protobuf-c-grpc-server.h, which
 * includes this header.
 */
#ifndef PROTOBUF_C_GRPC_INVOCATION_H
#define PROTOBUF_C_GRPC_INVOCATION_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProtobufCGrpcInvocation ProtobufCGrpcInvocation;

/**
 * An invocation: a call that a server is handling, as the handler sees it. It has
 * the request's headers, who the authenticator said the caller is, and the headers
 * and trailers of the response. Handlers get no such argument (their signatures
 * are the generated ones), so they ask for it with
 * protobuf_c_grpc_current_invocation().
 *
 * The members say what the call is. They are set before the handler runs and do
 * not change, so any thread that may use the call reads them directly; they are
 * the library's to write. The method is
 * `invocation->svc->descriptor->methods[invocation->method_index]`.
 *
 * The call is reference counted. A handler that is done before the call is
 * (it answers later, from another thread, say) takes a reference with
 * protobuf_c_grpc_invocation_ref() while it is still inside the handler, and
 * drops it with protobuf_c_grpc_invocation_unref(). Every function here
 * checks that its caller is inside the handler or holds a reference, and does
 * nothing, and says so, if not.
 *
 * Servers send the response's headers lazily: with the first response message,
 * or at once with protobuf_c_grpc_invocation_send_headers(), or, for a call
 * that ends with no message, together with the trailers, in one HEADERS frame
 * (gRPC's "Trailers-Only"). The trailers are sent with the status that ends the
 * call, whether it is OK or an error. So initial headers can only be given
 * before the first response message goes out (or send_headers() is called), and
 * trailers before the closure is called or the stream of responses is ended.
 */
struct ProtobufCGrpcInvocation {
	/** The size in the library that made it: it may add members at the end. */
	size_t struct_size;
	/** The service that was called, as it was added to the server. */
	ProtobufCAsyncSvc *svc;
	/** The method: an index into `svc->descriptor->methods`. */
	unsigned method_index;
	/** Positive, and not used again by the same server: the `call_id` of the
	 *  call's events (ProtobufCGrpcEvent), for matching a handler's logs to
	 *  them. */
	int64_t call_id;
	/** The TLS identity of the client, a name from its certificate, or NULL if
	 *  it proved none. (What an authenticator made of the caller is
	 *  protobuf_c_grpc_invocation_principal().) */
	const char *peer_identity;
};

/**
 * The call whose handler this thread is running, or NULL if it is running
 * none. So it works in a handler's invoke(), and in whatever that calls, but
 * not on another thread, nor in callbacks made later, such as those of a
 * stream of requests: get the pointer in the handler, and keep it, with a
 * reference. No reference is taken here.
 */
ProtobufCGrpcInvocation *protobuf_c_grpc_current_invocation(void);

/** Take a reference to the call: to be used after the handler has returned.
 *  Any thread. Returns `invocation`. */
ProtobufCGrpcInvocation *protobuf_c_grpc_invocation_ref(
	ProtobufCGrpcInvocation *invocation);
/** Drop a reference taken with protobuf_c_grpc_invocation_ref(). Any thread. */
void protobuf_c_grpc_invocation_unref(ProtobufCGrpcInvocation *invocation);

/**
 * The identity that the authenticator gave the call, or NULL (there is no
 * authenticator, or it gave none, or the caller is neither in the handler nor
 * holds a reference). Valid as long as the call is.
 */
const char *protobuf_c_grpc_invocation_principal(
	const ProtobufCGrpcInvocation *invocation);

/**
 * The address the call's connection came from: stores it in `*addr` and its
 * length in `*len` and returns true. False if it is not known (the I/O system
 * does not tell: see ProtobufCGrpcIoSystem::stream_peer_address), or the caller
 * is neither in the handler nor holds a reference. A Unix-domain peer has the
 * family AF_UNIX and usually no path. It is the address of the socket the
 * server accepted: behind a proxy or load balancer that is the proxy's, not the
 * client's. Valid for the call's life, copied into `*addr`.
 */
bool protobuf_c_grpc_invocation_peer_address(
	const ProtobufCGrpcInvocation *invocation, struct sockaddr_storage *addr,
	socklen_t *len);

/**
 * The same, as text: "192.0.2.1:5555", "[2001:db8::1]:5555" (an IPv4 client of
 * a server that listens on "::" shows as IPv4), "unix:/path" or "unix". NULL
 * if it is not known. Valid as long as the call is.
 */
const char *protobuf_c_grpc_invocation_peer_address_string(
	const ProtobufCGrpcInvocation *invocation);

/**
 * The headers of the request, in the order they came, duplicates and all, with
 * their names in lower case: all of them but the pseudo-headers (`:path` and
 * the like). Their number is stored in `*n` (not NULL). NULL (and 0) if there is
 * none, or the caller is neither in the handler nor holds a reference. Names
 * ending in "-bin" hold base64 (see protobuf_c_grpc_header_is_binary()). The
 * array is valid as long as the call is. At most
 * ProtobufCGrpcServerOptions::max_request_header_bytes of them are kept.
 */
const ProtobufCGrpcHeader *protobuf_c_grpc_invocation_request_headers(
	const ProtobufCGrpcInvocation *invocation, size_t *n);

/**
 * Set the initial headers of the response (copied). It may be called once for
 * a call, with all of them, before they are sent (see above). The names follow
 * the rules of ProtobufCGrpcClientCaller::request_headers. Returns
 * PROTOBUF_C_ERROR_OK, or an error and then nothing changed:
 * FAILED_PRECONDITION (it was called before, the headers have been sent, the
 * call is over, or the caller is neither in the handler nor holds a reference),
 * INVALID_ARGUMENT (a header is not allowed), RESOURCE_EXHAUSTED.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_set_headers(
	ProtobufCGrpcInvocation *invocation, size_t n_headers,
	const ProtobufCGrpcHeader *headers);

/**
 * Send the initial headers of the response now (without a message), so that
 * the client has them before the first response, or when there will be a long
 * wait for it. Once for a call; on the loop thread (also for a thread_safe
 * server: there is no way yet to do it from another thread, which gets
 * FAILED_PRECONDITION); and before anything has been sent. Returns as
 * protobuf_c_grpc_invocation_set_headers() does.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_send_headers(
	ProtobufCGrpcInvocation *invocation);

/**
 * Set the trailers of the response (copied): sent after the last message, with
 * the status of the call. Once for a call, until the status has been decided,
 * that is, before the handler's closure is called, or its stream of responses
 * ended. Any thread. Returns as protobuf_c_grpc_invocation_set_headers() does.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_set_trailers(
	ProtobufCGrpcInvocation *invocation, size_t n_headers,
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
 * the handler's answer after that is ignored (see protobuf_c_grpc_invocation_on_end()).
 */
int protobuf_c_grpc_invocation_remaining_ms(const ProtobufCGrpcInvocation *invocation,
					      uint64_t *ms);

/**
 * Has the call been ended from outside: the client cancelled it (or went
 * away), its deadline passed, or the connection or the server was closed? Then
 * nobody is waiting for the answer, and work for it can stop. False while the
 * call goes on, and once the handler has answered. Any thread; false too if the
 * caller may not use the call.
 */
bool protobuf_c_grpc_invocation_is_cancelled(const ProtobufCGrpcInvocation *invocation);

/**
 * Compress the responses of this call, or not, as asked, instead of what the
 * server's options say (ProtobufCGrpcServerOptions::compression): NONE for
 * a response that is compressed already, or must not be (see
 * ProtobufCGrpcCompressionMode). The algorithm is the first, of the server's
 * `compressors`, that the client accepts. Once for a call; before the response's
 * headers have gone out (see protobuf_c_grpc_invocation_set_headers()); from
 * inside the handler or with a reference. Returns OK or FAILED_PRECONDITION.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_set_compression(
	ProtobufCGrpcInvocation *invocation, ProtobufCGrpcCompressionMode mode);

/**
 * Be told when the call is over, however it ends: `func(status, data)` is called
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
 * FAILED_PRECONDITION, as for protobuf_c_grpc_invocation_send_headers()); and
 * from inside the handler or with a reference. Returns OK, or FAILED_PRECONDITION.
 */
ProtobufCErrorCode protobuf_c_grpc_invocation_on_end(
	ProtobufCGrpcInvocation *invocation, ProtobufCGrpcStatusFunc func, void *data);

/* ------------------------------------------------------------------ */
/* Statistics (see protobuf-c-grpc-stats.h) */

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_INVOCATION_H */
