/**
 * @file
 * One call as the program that makes it sees it: cancelling it, its timeout,
 * the headers that it sends and gets, its final status and its compression.
 *
 * Most programs need none of this: they call through the service of
 * protobuf_c_grpc_client_add_service(). protobuf-c-grpc-client.h includes this
 * header.
 */
#ifndef PROTOBUF_C_GRPC_CLIENT_CALL_H
#define PROTOBUF_C_GRPC_CLIENT_CALL_H

#include <protobuf-c-grpc/protobuf-c-grpc-client.h>

#ifdef __cplusplus
extern "C" {
#endif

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
 *   int64_t id = protobuf_c_grpc_client_call_next_id(client);
 *   example__greeter__async_svc__say_hello(svc, &req, on_reply, data);
 *   ... protobuf_c_grpc_client_call_cancel(client, id);
 *
 * Every call takes an ID, those that fail at once included. Not for a
 * `thread_safe` client, where another thread could take it first: this
 * returns 0 (which cancels nothing), as it does for NULL.
 */
int64_t protobuf_c_grpc_client_call_next_id(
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
void protobuf_c_grpc_client_call_cancel(ProtobufCGrpcClient *client,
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
	 *  protobuf_c_grpc_client_call_next_id() said). */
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
	/** The server that answered: its address as text ("192.0.2.1:50051",
	 *  "[2001:db8::1]:50051" or "unix:/path"), or NULL if the I/O system does
	 *  not tell. Valid only during the callback, as the next three are. */
	const char *peer_address;
	/** The same as a socket address, and its length: NULL and 0 if not known. */
	const struct sockaddr_storage *peer_sockaddr;
	socklen_t peer_sockaddr_len;
	/** The TLS identity of the server, a name from its certificate, or NULL. */
	const char *peer_identity;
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
 * protobuf_c_grpc_client_add_service(), set the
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
	 * protobuf_c_grpc_client_call_cancel(). It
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
	/**
	 * A retry policy (protobuf-c-grpc-retry.h) for the calls made through this
	 * caller, instead of the one that the service's handle has for the method
	 * (ProtobufCGrpcClientAddServiceOptions): NULL means the handle's. To make
	 * calls without retries, give a policy with `max_attempts` 1 (a policy
	 * always has the transparent retry of a refused stream). A call takes a
	 * reference to the policy as it is made, so the program may drop its own
	 * at once. Only a call with one request is retried.
	 */
	ProtobufCGrpcRetryPolicy *retry;
	/** Wait for a connection, or not, for the calls made through this caller: DEFAULT is what
	 *  the method's or service's setting says. See ProtobufCGrpcWaitForReady. */
	ProtobufCGrpcWaitForReady wait_for_ready;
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

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_CLIENT_CALL_H */
