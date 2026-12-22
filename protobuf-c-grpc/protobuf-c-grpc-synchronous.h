/**
 * @file
 * Clients whose calls wait, for programs (or threads) that
 * would rather not work with callbacks. See also docs/THREADS.md.
 *
 * The counterpart of ProtobufCGrpcClient, ProtobufCGrpcClientCaller and the
 * rest of protobuf-c-grpc.h, with the same names preceded by "Sync", and a
 * ProtobufCSyncSvc (protobuf-c.h) in place of a ProtobufCAsyncSvc: call its
 * methods with the helpers protoc-gen-c generates (named for the method, and
 * ending "__sync"), or with protobuf_c_sync_svc_invoke().
 *
 * Nothing here needs an event loop of yours. There is a single one in the
 * process, shared by every sync client, which no thread runs unless it is
 * waiting: the waiting threads take turns. So nothing at all happens while no
 * thread is in one of these calls: pings go unanswered, and a lost connection
 * goes unnoticed until the next call.
 *
 * Callbacks that run with the loop (`on_call_done`, a caller's `status`) run on
 * whichever thread is running it, and must neither make calls that wait nor
 * wait: such a call fails with FAILED_PRECONDITION. (A caller's `begin_call`
 * runs on the thread making the call.)
 */
#ifndef PROTOBUF_C_GRPC_SYNCHRONOUS_H
#define PROTOBUF_C_GRPC_SYNCHRONOUS_H

#include <protobuf-c-grpc/protobuf-c-grpc-client.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A client for programs that only make calls that wait. */
typedef struct ProtobufCGrpcSyncClient ProtobufCGrpcSyncClient;

/**
 * Options for protobuf_c_grpc_sync_client_new(); `struct_size`, `host` and
 * `port` are required. The fields are those of ProtobufCGrpcClientOptions of
 * the same name, which says what they mean.
 *
 *   ProtobufCGrpcSyncClientOptions o = PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;
 *   o.host = "example.com";
 *   o.port = 50051;
 *   ProtobufCGrpcSyncClient *client = protobuf_c_grpc_sync_client_new(&o);
 *   ProtobufCSyncSvc *svc = protobuf_c_grpc_sync_client_add_service(client, &desc, NULL);
 */
typedef struct ProtobufCGrpcSyncClientOptions {
	/** sizeof(ProtobufCGrpcSyncClientOptions). */
	size_t struct_size;
	const char *host;
	unsigned port;
	const char *server_name;
	const char *authority;
	/** Optional TLS; ownership as for ProtobufCGrpcClientOptions. */
	ProtobufCGrpcSecureTransportSystem *secure_transport;
	size_t max_message_size;
	/** Timeout (ms, 0 = none) that service handles start with. */
	uint64_t default_timeout_ms;
	uint64_t initial_backoff_ms;
	uint64_t max_backoff_ms;
	uint64_t connect_timeout_ms;
	/** Optional; see ProtobufCGrpcCallDoneFunc, and the note above about
	 *  callbacks. */
	ProtobufCGrpcCallDoneFunc on_call_done;
	void *user_data;
	ProtobufCGrpcCallCredentials *credentials;
	bool allow_insecure_credentials;
	/** Observers of events and statistics: as for ProtobufCGrpcClientOptions. */
	size_t n_observers;
	ProtobufCGrpcObserver *const *observers;
	uint64_t keepalive_time_ms;
	uint64_t keepalive_timeout_ms;
	bool keepalive_without_calls;
	/**
	 * For methods with a stream of responses: how many responses of one
	 * call may wait to be read (0: 16). When that many do, the server is
	 * made to wait (the call's HTTP/2 stream gets no more window). Not a
	 * hard limit: what the window already allowed, up to 64 KiB, still
	 * arrives.
	 */
	size_t max_pending_streaming_responses;
	/** As ProtobufCGrpcClientOptions::user_agent. */
	const char *user_agent;
	/** As the same-named members of ProtobufCGrpcClientOptions. */
	size_t n_compressors;
	ProtobufCGrpcCompressor *const *compressors;
	ProtobufCGrpcCompressionMode compression;
	size_t compression_min_size;
	/** As ProtobufCGrpcClientOptions::status_registry. */
	const struct ProtobufCRegistry *status_registry;
	/** As the same-named members of ProtobufCGrpcClientOptions. */
	size_t max_buffered_bytes;
	size_t max_connection_buffered_bytes;
} ProtobufCGrpcSyncClientOptions;

#define PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcSyncClientOptions) }

/** Create a client; no connection is made until the first call. Stops the
 *  program if it cannot. */
ProtobufCGrpcSyncClient *protobuf_c_grpc_sync_client_new(
	const ProtobufCGrpcSyncClientOptions *options);
/** protobuf_c_grpc_sync_client_new(), but a failure is returned: NULL, with the
 *  reason in `error` (may be NULL). Nothing has been taken then. */
ProtobufCGrpcSyncClient *protobuf_c_grpc_sync_client_try_new(
	const ProtobufCGrpcSyncClientOptions *options, ProtobufCError *error);

/**
 * A ProtobufCSyncSvc for `descriptor` that talks to the server through this
 * client, from any thread. The handle is owned by the client (do not free it)
 * and is cheap. Every call has one outcome:
 *
 *  - a method with one response gives it, or an error, as the result of its
 *    generated helper (see ProtobufCSyncSvc). Release it with
 *    protobuf_c_sync_svc_free_message() only: a service allocates its
 *    responses as it likes, and protobuf_c_message_free_unpacked() (or the
 *    generated __free_unpacked()) of one of this library's aborts.
 *  - a method with a stream of responses gives a ProtobufCPullStream:
 *    protobuf_c_pull_stream_get_message() waits, and so never says BLOCKED.
 *    PROTOBUF_C_PULL_END means that the call succeeded; a failure of any kind,
 *    one to start the call included, is PROTOBUF_C_PULL_ERROR. Release messages
 *    with protobuf_c_pull_stream_free_message() (each is one allocation).
 *    protobuf_c_pull_stream_close() the stream when done with it: before END or
 *    ERROR, that cancels the call. Close it before freeing its client. Use one
 *    stream from one thread at a time.
 *  - a method with a stream of requests takes a ProtobufCPullStream of yours,
 *    which the library reads, only on your threads, and closes, exactly once,
 *    whatever becomes of the call (also if the call is refused). It sets the
 *    stream's `ready`, which, unlike the rest of a stream, may be called from
 *    any thread: call it only after get_message() has said BLOCKED, and, from
 *    another thread, never at the same time as `producer_destroy` or after it
 *    (hold a lock of your own around both). The next request is taken only when
 *    there is room to send it. The call is half-closed only on END. On ERROR it
 *    is cancelled, so that the server cannot take a part for the whole, and the
 *    call ends with your error. If the call is over first, the stream is
 *    closed before END: its producer_destroy tells.
 *  - with a stream of requests and one response, a request stream that says
 *    BLOCKED is waited for, until its ready() (which some other thread must
 *    then call) or the end of the call.
 *  - with streams both ways, requests are read, and sent, only while a thread is
 *    in the get_message() of the stream of responses (on that thread). So to
 *    wait for a response before the next request, have `requests` say BLOCKED,
 *    and once you have it, call ready() before asking for more. Closing the
 *    stream of responses closes `requests`, if that has not happened already.
 *
 * Stops the program if it cannot give a handle.
 */
ProtobufCSyncSvc *protobuf_c_grpc_sync_client_add_service(
	ProtobufCGrpcSyncClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options);
/** protobuf_c_grpc_sync_client_add_service(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCSyncSvc *protobuf_c_grpc_sync_client_try_add_service(
	ProtobufCGrpcSyncClient *client,
	const ProtobufCSvcDescriptor *descriptor,
	const ProtobufCGrpcClientAddServiceOptions *options, ProtobufCError *error);

/** The handle that protobuf_c_grpc_sync_client_add_service() made for the
 *  service of this name, or NULL if the client has none. */
ProtobufCSyncSvc *protobuf_c_grpc_sync_client_get_service(
	ProtobufCGrpcSyncClient *client,
	const ProtobufCSvcDescriptor *descriptor);

/** Free the client, closing its connection, and its handles. No other thread
 *  may be in a call of this client, or start one, from the moment this is
 *  called, and the streams of its calls must be closed. */
void protobuf_c_grpc_sync_client_free(ProtobufCGrpcSyncClient *client);

/**
 * Cancel a call of a client, by the ID that its caller's `begin_call` was told:
 * it ends with CANCELLED. Does nothing if the call is already over. From any
 * thread, and from callbacks.
 */
void protobuf_c_grpc_sync_client_cancel(ProtobufCGrpcSyncClient *client,
					 int64_t call_id);

/**
 * A service handle with settings of its own, as ProtobufCGrpcClientCaller:
 * initialise it from a handle of protobuf_c_grpc_sync_client_add_service(),
 * set the fields, and call through `service`:
 *
 *   ProtobufCGrpcSyncCaller caller;
 *   protobuf_c_grpc_sync_caller_init(&caller, handle);
 *   caller.timeout_ms = 2000;
 *   rsp = example__greeter__sync_svc__say_hello(&caller.service, &req, &error);
 *
 * A call takes what it needs from the caller as it is made. `status` is called
 * once for every call, before it returns; `begin_call`, with the call's ID
 * (see protobuf_c_grpc_sync_client_cancel()), before any other callback.
 */
typedef struct ProtobufCGrpcSyncCaller {
	ProtobufCSyncSvc service;	/* call through this */
	size_t struct_size;
	/** Timeout (ms, 0 = none); starts as that of the handle. */
	uint64_t timeout_ms;
	ProtobufCGrpcBeginCallFunc begin_call;
	ProtobufCGrpcStatusFunc status;
	void *data;			/* passed to the callbacks */
	ProtobufCSyncSvc *handle;	/* private */
	/** As the same-named members of ProtobufCGrpcClientCaller, which says what
	 *  they mean. `headers` runs with the loop, on whichever thread is running
	 *  it, and must neither make calls that wait nor wait, like `status`. */
	size_t n_request_headers;
	const ProtobufCGrpcHeader *request_headers;
	ProtobufCGrpcHeadersFunc headers;
	/** As ProtobufCGrpcClientCaller::compression. */
	ProtobufCGrpcCompressionMode compression;
	/** As ProtobufCGrpcClientCaller::retry. */
	ProtobufCGrpcRetryPolicy *retry;
	/** As ProtobufCGrpcClientCaller::wait_for_ready. */
	ProtobufCGrpcWaitForReady wait_for_ready;
} ProtobufCGrpcSyncCaller;

/** Returns -1, leaving `caller` unusable, if `handle` is not a sync client's
 *  service handle. The handle must outlive the caller's use. */
#define protobuf_c_grpc_sync_caller_init(caller, handle) \
	protobuf_c_grpc_sync_caller_init_sized((caller), sizeof *(caller), \
						(handle))
int protobuf_c_grpc_sync_caller_init_sized(ProtobufCGrpcSyncCaller *caller,
					    size_t struct_size,
					    ProtobufCSyncSvc *handle);

/* ------------------------------------------------------------------ */
/* Making other waiting work wait, with the same loop */

/*
 * To make an asynchronous call wait, for instance with a ProtobufCGrpcClient of
 * yours that runs its loop on a thread of its own: make a wakeup, have the
 * callback that ends the call call protobuf_c_grpc_sync_wakeup() on it, and
 * wait with protobuf_c_grpc_wait_sync().
 */

typedef struct ProtobufCGrpcSyncWakeup ProtobufCGrpcSyncWakeup;

/** Returns NULL on failure. */
ProtobufCGrpcSyncWakeup *protobuf_c_grpc_sync_wakeup_new(void);

/** Free a wakeup that no thread is waiting on. A call to
 *  protobuf_c_grpc_sync_wakeup() on it may be in progress. */
void protobuf_c_grpc_sync_wakeup_free(ProtobufCGrpcSyncWakeup *wakeup);

/**
 * Make protobuf_c_grpc_wait_sync() on `wakeup` return, now or when it is
 * called. From any thread, and from any callback, whichever loop it runs
 * in. Wakeups do not add up: several before one wait count as one.
 */
void protobuf_c_grpc_sync_wakeup(ProtobufCGrpcSyncWakeup *wakeup);

/**
 * Wait until protobuf_c_grpc_sync_wakeup() has been called on `wakeup` since
 * the last wait on it returned. While it waits, the thread runs the loop that
 * sync clients share, if no other thread is doing so, and otherwise sleeps. So
 * the calls of sync clients make progress while threads are in this, as well as
 * in their own calls.
 */
void protobuf_c_grpc_wait_sync(ProtobufCGrpcSyncWakeup *wakeup);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_SYNCHRONOUS_H */
