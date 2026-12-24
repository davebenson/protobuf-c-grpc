/* Private to the core library. */
#ifndef PROTOBUF_C_GRPC_INTERNAL_H
#define PROTOBUF_C_GRPC_INTERNAL_H

#include <stdbool.h>
#include <pthread.h>
#include <string.h>

#include "protobuf-c-grpc.h"
#include "protobuf-c-grpc-conn.h"
#include "protobuf-c-grpc-synchronous.h"
#include "protobuf-c-grpc-idmap.h"

/*
 * Copy a caller's options struct (whose first member is its struct_size)
 * into a zeroed, current-size one, reading only as many bytes as the caller
 * says it has. Returns -1 if the caller gave no usable struct_size.
 */
static inline int
protobuf_c_grpc__copy_options(void *dst, size_t dst_size, const void *src,
			       size_t src_size)
{
	if (src_size < sizeof(size_t))
		return -1;
	memset(dst, 0, dst_size);
	memcpy(dst, src, src_size < dst_size ? src_size : dst_size);
	*(size_t *) dst = dst_size;
	return 0;
}
#define PROTOBUF_C_GRPC__COPY_OPTIONS(dst, src) \
	protobuf_c_grpc__copy_options((dst), sizeof *(dst), (src), \
				       (src)->struct_size)

/* The identity of the TLS peer, once the handshake is done (NULL: none). */
void protobuf_c_grpc__conn_set_loopback(ProtobufCGrpcConn *conn);
/* Where a client's connection goes ("host:port"; copied), for its events. */
void protobuf_c_grpc__conn_set_address(ProtobufCGrpcConn *conn, const char *address);
/* The id that the events of the connection have (0 if it has no observers). */
uint64_t protobuf_c_grpc__conn_id(ProtobufCGrpcConn *conn);
void protobuf_c_grpc__conn_set_peer(ProtobufCGrpcConn *conn, const char *peer);
/* Where a server connection came from (NULL or len 0: not known); copied. */
void protobuf_c_grpc__conn_set_remote(ProtobufCGrpcConn *conn, const struct sockaddr_storage *addr,
				      socklen_t len);
/* The observers that the events of a connection (and its calls) go to; a
 * server's connections have it from their server. */
typedef struct ProtobufCGrpcObservers ProtobufCGrpcObservers;
void protobuf_c_grpc__conn_set_obs(ProtobufCGrpcConn *conn, ProtobufCGrpcObservers *obs);
/* The connection is up: CONN_OPENED (it says CONN_CLOSED when it is freed). */
void protobuf_c_grpc__conn_opened(ProtobufCGrpcConn *conn);
/* Why a connection failed, for the calls that end with it: the TLS failure
 * and/or the I/O failure, copied with their strings, and the message those
 * calls are given. The first of each kind that is set is kept. */
typedef struct ProtobufCGrpc__Failure {
	bool has_tls, has_io;
	ProtobufCGrpcTlsFailure tls;
	ProtobufCGrpcIoFailure io;
	char tls_library[16], tls_message[256];
	char io_adapter[16], io_message[160], io_host[256];
	char text[640];
} ProtobufCGrpc__Failure;

void protobuf_c_grpc__failure_set_tls(ProtobufCGrpc__Failure *f,
				       const ProtobufCGrpcTlsFailure *tls);
void protobuf_c_grpc__failure_set_io(ProtobufCGrpc__Failure *f,
				      const ProtobufCGrpcIoFailure *io);
/* Describe `error`, which `io` passed to `connected` or `eof`, as an I/O
 * failure of `operation` (unless the adapter says it was resolving): `host`
 * and `port` are what was being connected to (port 0: `host` has it). */
void protobuf_c_grpc__failure_describe_io(ProtobufCGrpc__Failure *f,
					   ProtobufCGrpcIoSystem *io, int error,
					   ProtobufCGrpcIoOperation operation,
					   const char *host, unsigned port);
/* A connection attempt that took too long. */
void protobuf_c_grpc__failure_set_connect_timeout(ProtobufCGrpc__Failure *f,
						   const char *host, unsigned port);
void protobuf_c_grpc__failure_copy(ProtobufCGrpc__Failure *to,
				    const ProtobufCGrpc__Failure *from);
/* The details of a failure, as they are added to errors. */
/* Fill in `error` (which holds nothing; may be NULL) with a code and a
 * message that it owns. */
void protobuf_c_grpc__error_set(ProtobufCError *error, ProtobufCErrorCode code,
				const char *format, ...);
/* Say why `what` failed, and exit(1): what the setup functions that have a
 * try_ form do when it fails. */
_Noreturn void protobuf_c_grpc__fatal(const char *what, ProtobufCError *error);

void protobuf_c_grpc__error_add_failure(ProtobufCError *error,
					 const ProtobufCGrpc__Failure *f);

/* The TLS session failed, or the connection did (see above): calls that end
 * with the connection carry this as details of their error. */
void protobuf_c_grpc__conn_set_tls_failure(ProtobufCGrpcConn *conn,
					    const ProtobufCGrpcTlsFailure *failure);
void protobuf_c_grpc__conn_describe_io_failure(ProtobufCGrpcConn *conn,
						ProtobufCGrpcIoSystem *io, int error,
						ProtobufCGrpcIoOperation operation,
						const char *host, unsigned port);
void protobuf_c_grpc__conn_set_connect_timeout(ProtobufCGrpcConn *conn,
						const char *host, unsigned port);
const ProtobufCGrpc__Failure *protobuf_c_grpc__conn_failure(const ProtobufCGrpcConn *conn);
/* What the client last failed at, for calls made while it backs off: NULL if
 * it has not. */
const ProtobufCGrpc__Failure *protobuf_c_grpc__client_last_failure(
	const ProtobufCGrpcClient *client);
/* Why a call cannot be given a connection when the client has nowhere to connect to (a balancer with no addresses): a
 * sentence, or NULL if the client is only backing off. Valid until the client is next used. */
const char *protobuf_c_grpc__client_unavailable_reason(const ProtobufCGrpcClient *client);

/* ---- connection pump (pump.c): moves bytes between an I/O stream, an
 * optional TLS session and a ProtobufCGrpcConn. Used by servers and by
 * clients. ---- */

typedef struct ConnPump ConnPump;
typedef struct Gateway Gateway;

struct ConnPump {
	ProtobufCGrpcIoSystem *io;
	void *stream;
	ProtobufCGrpcConn *conn;
	ProtobufCGrpcSecureTransport *tls;
	void *timer;
	ConnPump *next, **pprev;	/* for the owner's use */
	bool closing;
	bool alpn_checked;
	bool established;		/* application bytes were received */
	/* A server that answers HTTP/1.1 as well: the first bytes tell which this
	 * connection speaks. `gw` is the HTTP/1.1 side (then `conn` is only the
	 * server end of its loopback). */
	bool http1;			/* the server allows it */
	bool decided;			/* HTTP/2 or HTTP/1.1 is known */
	unsigned n_sniff;
	uint8_t sniff[3];
	Gateway *gw;
	/* The stream is closed: on_closing is called before the connection is
	 * freed (so the owner can stop using it), and on_closed after
	 * everything has been freed. */
	void (*on_closing)(ConnPump *pump, void *arg);
	void (*on_closed)(void *arg, bool established);
	void *arg;
	/* An owner of many connections gives them a list of those that need
	 * flushing (NULL: it flushes without asking). `dirty_pprev` is NULL
	 * while the pump is not on it. */
	ConnPump **dirty_list;
	ConnPump *dirty_next, **dirty_pprev;
};

/* The HTTP/1.1 gateway of a connection (protobuf-c-grpc-gateway.c). It makes each request
 * a call of a client connection of its own, whose other end is the server connection of
 * the pump: so what a call does in the server is the same for either protocol. */
Gateway *protobuf_c_grpc__gateway_new(ConnPump *pump);
void protobuf_c_grpc__gateway_free(Gateway *g);
/* bytes of the HTTP/1.1 peer: -1 if the connection is to be closed */
int protobuf_c_grpc__gateway_read(Gateway *g, size_t len, const uint8_t *bytes);
/* like protobuf_c_grpc_conn_write(): what to send to the peer; -1: close */
ssize_t protobuf_c_grpc__gateway_write(Gateway *g, size_t len, uint8_t *buf);
/* like protobuf_c_grpc_conn_get_timeout_ns() and _handle_expiry() */
int64_t protobuf_c_grpc__gateway_get_timeout_ns(Gateway *g);
int protobuf_c_grpc__gateway_handle_expiry(Gateway *g);

/* Put the pump on its owner's list of pumps to flush, if it has one. */
void protobuf_c_grpc__pump_mark(ConnPump *pump);
/* Take it off. */
void protobuf_c_grpc__pump_unmark(ConnPump *pump);

/* protobuf-c-grpc.c: `wake` is called when something is queued for the
 * peer from outside conn_read() and conn_handle_expiry(), or maybe is. */
void protobuf_c_grpc__conn_set_wake(ProtobufCGrpcConn *conn,
				     void (*wake)(void *), void *data);

/* Takes over `stream`, `conn` and `tls` (which may be NULL) and starts
 * reading. On failure returns NULL, having closed `stream` but not freed
 * `conn` or `tls`. */
ConnPump *protobuf_c_grpc__pump_new(
	ProtobufCGrpcIoSystem *io, void *stream, ProtobufCGrpcConn *conn,
	ProtobufCGrpcSecureTransport *tls,
	void (*on_closing)(ConnPump *, void *),
	void (*on_closed)(void *, bool), void *arg);
void protobuf_c_grpc__pump_flush(ConnPump *pump);
void protobuf_c_grpc__pump_close(ConnPump *pump);

/* ---- observers (events, and statistics, which are observers) ---- */

#define MAX_OBSERVERS PROTOBUF_C_GRPC_MAX_OBSERVERS

/* The observers of a server, client or lone connection, and which of them want
 * which kinds of events, worked out once. */
struct ProtobufCGrpcObservers {
	uint32_t interest;		/* the kinds that any observer wants */
	int wants_duration;
	unsigned n;
	ProtobufCGrpcObserver *obs[MAX_OBSERVERS];
	unsigned char kind_min_level[PROTOBUF_C_GRPC_EVENT_N_KINDS];	/* of those that want it */
	unsigned char kind_n[PROTOBUF_C_GRPC_EVENT_N_KINDS];
	unsigned char kind_idx[PROTOBUF_C_GRPC_EVENT_N_KINDS][MAX_OBSERVERS];
	uint64_t next_conn_id;
	int64_t last_call_id;		/* servers: of the calls of its connections */
	ProtobufCGrpcGetTracerFunc get_tracer;	/* whether to trace a call */
	void (*release_tracer)(void *, ProtobufCGrpcObserver *);
	void *tracer_data;
	ProtobufCGrpcObserver *stats;	/* the first observer that has get_stats, which answers it; or NULL */
};

/* Is some observer interested in events of this kind? (The test at every
 * event site: with none, nothing is built.) */
#define OBS_WANTS(set, kind) \
	((set) != NULL && ((set)->interest & PROTOBUF_C_GRPC_EVENT_BIT(kind)))
/* ... and wants an event of this level (for the kinds whose level is known
 * before the event is built) */
#define OBS_WANTS_AT(set, kind, level) \
	(OBS_WANTS(set, kind) && (unsigned) (level) >= (set)->kind_min_level[kind])

/* For a server (is_server) or a client: the program's `observers`, each told it is attached
 * (`client_target` is a client's). Returns 0, or -1 (too many, or one refused; nothing is kept). */
int protobuf_c_grpc__obs_init(ProtobufCGrpcObservers *set, bool is_server,
			       size_t n_observers, ProtobufCGrpcObserver *const *observers,
			       const char *client_target);
/* Forgets the observers, which are not the set's to free. */
void protobuf_c_grpc__obs_free(ProtobufCGrpcObservers *set);
/* The validators that a server or client's factory makes for the methods of a
 * service (protobuf-c-grpc-validator.h), by method index; NULL for none. */
typedef struct ProtobufCGrpcMethodValidators {
	ProtobufCGrpcValidator *req, *resp;
} ProtobufCGrpcMethodValidators;
/* Ask the factory (NULL: there is none) about each method of `service`. *out is NULL
 * if none is validated (also then 0). -1: out of memory. */
int protobuf_c_grpc__validators_new(ProtobufCGrpcValidatorFactory *factory, bool server,
				    const ProtobufCSvcDescriptor *service,
				    ProtobufCGrpcMethodValidators **out);
void protobuf_c_grpc__validators_free(size_t n_methods, ProtobufCGrpcMethodValidators *mv);
/* A client's service handle takes over the validators made for it (NULL: none). */
void protobuf_c_grpc__client_service_set_validators(ProtobufCAsyncSvc *service,
						    ProtobufCGrpcMethodValidators *mv);
/* 0 if `validator` (may be NULL) accepts `message`; else -1, with the failure, its
 * status set. The message in `failure` is for the caller to free. */
int protobuf_c_grpc__validators_run(ProtobufCGrpcValidator *validator,
				    const ProtobufCMessage *message,
				    ProtobufCGrpcValidationFailure *failure);

/* A set of the program's own observers only (a lone connection). */
int protobuf_c_grpc__obs_init_plain(ProtobufCGrpcObservers *set,
				     size_t n_observers, ProtobufCGrpcObserver *const *observers);
int protobuf_c_grpc__obs_service_added(ProtobufCGrpcObservers *set,
					const ProtobufCSvcDescriptor *service);
/* Tell the observers of `ev->kind`; `states` is the call's array, or NULL. */
void protobuf_c_grpc__obs_emit(ProtobufCGrpcObservers *set, ProtobufCGrpcEvent *ev,
				void **states);
/* The level that go-grpc-middleware gives to a call that ends with `status`. */
ProtobufCGrpcLogLevel protobuf_c_grpc__status_level(ProtobufCErrorCode status);

#define EVENT_INIT(k, lvl) \
	{ .struct_size = sizeof(ProtobufCGrpcEvent), .kind = (k), .level = (lvl), .stream_id = -1 }

/* ---- servers ---- */

struct CallAttempt;	/* a client's stream: one attempt at a call; defined in protobuf-c-grpc.c */
struct Invocation;	/* a server's stream: the whole of a call; the same */
struct ClientCall;	/* a client's call, with its attempts; the same */

/* thread_safe servers: shared by the server and by the response closures that
 * handlers hold, so that a closure may outlive the server. Only the loop
 * thread touches `refs`. */
typedef struct ServerShared {
	int refs;
	ProtobufCGrpcIoSystem *io;	/* released when the last reference goes */
	pthread_t home;			/* the thread that created the server */
} ServerShared;

struct ProtobufCGrpcServer {
	ProtobufCGrpcPageFunc page;	/* the options' */
	void *page_data;
	size_t n_services;
	ProtobufCAsyncSvc **services;
	ProtobufCAsyncSvc *replaceable;	/* one of them that the application's own may replace, or NULL */
	char **service_paths;		/* by service: the URL prefix its methods are under (malloc'd) */
	ProtobufCGrpcMethodValidators **validators;	/* by service, as `services`; entries may be NULL */
	ProtobufCGrpcValidatorFactory *vfactory;	/* the options' */
	ProtobufCGrpcObservers obs;	/* statistics and the program's observers */

	/* Set up by protobuf_c_grpc_server_new() when it is given an I/O
	 * system; NULL io means a plain registry for the sans-I/O API. */
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	ProtobufCGrpcConnOptions conn_options;
	char *server_header;		/* conn_options.server_header's */
	size_t n_compressors;
	ProtobufCGrpcCompressor **compressors;	/* conn_options's: the server's, to destroy with it */
	bool owns_compressors;		/* set once the server is made */
	ConnPump *conns;
	ConnPump *dirty;		/* those of them to flush */
	size_t n_conns;
	size_t n_listeners;
	void **listeners;
	void *hook;
	bool shutting_down;
	bool http1;			/* the options' */
	ServerShared *shared;		/* thread_safe servers only */
	struct ServerLoad *load;	/* if the options say track_load */
	struct ProtobufCGrpcOrca *orca;	/* if the options say orca */
	/* connections_changed, and graceful shutdown (protobuf_c_grpc_server_shutdown()) */
	void (*on_conns)(ProtobufCGrpcServer *, size_t, void *);
	void *on_conns_data;
	size_t told_conns;		/* what the program was last told */
	bool notify_posted;		/* a notice is posted, or running: the server is not freed under it */
	bool draining;			/* shutdown() was called */
	struct ServerShutdownHook {
		void (*func)(ProtobufCGrpcServer *, void *);
		void *data;
	} *shutdown_hooks;		/* protobuf_c_grpc_server_add_shutdown_hook() */
	size_t n_shutdown_hooks;
	ProtobufCAsyncSvc **owned_services;	/* those that the server destroys when it is (take_ownership) */
	size_t n_owned_services;
	bool shutdown_pending;		/* ...and its done() has not been called */
	void (*shutdown_done)(ProtobufCGrpcServer *, void *);
	void *shutdown_data;
	void *grace_timer;		/* of the I/O system, while there is one */

	/* optional authenticator; the lower case names of the headers it wants
	 * are copied here */
	ProtobufCGrpcServerAuth *auth;
	size_t n_auth_names;
	char **auth_names;

	/* the reflection service, if the options asked for it */
	struct ProtobufCGrpcReflection *reflection;
};

/* reflection.c: register the reflection services with the server (-1 on
 * failure), and free what that made. */
int protobuf_c_grpc__server_add_reflection(ProtobufCGrpcServer *server,
					  ProtobufCError *error);

/* server.c */
/* The compressors of a server or client: usable (names that differ), and owned by it
 * (given to the options; see protobuf-c-grpc-compress.h). */
int protobuf_c_grpc__compressors_check(size_t n, ProtobufCGrpcCompressor *const *list);
void protobuf_c_grpc__compressors_destroy(size_t n, ProtobufCGrpcCompressor *const *list);
void protobuf_c_grpc__server_free_registry(ProtobufCGrpcServer *server);
void protobuf_c_grpc__server_release_auth(ProtobufCGrpcServer *server);
void protobuf_c_grpc__server_shared_unref(ServerShared *shared);
/* The closure to give a handler instead of the call's own, for a thread_safe
 * server: NULL (and the call carries on) if it cannot be allocated. */
void *protobuf_c_grpc__safe_closure_new(ServerShared *shared, struct Invocation *call,
					 const ProtobufCMessageDescriptor *output);
void protobuf_c_grpc__safe_closure(const ProtobufCMessage *msg,
				    const ProtobufCError *error, void *data);

/* A server call's stream of responses: what stands between the handler, which
 * writes it, and the call. `shared` is NULL unless the server is thread_safe,
 * and then the handler may write from any thread. */
typedef struct ResponseStream ResponseStream;
/* NULL if out of memory; `*stream` is the one to give the handler. */
ResponseStream *protobuf_c_grpc__responses_new(
	ServerShared *shared, struct Invocation *call,
	const ProtobufCMessageDescriptor *output, ProtobufCPushStream **stream);
/* Tell the handler, if it has not finished the stream, that no more is wanted.
 * Loop thread only. */
void protobuf_c_grpc__responses_cancel(ResponseStream *rs);
/* Call the stream's pause(), if it is unfinished and has one: else false.
 * Loop thread only. */
bool protobuf_c_grpc__responses_pause(ResponseStream *rs, bool paused);

/* protobuf-c-grpc.c, for the loop thread: the outcome of a call with one
 * response; and for a stream of responses, one of them, and its finish
 * (`error` is NULL for end()). */
void protobuf_c_grpc__server_respond(struct Invocation *call,
				      const ProtobufCMessage *msg,
				      const ProtobufCError *error);
void protobuf_c_grpc__server_stream_message(struct Invocation *call,
					     const ProtobufCMessage *msg,
					     unsigned write_flags);
/* The flags that protobuf_c_grpc_stream_write() has for the message that it is
 * delivering to the stream's consumer, which calls this first thing (it clears
 * them): ProtobufCGrpcWriteFlags. 0 for a message written otherwise. */
unsigned protobuf_c_grpc__take_write_flags(void);

/* What a client has learned of the compression its server accepts: kept by the
 * client, so that a new connection starts with it. */
typedef struct ProtobufCGrpc__AcceptState {
	bool known;
	uint64_t mask;		/* bit i: the options' compressors[i] is accepted */
} ProtobufCGrpc__AcceptState;
void protobuf_c_grpc__conn_set_accept_state(ProtobufCGrpcConn *conn,
					     ProtobufCGrpc__AcceptState *state);
void protobuf_c_grpc__server_stream_done(struct Invocation *call,
					  const ProtobufCError *error);
/* The same, for what a thread of a handler made of the error: the base64 of its status. */
void protobuf_c_grpc__server_respond_details(struct Invocation *call, const ProtobufCMessage *msg,
					     const ProtobufCError *error, const char *details);
void protobuf_c_grpc__server_stream_done_details(struct Invocation *call, const ProtobufCError *error,
						 const char *details);
/* The base64 of the ProtobufCGrpcStatus that `error` has as a detail, to free(); NULL if none (or
 * it is too long to send, or protobuf-c is older than 1.5.3). */
char *protobuf_c_grpc__error_status_b64(const ProtobufCError *error);
void protobuf_c_grpc__server_io_free(ProtobufCGrpcServer *server);

/* ---- clients (client.c, used by protobuf-c-grpc.c) ---- */

/* The connection to use for a new call, starting one if needed; NULL while
 * the client is backing off after a failed connection attempt. */
ProtobufCGrpcConn *protobuf_c_grpc__client_acquire_conn(
	ProtobufCGrpcClient *client);
const ProtobufCGrpcConnOptions *protobuf_c_grpc__client_options(
	const ProtobufCGrpcClient *client);
/* the client's call credentials and I/O system (NULL: no credentials) */
ProtobufCGrpcCallCredentials *protobuf_c_grpc__client_credentials(
	const ProtobufCGrpcClient *client);
ProtobufCGrpcIoSystem *protobuf_c_grpc__client_io(
	const ProtobufCGrpcClient *client);

/* `goaway(data)` is called when a client connection's server asks for no more
 * calls on it. */
void protobuf_c_grpc__conn_set_goaway(ProtobufCGrpcConn *conn,
				       void (*goaway)(void *), void *data);

/* A client service handle, or a caller around one, taken apart. */
typedef struct {
	ProtobufCAsyncSvc *handle;	/* the client service handle */
	ProtobufCGrpcClient *client;	/* NULL: a handle of a connection */
	uint64_t timeout_ms;
	ProtobufCGrpcBeginCallFunc begin_call;
	void *begin_data;
	ProtobufCGrpcStatusFunc status_func;
	void *status_data;
	/* Instead of `input`: the request, already packed (borrowed: it is copied
	 * into the call). Not for a call from another thread. */
	size_t request_len;
	const uint8_t *request_bytes;
	size_t n_request_headers;
	const ProtobufCGrpcHeader *request_headers;	/* borrowed */
	ProtobufCGrpcHeadersFunc headers_func;
	void *headers_data;
	ProtobufCGrpcCompressionMode compression;
	/* the caller's retry policy: borrowed (a call from another thread has a reference,
	 * held by its Op); NULL: the handle's */
	ProtobufCGrpcRetryPolicy *retry;
	ProtobufCGrpcWaitForReady wait_for_ready;	/* the caller's */
	/* set for a call handed from another thread to the loop */
	int64_t call_id;		/* nonzero: begin_call has run */
	bool cancelled;			/* before the loop took it up */
} ProtobufCGrpc__Target;

/* A copy of the headers, in one allocation (free() it); NULL if there are none
 * or there is no memory (then `*nomem` is set). */
ProtobufCGrpcHeader *protobuf_c_grpc__headers_copy(size_t n,
						    const ProtobufCGrpcHeader *h, bool *nomem);
/* build the info structs and call `func` (not NULL) with them */
void protobuf_c_grpc__tell_begin(const ProtobufCGrpc__Target *target,
				  int64_t call_id,
				  const ProtobufCSvcMethodDescriptor *method);
/* a new call ID of the client's; any thread */
int64_t protobuf_c_grpc__client_new_call_id(ProtobufCGrpcClient *client);
/* Retry throttling (the client's retry_max_tokens): see the options. `would_allow`
 * says what `allows` will, once a failure has been counted. */
void protobuf_c_grpc__client_throttle_failure(ProtobufCGrpcClient *client);
void protobuf_c_grpc__client_throttle_success(ProtobufCGrpcClient *client);
bool protobuf_c_grpc__client_throttle_allows(const ProtobufCGrpcClient *client);
bool protobuf_c_grpc__client_throttle_would_allow_after_failure(
	const ProtobufCGrpcClient *client);
/* The table a client connection lists its calls in, by ID, while they are
 * under way: its own, unless it is told to share its client's. */
void protobuf_c_grpc__conn_set_ids(ProtobufCGrpcConn *conn,
				    ProtobufCGrpc__IdMap *ids);
/* cancel a call found in such a table */
void protobuf_c_grpc__call_cancel(struct ClientCall *call);
/* The client is being freed: a call that waits to try again ends instead. */
void protobuf_c_grpc__call_abandon_wait(struct ClientCall *call);
bool protobuf_c_grpc__call_is_waiting(const struct ClientCall *call);
/* stop, or resume, giving a client call's stream more window */
void protobuf_c_grpc__call_set_paused(struct ClientCall *call, bool paused);
/* the same by ID, from any thread of a thread_safe client */
void protobuf_c_grpc__client_set_paused(ProtobufCGrpcClient *client,
					 int64_t call_id, bool paused);
/* Call `func(data)`, once, on the loop thread, when what has been queued to be
 * sent on the call has gone out, or the call is over. */
void protobuf_c_grpc__call_on_drained(struct ClientCall *call, void (*func)(void *),
				       void *data);
/* the same by ID, from any thread; -1 (and `func` not to be called) on failure */
int protobuf_c_grpc__client_on_drained(ProtobufCGrpcClient *client,
					int64_t call_id, void (*func)(void *),
					void *data);
size_t protobuf_c_grpc__client_max_pending(
	const ProtobufCGrpcClient *client);

/* -1 if `service` is neither */
int protobuf_c_grpc__resolve(ProtobufCAsyncSvc *service,
			      ProtobufCGrpc__Target *target);
/* Start a call, on this thread or by way of the loop as need be. `data` is
 * what invoke() was given. */
void protobuf_c_grpc__invoke(const ProtobufCGrpc__Target *target,
			      const ProtobufCAsyncInvokeData *data);

/* A thread_safe client, called from a thread other than its loop thread: its
 * home thread, or, for a sync client, any but the one running the shared loop. */
int protobuf_c_grpc__client_is_foreign(const ProtobufCGrpcClient *client);

/* ---- waiting (sync.c) ---- */

/* client.c, for sync.c */
void protobuf_c_grpc__client_set_sync(ProtobufCGrpcClient *client);
void protobuf_c_grpc__client_set_max_pending(ProtobufCGrpcClient *client,
					      size_t n);
void protobuf_c_grpc__client_set_finalized_flag(ProtobufCGrpcClient *client,
						 bool *flag);
/* this thread is running the loop that the sync clients share (or is not) */
void protobuf_c_grpc__set_driving(bool is_driving);
void protobuf_c_grpc__client_invoke_foreign(
	const ProtobufCGrpc__Target *target, const ProtobufCAsyncInvokeData *data);
/* What client_invoke does on the loop thread. For a call made on another
 * thread the streams have been wired up there already, and `foreign` says so. */
void protobuf_c_grpc__client_invoke_local(
	const ProtobufCGrpc__Target *target, const ProtobufCAsyncInvokeData *data,
	bool foreign);

/* A call that never got under way: tell all who are to be told. The caller
 * has seen to a stream of requests (see protobuf_c_grpc__refuse_requests). */
void protobuf_c_grpc__fail_unstarted(
	const ProtobufCGrpc__Target *target,
	ProtobufCGrpcCallDoneFunc on_call_done, void *user_data,
	const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCAsyncInvokeData *data, int code, const char *message);
/* The same, with the failure that made it so (a connection that could not be
 * made, say), which the error carries as details. `why` may be NULL. */
void protobuf_c_grpc__fail_unstarted_why(
	const ProtobufCGrpc__Target *target,
	ProtobufCGrpcCallDoneFunc on_call_done, void *user_data,
	const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCAsyncInvokeData *data, int code, const char *message,
	const ProtobufCGrpc__Failure *why);
/* A stream of requests of a call that will not happen: whatever is written to
 * it is dropped. NULL is ignored. */
void protobuf_c_grpc__refuse_requests(ProtobufCPushStream *requests);

/* Deadlines (and cancellations) of calls on a connection that has no stream
 * under it yet: ns until the next, or -1; and act on those that are due. */
bool protobuf_c_grpc__conn_is_idle(const ProtobufCGrpcConn *conn);
int64_t protobuf_c_grpc__conn_calls_timeout_ns(const ProtobufCGrpcConn *conn);
void protobuf_c_grpc__conn_expire_calls(ProtobufCGrpcConn *conn);

/* the client's observers */
ProtobufCGrpcObservers *protobuf_c_grpc__client_obs(ProtobufCGrpcClient *client);

/* Is `path` one that a service can be under? */
bool protobuf_c_grpc__service_path_ok(const char *path);
/* What a handle's methods are under; set_path takes `path`, from malloc(). */
const char *protobuf_c_grpc__client_service_path(const ProtobufCAsyncSvc *service);
void protobuf_c_grpc__client_service_set_path(ProtobufCAsyncSvc *service, char *path);

/* protobuf-c-grpc.c: a client service handle bound to a client */
ProtobufCAsyncSvc *protobuf_c_grpc__client_service_new(
	ProtobufCGrpcClient *client, const ProtobufCSvcDescriptor *d,
	uint64_t timeout_ms);
void protobuf_c_grpc__client_service_free(ProtobufCAsyncSvc *service);
/* Give a handle its retry policies (references are taken): `retry` for every
 * method, or `method_retries` (`n` of them, or NULL). 0, or -1 if out of memory. */
/* Keep a copy of the timeouts of the methods (n of them: the descriptor's n_methods). */
/* The wait-for-ready settings of a service (`n` of them for the methods, or none: `methods` NULL). */
int protobuf_c_grpc__client_service_set_wait_for_ready(ProtobufCAsyncSvc *service, ProtobufCGrpcWaitForReady all,
						       size_t n, const ProtobufCGrpcWaitForReady *methods);
/* load.c: what get_load() gives. `observer` is the one to add to the server's. */
struct ServerLoad;
struct ServerLoad *protobuf_c_grpc__load_new(ProtobufCGrpcServer *server, unsigned window_s,
					     size_t max_pending);
ProtobufCGrpcObserver *protobuf_c_grpc__load_observer(struct ServerLoad *load);
void protobuf_c_grpc__load_free(struct ServerLoad *load);
int protobuf_c_grpc__load_get(struct ServerLoad *load, ProtobufCGrpcLoad *out);
/* core: how full a connection is: its streams, and queued bytes (the limits are 0 when there is none). */
void protobuf_c_grpc__conn_load(const ProtobufCGrpcConn *conn, size_t *open_streams, size_t *max_streams,
				size_t *buffered, size_t *max_buffered);

/* orca.c (only with protobuf-c 1.5.3: PROTOBUF_C_GRPC_HAVE_REGISTRY). A call's recorder is `void *`. */
struct ProtobufCGrpcOrcaOptions;
int protobuf_c_grpc__server_add_orca(ProtobufCGrpcServer *server, const struct ProtobufCGrpcOrcaOptions *options,
				     ProtobufCError *error);
void protobuf_c_grpc__server_free_orca(ProtobufCGrpcServer *server);
void *protobuf_c_grpc__orca_rec_new(void);
void protobuf_c_grpc__orca_rec_free(void *rec);
ProtobufCErrorCode protobuf_c_grpc__orca_rec_set(void *rec, int metric, double v);
ProtobufCErrorCode protobuf_c_grpc__orca_rec_set_in(void *rec, int map, const char *name, double v);
/* The base64 of the report that goes with a call's trailers (malloc'd), or NULL if the server sends none. */
char *protobuf_c_grpc__orca_call_trailer(ProtobufCGrpcServer *server, const void *call_rec);

/* A client connection tells `started` when a call begins on it and `ended` when it is over (with the ORCA report
 * of its trailers as base64, if it had one): for what counts the calls of a connection, a subchannel. */
void protobuf_c_grpc__conn_set_call_hooks(ProtobufCGrpcConn *conn,
					  void (*started)(void *arg, const ProtobufCSvcDescriptor *service),
					  void (*ended)(void *arg, const ProtobufCSvcDescriptor *service,
							ProtobufCErrorCode status, const char *orca_b64),
					  void *arg);
/* The ID that the next call of a connection's own service (protobuf_c_grpc_conn_client_service()) will have, taken from the
 * client's numbers, which the connection's calls share a table with (a connection of a client counts by itself otherwise,
 * and its IDs could be those of the client's calls). To cancel such a call with protobuf_c_grpc_conn_call_cancel(). */
int64_t protobuf_c_grpc__conn_reserve_call_id(ProtobufCGrpcConn *conn, ProtobufCGrpcClient *client);
/* orca.c: the report of a trailer (base64) as a message, to free with protobuf_c_message_free_unpacked(); NULL if it is none
 * or does not parse. Without protobuf-c 1.5.3 always NULL. */
struct Xds__Data__Orca__V3__OrcaLoadReport;
struct Xds__Data__Orca__V3__OrcaLoadReport *protobuf_c_grpc__orca_parse_trailer(const char *b64);

/* A server connection starts to wind down (GOAWAY, then wait for its calls, then close): what idleness and age do. */
void protobuf_c_grpc__conn_begin_drain(ProtobufCGrpcConn *conn, const char *why);

/* The client's calls that wait for a connection (wait for ready), as two pointers: the first and the last, in
 * the order they were parked. And the table that the client's calls are in. */
struct ClientCall **protobuf_c_grpc__client_parked(ProtobufCGrpcClient *client);
ProtobufCGrpc__IdMap *protobuf_c_grpc__client_ids(ProtobufCGrpcClient *client);
/* Have the parked calls looked at on the loop soon (a call was just parked: the connections may have changed
 * before it was, and nothing else will say so). */
void protobuf_c_grpc__client_schedule_wake(ProtobufCGrpcClient *client);
/* Make the first attempt of each parked call that there is a connection for (on the loop). */
void protobuf_c_grpc__client_wake_parked(ProtobufCGrpcClient *client);
int protobuf_c_grpc__client_service_set_method_timeouts(ProtobufCAsyncSvc *service, size_t n,
							const uint64_t *timeouts_ms);
int protobuf_c_grpc__client_service_set_retry(ProtobufCAsyncSvc *service,
	ProtobufCGrpcRetryPolicy *retry, size_t n,
	ProtobufCGrpcRetryPolicy *const *method_retries);

/* A copy of a message and everything it owns, in one allocation, released by
 * protobuf_c_grpc_message_copy_free() and nothing else
 * (protobuf_c_message_free_unpacked() of it aborts). NULL if there is no
 * memory. */
ProtobufCMessage *protobuf_c_grpc_message_copy(const ProtobufCMessage *message,
						ProtobufCAllocator *allocator);
void protobuf_c_grpc_message_copy_free(ProtobufCMessage *copy,
				       ProtobufCAllocator *allocator);

#endif
