/*
 * protobuf-c-grpc: gRPC over HTTP/2 for protobuf-c, built on nghttp2-v2.
 * See protobuf-c-grpc.h for the public API.
 */
#include <stdbool.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

#include <nghttp2v2/nghttp2.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-features.h"
#include "protobuf-c-grpc-retry.h"
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
#include "protobuf-c-grpc-status.h"
#include "protobuf-c-grpc-orca.h"
#endif

#define DEFAULT_MAX_MESSAGE_SIZE ((size_t) 4 * 1024 * 1024)
#define FRAME_HEADER_LEN 5
/* the producer of a call's messages is paused when this much waits to be sent,
 * and resumed when no more than the second does */
#define SEND_HIGH_WATER ((size_t) 64 * 1024)
#define SEND_LOW_WATER ((size_t) 32 * 1024)
#define HTTP2_CANCEL 8u

typedef struct Stream Stream;
static void server_requests_pause(ProtobufCPushStream *st, protobuf_c_boolean paused);
typedef struct CallAttempt CallAttempt;
typedef struct Invocation Invocation;
typedef struct InvocationHandle InvocationHandle;
typedef struct ClientCall ClientCall;
typedef struct ClientService ClientService;

/* The address of the other end of a server connection, and as text. */
typedef struct {
	struct sockaddr_storage addr;
	socklen_t len;			/* 0: not known */
	char text[64];
} PeerAddress;

struct ProtobufCGrpcConn {
	bool loopback;			/* server end of an HTTP/1.1 gateway's loopback: its calls name
					 * their service by the descriptor, whatever its path is */
	nghttp2_conn *ng;
	bool is_server;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcConnOptions options;
	char *authority;
	char *scheme;
	size_t max_message_size;
	char *peer;			/* TLS peer identity, or NULL */
	char *address;			/* a client's: where it connects to ("host:port"), or NULL */
	PeerAddress remote;		/* server: where it came from (len 0: not known) */
	char *accept_enc;		/* `grpc-accept-encoding` to send, or NULL */
	/* client: which of options.compressors the server accepts, by index, from
	 * its last response that listed any (known: it has had one); a client
	 * shares it among its connections, a lone connection has its own */
	ProtobufCGrpc__AcceptState own_accept;
	ProtobufCGrpc__AcceptState *accept;
	ProtobufCGrpc__Failure failure;	/* why the connection failed */
	Stream *calls;			/* all live calls, doubly linked */
	ClientService *client_services;
	int64_t last_call_id;		/* of a connection used by itself */
	ProtobufCGrpc__IdMap *ids;	/* client calls under way, by ID: */
	ProtobufCGrpc__IdMap own_ids;	/* this, or the client's */
	/* keepalive and the connection's own limits; times as now_ns() */
	uint64_t last_recv_ns;
	uint64_t ping_sent_ns;		/* 0: no PING awaits its answer */
	uint64_t created_ns;
	uint64_t idle_since_ns;		/* 0: a call is in progress */
	int drain;			/* DRAIN_* */
	uint64_t drain_at_ns;		/* when the next step is due; 0: later */
	/* a client's attempts that wait for the server to allow another stream, oldest first */
	struct CallAttempt *sq_head, *sq_tail;
	size_t n_open;			/* a client's streams that are open (submitted, and not closed) */
	size_t out_buffered;		/* what its calls have queued to send and not yet written, all together */
	/* the peer says to start no more calls here */
	void (*goaway)(void *);
	void *goaway_data;
	/* client: told when a call starts on the connection and when it ends (a subchannel counts them for its load
	 * balancer); `arg` is given back */
	void (*call_started)(void *arg, const ProtobufCSvcDescriptor *service);
	void (*call_ended)(void *arg, const ProtobufCSvcDescriptor *service, ProtobufCErrorCode status,
			   const char *orca_b64);
	void *call_hook_arg;
	/* told when something was queued for the peer (see ng_out) */
	void (*wake)(void *);
	void *wake_data;
	/* observers of the events of the connection and its calls */
	ProtobufCGrpcObservers *obs;	/* the server's or client's, or own_obs, or NULL */
	ProtobufCGrpcObservers own_obs;	/* of a lone client connection, from its options */
	uint64_t id;			/* in the events; 0 until needed */
	bool opened;			/* CONN_OPENED has been told: CONN_CLOSED will be */
	uint64_t bytes_in, bytes_out, n_calls;
};

struct ClientService {
	ProtobufCAsyncSvc base;		/* must be first */
	uint64_t timeout_ms;		/* 0: calls have no deadline */
	ProtobufCGrpcClient *client;	/* channel mode: the connection comes
					 * from here (it may change) */
	ProtobufCGrpcConn *conn;	/* direct mode */
	ClientService *next;
	ProtobufCGrpcMethodValidators *validators;	/* channel mode: by method, or NULL */
	char *path;		/* channel mode: what its methods are under, or
				 * NULL for "/" and the service's name */
	ProtobufCGrpcRetryPolicy *retry;		/* for every method, or NULL */
	ProtobufCGrpcRetryPolicy **method_retries;	/* or by method, or NULL */
	uint64_t *method_timeouts_ms;		/* by method (0: none), or NULL */
	ProtobufCGrpcWaitForReady wait_for_ready;	/* of the service */
	ProtobufCGrpcWaitForReady *method_wait_for_ready;	/* by method, or NULL */
};

/* ProtobufCGrpcConn::drain: winding a connection down */
enum {
	DRAIN_NONE,
	DRAIN_NOTICE,		/* server: warned; GOAWAY at drain_at_ns */
	DRAIN_CALLS,		/* waiting for the calls to finish */
	DRAIN_LINGER		/* none left: close at drain_at_ns */
};

/* from the warning to the GOAWAY, for calls already on their way; and from
 * the last call to closing, for its last bytes to go out */
/* what a client allows a server to announce; and what it assumes until it has heard (RFC 9113 says that the
 * limit is not to be less than 100) */
#define CLIENT_MAX_STREAMS_CAP ((size_t) 1 << 30)
#define STREAMS_BEFORE_SETTINGS 100

#define DRAIN_NOTICE_NS ((uint64_t) 500 * 1000000u)
#define DRAIN_LINGER_NS ((uint64_t) 100 * 1000000u)
#define DEFAULT_KEEPALIVE_TIMEOUT_MS 20000u

/* CallAttempt::auth_state: the authenticator's verdict for a server call */
enum {
	AUTH_NONE,		/* no authenticator, or not asked yet */
	AUTH_CHECKING,		/* inside check(): a reply now is the fast path */
	AUTH_REPLIED,		/* the reply came before check() returned */
	AUTH_PENDING,		/* check() returned, the reply is awaited */
	AUTH_DONE
};

/* CallAttempt::cred_state: the same for the credentials of a client call */
enum {
	CRED_NONE,
	CRED_CHECKING,
	CRED_PENDING,
	CRED_DONE
};

/*
 * One HTTP/2 stream of a connection: on a server, the whole of an RPC; on a
 * client, one attempt at one (so far the only one: see docs/RETRY.md, where
 * the call that has the attempts is to be a Call of its own). Reference
 * counted: one reference is held by the nghttp2 stream
 * (dropped at stream close or connection free), one by a client's stream of
 * requests until the application finishes it, and one by the server-side
 * response closure or stream until the handler has had its last chance to use
 * it.
 */
/* What a client's attempt and a server's invocation have in common: one HTTP/2
 * stream of a connection, with its bodies and their framing, compression, deadline
 * and observers. A CallAttempt and an Invocation each have one as their first
 * member, so that a pointer to either is a pointer to its Stream. */
struct Stream {
	ProtobufCGrpcConn *conn;		/* NULL once the connection is gone */
	Stream *prev, *next;
	int refs;
	bool is_server;
	/* client: the connection's owner (a subchannel) counted the start of this call, and is told its end (the
	 * hook and its data are the call's own, as the connection may be gone by then) */
	void (*hook_end)(void *arg, const ProtobufCSvcDescriptor *service, ProtobufCErrorCode status,
			 const char *orca_b64);
	void *hook_arg;
	const ProtobufCSvcDescriptor *hook_service;
	int64_t stream_id;
	const ProtobufCSvcMethodDescriptor *method;
	ProtobufCGrpcValidator *vreq;	/* checks of the messages the call receives (server) or
						 * sends in a stream (client), or NULL */
	ProtobufCGrpcValidator *vresp;	/* checks of the messages it sends (server) or receives (client) */
	char *val_msg;			/* why a request failed them (malloc'd) */
	unsigned method_index;
	unsigned stream_flags;		/* PROTOBUF_C_METHOD_*_STREAMING */
	/* outgoing body: `pend` is being filled, `infl` is owned by nghttp2 */
	uint8_t *pend;
	size_t pend_len, pend_cap;
	uint8_t *infl;
	size_t infl_len, infl_written;
	bool out_finished;		/* no more data after pend */
	/* incoming body: message framing state */
	uint8_t fhdr[FRAME_HEADER_LEN];
	size_t fhdr_got;
	uint8_t *msg;
	size_t msg_len, msg_got;
	bool in_msg;
	bool msg_compressed;		/* the framing byte of the message in `msg` */
	/* compression: what the peer's messages are in, what ours are in */
	ProtobufCGrpcCompressor *in_comp, *out_comp;
	bool bad_encoding;		/* the peer's `grpc-encoding` is unknown to us */
	uint64_t accept_mask;		/* of options.compressors, what the peer's
					 * `grpc-accept-encoding` lists */
	bool accept_seen;		/* it had one */
	/* flags */
	uint64_t deadline_ns;		/* absolute (now_ns() clock); 0 = none */
	bool stream_gone;		/* nghttp2 stream closed */
	bool remote_ended;		/* peer finished sending */
	int done;			/* final status determined */
	ProtobufCGrpcObservers *obs;	/* hears of the call; NULL: no observer wants to */
	void *obs_state[MAX_OBSERVERS];	/* each observer's pointer for the call */
	uint64_t start_ns;		/* when it began, if an observer wants durations */
	const ProtobufCSvcDescriptor *desc;	/* of its service, for the events */
	uint32_t n_msgs_in, n_msgs_out;
	uint64_t wire_in, wire_out;	/* bytes of messages, as they travelled */
	const char *err_why;		/* why call_feed() failed (a literal), for the event */
	/* tracing: the observer that hears of this call only (see get_optional_tracer) */
	ProtobufCGrpcObserver *tracer;
	void *tracer_state;
	void (*tracer_release)(void *, ProtobufCGrpcObserver *);
	void *tracer_data;
	/* The stream of requests, until it is finished: the handler reads it
	 * on a server, the application writes it on a client. */
	ProtobufCPushStream *requests;
	bool send_paused;		/* we have paused our producer */
	int64_t call_id;		/* 0: none */
};

/* A client's stream: one attempt at a call (see ClientCall). */
struct CallAttempt {
	Stream s;
	bool accept_applied;		/* client: the connection has been told */
	/* client: what is needed to send the request once the credentials
	 * are in (see client_submit) */
	char *req_path;
	int cred_state;			/* CRED_* */
	/* waiting for a stream (the server's limit): its place in the connection's queue, and the credentials'
	 * headers that go with the request, which were the credentials' to lend */
	bool queued;
	CallAttempt *sq_next, *sq_prev;
	ProtobufCGrpcHeader *q_headers;
	size_t q_n_headers;
	/* client side */
	ClientCall *call;		/* what this is an attempt of; NULL on a server */
	CallAttempt *next_attempt, *prev_attempt;	/* of that call's */
	unsigned number;		/* client: which attempt of its call, from 1 */
	bool aborted;			/* ended from outside, by the call or the connection */
	int abort_code;			/* with this... */
	const char *abort_message;	/* ...and this (a literal) */
	bool paused;			/* by their consumer... */
	size_t held_credit;		/* ...so this much window is kept */
	void (*drained)(void *);	/* once the requests have gone out */
	void *drained_data;
	int unprocessed;		/* a ProtobufCGrpcUnprocessed: what is known of whether
					 * a server can have seen the request */
	int http_status;
	int grpc_status;		/* -1 until seen */
	char *grpc_message;
	char *orca_b64;			/* client: the ORCA report in the trailers (`endpoint-load-metrics-bin`), if the connection's owner
					 * wants it (malloc'd) */
	void *grpc_details;		/* client: the ProtobufCGrpcStatus of `grpc-status-details-bin`, until
					 * it is given to the error of the call (protobuf-c 1.5.3) */
	/* client: the headers of the response */
	ProtobufCGrpcHeader *rcv;	/* the part of the response arriving: */
	size_t n_rcv, cap_rcv, rcv_bytes;	/* (strings owned, one each) */
	bool rcv_trailers;		/* it is the trailers */
	bool rcv_informational;		/* it is a 1xx: not told of */
};

/* A server's stream: the whole of an RPC that it handles, of which the handler
 * sees ProtobufCGrpcInvocation, through the InvocationHandle. */
struct Invocation {
	Stream s;
	/* method being invoked */
	ProtobufCAsyncSvc *service;	/* server only */
	bool comp_decided;		/* server: out_comp is final */
	bool has_timeout;		/* server: a valid grpc-timeout was sent */
	uint64_t timeout_ns;		/* server: its value */
	/* server side */
	char *path;
	int http_error;			/* HTTP status to reject the request with */
	bool saw_content_type;
	int page_method;		/* 'G' or 'H': a GET or HEAD that a page may answer */
	bool replied;			/* response headers have been submitted */
	bool headers_done;		/* request headers processed */
	bool dispatched;
	bool got_request;
	ProtobufCMessage *request;	/* held until the request half-closes */
	bool closure_ref;		/* holds a reference for the closure */
	ResponseStream *response_stream; /* until the handler finishes it */
	bool in_invoke;			/* inside the service's invoke() */
	bool producer_told;		/* its cancel() has been called */
	int in_request;			/* inside requests->message() */
	int finish_requests;		/* then finish it with this code... */
	bool finish_requests_pending;	/* ...if this is set */
	/* server: authentication (see server_auth_begin) */
	size_t n_auth_headers;
	char **auth_names, **auth_values;	/* requested headers received */
	int auth_state;			/* AUTH_* */
	int auth_status;		/* the verdict, when it came in the hook */
	char *auth_message;
	char *principal;		/* the identity the authenticator gave */
	uint8_t *held;			/* request data received while waiting */
	size_t held_len, held_cap;
	bool req_paused;		/* the handler has paused its stream of requests... */
	size_t req_held_credit;		/* ...so this much of the stream's window is kept */
	bool headers_fin;		/* the request headers ended the stream */
	char *status_details;		/* server: the base64 of the status that the handler's error has */
	/* server: the request headers as they arrive (name NUL value NUL ...),
	 * until the handler is invoked, and then the handler's view of the call */
	char *rq_buf;
	size_t rq_len, rq_cap, rq_n;
	InvocationHandle *handle;
};

/*
 * A client's call, which the program makes once: what it asked for and what it
 * is told, whatever happens to the streams (attempts) that carry it out. It
 * lives while any attempt does (each holds a reference), and is made with the
 * first. The program hears of one attempt, the winner: the first to receive
 * response headers, or else to end.
 */
struct ClientCall {
	int refs;			/* one for each of its attempts */
	CallAttempt *attempts;		/* all that are not freed, newest first */
	unsigned n_attempts;
	CallAttempt *winner;		/* the attempt that the call is committed to,
					 * which alone the program hears of; NULL: none yet */
	bool finished;			/* the program has been told how it ended */
	/* what another attempt needs */
	ClientService *service;		/* the handle that it was made through */
	ProtobufCGrpcCompressionMode compression;	/* as the program asked */
	ProtobufCGrpcRetryPolicy *policy;	/* a reference; NULL: it is not retried */
	uint8_t *request;		/* with a policy: the packed request, until the
					 * call is committed to an attempt */
	size_t request_len;
	unsigned transparent_retries;	/* how many attempts were made again for a refusal */
	/* what the call's end tells: attempts made after a wait, of a refusal (made: transparent_retries also
	 * counts those that could not be), and hedged; and the time spent waiting between attempts */
	unsigned n_retries, n_transparent, n_hedges;
	uint64_t retry_delay_ns;
	uint64_t wait_started_ns;	/* when the wait that is running began */
	/* for the event of the call's end */
	ProtobufCGrpcObservers *obs;	/* NULL: none is told */
	uint64_t start_ns;		/* of the call, if an observer wants durations */
	/* to make an attempt when no earlier one is left to copy from */
	char *path;			/* of the method, as an attempt sends it */
	const ProtobufCSvcMethodDescriptor *method;
	unsigned method_index;
	unsigned stream_flags;
	ProtobufCGrpcValidator *vreq, *vresp;
	int64_t call_id;
	ProtobufCGrpc__IdMap *ids;	/* the table that the call is in */
	unsigned n_started;		/* attempts made, transparent ones too */
	/* retrying after a wait */
	unsigned attempts_made;		/* by the policy: the first, and each after a wait */
	uint64_t backoff_ms;		/* what the next wait is a share of; 0: not yet */
	void *timer;			/* of the I/O system: the wait; NULL: none made */
	bool waiting;			/* the timer is running, with a reference of the call's */
	bool hedge_running;		/* the timer is running for the next hedged attempt, likewise */
	/* wait for ready: a call that has no connection to go on waits in the client's list, with `waiting` set
	 * and the timer being its deadline (not running if it has none) */
	bool wait_for_ready;		/* it is to wait for a connection, when it has none */
	bool parked;			/* it is in the list now */
	bool paused;			/* the program asked for a pause of its responses */
	ClientCall *park_next, *park_prev;
	int last_code;			/* how the last attempt ended, which is how the call */
	char *last_message;		/* ends if no other is made */
	int last_unprocessed;
	uint64_t deadline_ns;		/* absolute (now_ns() clock); 0: none; 1: it is due at
					 * once, as a cancelled call is. Each attempt has a copy,
					 * which its connection looks at. */
	ProtobufCAsyncSvcClosure closure;
	void *closure_data;
	ProtobufCPushStream *responses;	/* until finished */
	ProtobufCMessage *response;	/* of a call with one, until the status */
	int cancel_code;		/* what `cancelled` ends with */
	const char *cancel_message;
	char *cancel_text;		/* its copy, if it was the program's */
	ProtobufCGrpcStatusFunc status_func;	/* NULL: nobody asked */
	void *status_data;
	bool cancelled;			/* by the program; not yet or just done */
	bool delivered;			/* a response message was delivered */
	/* the headers of the request, and what is told of those of the response */
	size_t n_req_headers;
	ProtobufCGrpcHeader *req_headers;	/* one allocation; NULL: none */
	ProtobufCGrpcHeadersFunc headers_func;	/* NULL: nobody asked */
	void *headers_data;
};


#define SERVER_OF(s) ((Invocation *) (s))
#define CLIENT_OF(s) ((CallAttempt *) (s))

/* ------------------------------------------------------------------ */
/* the handler's view of a call (see ProtobufCGrpcInvocation) */

/* Shared by the call (which holds one reference) and whoever the handler
 * gave references to, so it may outlive the call. Its fields are guarded by
 * `mu`; the call itself only changes on the loop thread.  The public members do
 * not change once the handler has it. */
struct InvocationHandle {
	ProtobufCGrpcInvocation base;	/* what the program sees; first */
	char *peer_identity;		/* base.peer_identity, owned */
	pthread_mutex_t mu;
	int refs;			/* the call's, and the users' */
	int user_refs;			/* those that came from _ref() */
	bool in_handler;		/* the handler's invoke() is running */
	Invocation *call;			/* NULL once the call is gone */
	bool thread_safe;		/* the server is: `home` is its loop thread */
	pthread_t home;
	char *principal;
	PeerAddress remote;		/* the connection's, copied: the call may outlive it */
	char *rq_buf;			/* the request headers point into this */
	size_t n_rq;
	ProtobufCGrpcHeader *rq;
	/* the response's: pending until sent */
	size_t n_init;
	ProtobufCGrpcHeader *init;
	size_t n_trailers;
	ProtobufCGrpcHeader *trailers;
	bool set_headers_called, send_headers_called, set_trailers_called;
	void *orca;			/* what the handler said for the ORCA report of the call, or NULL */
	bool headers_sent;		/* the HEADERS frame has gone out */
	bool finished;			/* the status is decided */
	uint64_t deadline_ns;		/* absolute (now_ns()); 0: none */
	bool cancelled;			/* ended from outside, not by the handler */
	bool ended;			/* the call is over */
	int end_status;			/* with this */
	bool on_end_called;		/* the once-only call has been made */
	ProtobufCGrpcCompressionMode compression;	/* set_compression() */
	bool set_compression_called;
	bool compression_decided;	/* too late for set_compression() */
	ProtobufCGrpcStatusFunc end_func;	/* told when it ends; then NULL */
	void *end_data;
};

static int credential_header_ok(const ProtobufCGrpcHeader *h);
static void call_unref(Stream *c);
static void server_send_initial(Invocation *c);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
static char *server_orca_trailer(Invocation *c, size_t n_trailers, const ProtobufCGrpcHeader *trailers);
#endif

static void
invocation_handle_unref(InvocationHandle *m)
{
	int refs;

	pthread_mutex_lock(&m->mu);
	refs = --m->refs;
	pthread_mutex_unlock(&m->mu);
	if (refs > 0)
		return;
	pthread_mutex_destroy(&m->mu);
	free(m->peer_identity);
	free(m->principal);
	free(m->rq_buf);
	free(m->rq);
	free(m->init);
	free(m->trailers);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	protobuf_c_grpc__orca_rec_free(m->orca);
#endif
	free(m);
}

/* The call is over, with `status`: tell whoever the handler asked to be told
 * (once). */
static void
invocation_ended(Invocation *c, int status)
{
	InvocationHandle *m = c->handle;
	ProtobufCGrpcStatusFunc func;
	void *data;

	if (m == NULL)
		return;
	pthread_mutex_lock(&m->mu);
	m->ended = true;
	m->end_status = status;
	func = m->end_func;
	data = m->end_data;
	m->end_func = NULL;
	pthread_mutex_unlock(&m->mu);
	if (func != NULL) {
		ProtobufCGrpcCallStatus st;

		memset(&st, 0, sizeof st);
		st.struct_size = sizeof st;
		st.code = (ProtobufCErrorCode) status;
		c->s.refs++;		/* it may do anything */
		func(&st, data);
		call_unref(&c->s);
	}
}

/* The library ends the call, not the handler: the client cancelled it, the
 * deadline passed, the connection went. */
static void
server_note_cancelled(Invocation *c)
{
	if (c->handle != NULL) {
		pthread_mutex_lock(&c->handle->mu);
		c->handle->cancelled = true;
		pthread_mutex_unlock(&c->handle->mu);
	}
}

/* ------------------------------------------------------------------ */
/* utilities */

static const char *const status_names[] = {
	"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
	"NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED",
	"RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE",
	"UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS",
	"UNAUTHENTICATED"
};

const char *
protobuf_c_grpc_status_name(ProtobufCErrorCode status)
{
	if ((size_t) status >= sizeof(status_names) / sizeof(status_names[0]))
		return "UNKNOWN";
	return status_names[status];
}

static char *
xstrdup(const char *s)
{
	size_t n = strlen(s) + 1;
	char *r = malloc(n);
	if (r != NULL)
		memcpy(r, s, n);
	return r;
}

static char *
xstrndup(size_t n, const uint8_t *s)
{
	char *r = malloc(n + 1);
	if (r != NULL) {
		memcpy(r, s, n);
		r[n] = 0;
	}
	return r;
}

static nghttp2_tstamp
now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (nghttp2_tstamp) ts.tv_sec * 1000000000u + (nghttp2_tstamp) ts.tv_nsec;
}

static void
rand_cb(uint8_t *dest, size_t destlen)
{
	FILE *f = fopen("/dev/urandom", "rb");
	size_t got = 0;
	if (f != NULL) {
		got = fread(dest, 1, destlen, f);
		fclose(f);
	}
	/* Only used for PING payloads, padding etc: not security critical. */
	for (; got < destlen; got++)
		dest[got] = (uint8_t) rand();
}

/* grpc-message percent encoding (gRPC over HTTP/2 spec). */
static char *
pct_encode(const char *s)
{
	static const char hex[] = "0123456789ABCDEF";
	size_t n = strlen(s), i, o = 0;
	char *r = malloc(n * 3 + 1);
	if (r == NULL)
		return NULL;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char) s[i];
		if (c >= 0x20 && c <= 0x7e && c != '%') {
			r[o++] = (char) c;
		} else {
			r[o++] = '%';
			r[o++] = hex[c >> 4];
			r[o++] = hex[c & 15];
		}
	}
	r[o] = 0;
	return r;
}

static int
hexval(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	return -1;
}

static char *
pct_decode(size_t n, const uint8_t *s)
{
	size_t i, o = 0;
	char *r = malloc(n + 1);
	if (r == NULL)
		return NULL;
	for (i = 0; i < n; i++) {
		if (s[i] == '%' && i + 2 < n &&
		    hexval(s[i + 1]) >= 0 && hexval(s[i + 2]) >= 0) {
			r[o++] = (char) (hexval(s[i + 1]) * 16 + hexval(s[i + 2]));
			i += 2;
		} else {
			r[o++] = (char) s[i];
		}
	}
	r[o] = 0;
	return r;
}

/*
 * grpc-timeout: 1 to 8 ASCII digits and a unit (H M S m u n). Returns 0 and
 * the value in nanoseconds (saturated), or -1 if malformed.
 */
static int
parse_grpc_timeout(size_t len, const uint8_t *v, uint64_t *ns)
{
	static const uint64_t HUGE_NS = (uint64_t) 1 << 62;
	uint64_t n = 0, unit;
	size_t i;

	if (len < 2 || len > 9)
		return -1;
	for (i = 0; i + 1 < len; i++) {
		if (v[i] < '0' || v[i] > '9')
			return -1;
		n = n * 10 + (uint64_t) (v[i] - '0');
	}
	switch (v[len - 1]) {
	case 'H': unit = (uint64_t) 3600 * 1000000000u; break;
	case 'M': unit = (uint64_t) 60 * 1000000000u; break;
	case 'S': unit = 1000000000u; break;
	case 'm': unit = 1000000u; break;
	case 'u': unit = 1000u; break;
	case 'n': unit = 1; break;
	default: return -1;
	}
	*ns = (n > HUGE_NS / unit) ? HUGE_NS : n * unit;
	return 0;
}

/* Encode a timeout in ms as a grpc-timeout value (at most 8 digits). */
static void
format_grpc_timeout(uint64_t ms, char out[16])
{
	const uint64_t MAXV = 99999999u;

	if (ms <= MAXV) {
		snprintf(out, 16, "%um", (unsigned) ms);
		return;
	}
	ms = (ms + 999) / 1000;			/* seconds, rounded up */
	if (ms <= MAXV) {
		snprintf(out, 16, "%uS", (unsigned) ms);
		return;
	}
	ms = (ms + 59) / 60;
	if (ms <= MAXV) {
		snprintf(out, 16, "%uM", (unsigned) ms);
		return;
	}
	ms = (ms + 59) / 60;
	snprintf(out, 16, "%uH", (unsigned) (ms > MAXV ? MAXV : ms));
}

static uint64_t
add_sat(uint64_t a, uint64_t b)
{
	return (a + b < a) ? UINT64_MAX : a + b;
}

static uint64_t
ms_after(uint64_t t, uint64_t ms)
{
	return add_sat(t, ms > UINT64_MAX / 1000000u ? UINT64_MAX
						     : ms * 1000000u);
}

static nghttp2_nv
nv_lit(const char *name, const char *value)
{
	nghttp2_nv nv;
	nv.name = (const uint8_t *) name;
	nv.namelen = strlen(name);
	nv.value = (const uint8_t *) value;
	nv.valuelen = strlen(value);
	nv.flags = NGHTTP2_NV_FLAG_NO_COPY_NAME;
	return nv;
}

void
protobuf_c_grpc__tell_status(ProtobufCGrpcStatusFunc func, int code,
			      const char *message, const ProtobufCError *error,
			      int unprocessed, void *data)
{
	ProtobufCGrpcCallStatus st = {
		sizeof st, (ProtobufCErrorCode) code, message, error,
		(ProtobufCGrpcUnprocessed) unprocessed
	};

	func(&st, data);
}

void
protobuf_c_grpc__call_done(ProtobufCGrpcCallDoneFunc func,
			    const ProtobufCSvcMethodDescriptor *method, int code,
			    const char *message, const ProtobufCError *error,
			    int unprocessed, void *user_data)
{
	ProtobufCGrpcCallStatus st = {
		sizeof st, (ProtobufCErrorCode) code, message, error,
		(ProtobufCGrpcUnprocessed) unprocessed
	};

	func(method, &st, user_data);
}

static void conn_note_streams(ProtobufCGrpcConn *conn);

/* ------------------------------------------------------------------ */
/* call lifetime */

#define EV_BIT PROTOBUF_C_GRPC_EVENT_BIT
/* the longest base64 of a status that is sent in `grpc-status-details-bin`: headers of more than a few KiB
 * are refused by peers (gRPC's default limit is 8 KiB for all the metadata) */
#define MAX_STATUS_DETAILS_B64 (6 * 1024)
/* the kinds that make a call worth attaching the observers to */
#define CALL_EVENT_KINDS \
	(EV_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED) | EV_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED) | \
	 EV_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) | EV_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT) | \
	 EV_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR) | EV_BIT(PROTOBUF_C_GRPC_EVENT_STREAM_RESET) | \
	 EV_BIT(PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED))

static uint64_t
conn_id_of(ProtobufCGrpcConn *conn)
{
	if (conn == NULL)
		return 0;
	if (conn->id == 0 && conn->obs != NULL)
		conn->id = ++conn->obs->next_conn_id;
	return conn->id;
}

static void
conn_event_init(ProtobufCGrpcConn *conn, ProtobufCGrpcEvent *ev,
		ProtobufCGrpcEventKind kind, ProtobufCGrpcLogLevel level)
{
	*ev = (ProtobufCGrpcEvent) EVENT_INIT(kind, level);
	if (conn != NULL) {
		ev->is_server = conn->is_server;
		ev->conn_id = conn_id_of(conn);
		ev->peer = conn->peer;
		ev->address = conn->address;
	}
}

/* An event of a connection with a text and nothing else. */
static void
conn_note(ProtobufCGrpcConn *conn, ProtobufCGrpcEventKind kind,
	  ProtobufCGrpcLogLevel level, const char *message)
{
	if (OBS_WANTS(conn->obs, kind)) {
		ProtobufCGrpcEvent ev;

		conn_event_init(conn, &ev, kind, level);
		ev.message = message;
		protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
	}
}

static void
call_event_init(Stream *c, ProtobufCGrpcEvent *ev, ProtobufCGrpcEventKind kind,
		ProtobufCGrpcLogLevel level)
{
	conn_event_init(c->conn, ev, kind, level);
	ev->is_server = c->is_server;
	ev->stream_id = c->stream_id;
	ev->service = c->desc;
	ev->method_index = c->method_index;
	ev->call_id = c->call_id;
	ev->attempt = !c->is_server ? (int) CLIENT_OF(c)->number : 0;
}

/* Does anybody want an event of this kind and level for the call: an observer
 * of the server or client, or the call's tracer? */
static int
call_wants(const Stream *c, ProtobufCGrpcEventKind kind, ProtobufCGrpcLogLevel level)
{
	return (c->obs != NULL && OBS_WANTS_AT(c->obs, kind, level)) ||
	       (c->tracer != NULL && (c->tracer->interest & EV_BIT(kind)) &&
		level >= c->tracer->min_level);
}

/* Tell them, as call_wants() said. */
static void
call_emit(Stream *c, ProtobufCGrpcEvent *ev)
{
	if (c->obs != NULL && OBS_WANTS_AT(c->obs, ev->kind, ev->level))
		protobuf_c_grpc__obs_emit(c->obs, ev, c->obs_state);
	if (c->tracer != NULL && (c->tracer->interest & EV_BIT(ev->kind)) &&
	    ev->level >= c->tracer->min_level) {
		ev->state = &c->tracer_state;
		c->tracer->event(c->tracer, ev);
	}
}

/* The observers hear of the call from now on, if any wants to; and the
 * program is asked whether to trace it (`hdrs` are the request's headers). */
static void
call_count_start(Stream *c, ProtobufCGrpcObservers *obs,
		 const ProtobufCSvcDescriptor *d, unsigned method_index,
		 size_t n_hdrs, const ProtobufCGrpcHeader *hdrs)
{
	ProtobufCGrpcEvent ev;

	if (obs == NULL)
		return;
	if (obs->get_tracer != NULL) {
		ProtobufCGrpcCallInfo info;
		ProtobufCGrpcObserver *tracer;

		memset(&info, 0, sizeof info);
		info.struct_size = sizeof info;
		info.is_server = c->is_server;
		info.conn_id = conn_id_of(c->conn);
		info.stream_id = c->stream_id;
		info.call_id = c->call_id;
		info.service = d;
		info.method_index = method_index;
		info.request_headers = hdrs;
		info.n_request_headers = n_hdrs;
		info.peer = c->conn != NULL ? c->conn->peer : NULL;
		tracer = obs->get_tracer(obs->tracer_data, &info);
		if (tracer != NULL && tracer->event != NULL) {
			c->tracer = tracer;
			c->tracer_release = obs->release_tracer;
			c->tracer_data = obs->tracer_data;
		} else if (tracer != NULL && obs->release_tracer != NULL) {
			obs->release_tracer(obs->tracer_data, tracer);	/* of no use */
		}
	}
	if (!(obs->interest & CALL_EVENT_KINDS) && c->tracer == NULL)
		return;
	c->obs = obs;
	c->desc = d;
	c->method_index = method_index;
	if (obs->wants_duration || (c->tracer != NULL && c->tracer->wants_duration))
		c->start_ns = now_ns();
	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_CALL_STARTED, PROTOBUF_C_GRPC_LOG_DEBUG)) {
		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_CALL_STARTED,
				PROTOBUF_C_GRPC_LOG_DEBUG);
		ev.headers = hdrs;
		ev.n_headers = n_hdrs;
		call_emit(c, &ev);
	}
}

/* Response headers (a client's, as they came; a server's, as it sends them):
 * `which` is "initial" or "trailers". */
static void
call_note_headers(Stream *c, const char *which, size_t n, const ProtobufCGrpcHeader *h)
{
	if (n > 0 && call_wants(c, PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, PROTOBUF_C_GRPC_LOG_DEBUG)) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_CALL_HEADERS,
				PROTOBUF_C_GRPC_LOG_DEBUG);
		ev.message = which;
		ev.headers = h;
		ev.n_headers = n;
		call_emit(c, &ev);
	}
}

/* A call that fails before there is a CallAttempt to tell the observers of it with:
 * it begins and ends at once. */
static void
count_instant_failure(ProtobufCGrpcObservers *obs, const ProtobufCSvcDescriptor *d,
		      unsigned method_index, int status, const char *message, bool validation)
{
	void *states[MAX_OBSERVERS];
	ProtobufCGrpcEvent ev = EVENT_INIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED,
					   PROTOBUF_C_GRPC_LOG_DEBUG);

	if (obs == NULL || !(obs->interest & CALL_EVENT_KINDS))
		return;
	memset(states, 0, sizeof states);
	ev.service = d;
	ev.method_index = method_index;
	if (obs->interest & EV_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED))
		protobuf_c_grpc__obs_emit(obs, &ev, states);
	if (validation && OBS_WANTS_AT(obs, PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED,
				       PROTOBUF_C_GRPC_LOG_WARN)) {
		ev.kind = PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED;
		ev.level = PROTOBUF_C_GRPC_LOG_WARN;
		ev.status = (ProtobufCErrorCode) status;
		ev.message = message;
		protobuf_c_grpc__obs_emit(obs, &ev, states);
		ev.message = NULL;
		ev.status = PROTOBUF_C_ERROR_OK;
	}
	if (OBS_WANTS_AT(obs, PROTOBUF_C_GRPC_EVENT_CALL_ENDED,
			 protobuf_c_grpc__status_level((ProtobufCErrorCode) status))) {
		ev.kind = PROTOBUF_C_GRPC_EVENT_CALL_ENDED;
		ev.level = protobuf_c_grpc__status_level((ProtobufCErrorCode) status);
		ev.status = (ProtobufCErrorCode) status;
		ev.message = message;
		protobuf_c_grpc__obs_emit(obs, &ev, states);
	}
}

/* A message could not be taken, or was refused by a validator: `text` is why. */
static void
call_message_error_text(Stream *c, int status, ProtobufCGrpcLogLevel level, const char *text)
{
	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR, level)) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR, level);
		ev.status = (ProtobufCErrorCode) status;
		ev.message = text;
		call_emit(c, &ev);
	}
}

/* A validator refused a message of the call: a request is the caller's doing, a
 * warning; a response is somebody's bug, an error. */
static void
call_validation_failed(Stream *c, bool response, int status, const char *text)
{
	ProtobufCGrpcLogLevel level = response ? PROTOBUF_C_GRPC_LOG_ERROR : PROTOBUF_C_GRPC_LOG_WARN;

	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED, level)) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED, level);
		ev.status = (ProtobufCErrorCode) status;
		ev.message = text;
		ev.response = response;
		call_emit(c, &ev);
	}
}

/* A message could not be taken (why: c->err_why, or the validator's words in
 * c->val_msg: the message that a validator refused is a request on a server, a
 * response on a client). */
static void
call_message_error(Stream *c, int status)
{
	if (c->val_msg != NULL)
		call_validation_failed(c, !c->is_server, status, c->val_msg);
	else
		call_message_error_text(c, status, PROTOBUF_C_GRPC_LOG_ERROR,
					c->err_why != NULL ? c->err_why : "bad message");
}

/* A message of `len` bytes came for the call (`c->msg_len` of them on the wire). */
static void
call_note_received(size_t len, Stream *c)
{
	size_t wire = c->msg_compressed ? c->msg_len : len;

	c->n_msgs_in++;
	c->wire_in += wire;
	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, PROTOBUF_C_GRPC_LOG_DEBUG)) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED,
				PROTOBUF_C_GRPC_LOG_DEBUG);
		ev.message_bytes = len;
		ev.wire_bytes = wire;
		call_emit(c, &ev);
	}
}

/* A client call has started on its connection: if the connection's owner counts them, it is told (and told of the end). */
static void
call_hook_begin(Stream *c, const ProtobufCSvcDescriptor *d)
{
	if (c->is_server || c->conn == NULL || c->conn->call_started == NULL)
		return;
	c->hook_end = c->conn->call_ended;
	c->hook_arg = c->conn->call_hook_arg;
	c->hook_service = d;
	c->conn->call_started(c->conn->call_hook_arg, d);
}

/* The call's final status is determined: say so, once. */
static void
call_mark_done(Stream *c, int status, const char *message)
{
	c->done = 1;
	if (c->hook_end != NULL) {
		void (*end)(void *, const ProtobufCSvcDescriptor *, ProtobufCErrorCode, const char *) = c->hook_end;

		c->hook_end = NULL;
		end(c->hook_arg, c->hook_service, (ProtobufCErrorCode) status, CLIENT_OF(c)->orca_b64);
	}
	if (c->is_server)
		invocation_ended(SERVER_OF(c), status);
	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_CALL_ENDED,
		       protobuf_c_grpc__status_level((ProtobufCErrorCode) status))) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_CALL_ENDED,
				protobuf_c_grpc__status_level((ProtobufCErrorCode) status));
		ev.status = (ProtobufCErrorCode) status;
		ev.message = message;
		ev.duration_ns = c->start_ns != 0 ? now_ns() - c->start_ns : 0;
		ev.n_messages_in = c->n_msgs_in;
		ev.n_messages_out = c->n_msgs_out;
		ev.bytes_in = c->wire_in;
		ev.bytes_out = c->wire_out;
		call_emit(c, &ev);
	}
}

/* The nghttp2 connection, for a call that gives it something to send (or may:
 * a response, a request, window credit, a reset). Whatever owns the
 * connection is told, so that it flushes it; every such call must come
 * through here. (What arriving data and expiring timers cause is the
 * business of whoever delivers them.) */
static nghttp2_conn *
ng_out(ProtobufCGrpcConn *conn)
{
	if (conn->wake != NULL)
		conn->wake(conn->wake_data);
	return conn->ng;
}

void
protobuf_c_grpc__conn_set_wake(ProtobufCGrpcConn *conn, void (*wake)(void *),
				void *data)
{
	conn->wake = wake;
	conn->wake_data = data;
}

/* An attempt is made for a call: it holds a reference to it. */
static void
client_call_add_attempt(ClientCall *cc, CallAttempt *a)
{
	a->call = cc;
	a->prev_attempt = NULL;
	a->next_attempt = cc->attempts;
	if (cc->attempts != NULL)
		cc->attempts->prev_attempt = a;
	cc->attempts = a;
	cc->n_attempts++;
	a->number = ++cc->n_started;
	cc->refs++;
}

/* The attempt is freed: the call lets go of it, and goes with the last. */
/* Let go of a reference to the call; the last frees it. */
static void
client_call_unref(ClientCall *cc)
{
	if (--cc->refs > 0)
		return;
	free(cc->request);
	free(cc->path);
	free(cc->last_message);
	protobuf_c_grpc_retry_policy_unref(cc->policy);
	free(cc->req_headers);
	free(cc->cancel_text);
	if (cc->response != NULL)
		protobuf_c_message_free_unpacked(cc->response, NULL);
	free(cc);
}

/* The attempt is freed: the call lets go of it, and goes with the last. */
static void
client_call_remove_attempt(CallAttempt *a)
{
	ClientCall *cc = a->call;

	if (a->prev_attempt != NULL)
		a->prev_attempt->next_attempt = a->next_attempt;
	else
		cc->attempts = a->next_attempt;
	if (a->next_attempt != NULL)
		a->next_attempt->prev_attempt = a->prev_attempt;
	cc->n_attempts--;
	if (cc->winner == a)
		cc->winner = NULL;	/* it is over: nobody is told of any more */
	client_call_unref(cc);
}

/* How long the call has, as of `now`, in whole milliseconds, rounded up so
 * that a call that has any has at least 1 (what grpc-timeout wants): 0 if it
 * has no deadline. False if it has passed. */
static bool
client_call_time_left_ms(const ClientCall *cc, uint64_t now, uint64_t *ms)
{
	uint64_t left;

	*ms = 0;
	if (cc->deadline_ns == 0)
		return true;
	if (cc->deadline_ns <= now)
		return false;
	left = cc->deadline_ns - now;
	*ms = left / 1000000u + (left % 1000000u != 0);
	return true;
}

/* May this attempt speak for the call, to the program? If none has yet, it
 * is the one that does: the call is committed to it. */
static void client_attempt_abort(CallAttempt *a, int code, const char *message);

/* The call is committed to `a`: no other attempt will be made, and those that there
 * are (hedged ones) are ended; what they come to is not heard of. */
static void
client_call_commit(ClientCall *cc, CallAttempt *a)
{
	CallAttempt *o;

	cc->winner = a;
	free(cc->request);
	cc->request = NULL;
	if (cc->hedge_running) {
		ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

		io->timer_stop(io, cc->timer);
		cc->hedge_running = false;
		client_call_unref(cc);		/* the timer's: the attempts hold the call */
	}
	for (o = cc->attempts; o != NULL; o = o->next_attempt)
		if (o != a)
			client_attempt_abort(o, PROTOBUF_C_ERROR_CANCELLED, "another attempt won");
}

static bool
client_call_speaks(ClientCall *cc, CallAttempt *a)
{
	if (cc->winner == NULL)
		client_call_commit(cc, a);
	return cc->winner == a;
}

/* Set up a new stream of `conn` (the rest of it is zero). */
static void
stream_init(Stream *s, ProtobufCGrpcConn *conn, bool is_server)
{
	s->conn = conn;
	s->is_server = is_server;
	s->refs = 1;			/* the nghttp2 stream's reference */
	s->stream_id = -1;
	conn->n_calls++;
	s->next = conn->calls;
	if (conn->calls != NULL)
		conn->calls->prev = s;
	conn->calls = s;
}

/* A client's attempt at `call`, or at a call that is made with it if that is NULL. */
static CallAttempt *
attempt_new(ProtobufCGrpcConn *conn, ClientCall *call)
{
	CallAttempt *a = calloc(1, sizeof(*a));

	if (a == NULL)
		return NULL;
	if (call == NULL) {
		call = calloc(1, sizeof(*call));
		if (call == NULL) {
			free(a);
			return NULL;
		}
	}
	client_call_add_attempt(call, a);
	a->grpc_status = -1;
	stream_init(&a->s, conn, false);
	return a;
}

/* A server's stream, for a request that has begun to arrive. */
static Invocation *
invocation_new(ProtobufCGrpcConn *conn)
{
	Invocation *inv = calloc(1, sizeof(*inv));

	if (inv == NULL)
		return NULL;
	stream_init(&inv->s, conn, true);
	return inv;
}

static void
call_unlink(Stream *c)
{
	/* the last attempt to go takes the call out of the table, if it is still there
	 * (unless the call is waiting to make another, and is to be found) */
	if (c->conn != NULL && !c->is_server && CLIENT_OF(c)->call != NULL && CLIENT_OF(c)->call->n_attempts == 1 &&
	    !CLIENT_OF(c)->call->waiting &&
	    protobuf_c_grpc__idmap_get(c->conn->ids, c->call_id) == CLIENT_OF(c)->call)
		protobuf_c_grpc__idmap_remove(c->conn->ids, c->call_id);
	if (c->conn == NULL)
		return;
	if (c->prev != NULL)
		c->prev->next = c->next;
	else
		c->conn->calls = c->next;
	if (c->next != NULL)
		c->next->prev = c->prev;
	c->prev = c->next = NULL;
	c->conn = NULL;
}

/* the strings of the part of the response being collected */
static void
rcv_clear(CallAttempt *c)
{
	size_t i;

	for (i = 0; i < c->n_rcv; i++) {
		free((char *) c->rcv[i].name);
		free((char *) c->rcv[i].value);
	}
	c->n_rcv = c->rcv_bytes = 0;
}

/* One allocation: the array, then the strings. */
ProtobufCGrpcHeader *
protobuf_c_grpc__headers_copy(size_t n, const ProtobufCGrpcHeader *h, bool *nomem)
{
	size_t total = n * sizeof *h, i;
	ProtobufCGrpcHeader *out;
	char *p;

	*nomem = false;
	if (n == 0 || h == NULL)
		return NULL;
	for (i = 0; i < n; i++)
		total += strlen(h[i].name) + strlen(h[i].value) + 2;
	out = malloc(total);
	if (out == NULL) {
		*nomem = true;
		return NULL;
	}
	p = (char *) (out + n);
	for (i = 0; i < n; i++) {
		size_t a = strlen(h[i].name) + 1, b = strlen(h[i].value) + 1;

		memcpy(p, h[i].name, a);
		out[i].name = p;
		p += a;
		memcpy(p, h[i].value, b);
		out[i].value = p;
		p += b;
	}
	return out;
}

int
protobuf_c_grpc_header_is_binary(const char *name)
{
	size_t n = name != NULL ? strlen(name) : 0;

	return n > 4 && strcmp(name + n - 4, "-bin") == 0;
}

/* What a call has queued to send, and nghttp2 has not yet written. */
static size_t
stream_buffered(const Stream *c)
{
	return c->pend_len + (c->infl_len - c->infl_written);
}

/* The connection carries `n` bytes less (never below none: a count that is wrong must not wrap). */
static void
conn_buffered_sub(ProtobufCGrpcConn *conn, size_t n)
{
	conn->out_buffered = n > conn->out_buffered ? 0 : conn->out_buffered - n;
}

static void
call_unref(Stream *c)
{
	if (--c->refs > 0)
		return;
	if (c->conn != NULL)		/* what it never sent is no longer the connection's to carry */
		conn_buffered_sub(c->conn, stream_buffered(c));
	call_unlink(c);
	if (c->tracer != NULL && c->tracer_release != NULL)
		c->tracer_release(c->tracer_data, c->tracer);
	free(c->pend);
	free(c->infl);
	free(c->msg);
	free(c->val_msg);
	if (c->is_server) {
		Invocation *inv = SERVER_OF(c);
		size_t i;

		free(inv->path);
		free(inv->status_details);
		for (i = 0; i < inv->n_auth_headers; i++) {
			free(inv->auth_names[i]);
			free(inv->auth_values[i]);
		}
		free(inv->auth_names);
		free(inv->auth_values);
		free(inv->auth_message);
		free(inv->principal);
		free(inv->held);
		free(inv->rq_buf);
		if (inv->handle != NULL) {
			pthread_mutex_lock(&inv->handle->mu);
			inv->handle->call = NULL;
			pthread_mutex_unlock(&inv->handle->mu);
			invocation_handle_unref(inv->handle);
		}
		if (inv->request != NULL)
			protobuf_c_message_free_unpacked(inv->request, NULL);
	} else {
		CallAttempt *a = CLIENT_OF(c);

		free(a->grpc_message);
		free(a->orca_b64);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
		protobuf_c_grpc_status_free(a->grpc_details);
#endif
		free(a->req_path);
		free(a->q_headers);
		rcv_clear(a);
		free(a->rcv);
		if (a->call != NULL)
			client_call_remove_attempt(a);
	}
	free(c);
}

static int
call_pend_reserve(Stream *c, size_t extra)
{
	size_t need = c->pend_len + extra;
	if (need > c->pend_cap) {
		size_t cap = c->pend_cap ? c->pend_cap : 256;
		uint8_t *p;
		while (cap < need)
			cap *= 2;
		p = realloc(c->pend, cap);
		if (p == NULL)
			return -1;
		c->pend = p;
		c->pend_cap = cap;
	}
	return 0;
}

/* Call the pause() of whoever produces what the call sends: of a server's
 * stream of responses, or a client's of requests. False if there is none. */
static bool
call_pause_producer(Stream *c, bool paused)
{
	if (c->is_server)
		return SERVER_OF(c)->response_stream != NULL &&
		       protobuf_c_grpc__responses_pause(SERVER_OF(c)->response_stream,
							 paused);
	if (c->requests == NULL || c->requests->pause == NULL)
		return false;
	protobuf_c_push_stream_pause(c->requests, paused);
	return true;
}

/* More has been queued to send. */
static void
call_check_high_water(Stream *c)
{
	if (c->send_paused || c->done ||
	    c->pend_len + c->infl_len < SEND_HIGH_WATER)
		return;
	c->send_paused = true;		/* first, as pause() may look */
	if (!call_pause_producer(c, true))
		c->send_paused = false;
}

/* Resume a paused producer: some has gone, or nothing more ever will. */
static void
call_resume_producer(Stream *c)
{
	if (!c->send_paused)
		return;
	c->send_paused = false;
	call_pause_producer(c, false);
}

/* ---- compression ---- */

#define DEFAULT_COMPRESSION_MIN_SIZE 64

static ProtobufCGrpcCompressor *
conn_find_compressor(const ProtobufCGrpcConn *conn, size_t len, const uint8_t *name)
{
	size_t i;

	for (i = 0; i < conn->options.n_compressors; i++) {
		ProtobufCGrpcCompressor *k = conn->options.compressors[i];

		if (k != NULL && strlen(k->name) == len && memcmp(k->name, name, len) == 0)
			return k;
	}
	return NULL;
}

/* Is `name` in the comma separated list `v`? */
static bool
token_list_has(size_t len, const uint8_t *v, const char *name)
{
	size_t nlen = strlen(name), i = 0;

	while (i < len) {
		size_t s, e;

		while (i < len && (v[i] == ' ' || v[i] == '\t' || v[i] == ','))
			i++;
		s = i;
		while (i < len && v[i] != ',')
			i++;
		for (e = i; e > s && (v[e - 1] == ' ' || v[e - 1] == '\t'); e--)
			;
		if (e - s == nlen && memcmp(v + s, name, nlen) == 0)
			return true;
	}
	return false;
}

/* Which of the connection's compressors (the first 64: bit i is compressors[i],
 * in priority order) does the list `v` of `grpc-accept-encoding` name? */
static uint64_t
accept_mask_of(const ProtobufCGrpcConn *conn, size_t len, const uint8_t *v)
{
	uint64_t mask = 0;
	size_t i;

	for (i = 0; i < conn->options.n_compressors && i < 64; i++)
		if (token_list_has(len, v, conn->options.compressors[i]->name))
			mask |= (uint64_t) 1 << i;
	return mask;
}

/*
 * What to send in: the compressor of highest priority (the first) that the
 * other end accepts, if the mode allows any (see ProtobufCGrpcCompressionMode).
 * `mode` is that of the call, DEFAULT for the connection's. `known` is whether
 * the other end has told us what it accepts, `mask` what.
 */
static ProtobufCGrpcCompressor *
choose_compressor(const ProtobufCGrpcConn *conn, ProtobufCGrpcCompressionMode mode,
		  bool known, uint64_t mask)
{
	size_t i;

	if (mode == PROTOBUF_C_GRPC_COMPRESSION_DEFAULT)
		mode = conn->options.compression;
	if (mode == PROTOBUF_C_GRPC_COMPRESSION_DEFAULT)
		mode = PROTOBUF_C_GRPC_COMPRESSION_AUTO;
	if (mode == PROTOBUF_C_GRPC_COMPRESSION_NONE || conn->options.n_compressors == 0)
		return NULL;
	if (mode == PROTOBUF_C_GRPC_COMPRESSION_FORCE) {
		/* whatever the other end has said, but a server does not send what a
		 * client that listed its encodings has left out (the spec says so) */
		if (conn->is_server && known && !(mask & 1))
			return NULL;
		return conn->options.compressors[0];
	}
	if (!known)		/* a client's first request, or a server that was not told */
		return mode == PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST && !conn->is_server
			? conn->options.compressors[0] : NULL;
	for (i = 0; i < conn->options.n_compressors && i < 64; i++)
		if ((mask >> i) & 1)
			return conn->options.compressors[i];
	return NULL;
}

/* A server call's response compression is settled when its HEADERS go out
 * (they say what it is), not before: the handler may have a say. */
static void
server_decide_compression(Invocation *c)
{
	ProtobufCGrpcCompressionMode mode = PROTOBUF_C_GRPC_COMPRESSION_DEFAULT;

	if (c->comp_decided || c->s.conn == NULL)
		return;
	c->comp_decided = true;
	if (c->handle != NULL) {
		pthread_mutex_lock(&c->handle->mu);
		mode = c->handle->compression;
		c->handle->compression_decided = true;
		pthread_mutex_unlock(&c->handle->mu);
	}
	c->s.out_comp = choose_compressor(c->s.conn, mode, c->s.accept_seen, c->s.accept_mask);
}

/* Are these usable as the compressors of a server or client: each has a name (not
 * "identity", no commas or spaces) and its functions, and no two have the same
 * name? 0, or -1. */
int
protobuf_c_grpc__compressors_check(size_t n, ProtobufCGrpcCompressor *const *list)
{
	size_t i, j;

	if (n > 0 && list == NULL)
		return -1;
	for (i = 0; i < n; i++) {
		const ProtobufCGrpcCompressor *k = list[i];
		const char *p;

		if (k == NULL || k->name == NULL || k->name[0] == 0 || k->compress == NULL ||
		    k->decompress == NULL || strcmp(k->name, "identity") == 0)
			return -1;
		for (p = k->name; *p != 0; p++)
			if (*p == ',' || *p == ' ' || *p == '\t')
				return -1;
		for (j = 0; j < i; j++)
			if (strcmp(list[j]->name, k->name) == 0)
				return -1;
	}
	return 0;
}

/* The owner is done with them. */
void
protobuf_c_grpc__compressors_destroy(size_t n, ProtobufCGrpcCompressor *const *list)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (list[i] != NULL && list[i]->destroy != NULL)
			list[i]->destroy(list[i]);
}

/* "gzip,deflate,identity", or NULL if there are no compressors */
static char *
build_accept_encoding(const ProtobufCGrpcConnOptions *o)
{
	size_t i, n = sizeof "identity";
	char *s, *p;

	if (o->n_compressors == 0)
		return NULL;
	for (i = 0; i < o->n_compressors; i++)
		n += strlen(o->compressors[i]->name) + 1;
	s = p = malloc(n);
	if (s == NULL)
		return NULL;
	for (i = 0; i < o->n_compressors; i++)
		p += sprintf(p, "%s,", o->compressors[i]->name);
	strcpy(p, "identity");
	return s;
}

/* The flags of the message that protobuf_c_grpc_stream_write() is delivering
 * (per thread: the consumer of the stream runs inside that call). */
static _Thread_local unsigned pending_write_flags;

unsigned
protobuf_c_grpc__take_write_flags(void)
{
	unsigned f = pending_write_flags;

	pending_write_flags = 0;
	return f;
}

int
protobuf_c_grpc_stream_write(ProtobufCPushStream *stream, const ProtobufCMessage *msg,
			      unsigned flags)
{
	int rv;

	pending_write_flags = flags;
	rv = protobuf_c_push_stream_message(stream, msg);
	pending_write_flags = 0;	/* a stream that is not one of ours did not take them */
	return rv;
}

/* Frame `msg` (gRPC length-prefixed) and queue it; `write_flags` are those of
 * ProtobufCGrpcWriteFlags. */
/* What call_queue_frame() returns when the call, or its connection, has too much queued already (else -1). */
#define QUEUE_BUFFER_LIMIT (-2)

/* Queue one message, framed (and compressed, if the call does): either `msg`,
 * or, if `bytes` is not NULL, the `size` bytes that are its packed form. */
static int
call_queue_frame(Stream *c, const ProtobufCMessage *msg, size_t size,
		 const uint8_t *bytes, unsigned write_flags)
{
	uint8_t *p;

	uint8_t *packed = NULL, *zipped = NULL;
	size_t zsize = 0, wire_size;

	if (c->conn == NULL || c->out_finished)
		return -1;
	if (size > c->conn->max_message_size || size > 0xffffffffu)
		return -1;
	if (c->is_server)
		server_decide_compression(SERVER_OF(c));
	/* a message is compressed if the call has an algorithm, and it is not
	 * short (or is asked for), and not asked to go as it is */
	if (c->out_comp != NULL && !(write_flags & PROTOBUF_C_GRPC_WRITE_NO_COMPRESS) &&
	    ((write_flags & PROTOBUF_C_GRPC_WRITE_COMPRESS) ||
	     size >= (c->conn->options.compression_min_size
		      ? c->conn->options.compression_min_size
		      : DEFAULT_COMPRESSION_MIN_SIZE))) {
		if (bytes == NULL) {
			packed = malloc(size ? size : 1);
			if (packed != NULL)
				protobuf_c_message_pack(msg, packed);
		}
		if (bytes != NULL || packed != NULL) {
			if (c->out_comp->compress(c->out_comp, size,
						  bytes != NULL ? bytes : packed,
						  &zsize, &zipped) != 0 ||
			    ((zsize >= size && !(write_flags & PROTOBUF_C_GRPC_WRITE_COMPRESS))) ||
			    zsize > 0xffffffffu) {
				/* sent as it is: no smaller, or no compressing */
				if (zipped != NULL)
					free(zipped);
				zipped = NULL;
			}
		}
	}
	{
		/* the call's queue is bounded, and the connection's: a producer that does not stop when told to is
		 * ended, not obeyed for ever */
		size_t need = FRAME_HEADER_LEN + (zipped ? zsize : size);
		size_t call_max = c->conn->options.max_buffered_bytes ? c->conn->options.max_buffered_bytes
								      : PROTOBUF_C_GRPC_DEFAULT_MAX_BUFFERED_BYTES;
		size_t conn_max = c->conn->options.max_connection_buffered_bytes
				  ? c->conn->options.max_connection_buffered_bytes
				  : PROTOBUF_C_GRPC_DEFAULT_MAX_CONNECTION_BUFFERED_BYTES;

		if ((call_max != SIZE_MAX && stream_buffered(c) + need > call_max) ||
		    (conn_max != SIZE_MAX && c->conn->out_buffered + need > conn_max)) {
			free(packed);
			free(zipped);
			return QUEUE_BUFFER_LIMIT;
		}
	}
	if (call_pend_reserve(c, FRAME_HEADER_LEN + (zipped ? zsize : size)) != 0) {
		free(packed);
		free(zipped);
		return -1;
	}
	if (c->is_server && !SERVER_OF(c)->replied)	/* the headers go before the data */
		server_send_initial(SERVER_OF(c));
	p = c->pend + c->pend_len;
	if (zipped != NULL) {
		p[0] = 1;
		p[1] = (uint8_t) (zsize >> 24);
		p[2] = (uint8_t) (zsize >> 16);
		p[3] = (uint8_t) (zsize >> 8);
		p[4] = (uint8_t) zsize;
		memcpy(p + FRAME_HEADER_LEN, zipped, zsize);
		c->pend_len += FRAME_HEADER_LEN + zsize;
	} else {
		p[0] = 0;
		p[1] = (uint8_t) (size >> 24);
		p[2] = (uint8_t) (size >> 16);
		p[3] = (uint8_t) (size >> 8);
		p[4] = (uint8_t) size;
		if (bytes != NULL)
			memcpy(p + FRAME_HEADER_LEN, bytes, size);
		else if (packed != NULL)
			memcpy(p + FRAME_HEADER_LEN, packed, size);
		else
			protobuf_c_message_pack(msg, p + FRAME_HEADER_LEN);
		c->pend_len += FRAME_HEADER_LEN + size;
	}
	c->conn->out_buffered += FRAME_HEADER_LEN + (zipped != NULL ? zsize : size);
	wire_size = zipped != NULL ? zsize : size;
	free(packed);
	free(zipped);
	c->n_msgs_out++;
	c->wire_out += wire_size;
	if (call_wants(c, PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT, PROTOBUF_C_GRPC_LOG_DEBUG)) {
		ProtobufCGrpcEvent ev;

		call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT,
				PROTOBUF_C_GRPC_LOG_DEBUG);
		ev.message_bytes = size;
		ev.wire_bytes = wire_size;
		call_emit(c, &ev);
	}
	if (c->stream_id >= 0)		/* else not submitted yet: it is sent then */
		nghttp2_conn_resume_stream(ng_out(c->conn), c->stream_id);
	return 0;
}

static int
call_queue_message_flags(Stream *c, const ProtobufCMessage *msg, unsigned write_flags)
{
	return call_queue_frame(c, msg, protobuf_c_message_get_packed_size(msg),
				NULL, write_flags);
}

static int
call_queue_message(Stream *c, const ProtobufCMessage *msg)
{
	return call_queue_message_flags(c, msg, 0);
}

/* A message that has been packed already: queued as `call_queue_message()`
 * does, but the bytes are not packed again, so they can be shared by the
 * attempts of a call (they are copied into the frame). */
static int
call_queue_packed(Stream *c, size_t size, const uint8_t *bytes)
{
	return call_queue_frame(c, NULL, size, bytes, 0);
}

static void
call_finish_output(Stream *c)
{
	if (c->out_finished)
		return;
	c->out_finished = true;
	if (c->conn != NULL && !c->stream_gone && c->stream_id >= 0)
		nghttp2_conn_resume_stream(ng_out(c->conn), c->stream_id);
}

/* nghttp2 body reader shared by both ends. */
static nghttp2_ssize
read_data_cb(nghttp2_conn *ng, int64_t stream_id, nghttp2_vec *vec,
	     size_t veccnt, uint32_t *pflags, void *conn_ud, void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) veccnt; (void) conn_ud;

	if (c == NULL) {
		*pflags |= NGHTTP2_READ_DATA_FLAG_EOF;
		return 0;
	}
	if (c->pend_len > 0 && c->infl == NULL) {
		c->infl = c->pend;
		c->infl_len = c->pend_len;
		c->infl_written = 0;
		c->pend = NULL;
		c->pend_len = c->pend_cap = 0;
		vec[0].base = c->infl;
		vec[0].len = c->infl_len;
		return 1;
	}
	if (c->pend_len == 0 && c->out_finished) {
		*pflags |= NGHTTP2_READ_DATA_FLAG_EOF;
		return 0;
	}
	return NGHTTP2_ERR_WOULDBLOCK;
}

/* Tell whoever asked that the call's output has gone, or never will. */
static void
call_drained(Stream *c)
{
	void (*func)(void *);

	if (c->is_server)
		return;			/* it has no such callback */
	func = CLIENT_OF(c)->drained;
	if (func != NULL) {
		CLIENT_OF(c)->drained = NULL;
		func(CLIENT_OF(c)->drained_data);
	}
}

static void
attempt_on_drained(CallAttempt *c, void (*func)(void *), void *data)
{
	call_drained(&c->s);		/* one at a time */
	c->drained = func;
	c->drained_data = data;
	if (c->s.done || c->s.conn == NULL ||
	    (c->s.stream_id >= 0 && c->s.pend_len == 0 && c->s.infl == NULL))
		call_drained(&c->s);
}

void
protobuf_c_grpc__call_on_drained(ClientCall *call, void (*func)(void *), void *data)
{
	/* the requests go out on the attempt that the call has committed to, or the
	 * only one there is */
	attempt_on_drained(call->winner != NULL ? call->winner : call->attempts, func, data);
}

static int
write_stream_data_offset_cb(nghttp2_conn *ng, int64_t stream_id,
			    uint64_t offset, size_t len, void *conn_ud,
			    void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) offset; (void) conn_ud;

	if (c == NULL || c->infl == NULL)
		return 0;
	c->infl_written += len;
	if (c->conn != NULL)
		conn_buffered_sub(c->conn, len);
	if (c->infl_written >= c->infl_len) {
		free(c->infl);
		c->infl = NULL;
		c->infl_len = c->infl_written = 0;
		if (c->pend_len == 0)
			call_drained(c);
		if (c->pend_len <= SEND_LOW_WATER)
			call_resume_producer(c);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* message framing (both directions) */

typedef int (*MessageFunc)(Stream *c, size_t len, const uint8_t *data);

/*
 * Feed body bytes; calls `func` for each complete message. Returns 0 or a
 * gRPC status code describing a framing problem.
 */
static int
call_feed(Stream *c, size_t len, const uint8_t *data, MessageFunc func)
{
	while (len > 0) {
		if (!c->in_msg) {
			size_t n = FRAME_HEADER_LEN - c->fhdr_got;
			if (n > len)
				n = len;
			memcpy(c->fhdr + c->fhdr_got, data, n);
			c->fhdr_got += n;
			data += n;
			len -= n;
			if (c->fhdr_got < FRAME_HEADER_LEN)
				break;
			c->fhdr_got = 0;
			if (c->fhdr[0] > 1) {
				c->err_why = "bad compressed-flag byte in a message's framing";
				return PROTOBUF_C_ERROR_INTERNAL;
			}
			c->msg_compressed = c->fhdr[0] == 1;
			if (c->msg_compressed && c->in_comp == NULL) {
				/* no `grpc-encoding`, or one we do not have */
				c->err_why = c->bad_encoding
					? "message in an encoding that is not known"
					: "compressed message with no grpc-encoding";
				return c->bad_encoding ? PROTOBUF_C_ERROR_UNIMPLEMENTED
						       : PROTOBUF_C_ERROR_INTERNAL;
			}
			c->msg_len = ((size_t) c->fhdr[1] << 24) |
				     ((size_t) c->fhdr[2] << 16) |
				     ((size_t) c->fhdr[3] << 8) | c->fhdr[4];
			if (c->msg_len > c->conn->max_message_size) {
				c->err_why = "message larger than max_message_size";
				return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
			}
			c->msg_got = 0;
			c->in_msg = true;
			free(c->msg);
			c->msg = malloc(c->msg_len ? c->msg_len : 1);
			if (c->msg == NULL) {
				c->err_why = "out of memory for a message";
				return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
			}
		}
		{
			size_t n = c->msg_len - c->msg_got;
			int rv;
			if (n > len)
				n = len;
			memcpy(c->msg + c->msg_got, data, n);
			c->msg_got += n;
			data += n;
			len -= n;
			if (c->msg_got < c->msg_len)
				break;
			c->in_msg = false;
			if (c->msg_compressed) {
				uint8_t *plain = NULL;
				size_t plain_len = 0;

				rv = c->in_comp->decompress(c->in_comp, c->msg_len,
							    c->msg,
							    c->conn->max_message_size,
							    &plain_len, &plain);
				free(c->msg);
				c->msg = NULL;
				if (rv == PROTOBUF_C_GRPC_COMPRESS_TOO_LARGE) {
					c->err_why = "decompressed message larger than max_message_size";
					return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
				}
				if (rv != 0) {
					c->err_why = "message did not decompress";
					return PROTOBUF_C_ERROR_INTERNAL;
				}
				rv = func(c, plain_len, plain);
				free(plain);
			} else {
				rv = func(c, c->msg_len, c->msg);
				free(c->msg);
				c->msg = NULL;
			}
			if (rv != 0)
				return rv;
			if (c->conn == NULL)
				return 0;
		}
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* server side */

/* nghttp2's view of headers that are the program's (copied by nghttp2) */
static void
nv_from_headers(nghttp2_nv *out, size_t n, const ProtobufCGrpcHeader *h)
{
	size_t i;

	for (i = 0; i < n; i++) {
		out[i].name = (const uint8_t *) h[i].name;
		out[i].namelen = strlen(h[i].name);
		out[i].value = (const uint8_t *) h[i].value;
		out[i].valuelen = strlen(h[i].value);
		out[i].flags = NGHTTP2_NV_FLAG_NEVER_INDEX;
	}
}

/* What the handler gave to send with the headers, and with the trailers: taken
 * (the call owns them from here, free() them), and the call is marked as
 * having sent its headers (`want_init`) or being finished (`want_trailers`). */
static void
server_take_meta(Invocation *c, bool want_init, bool want_trailers,
		 size_t *n_init, ProtobufCGrpcHeader **init,
		 size_t *n_trailers, ProtobufCGrpcHeader **trailers)
{
	InvocationHandle *m = c->handle;

	*init = *trailers = NULL;
	*n_init = *n_trailers = 0;
	if (m == NULL)
		return;
	pthread_mutex_lock(&m->mu);
	if (want_init) {
		*init = m->init;
		*n_init = m->n_init;
		m->init = NULL;
		m->n_init = 0;
		m->headers_sent = true;
	}
	if (want_trailers) {
		*trailers = m->trailers;
		*n_trailers = m->n_trailers;
		m->trailers = NULL;
		m->n_trailers = 0;
		m->finished = true;
	}
	pthread_mutex_unlock(&m->mu);
}

/* The response's HEADERS, with the headers the handler set. They are sent when
 * the first message is (or when the handler asks, or with the trailers if it
 * never answers): not when the call is accepted, as that is too early for the
 * handler to have a say. */
static void
server_send_initial(Invocation *c)
{
	nghttp2_nv small[12], *nva = small;
	size_t n = 2, n_init, n_trailers;
	ProtobufCGrpcHeader *init, *trailers;
	nghttp2_data_reader dr;

	if (c->replied || c->s.conn == NULL)
		return;
	server_decide_compression(c);
	server_take_meta(c, true, false, &n_init, &init, &n_trailers, &trailers);
	call_note_headers(&c->s, "initial", n_init, init);
	if (n_init + 5 > sizeof small / sizeof small[0]) {
		nva = malloc((n_init + 5) * sizeof *nva);
		if (nva == NULL) {	/* send what is ours */
			nva = small;
			n_init = 0;
		}
	}
	nva[0] = nv_lit(":status", "200");
	nva[1] = nv_lit("content-type", "application/grpc");
	if (c->s.conn->options.server_header != NULL)
		nva[n++] = nv_lit("server", c->s.conn->options.server_header);
	if (c->s.out_comp != NULL)
		nva[n++] = nv_lit("grpc-encoding", c->s.out_comp->name);
	if (c->s.conn->accept_enc != NULL)
		nva[n++] = nv_lit("grpc-accept-encoding", c->s.conn->accept_enc);
	nv_from_headers(nva + n, n_init, init);
	n += n_init;
	dr.read_data = read_data_cb;
	if (!c->s.stream_gone)
		nghttp2_conn_submit_response(ng_out(c->s.conn), c->s.stream_id, nva, n, &dr);
	c->replied = true;
	if (nva != small)
		free(nva);
	free(init);
}

static void
call_report_done_error(Stream *c, int status, const char *message,
		       const ProtobufCError *error)
{
	if (c->conn != NULL && c->conn->options.on_call_done != NULL)
		protobuf_c_grpc__call_done(c->conn->options.on_call_done,
					    c->method, status, message, error,
					    c->is_server ? 0 : CLIENT_OF(c)->unprocessed,
					    c->conn->options.user_data);
}

static void
call_report_done(Stream *c, int status, const char *message)
{
	call_report_done_error(c, status, message, NULL);
}

static void
server_release_closure(Invocation *c)
{
	if (c->closure_ref) {
		c->closure_ref = false;
		call_unref(&c->s);
	}
}

/* Reject a request that is not gRPC at all with a plain HTTP status. */
static void
server_http_error(Invocation *c, int http_status)
{
	nghttp2_nv nva[2];
	size_t nnva;
	char code[16];
	char text[32];

	if (c->s.done || c->s.conn == NULL)
		return;
	snprintf(code, sizeof code, "%d", http_status);
	{
		char why[40];

		snprintf(why, sizeof why, "not gRPC: HTTP %d", http_status);
		call_mark_done(&c->s, PROTOBUF_C_ERROR_UNKNOWN, why);
	}
	nva[0] = nv_lit(":status", code);
	nnva = 1;
	if (c->s.conn->options.server_header != NULL)
		nva[nnva++] = nv_lit("server", c->s.conn->options.server_header);
	snprintf(text, sizeof text, "HTTP %d", http_status);
	call_report_done(&c->s, PROTOBUF_C_ERROR_UNKNOWN, text);
	c->replied = true;
	c->s.out_finished = true;
	if (!c->s.stream_gone)
		nghttp2_conn_submit_response(ng_out(c->s.conn), c->s.stream_id, nva, nnva,
					     NULL);
}

/*
 * Finish the handler's stream of requests: end() if `code` is OK, which only a
 * client that sent all it meant to gets, else error(). From inside the
 * stream's own message() it is put off until that returns.
 */
static void
server_finish_requests(Invocation *c, int code, const char *message)
{
	ProtobufCPushStream *s = c->s.requests;

	if (s == NULL)
		return;
	if (c->in_request) {
		if (!c->finish_requests_pending) {
			c->finish_requests_pending = true;
			c->finish_requests = code;
		}
		return;
	}
	c->s.requests = NULL;
	if (code == PROTOBUF_C_ERROR_OK) {
		protobuf_c_push_stream_end(s);
	} else {
		ProtobufCError error =
			PROTOBUF_C_ERROR_MAKE((ProtobufCErrorCode) code,
					      message);

		protobuf_c_push_stream_error(s, &error);
	}
}

/* The call is over: have the handler stop writing, if it is. */
static void
server_tell_producer(Invocation *c)
{
	if (c->response_stream == NULL || c->in_invoke || c->producer_told)
		return;
	c->producer_told = true;
	protobuf_c_grpc__responses_cancel(c->response_stream);
	/* one without a cancel() must not be left waiting */
	if (c->response_stream != NULL)
		call_resume_producer(&c->s);
}

/* The call has failed under the handler's feet: tell it, by way of whatever
 * streams it has. (A handler of a unary method is not told.) */
static void
server_abort(Invocation *c, int code, const char *message)
{
	c->s.refs++;
	server_finish_requests(c, code, message);
	server_tell_producer(c);
	call_unref(&c->s);
}

static void
server_finish(Invocation *c, int status, const char *message)
{
	nghttp2_nv small[16], *nva = small;
	char code[16];
	char *enc = NULL, *orca = NULL;
	size_t n, n_init, n_trailers;
	ProtobufCGrpcHeader *init, *trailers;
	bool trailers_only;

	if (c->s.done || c->s.conn == NULL)
		return;
	call_mark_done(&c->s, status, message);
	/* the headers the handler set go with this, if nothing has gone out yet
	 * (then it is all one HEADERS frame, "Trailers-Only"), and its trailers */
	trailers_only = !c->replied;
	server_take_meta(c, trailers_only, true, &n_init, &init, &n_trailers,
			 &trailers);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	orca = server_orca_trailer(c, n_trailers, trailers);
#endif
	call_note_headers(&c->s, "initial", n_init, init);
	call_note_headers(&c->s, "trailers", n_trailers, trailers);
	if (c->s.stream_gone)
		goto out;
	if (n_init + n_trailers + 9 > sizeof small / sizeof small[0]) {
		nva = malloc((n_init + n_trailers + 9) * sizeof *nva);
		if (nva == NULL) {	/* send the status, and no more */
			nva = small;
			n_init = n_trailers = 0;
		}
	}

	snprintf(code, sizeof code, "%d", status);
	if (trailers_only) {
		/* Trailers-Only: status and trailers in the one HEADERS frame
		 * that also ends the stream (for a call that has no message to
		 * send, an error found before any response was started, say). */
		nva[0] = nv_lit(":status", "200");
		nva[1] = nv_lit("content-type", "application/grpc");
		nva[2] = nv_lit("grpc-status", code);
		n = 3;
		if (c->s.conn->options.server_header != NULL)
			nva[n++] = nv_lit("server", c->s.conn->options.server_header);
		if (c->s.conn->accept_enc != NULL)
			nva[n++] = nv_lit("grpc-accept-encoding", c->s.conn->accept_enc);
		else if (c->s.bad_encoding)	/* the spec has a refusal say what is read */
			nva[n++] = nv_lit("grpc-accept-encoding", "identity");
		if (message != NULL && message[0] != 0 &&
		    (enc = pct_encode(message)) != NULL)
			nva[n++] = nv_lit("grpc-message", enc);
		if (c->status_details != NULL && status != PROTOBUF_C_ERROR_OK)
			nva[n++] = nv_lit("grpc-status-details-bin", c->status_details);
		nv_from_headers(nva + n, n_init, init);
		n += n_init;
		nv_from_headers(nva + n, n_trailers, trailers);
		n += n_trailers;
		if (orca != NULL)
			nva[n++] = nv_lit("endpoint-load-metrics-bin", orca);
		call_report_done(&c->s, status, message);
		c->replied = true;
		nghttp2_conn_submit_response(ng_out(c->s.conn), c->s.stream_id, nva, n,
					     NULL);
		c->s.out_finished = true;
		goto out;
	}
	nva[0] = nv_lit("grpc-status", code);
	n = 1;
	if (message != NULL && message[0] != 0) {
		enc = pct_encode(message);
		if (enc != NULL)
			nva[n++] = nv_lit("grpc-message", enc);
	}
	if (c->status_details != NULL && status != PROTOBUF_C_ERROR_OK)
		nva[n++] = nv_lit("grpc-status-details-bin", c->status_details);
	nv_from_headers(nva + n, n_trailers, trailers);
	n += n_trailers;
	if (orca != NULL)
		nva[n++] = nv_lit("endpoint-load-metrics-bin", orca);
	call_report_done(&c->s, status, message);
	nghttp2_conn_submit_trailers(ng_out(c->s.conn), c->s.stream_id, nva, n);
	call_finish_output(&c->s);
out:
	if (nva != small)
		free(nva);
	free(enc);
	free(orca);
	free(init);
	free(trailers);
}

/* Does a response of the handler break the rules? If so the call is finished with the
 * validator's status and words. */
static bool
server_response_refused(Invocation *c, const ProtobufCMessage *msg)
{
	ProtobufCGrpcValidationFailure f;

	if (protobuf_c_grpc__validators_run(c->s.vresp, msg, &f) == 0)
		return false;
	call_validation_failed(&c->s, true, f.status, f.message != NULL ? f.message : "invalid response");
	free(c->status_details);
	c->status_details = f.status_details;
	server_finish(c, f.status, f.message != NULL ? f.message : "invalid response");
	free(f.message);
	return true;
}

/* The outcome of a call with one response. Called, once, by what the handler
 * was given as its closure; the closure's reference goes with it. */
/* What the handler's error says of the failure, to send: the base64 of its
 * ProtobufCGrpcStatus, if it has one that is not too long to send (malloc'd), else NULL. */
char *
protobuf_c_grpc__error_status_b64(const ProtobufCError *error)
{
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	const ProtobufCGrpcStatus *st;
	char *text;

	if (error == NULL)
		return NULL;
	st = protobuf_c_error_get_detail(error, &protobuf_c_grpc_status_key);
	if (st == NULL)
		return NULL;
	text = protobuf_c_grpc_status_pack_base64(st);
	if (text != NULL && strlen(text) > MAX_STATUS_DETAILS_B64) {	/* a header the peer may refuse */
		free(text);
		return NULL;
	}
	return text;
#else
	(void) error;
	return NULL;
#endif
}

void
protobuf_c_grpc__server_respond(Invocation *c, const ProtobufCMessage *msg,
				 const ProtobufCError *error)
{
	char *details = msg == NULL ? protobuf_c_grpc__error_status_b64(error) : NULL;

	protobuf_c_grpc__server_respond_details(c, msg, error, details);
	free(details);
}

/* As protobuf_c_grpc__server_respond(), with the base64 of the status to send (copied;
 * NULL: none), which the thread of a handler made, as the error is not shared with the loop. */
void
protobuf_c_grpc__server_respond_details(Invocation *c, const ProtobufCMessage *msg,
					const ProtobufCError *error, const char *details)
{
	if (!c->s.done && !c->s.stream_gone && c->s.conn != NULL) {
		if (msg == NULL) {
			int code = PROTOBUF_C_ERROR_UNKNOWN;
			const char *text = "method failed";

			if (error != NULL &&
			    error->code != PROTOBUF_C_ERROR_OK) {
				code = error->code;
				text = error->message;
			}
			free(c->status_details);
			c->status_details = details != NULL ? xstrdup(details) : NULL;
			server_finish(c, code, text);
		} else if (msg->descriptor != c->s.method->output) {
			server_finish(c, PROTOBUF_C_ERROR_INTERNAL,
				      "cannot send response");
		} else if (c->s.vresp != NULL && server_response_refused(c, msg)) {
			/* the handler's response broke the rules: the call fails (finished by that) */
		} else if (call_queue_message(&c->s, msg) != 0) {
			server_finish(c, PROTOBUF_C_ERROR_INTERNAL,
				      "cannot send response");
		} else {
			server_finish(c, PROTOBUF_C_ERROR_OK, NULL);
		}
	}
	server_release_closure(c);
}

static void
server_closure(const ProtobufCMessage *msg, const ProtobufCError *error,
	       void *data)
{
	protobuf_c_grpc__server_respond(data, msg, error);
}

void
protobuf_c_grpc__server_stream_message(Invocation *c, const ProtobufCMessage *msg,
					unsigned write_flags)
{
	int rc;

	if (c->s.done || c->s.stream_gone || c->s.conn == NULL)
		return;			/* nobody is listening */
	if (c->s.vresp != NULL) {
		bool refused;

		c->s.refs++;			/* the finish may drop the call's other references */
		refused = server_response_refused(c, msg);
		if (refused)
			server_tell_producer(c);	/* no more responses, as when sending fails */
		call_unref(&c->s);
		if (refused)
			return;
	}
	rc = call_queue_message_flags(&c->s, msg, write_flags);
	if (rc != 0) {
		c->s.refs++;
		if (rc == QUEUE_BUFFER_LIMIT)
			server_finish(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				      "too much queued to send: the responses are not being held back");
		else
			server_finish(c, PROTOBUF_C_ERROR_INTERNAL,
				      "cannot send response");
		server_tell_producer(c);
		call_unref(&c->s);
		return;
	}
	call_check_high_water(&c->s);
}

void
protobuf_c_grpc__server_stream_done(Invocation *c, const ProtobufCError *error)
{
	char *details = protobuf_c_grpc__error_status_b64(error);

	protobuf_c_grpc__server_stream_done_details(c, error, details);
	free(details);
}

/* As protobuf_c_grpc__server_stream_done(), with the base64 of the status to send. */
void
protobuf_c_grpc__server_stream_done_details(Invocation *c, const ProtobufCError *error, const char *details)
{
	c->response_stream = NULL;	/* the caller frees it */
	if (!c->s.done && !c->s.stream_gone && c->s.conn != NULL) {
		if (error == NULL) {
			server_finish(c, PROTOBUF_C_ERROR_OK, NULL);
		} else {
			free(c->status_details);
			c->status_details = details != NULL ? xstrdup(details) : NULL;
			server_finish(c, error->code != PROTOBUF_C_ERROR_OK
					     ? (int) error->code
					     : PROTOBUF_C_ERROR_UNKNOWN,
				      error->message);
		}
	}
	server_release_closure(c);
}

/* ---- the handler's view of the call ---- */

/* the call whose handler this thread is running, for
 * protobuf_c_grpc_current_invocation() */
static _Thread_local InvocationHandle *current_invocation;

ProtobufCGrpcInvocation *
protobuf_c_grpc_current_invocation(void)
{
	return current_invocation != NULL ? &current_invocation->base : NULL;
}

/* Is the caller entitled to use the call: is it in the handler, or does it hold
 * a reference? (With the lock held.) */
static bool
invocation_handle_usable(const InvocationHandle *m)
{
	return m != NULL && (m->in_handler || m->user_refs > 0);
}

ProtobufCGrpcInvocation *
protobuf_c_grpc_invocation_ref(ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;

	if (m == NULL)
		return NULL;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m)) {
		pthread_mutex_unlock(&m->mu);
		return NULL;
	}
	m->user_refs++;
	m->refs++;
	pthread_mutex_unlock(&m->mu);
	return call;
}

void
protobuf_c_grpc_invocation_unref(ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;

	if (m == NULL)
		return;
	pthread_mutex_lock(&m->mu);
	if (m->user_refs <= 0) {	/* not one of the caller's */
		pthread_mutex_unlock(&m->mu);
		return;
	}
	m->user_refs--;
	pthread_mutex_unlock(&m->mu);
	invocation_handle_unref(m);
}

bool
protobuf_c_grpc_invocation_peer_address(const ProtobufCGrpcInvocation *call,
					 struct sockaddr_storage *addr, socklen_t *len)
{
	InvocationHandle *m = (InvocationHandle *) call;
	bool ok = false;

	if (m == NULL)
		return false;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m) && m->remote.len > 0 && addr != NULL && len != NULL) {
		memcpy(addr, &m->remote.addr, m->remote.len);
		*len = m->remote.len;
		ok = true;
	}
	pthread_mutex_unlock(&m->mu);
	return ok;
}

const char *
protobuf_c_grpc_invocation_peer_address_string(const ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;
	const char *p = NULL;

	if (m == NULL)
		return NULL;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m) && m->remote.text[0] != 0)
		p = m->remote.text;
	pthread_mutex_unlock(&m->mu);
	return p;
}

const char *
protobuf_c_grpc_invocation_principal(const ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;
	const char *p = NULL;

	if (m == NULL)
		return NULL;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m))
		p = m->principal;
	pthread_mutex_unlock(&m->mu);
	return p;
}

const ProtobufCGrpcHeader *
protobuf_c_grpc_invocation_request_headers(const ProtobufCGrpcInvocation *call,
					     size_t *n)
{
	InvocationHandle *m = (InvocationHandle *) call;
	const ProtobufCGrpcHeader *h = NULL;

	*n = 0;
	if (m == NULL)
		return NULL;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m)) {
		h = m->rq;
		*n = m->n_rq;
	}
	pthread_mutex_unlock(&m->mu);
	return h;
}

/* Check and copy headers to send; with the lock held, as the caller decides
 * what to do with them. */
static ProtobufCErrorCode
invocation_handle_copy_headers(size_t n, const ProtobufCGrpcHeader *h,
			 ProtobufCGrpcHeader **out)
{
	size_t i;
	bool nomem;

	*out = NULL;
	if (n > 0 && h == NULL)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	for (i = 0; i < n; i++)
		if (!credential_header_ok(&h[i]))
			return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	*out = protobuf_c_grpc__headers_copy(n, h, &nomem);
	return nomem ? PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED : PROTOBUF_C_ERROR_OK;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_set_headers(ProtobufCGrpcInvocation *call,
					 size_t n_headers,
					 const ProtobufCGrpcHeader *headers)
{
	InvocationHandle *m = (InvocationHandle *) call;
	ProtobufCGrpcHeader *copy;
	ProtobufCErrorCode rv;

	if (m == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->set_headers_called || m->headers_sent ||
	    m->finished || m->call == NULL) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	rv = invocation_handle_copy_headers(n_headers, headers, &copy);
	if (rv == PROTOBUF_C_ERROR_OK) {
		m->init = copy;
		m->n_init = n_headers;
		m->set_headers_called = true;
	}
	pthread_mutex_unlock(&m->mu);
	return rv;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_set_trailers(ProtobufCGrpcInvocation *call,
					  size_t n_headers,
					  const ProtobufCGrpcHeader *headers)
{
	InvocationHandle *m = (InvocationHandle *) call;
	ProtobufCGrpcHeader *copy;
	ProtobufCErrorCode rv;

	if (m == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->set_trailers_called || m->finished ||
	    m->call == NULL) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	rv = invocation_handle_copy_headers(n_headers, headers, &copy);
	if (rv == PROTOBUF_C_ERROR_OK) {
		m->trailers = copy;
		m->n_trailers = n_headers;
		m->set_trailers_called = true;
	}
	pthread_mutex_unlock(&m->mu);
	return rv;
}

#if PROTOBUF_C_GRPC_HAVE_REGISTRY
/* What the handler said for the report of the call, to say it (set(): a figure; else an entry of a map). */
static ProtobufCErrorCode
invocation_orca(ProtobufCGrpcInvocation *call, bool in_map, int which, const char *name, double value)
{
	InvocationHandle *m = (InvocationHandle *) call;
	ProtobufCErrorCode rv;

	if (m == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->finished || m->call == NULL) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	if (m->orca == NULL)
		m->orca = protobuf_c_grpc__orca_rec_new();
	if (m->orca == NULL)
		rv = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	else if (in_map)
		rv = protobuf_c_grpc__orca_rec_set_in(m->orca, which, name, value);
	else
		rv = protobuf_c_grpc__orca_rec_set(m->orca, which, value);
	pthread_mutex_unlock(&m->mu);
	return rv;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_orca_set(ProtobufCGrpcInvocation *call, ProtobufCGrpcOrcaMetric metric, double value)
{
	return invocation_orca(call, false, (int) metric, NULL, value);
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_orca_set_in(ProtobufCGrpcInvocation *call, ProtobufCGrpcOrcaMap map, const char *name,
				       double value)
{
	return invocation_orca(call, true, (int) map, name, value);
}

/* The header that carries the ORCA report of a call that is finishing (malloc'd: the base64), or NULL; takes what the
 * handler said, which is then freed. A header of the handler's own, with that name, is left to be. */
static char *
server_orca_trailer(Invocation *c, size_t n_trailers, const ProtobufCGrpcHeader *trailers)
{
	InvocationHandle *m = c->handle;
	void *rec = NULL;
	char *text;
	size_t i;

	if (c->s.conn == NULL || c->s.conn->server == NULL)
		return NULL;
	if (m != NULL) {
		pthread_mutex_lock(&m->mu);
		rec = m->orca;
		m->orca = NULL;
		pthread_mutex_unlock(&m->mu);
	}
	for (i = 0; i < n_trailers; i++)
		if (strcasecmp(trailers[i].name, "endpoint-load-metrics-bin") == 0) {
			protobuf_c_grpc__orca_rec_free(rec);
			return NULL;
		}
	text = protobuf_c_grpc__orca_call_trailer(c->s.conn->server, rec);
	protobuf_c_grpc__orca_rec_free(rec);
	return text;
}
#endif

int
protobuf_c_grpc_invocation_remaining_ms(const ProtobufCGrpcInvocation *call,
					  uint64_t *ms)
{
	InvocationHandle *m = (InvocationHandle *) call;
	uint64_t deadline = 0;

	*ms = 0;
	if (m == NULL)
		return 0;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m))
		deadline = m->deadline_ns;
	pthread_mutex_unlock(&m->mu);
	if (deadline == 0)
		return 0;
	{
		uint64_t now = now_ns();

		if (deadline > now) {
			uint64_t left = deadline - now;

			*ms = left / 1000000u + (left % 1000000u != 0);
		}
	}
	return 1;
}

bool
protobuf_c_grpc_invocation_is_cancelled(const ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;
	bool rv = false;

	if (m == NULL)
		return false;
	pthread_mutex_lock(&m->mu);
	if (invocation_handle_usable(m))
		rv = m->cancelled;
	pthread_mutex_unlock(&m->mu);
	return rv;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_on_end(ProtobufCGrpcInvocation *call,
				    ProtobufCGrpcStatusFunc func, void *data)
{
	InvocationHandle *m = (InvocationHandle *) call;
	bool ended;
	int status;

	if (m == NULL || func == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->on_end_called ||
	    (m->thread_safe && !pthread_equal(pthread_self(), m->home))) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	m->on_end_called = true;
	ended = m->ended;
	status = m->end_status;
	if (!ended) {
		m->end_func = func;
		m->end_data = data;
	}
	pthread_mutex_unlock(&m->mu);
	if (ended) {			/* too late to wait for it: now */
		ProtobufCGrpcCallStatus st;

		memset(&st, 0, sizeof st);
		st.struct_size = sizeof st;
		st.code = (ProtobufCErrorCode) status;
		func(&st, data);
	}
	return PROTOBUF_C_ERROR_OK;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_set_compression(ProtobufCGrpcInvocation *call,
					     ProtobufCGrpcCompressionMode mode)
{
	InvocationHandle *m = (InvocationHandle *) call;

	if (m == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	if (mode < PROTOBUF_C_GRPC_COMPRESSION_DEFAULT ||
	    mode > PROTOBUF_C_GRPC_COMPRESSION_NONE)
		return PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->set_compression_called || m->headers_sent ||
	    m->compression_decided ||
	    m->finished || m->call == NULL) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	m->compression = mode;
	m->set_compression_called = true;
	pthread_mutex_unlock(&m->mu);
	return PROTOBUF_C_ERROR_OK;
}

ProtobufCErrorCode
protobuf_c_grpc_invocation_send_headers(ProtobufCGrpcInvocation *call)
{
	InvocationHandle *m = (InvocationHandle *) call;
	Invocation *c;

	if (m == NULL)
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	pthread_mutex_lock(&m->mu);
	if (!invocation_handle_usable(m) || m->send_headers_called || m->headers_sent ||
	    m->finished || m->call == NULL ||
	    (m->thread_safe && !pthread_equal(pthread_self(), m->home))) {
		pthread_mutex_unlock(&m->mu);
		return PROTOBUF_C_ERROR_FAILED_PRECONDITION;
	}
	m->send_headers_called = true;
	c = m->call;		/* only the loop thread, this one, frees it */
	pthread_mutex_unlock(&m->mu);
	server_send_initial(c);
	return PROTOBUF_C_ERROR_OK;
}

/* The handler's view of the call: made when the handler is invoked, from what
 * the call has by then. NULL if there is no memory. */
static InvocationHandle *
invocation_handle_new(Invocation *c, ServerShared *shared)
{
	InvocationHandle *m = calloc(1, sizeof *m);

	if (m == NULL)
		return NULL;
	pthread_mutex_init(&m->mu, NULL);
	m->refs = 1;			/* the call's */
	m->call = c;
	m->deadline_ns = c->s.deadline_ns;
	m->thread_safe = shared != NULL;
	if (shared != NULL)
		m->home = shared->home;
	if (c->principal != NULL && (m->principal = xstrdup(c->principal)) == NULL)
		goto fail;
	m->remote = c->s.conn->remote;
	if (c->s.conn->peer != NULL &&
	    (m->peer_identity = strdup(c->s.conn->peer)) == NULL)
		goto fail;
	m->base.struct_size = sizeof m->base;
	m->base.svc = c->service;
	m->base.method_index = c->s.method_index;
	m->base.call_id = c->s.call_id;
	m->base.peer_identity = m->peer_identity;
	if (c->rq_n > 0) {
		const char *p = c->rq_buf;
		size_t i;

		m->rq = malloc(c->rq_n * sizeof *m->rq);
		if (m->rq == NULL)
			goto fail;
		for (i = 0; i < c->rq_n; i++) {
			m->rq[i].name = p;
			p += strlen(p) + 1;
			m->rq[i].value = p;
			p += strlen(p) + 1;
		}
		m->n_rq = c->rq_n;
		m->rq_buf = c->rq_buf;	/* the headers point into it */
		c->rq_buf = NULL;
		c->rq_len = c->rq_cap = c->rq_n = 0;
	}
	return m;
fail:
	free(m->peer_identity);
	free(m->principal);
	free(m->rq);
	pthread_mutex_destroy(&m->mu);
	free(m);
	return NULL;
}

static void
server_invoke(Invocation *c, const ProtobufCMessage *input)
{
	ServerShared *shared = c->s.conn != NULL && c->s.conn->server != NULL
		? c->s.conn->server->shared : NULL;
	ProtobufCAsyncInvokeData data;
	ProtobufCPushStream *requests = NULL;

	c->handle = invocation_handle_new(c, shared);
	if (c->handle == NULL) {
		server_finish(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = c->s.method_index;
	data.input = input;
	if (c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) {
		requests = protobuf_c_push_stream_alloc(c->s.method->input, NULL);
		if (requests == NULL)
			goto no_memory;
		requests->pause = server_requests_pause;	/* the handler may hold the client back */
		requests->producer_data = c;
		data.requests = requests;
	}
	if (c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) {
		c->response_stream = protobuf_c_grpc__responses_new(
			shared, c, c->s.method->output, &data.responses);
		if (c->response_stream == NULL)
			goto no_memory;
	} else {
		data.closure = server_closure;
		data.closure_data = c;
		if (shared != NULL) {
			/* thread_safe: the handler gets a closure that may be
			 * called from any thread */
			void *safe = protobuf_c_grpc__safe_closure_new(
				shared, c, c->s.method->output);

			if (safe != NULL) {
				data.closure = protobuf_c_grpc__safe_closure;
				data.closure_data = safe;
			}
		}
	}
	c->closure_ref = true;
	c->s.refs++;
	c->s.refs++;			/* until this function is done */
	c->in_invoke = true;
	pthread_mutex_lock(&c->handle->mu);
	c->handle->in_handler = true;
	pthread_mutex_unlock(&c->handle->mu);
	{
		/* a handler may run inside another: one that gives another
		 * connection its input, say (protobuf-c-grpc-conn.h) */
		InvocationHandle *outer = current_invocation;

		current_invocation = c->handle;
		c->service->invoke(c->service, &data);
		current_invocation = outer;
	}
	pthread_mutex_lock(&c->handle->mu);
	c->handle->in_handler = false;
	pthread_mutex_unlock(&c->handle->mu);
	c->in_invoke = false;
	if (requests != NULL) {
		if (requests->message == NULL || requests->end == NULL ||
		    requests->error == NULL) {
			protobuf_c_push_stream_free(requests);
			server_finish(c, PROTOBUF_C_ERROR_INTERNAL,
				      "no input stream");
		} else {
			c->s.requests = requests;
			if (c->s.stream_gone || c->s.conn == NULL)
				server_finish_requests(
					c, PROTOBUF_C_ERROR_CANCELLED,
					"call cancelled");
		}
	}
	if (c->s.done)			/* with responses still being written */
		server_tell_producer(c);
	else if (c->response_stream != NULL)
		call_check_high_water(&c->s);	/* a pause() set late */
	call_unref(&c->s);
	return;

no_memory:
	if (requests != NULL)
		protobuf_c_push_stream_free(requests);
	server_finish(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
}

/* The handler paused its stream of requests, or went on: the client is made to wait by the window of
 * the stream, which is not given back while it is paused (what the stream has already been given is all
 * that can still arrive). */
static void
server_requests_pause(ProtobufCPushStream *st, protobuf_c_boolean paused)
{
	Invocation *c = st->producer_data;

	c->req_paused = paused != 0;
	if (!paused && c->req_held_credit > 0 && c->s.conn != NULL && !c->s.stream_gone &&
	    c->s.stream_id >= 0) {
		nghttp2_conn_extend_max_stream_offset(ng_out(c->s.conn), c->s.stream_id, c->req_held_credit);
		c->req_held_credit = 0;
	}
}

/* A complete request message arrived. */
static int
server_on_message(Stream *s_, size_t len, const uint8_t *data)
{
	Invocation *c = (Invocation *) s_;
	ProtobufCMessage *msg;

	if (c->s.done)
		return 0;
	msg = protobuf_c_message_unpack(c->s.method->input, NULL, len, data);
	if (msg == NULL) {
		c->s.err_why = "request message does not parse";
		return PROTOBUF_C_ERROR_INTERNAL;	/* request parse failure */
	}
	call_note_received(len, &c->s);
	if (c->s.vreq != NULL) {
		ProtobufCGrpcValidationFailure f;

		if (protobuf_c_grpc__validators_run(c->s.vreq, msg, &f) != 0) {
			/* the call ends with the validator's status and words (and details) */
			free(c->s.val_msg);
			c->s.val_msg = f.message != NULL ? f.message : xstrdup("invalid message");
			free(c->status_details);
			c->status_details = f.status_details;
			protobuf_c_message_free_unpacked(msg, NULL);
			return f.status;
		}
	}
	if (c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) {
		if (c->s.requests != NULL) {
			c->s.refs++;
			c->in_request++;
			protobuf_c_push_stream_message(c->s.requests, msg);
			c->in_request--;
			if (c->in_request == 0 && c->finish_requests_pending) {
				c->finish_requests_pending = false;
				server_finish_requests(c, c->finish_requests,
						       "call over");
			}
			call_unref(&c->s);
		}
	} else if (c->got_request) {
		/* request cardinality violation */
		protobuf_c_message_free_unpacked(msg, NULL);
		return PROTOBUF_C_ERROR_UNIMPLEMENTED;
	} else {
		/* Keep the request; the handler runs when the client has
		 * half-closed, so that extra messages can be detected. */
		c->got_request = true;
		c->request = msg;
		return 0;
	}
	protobuf_c_message_free_unpacked(msg, NULL);
	return 0;
}

/* The request is complete (and the call dispatched): carry on according to
 * the kind of method. */
static void
server_handle_remote_end(Invocation *c)
{
	if (c->s.done || !c->dispatched)
		return;
	if (c->s.fhdr_got != 0 || c->s.in_msg) {
		server_finish(c, PROTOBUF_C_ERROR_INTERNAL, "truncated message");
		server_abort(c, PROTOBUF_C_ERROR_INTERNAL, "truncated message");
		return;
	}
	if (c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) {
		/* The stream is detached before it is ended, so the handler
		 * may respond (and so finish the call) from inside end(). */
		server_finish_requests(c, PROTOBUF_C_ERROR_OK, NULL);
	} else if (!c->got_request) {
		server_finish(c, PROTOBUF_C_ERROR_UNIMPLEMENTED, "missing request");
	} else {
		ProtobufCMessage *request = c->request;
		c->request = NULL;
		server_invoke(c, request);
		protobuf_c_message_free_unpacked(request, NULL);
	}
}

static void
server_on_remote_end(Invocation *c)
{
	if (c->s.remote_ended)
		return;
	c->s.remote_ended = true;
	server_handle_remote_end(c);
}

/* The deadline is the client's grpc-timeout (capped by max_timeout_ms), or
 * the default if it sent none. */
static void
server_arm_deadline(Invocation *c)
{
	const ProtobufCGrpcConnOptions *o = &c->s.conn->options;
	uint64_t timeout_ns;

	if (c->has_timeout) {
		timeout_ns = c->timeout_ns;
		if (o->max_timeout_ms > 0 &&
		    timeout_ns > o->max_timeout_ms * 1000000u)
			timeout_ns = o->max_timeout_ms * 1000000u;
	} else if (o->default_timeout_ms > 0) {
		timeout_ns = o->default_timeout_ms * 1000000u;
	} else {
		return;
	}
	c->s.deadline_ns = add_sat(now_ns(), timeout_ns);
	if (c->s.deadline_ns == 0)
		c->s.deadline_ns = 1;
}

/* ---- authentication of server calls ----
 *
 * After the method is found, an authenticator (if the server has one) is
 * asked. If it answers before check() returns, which is the cheap and common
 * case, the call carries on from there with nothing allocated or deferred. If
 * not, the call waits: the data that arrives meanwhile is held (and the flow
 * control credit for it kept back, so that it is bounded by one window) until
 * the verdict is in, then replayed. */

#define HELD_MAX ((size_t) 1024 * 1024)

/* Take what was held, giving the flow-control credit back. The caller owns
 * the returned bytes. */
static uint8_t *
server_take_held(Invocation *c, size_t *len)
{
	uint8_t *data = c->held;

	*len = c->held_len;
	c->held = NULL;
	c->held_len = c->held_cap = 0;
	if (*len > 0 && c->s.conn != NULL && c->s.conn->ng != NULL) {
		if (!c->s.stream_gone)
			nghttp2_conn_extend_max_stream_offset(ng_out(c->s.conn),
							      c->s.stream_id, *len);
		nghttp2_conn_extend_max_offset(ng_out(c->s.conn), *len);
	}
	return data;
}

/* The call may go ahead: reply, invoke the handler, replay what was held. */
static void
server_start_dispatch(Invocation *c, bool fin)
{
	c->dispatched = true;
	if (c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING)
		server_invoke(c, NULL);
	if (c->held_len > 0) {
		size_t len;
		uint8_t *data = server_take_held(c, &len);

		if (!c->s.done) {
			int rv = call_feed(&c->s, len, data, server_on_message);

			if (rv != 0) {
				const char *why = c->s.val_msg != NULL ? c->s.val_msg : "bad request message";

				if (c->s.val_msg != NULL)
					call_message_error(&c->s, rv);
				server_finish(c, rv, why);
				server_abort(c, rv, why);
			}
		}
		free(data);
	}
	if (c->s.remote_ended)
		server_handle_remote_end(c);
	else if (fin)
		server_on_remote_end(c);
}

/* The verdict is in c->auth_status, c->auth_message and c->principal. */
static void
server_auth_verdict(Invocation *c)
{
	if (c->s.done || c->s.conn == NULL) {	/* nobody is waiting any more */
		size_t len;

		free(server_take_held(c, &len));
		return;
	}
	if (c->auth_status != PROTOBUF_C_ERROR_OK) {
		size_t len;

		free(server_take_held(c, &len));
		server_finish(c, c->auth_status,
			      c->auth_message != NULL ? c->auth_message
						      : "not authorized");
		return;
	}
	server_start_dispatch(c, c->headers_fin);
}

/* What the authenticator calls. */
static void
server_auth_done(void *data, ProtobufCErrorCode status, const char *message,
		 const char *principal)
{
	Invocation *c = data;
	int fast = c->auth_state == AUTH_CHECKING;

	if (!fast && c->auth_state != AUTH_PENDING)
		return;				/* answered twice: ignore */
	c->auth_status = status;
	free(c->auth_message);
	c->auth_message = message != NULL ? xstrdup(message) : NULL;
	free(c->principal);
	c->principal = (status == PROTOBUF_C_ERROR_OK && principal != NULL)
		? xstrdup(principal) : NULL;
	if (fast) {
		c->auth_state = AUTH_REPLIED;	/* check() has not returned yet */
		return;
	}
	c->auth_state = AUTH_DONE;
	server_auth_verdict(c);
	call_unref(&c->s);				/* the reference taken when it went pending */
}

static void
server_auth_begin(Invocation *c, ProtobufCGrpcServerAuth *auth, bool fin)
{
	ProtobufCGrpcHeader small[8], *headers = small;
	ProtobufCGrpcAuthCallInfo info;
	size_t i, n = c->n_auth_headers;

	if (n > sizeof small / sizeof small[0]) {
		headers = malloc(n * sizeof(*headers));
		if (headers == NULL) {
			server_finish(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				      "out of memory");
			return;
		}
	}
	for (i = 0; i < n; i++) {
		headers[i].name = c->auth_names[i];
		headers[i].value = c->auth_values[i];
	}
	memset(&info, 0, sizeof info);
	info.struct_size = sizeof info;
	info.service = c->service->descriptor;
	info.method = c->s.method;
	info.peer = c->s.conn->peer;
	c->headers_fin = fin;
	c->auth_state = AUTH_CHECKING;
	auth->check(auth, &info, n, headers, server_auth_done, c);
	if (headers != small)
		free(headers);
	/* The authenticator may not keep these past its return (documented);
	 * freeing them now makes a verifier that does fail under ASan. */
	for (i = 0; i < c->n_auth_headers; i++) {
		free(c->auth_names[i]);
		free(c->auth_values[i]);
	}
	free(c->auth_names);
	free(c->auth_values);
	c->auth_names = c->auth_values = NULL;
	c->n_auth_headers = 0;
	if (c->auth_state == AUTH_REPLIED) {	/* the fast path */
		c->auth_state = AUTH_DONE;
		server_auth_verdict(c);
		return;
	}
	c->auth_state = AUTH_PENDING;
	c->s.refs++;				/* held until the answer comes */
}

/* Request headers are complete: validate and look up the method. */
/* The request's headers as an array, whose names and values are in the call's
 * buffer; malloc'd (NULL if there are none, or no memory). */
static ProtobufCGrpcHeader *
server_headers_array(const Invocation *c, size_t *n)
{
	ProtobufCGrpcHeader *h;
	const char *p = c->rq_buf;
	size_t i;

	*n = 0;
	if (c->rq_n == 0)
		return NULL;
	h = malloc(c->rq_n * sizeof *h);
	if (h == NULL)
		return NULL;
	for (i = 0; i < c->rq_n; i++) {
		h[i].name = p;
		p += strlen(p) + 1;
		h[i].value = p;
		p += strlen(p) + 1;
	}
	*n = c->rq_n;
	return h;
}

/* A request that is turned away before it is a call of a method: the observers
 * are told (a call that is counted tells them itself), and it is answered. */
static void
server_reject(Invocation *c, int status, const char *message, bool http)
{
	ProtobufCGrpcObservers *obs = c->s.conn != NULL ? c->s.conn->obs : NULL;

	if (OBS_WANTS(obs, PROTOBUF_C_GRPC_EVENT_CALL_REJECTED)) {
		ProtobufCGrpcEvent ev;

		call_event_init(&c->s, &ev, PROTOBUF_C_GRPC_EVENT_CALL_REJECTED,
				PROTOBUF_C_GRPC_LOG_WARN);
		ev.path = c->path;
		ev.status = (ProtobufCErrorCode) status;
		ev.message = message;
		protobuf_c_grpc__obs_emit(obs, &ev, NULL);
	}
	if (http)
		server_http_error(c, c->http_error);
	else
		server_finish(c, status, message);
}

/* A GET or HEAD that the server's page function knows. Returns false if it
 * does not, and nothing has been done. */
static bool
server_page(Invocation *c)
{
	ProtobufCGrpcServer *srv = c->s.conn->server;
	ProtobufCGrpcPage page = { 200, "text/plain; charset=utf-8", 0, NULL };
	nghttp2_data_reader dr;
	nghttp2_nv nva[4];
	size_t n = 0;
	char code[16], length[24], *path;
	bool found;

	/* a request that says it is gRPC is refused as gRPC is */
	if (c->page_method == 0 || srv->page == NULL || c->path == NULL ||
	    (c->saw_content_type && c->http_error != 415))
		return false;
	path = xstrndup(strcspn(c->path, "?"), (const uint8_t *) c->path);
	if (path == NULL)
		return false;
	found = srv->page(srv->page_data, path, &page);
	free(path);
	if (!found || c->s.done || c->s.conn == NULL) {
		free(page.body);
		return found;
	}
	snprintf(code, sizeof code, "%d", page.status);
	snprintf(length, sizeof length, "%zu", page.body_len);
	nva[n++] = nv_lit(":status", code);
	nva[n++] = nv_lit("content-type", page.content_type);
	nva[n++] = nv_lit("content-length", length);
	if (c->s.conn->options.server_header != NULL)
		nva[n++] = nv_lit("server", c->s.conn->options.server_header);
	call_mark_done(&c->s, PROTOBUF_C_ERROR_OK, "page");
	call_report_done(&c->s, PROTOBUF_C_ERROR_OK, "page");
	c->replied = true;
	c->s.out_finished = true;
	if (c->page_method == 'G' && page.body_len > 0) {
		c->s.pend = (uint8_t *) page.body;	/* read_data_cb sends it */
		c->s.pend_len = c->s.pend_cap = page.body_len;
		c->s.conn->out_buffered += page.body_len;
		page.body = NULL;
	}
	dr.read_data = read_data_cb;
	if (!c->s.stream_gone)
		nghttp2_conn_submit_response(ng_out(c->s.conn), c->s.stream_id, nva, n,
					     c->s.pend != NULL ? &dr : NULL);
	free(page.body);
	return true;
}

static void
server_on_headers_end(Invocation *c, bool fin)
{
	ProtobufCGrpcServer *srv = c->s.conn->server;
	const char *p = c->path;
	const char *slash;
	size_t i, j;

	server_arm_deadline(c);
	if (server_page(c))
		return;
	if (!c->saw_content_type && c->http_error == 0)
		c->http_error = 415;
	if (c->http_error != 0) {
		char why[40];

		snprintf(why, sizeof why, "not gRPC: HTTP %d", c->http_error);
		server_reject(c, PROTOBUF_C_ERROR_UNKNOWN, why, true);
		return;
	}
	if (c->s.bad_encoding) {
		server_reject(c, PROTOBUF_C_ERROR_UNIMPLEMENTED,
			      "unsupported grpc-encoding", false);
		return;
	}
	if (p == NULL || p[0] != '/') {
		server_reject(c, PROTOBUF_C_ERROR_UNIMPLEMENTED, "bad path", false);
		return;
	}
	slash = strrchr(p, '/');
	if (slash == p) {			/* "/Method": no service */
		server_reject(c, PROTOBUF_C_ERROR_UNIMPLEMENTED, "bad path", false);
		return;
	}
	for (i = 0; srv != NULL && i < srv->n_services; i++) {
		const ProtobufCSvcDescriptor *d = srv->services[i]->descriptor;
		const char *sp = srv->service_paths[i];
		if ((strlen(sp) != (size_t) (slash - p) || strncmp(sp, p, (size_t) (slash - p)) != 0) &&
		    !(c->s.conn->loopback && strlen(d->name) == (size_t) (slash - p) - 1 &&
		      strncmp(d->name, p + 1, (size_t) (slash - p) - 1) == 0))
			continue;
		for (j = 0; j < d->n_methods; j++) {
			if (d->methods[j].name != NULL &&
			    strcmp(d->methods[j].name, slash + 1) == 0) {
				ProtobufCGrpcHeader *hdrs = NULL;
				size_t n_hdrs = 0;

				c->service = srv->services[i];
				c->s.call_id = ++srv->obs.last_call_id;
				/* the request's headers, for whoever asks to see them */
				if (srv->obs.get_tracer != NULL ||
				    OBS_WANTS(&srv->obs, PROTOBUF_C_GRPC_EVENT_CALL_STARTED))
					hdrs = server_headers_array(c, &n_hdrs);
				call_count_start(&c->s, &srv->obs, d, (unsigned) j, n_hdrs, hdrs);
				free(hdrs);
				c->s.method = &d->methods[j];
				c->s.method_index = (unsigned) j;
				if (srv->validators != NULL && srv->validators[i] != NULL)
				{
					c->s.vreq = srv->validators[i][j].req;
					c->s.vresp = srv->validators[i][j].resp;
				}
				c->s.stream_flags = d->methods[j].flags;
				goto found;
			}
		}
		server_reject(c, PROTOBUF_C_ERROR_UNIMPLEMENTED, "unknown method", false);
		return;
	}
	server_reject(c, PROTOBUF_C_ERROR_UNIMPLEMENTED, "unknown service", false);
	return;

found:
	if (srv->auth != NULL) {
		server_auth_begin(c, srv->auth, fin);
		return;
	}
	server_start_dispatch(c, fin);
}

/* ------------------------------------------------------------------ */
/* client side */

/* gRPC status for an HTTP response status that carried no grpc-status
 * (see the "HTTP to gRPC Status Code Mapping" document). */
static int
status_from_http(int http_status)
{
	switch (http_status) {
	case 400: return PROTOBUF_C_ERROR_INTERNAL;
	case 401: return PROTOBUF_C_ERROR_UNAUTHENTICATED;
	case 403: return PROTOBUF_C_ERROR_PERMISSION_DENIED;
	case 404: return PROTOBUF_C_ERROR_UNIMPLEMENTED;
	case 429: case 502: case 503: case 504:
		return PROTOBUF_C_ERROR_UNAVAILABLE;
	default: return PROTOBUF_C_ERROR_UNKNOWN;
	}
}

/* gRPC status for an HTTP/2 RST_STREAM / error code from the peer. */
static int
status_from_http2_error(uint32_t error_code)
{
	switch (error_code) {
	case 7:  return PROTOBUF_C_ERROR_UNAVAILABLE;		/* REFUSED_STREAM */
	case 8:  return PROTOBUF_C_ERROR_CANCELLED;		/* CANCEL */
	case 11: return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;	/* ENHANCE_YOUR_CALM */
	case 12: return PROTOBUF_C_ERROR_PERMISSION_DENIED;	/* INADEQUATE_SECURITY */
	default: return PROTOBUF_C_ERROR_INTERNAL;
	}
}

/* `why` is what made the connection fail, if that is the reason: it becomes
 * details of the error that the call's consumers are given. */
/* Tell the observers that the call is over (CALL_FINISHED): once, for the call
 * and not for each attempt. */
static void
client_call_emit_finished(const ClientCall *cc, int status, const char *message)
{
	ProtobufCGrpcLogLevel level = protobuf_c_grpc__status_level((ProtobufCErrorCode) status);
	ProtobufCGrpcEvent ev;

	if (cc->obs == NULL || !OBS_WANTS_AT(cc->obs, PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, level))
		return;
	ev = (ProtobufCGrpcEvent) EVENT_INIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED, level);
	ev.call_id = cc->call_id;
	ev.service = cc->service->base.descriptor;
	ev.method_index = cc->method_index;
	ev.status = (ProtobufCErrorCode) status;
	ev.message = message;
	ev.duration_ns = cc->start_ns != 0 ? now_ns() - cc->start_ns : 0;
	ev.attempt = (int) cc->n_started;
	ev.n_retries = cc->n_retries;
	ev.n_transparent_retries = cc->n_transparent;
	ev.n_hedges = cc->n_hedges;
	ev.retry_delay_ns = cc->retry_delay_ns;
	protobuf_c_grpc__obs_emit(cc->obs, &ev, NULL);
}

/* Tell the observers that the call will have another attempt (number `next`), or waits for a connection to make one. */
static void
client_call_emit_retry(const ClientCall *cc, ProtobufCGrpcRetryReason reason, unsigned next,
		       uint64_t delay_ns, int status, const char *message)
{
	ProtobufCGrpcEvent ev;

	if (cc->obs == NULL || !OBS_WANTS_AT(cc->obs, PROTOBUF_C_GRPC_EVENT_CALL_RETRY, PROTOBUF_C_GRPC_LOG_INFO))
		return;
	ev = (ProtobufCGrpcEvent) EVENT_INIT(PROTOBUF_C_GRPC_EVENT_CALL_RETRY, PROTOBUF_C_GRPC_LOG_INFO);
	ev.call_id = cc->call_id;
	ev.service = cc->service->base.descriptor;
	ev.method_index = cc->method_index;
	ev.attempt = (int) next;
	ev.retry_reason = (int) reason;
	ev.retry_delay_ns = delay_ns;
	ev.status = (ProtobufCErrorCode) status;
	ev.message = message;
	protobuf_c_grpc__obs_emit(cc->obs, &ev, NULL);
}

/* What the call ends with, when an attempt ends with `status`: what the program
 * cancelled it with, if it did; and a call that is to have a response, and has
 * none, has failed. */
static void
client_call_resolve(ClientCall *cc, int *status, const char **message)
{
	if (cc->cancelled) {		/* whatever else has happened meanwhile */
		*status = cc->cancel_code;
		*message = cc->cancel_message;
	}
	if (*status == PROTOBUF_C_ERROR_OK && cc->closure != NULL &&
	    cc->response == NULL) {
		*status = PROTOBUF_C_ERROR_INTERNAL;
		*message = "no response";
	}
}

/* The call is over, and it ended as `status` says (see client_call_resolve()),
 * with `error` as its error: the program is told, last of all by its status
 * callback. */
static void
client_call_finish(ClientCall *cc, CallAttempt *a, int status, const char *message,
		   const ProtobufCError *error)
{
	int unprocessed = a != NULL ? a->unprocessed : cc->last_unprocessed;

	if (a != NULL ? !client_call_speaks(cc, a) : cc->finished)
		return;			/* an attempt that lost ends unheard */
	cc->finished = true;
	client_call_emit_finished(cc, status, message);
	if (cc->ids != NULL)		/* no longer to be cancelled */
		protobuf_c_grpc__idmap_remove(cc->ids, cc->call_id);
	if (cc->timer != NULL) {
		ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

		io->timer_free(io, cc->timer);
		cc->timer = NULL;
	}
	/* the producer of the requests is told that no more are wanted... */
	if (a != NULL && a->s.requests != NULL) {
		protobuf_c_push_stream_cancel(a->s.requests);
		call_resume_producer(&a->s);
	}
	/* ...and then the outcome is delivered */
	if (cc->responses != NULL) {
		ProtobufCPushStream *s = cc->responses;

		cc->responses = NULL;
		if (status == PROTOBUF_C_ERROR_OK)
			protobuf_c_push_stream_end(s);
		else
			protobuf_c_push_stream_error(s, error);
	} else if (cc->closure != NULL) {
		ProtobufCAsyncSvcClosure closure = cc->closure;

		cc->closure = NULL;
		if (status == PROTOBUF_C_ERROR_OK)
			closure(cc->response, NULL, cc->closure_data);
		else
			closure(NULL, error, cc->closure_data);
	}
	if (cc->status_func != NULL)	/* the very last thing */
		protobuf_c_grpc__tell_status(cc->status_func, status, message,
					      error, unprocessed,
					      cc->status_data);
}

static bool client_call_retry(ClientCall *cc, CallAttempt *a, int status, const char *message);
static void client_call_throttle_note(ClientCall *cc, const CallAttempt *a, int status);

/* ---- a client's calls over the server's stream limit wait ---- */

static void
attempt_unqueue(CallAttempt *c)
{
	ProtobufCGrpcConn *conn = c->s.conn;

	if (!c->queued)
		return;
	c->queued = false;
	if (c->sq_prev != NULL)
		c->sq_prev->sq_next = c->sq_next;
	else if (conn != NULL)
		conn->sq_head = c->sq_next;
	if (c->sq_next != NULL)
		c->sq_next->sq_prev = c->sq_prev;
	else if (conn != NULL)
		conn->sq_tail = c->sq_prev;
	c->sq_next = c->sq_prev = NULL;
	free(c->q_headers);
	c->q_headers = NULL;
	c->q_n_headers = 0;
}

static void
client_complete_fail(CallAttempt *c, int status, const char *message,
		     const ProtobufCGrpc__Failure *why)
{
	ProtobufCError error;

	if (c->s.done)
		return;
	attempt_unqueue(c);
	client_call_resolve(c->call, &status, &message);
	protobuf_c_error_init(&error);
	error.code = (ProtobufCErrorCode) status;
	error.message = message;
	if (why != NULL)	/* the data is the connection's: no destroy */
		protobuf_c_grpc__error_add_failure(&error, why);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	/* what the server said of the failure: a detail of the error, which frees it */
	if (c->grpc_details != NULL && status != PROTOBUF_C_ERROR_OK && why == NULL) {
		protobuf_c_error_add_detail(&error, &protobuf_c_grpc_status_key, c->grpc_details);
		c->grpc_details = NULL;
	}
#endif
	call_mark_done(&c->s, status, message);
	client_call_throttle_note(c->call, c, status);
	if ((status != PROTOBUF_C_ERROR_OK && client_call_retry(c->call, c, status, message)) ||
	    c->call->finished || (c->call->winner != NULL && c->call->winner != c)) {
		/* another attempt was made, or is under way, or won: this one's end is
		 * not the call's, and the program is told nothing of it */
		protobuf_c_error_clear(&error);
		return;
	}
	call_report_done_error(&c->s, status, message, &error);
	c->s.refs++;		/* `message` may be the call's */
	call_drained(&c->s);
	client_call_finish(c->call, c, status, message, &error);
	protobuf_c_error_clear(&error);	/* the details' list: the data is not ours */
	call_unref(&c->s);
}

static void
client_complete(CallAttempt *c, int status, const char *message)
{
	client_complete_fail(c, status, message, NULL);
}

/* An attempt received a response message, which has been checked: the call has
 * it, to give to the program now (in a stream) or with the status. */
static void
client_call_message(ClientCall *cc, CallAttempt *a, ProtobufCMessage *msg)
{
	if (!client_call_speaks(cc, a)) {
		protobuf_c_message_free_unpacked(msg, NULL);
		return;
	}
	cc->delivered = true;
	if (!(a->s.stream_flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING)) {
		/* the outcome waits for the status */
		cc->response = msg;
		return;
	}
	if (cc->responses != NULL)
		protobuf_c_push_stream_message(cc->responses, msg);
	protobuf_c_message_free_unpacked(msg, NULL);
}

static int
client_on_message(Stream *s_, size_t len, const uint8_t *data)
{
	CallAttempt *c = (CallAttempt *) s_;
	ProtobufCMessage *msg;

	if (c->s.done || c->call->cancelled)
		return 0;
	if (c->aborted || (c->call->winner != NULL && c->call->winner != c))
		return 0;	/* a loser's: another attempt has the call, and this one is being ended */
	if (!(c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) &&
	    c->call->delivered) {
		c->s.err_why = "a second response to a call that has one";
		return PROTOBUF_C_ERROR_INTERNAL;
	}
	msg = protobuf_c_message_unpack(c->s.method->output, NULL, len, data);
	if (msg == NULL) {
		c->s.err_why = "response message does not parse";
		return PROTOBUF_C_ERROR_INTERNAL;
	}
	call_note_received(len, &c->s);
	if (c->s.vresp != NULL) {
		ProtobufCGrpcValidationFailure f;

		if (protobuf_c_grpc__validators_run(c->s.vresp, msg, &f) != 0) {
			/* the server's response broke the rules: the call fails, with the words */
			free(c->s.val_msg);
			c->s.val_msg = f.message != NULL ? f.message : xstrdup("invalid response");
			free(f.status_details);
			protobuf_c_message_free_unpacked(msg, NULL);
			return f.status;
		}
	}
	client_call_message(c->call, c, msg);
	return 0;
}

static void
client_finish_from_trailers(CallAttempt *c)
{
	if (c->s.done)
		return;
	if (c->grpc_status < 0) {
		if (c->http_status != 200 && c->http_status != 0) {
			char text[32];
			snprintf(text, sizeof text, "HTTP %d", c->http_status);
			client_complete(c, status_from_http(c->http_status), text);
		} else {
			client_complete(c, PROTOBUF_C_ERROR_INTERNAL, "no grpc-status");
		}
		return;
	}
	client_complete(c, c->grpc_status, c->grpc_message);
	/* The server is done; if we are still sending, stop (the server may
	 * have answered without reading all the requests). */
	if (!c->s.out_finished && c->s.conn != NULL && !c->s.stream_gone) {
		c->s.out_finished = true;
		nghttp2_conn_shutdown_stream(ng_out(c->s.conn), 0, c->s.stream_id, 0);
	}
}

/* The consumer's methods of a client call's stream of requests, which the
 * application writes. Finishing it drops the reference it holds. */

static void call_cancel_with(CallAttempt *c, int code, const char *message);
static void attempt_cancel(CallAttempt *c);

static void
client_requests_message(ProtobufCPushStream *s, const ProtobufCMessage *msg)
{
	CallAttempt *c = s->consumer_data;
	unsigned write_flags = protobuf_c_grpc__take_write_flags();
	int rc;

	if (c->s.conn == NULL || c->s.stream_gone || c->s.out_finished || c->s.done ||
	    c->call->cancelled)
		return;			/* no longer wanted */
	if (c->s.vreq != NULL) {
		ProtobufCGrpcValidationFailure f;

		if (protobuf_c_grpc__validators_run(c->s.vreq, msg, &f) != 0) {
			/* the call ends with the validator's status; the writer is told by the
			 * cancel, which keeps the text: the call owns it */
			free(c->s.val_msg);
			c->s.val_msg = f.message != NULL ? f.message : xstrdup("invalid request");
			free(f.status_details);
			call_validation_failed(&c->s, false, f.status, c->s.val_msg);
			call_cancel_with(c, f.status, c->s.val_msg);
			return;
		}
	}
	/* a message left out in silence would look like a complete upload */
	rc = call_queue_message_flags(&c->s, msg, write_flags);
	if (rc == QUEUE_BUFFER_LIMIT)
		call_cancel_with(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				 "too much queued to send: the requests are not being held back");
	else if (rc != 0)
		call_cancel_with(c, PROTOBUF_C_ERROR_INTERNAL,
				 "cannot send request");
	else
		call_check_high_water(&c->s);
}

static void
client_requests_end(ProtobufCPushStream *s)
{
	CallAttempt *c = s->consumer_data;

	c->s.requests = NULL;
	if (c->s.conn != NULL && !c->s.stream_gone && !c->s.out_finished &&
	    !c->s.done && !c->call->cancelled)
		call_finish_output(&c->s);
}

/* The application gives up: the call is cancelled, never half-closed, and
 * ends with the error it gave. */
static void
client_requests_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	CallAttempt *c = s->consumer_data;

	c->s.requests = NULL;
	if (error == NULL || error->code == PROTOBUF_C_ERROR_OK) {
		attempt_cancel(c);
		return;
	}
	if (c->s.done || c->call->cancelled)
		return;
	c->call->cancel_text = error->message != NULL ? xstrdup(error->message)
						: NULL;
	call_cancel_with(c, error->code, c->call->cancel_text);
}

static void
client_requests_destroy(ProtobufCPushStream *s)
{
	call_unref(s->consumer_data);
}

static void
attempt_set_paused(CallAttempt *c, bool paused)
{
	c->paused = paused;
	if (!paused && c->held_credit > 0 && c->s.conn != NULL &&
	    !c->s.stream_gone && c->s.stream_id >= 0) {
		nghttp2_conn_extend_max_stream_offset(ng_out(c->s.conn),
						      c->s.stream_id,
						      c->held_credit);
		c->held_credit = 0;
	}
}

void
protobuf_c_grpc__call_set_paused(ClientCall *call, bool paused)
{
	CallAttempt *a;

	for (a = call->attempts; a != NULL; a = a->next_attempt)
		attempt_set_paused(a, paused);
}

/* The pause() and cancel() of a client's stream of responses. */
static void
client_responses_pause(ProtobufCPushStream *s, protobuf_c_boolean paused)
{
	attempt_set_paused(s->producer_data, paused != 0);
}

static void
client_responses_cancel(ProtobufCPushStream *s)
{
	attempt_cancel(s->producer_data);
}

/* ---- sending a client call's request ----
 *
 * The request is submitted to nghttp2 either at once, or, when the client has
 * call credentials, from their `done` function (which may be called before
 * `get` returns: then it all happens inside the invoke, as without
 * credentials). The headers of the call come from the CallAttempt, so that they
 * survive the wait. */

/* A header the credentials may supply: lower case, no pseudo-headers, nothing
 * that the library sets itself, and a value that fits on one line. */
static int
credential_header_ok(const ProtobufCGrpcHeader *h)
{
	const char *p;

	if (h->name == NULL || h->value == NULL || h->name[0] == 0 ||
	    h->name[0] == ':' || strncmp(h->name, "grpc-", 5) == 0 ||
	    strcmp(h->name, "content-type") == 0 || strcmp(h->name, "te") == 0 ||
	    strcmp(h->name, "user-agent") == 0)
		return 0;
	for (p = h->name; *p != 0; p++)
		if (*p <= ' ' || *p >= 127 || (*p >= 'A' && *p <= 'Z') || *p == ':')
			return 0;
	for (p = h->value; *p != 0; p++)
		if ((unsigned char) *p < ' ' && *p != '\t')
			return 0;
	return 1;
}

/* Submit the request with the extra headers, telling the server it has
 * `timeout_ms` (0: no deadline); returns the stream id or a negative nghttp2
 * error. */
static int64_t
client_submit(CallAttempt *c, uint64_t timeout_ms,
	      size_t n_extra, const ProtobufCGrpcHeader *extra)
{
	ProtobufCGrpcConn *conn = c->s.conn;
	nghttp2_nv small[16], *nva = small;
	size_t nnv = 0, i;
	char timeout_hdr[16], previous[16];
	nghttp2_data_reader dr;
	int64_t sid;

	if (n_extra + c->call->n_req_headers + 11 > sizeof small / sizeof small[0]) {
		nva = malloc((n_extra + c->call->n_req_headers + 11) * sizeof(*nva));
		if (nva == NULL)
			return NGHTTP2_ERR_NOMEM;
	}
	nva[nnv++] = nv_lit(":method", "POST");
	nva[nnv++] = nv_lit(":scheme", conn->scheme);
	nva[nnv++] = nv_lit(":path", c->req_path);
	nva[nnv++] = nv_lit(":authority", conn->authority);
	if (timeout_ms > 0) {
		/* the spec wants grpc-timeout right after the pseudo-headers */
		format_grpc_timeout(timeout_ms, timeout_hdr);
		nva[nnv++] = nv_lit("grpc-timeout", timeout_hdr);
	}
	nva[nnv++] = nv_lit("content-type", "application/grpc");
	nva[nnv++] = nv_lit("te", "trailers");
	nva[nnv++] = nv_lit("user-agent", conn->options.user_agent != NULL
			    ? conn->options.user_agent : "protobuf-c-grpc");
	if (c->s.out_comp != NULL)
		nva[nnv++] = nv_lit("grpc-encoding", c->s.out_comp->name);
	if (conn->accept_enc != NULL)
		nva[nnv++] = nv_lit("grpc-accept-encoding", conn->accept_enc);
	for (i = 0; i < n_extra; i++) {
		nghttp2_nv *nv = &nva[nnv++];

		nv->name = (const uint8_t *) extra[i].name;
		nv->namelen = strlen(extra[i].name);
		nv->value = (const uint8_t *) extra[i].value;
		nv->valuelen = strlen(extra[i].value);
		nv->flags = NGHTTP2_NV_FLAG_NEVER_INDEX;	/* both are copied */
	}
	if (c->call->n_started > 1) {	/* an attempt that is not the first */
		snprintf(previous, sizeof previous, "%u", c->call->n_started - 1);
		nva[nnv++] = nv_lit("grpc-previous-rpc-attempts", previous);
	}
	for (i = 0; i < c->call->n_req_headers; i++) {	/* the call's own */
		nghttp2_nv *nv = &nva[nnv++];

		nv->name = (const uint8_t *) c->call->req_headers[i].name;
		nv->namelen = strlen(c->call->req_headers[i].name);
		nv->value = (const uint8_t *) c->call->req_headers[i].value;
		nv->valuelen = strlen(c->call->req_headers[i].value);
		nv->flags = NGHTTP2_NV_FLAG_NEVER_INDEX;
	}
	dr.read_data = read_data_cb;
	sid = nghttp2_conn_submit_request(ng_out(conn), nva, nnv, &dr, c);
	if (nva != small)
		free(nva);
	if (sid >= 0)
		conn->n_open++;
	return sid;
}

/* The call cannot be sent. If the stream's reference is still held, `drop` it:
 * the invoke does that itself when this is called from inside it. */
static void
client_fail_unsent(CallAttempt *c, int status, const char *message, int drop)
{
	int had_stream_ref = !c->s.stream_gone;

	if (status == PROTOBUF_C_ERROR_UNAVAILABLE)
		c->unprocessed = PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT;
	c->s.stream_gone = true;		/* there never was a stream */
	client_complete(c, status, message);
	if (drop && had_stream_ref)
		call_unref(&c->s);
}

/* May a request be submitted now? Not if some wait for their turn, or the server allows no more streams (until
 * its SETTINGS say otherwise a client assumes 100). */
static bool
conn_has_stream_slot(ProtobufCGrpcConn *conn)
{
	if (conn->sq_head != NULL || nghttp2_conn_get_streams_left(conn->ng) == 0)
		return false;
	/* nothing has been read from the server yet, so its SETTINGS have not: it may allow fewer than we
	 * would send, and a stream over its limit is refused */
	return conn->bytes_in > 0 || conn->n_open < STREAMS_BEFORE_SETTINGS;
}

/* The attempt waits for a stream: at the end of the queue, with the headers of its credentials (copied). False
 * if there is no memory for that. The attempt's own reference is the queue's, as it is a stream's. */
static bool
client_queue_for_stream(CallAttempt *c, size_t n_headers, const ProtobufCGrpcHeader *headers)
{
	ProtobufCGrpcConn *conn = c->s.conn;

	if (n_headers > 0) {
		bool nomem;

		c->q_headers = protobuf_c_grpc__headers_copy(n_headers, headers, &nomem);
		if (nomem)
			return false;
		c->q_n_headers = n_headers;
	}
	c->queued = true;
	c->sq_next = NULL;
	c->sq_prev = conn->sq_tail;
	if (conn->sq_tail != NULL)
		conn->sq_tail->sq_next = c;
	else
		conn->sq_head = c;
	conn->sq_tail = c;
	return true;
}

/* Streams have ended, or the server has allowed more: submit the attempts that wait, oldest first, for as many
 * as there is room. Not from inside the HTTP/2 library's callbacks. */
static void
conn_drain_stream_queue(ProtobufCGrpcConn *conn)
{
	bool submitted = false;
	CallAttempt *c;

	while ((c = conn->sq_head) != NULL && conn->ng != NULL && conn->drain == DRAIN_NONE &&
	       nghttp2_conn_get_streams_left(conn->ng) > 0 &&
	       (conn->bytes_in > 0 || conn->n_open < STREAMS_BEFORE_SETTINGS)) {
		ProtobufCGrpcHeader *headers = c->q_headers;
		size_t n_headers = c->q_n_headers;
		uint64_t left_ms = 0;
		int64_t sid;

		c->s.refs++;			/* its end may drop the others */
		c->q_headers = NULL;		/* the submit's now */
		c->q_n_headers = 0;
		attempt_unqueue(c);
		if (c->s.done) {
			/* (it is not here if it is over) */
		} else if (c->call->cancelled || c->aborted) {
			client_fail_unsent(c, c->aborted ? c->abort_code : PROTOBUF_C_ERROR_CANCELLED,
					   c->aborted ? c->abort_message : "cancelled", 1);
		} else if (!client_call_time_left_ms(c->call, now_ns(), &left_ms)) {
			client_fail_unsent(c, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, "deadline exceeded", 1);
		} else {
			sid = client_submit(c, left_ms, n_headers, headers);
			if (sid < 0) {
				client_fail_unsent(c, PROTOBUF_C_ERROR_UNAVAILABLE, nghttp2_strerror((int) sid), 1);
			} else {
				c->s.stream_id = sid;
				submitted = true;
			}
		}
		free(headers);
		call_unref(&c->s);
	}
	if (submitted)
		conn_note_streams(conn);
}

/* What the credentials call. */
static void
client_credentials_done(void *data, ProtobufCErrorCode status, const char *message,
			size_t n_headers, const ProtobufCGrpcHeader *headers)
{
	CallAttempt *c = data;
	int fast = c->cred_state == CRED_CHECKING;
	size_t i;
	int64_t sid;
	uint64_t timeout_ms = 0;

	if (!fast && c->cred_state != CRED_PENDING)
		return;				/* answered twice: ignore */
	c->cred_state = CRED_DONE;
	if (c->s.done || c->call->cancelled || c->s.conn == NULL)
		goto out;		/* nobody is waiting any more */
	if (status == PROTOBUF_C_ERROR_OK) {
		for (i = 0; i < n_headers; i++)
			if (!credential_header_ok(&headers[i])) {
				status = PROTOBUF_C_ERROR_INTERNAL;
				message = "invalid credentials header";
				break;
			}
	}
	if (status != PROTOBUF_C_ERROR_OK) {
		client_fail_unsent(c, status,
				   message != NULL ? message : "credentials failed",
				   !fast);
		goto out;
	}
	/* The wait counts against the deadline. It may have passed without
	 * handle_expiry() having run yet: then the call must not reach the server. */
	if (!client_call_time_left_ms(c->call, now_ns(), &timeout_ms)) {
		client_fail_unsent(c, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED,
				   "deadline exceeded", !fast);
		goto out;
	}
	if (!conn_has_stream_slot(c->s.conn)) {
		/* no stream to be had now: it waits, with the headers that the credentials gave */
		if (!client_queue_for_stream(c, n_headers, headers))
			client_fail_unsent(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory", !fast);
		goto out;
	}
	sid = client_submit(c, timeout_ms, n_headers, headers);
	if (sid < 0) {
		client_fail_unsent(c, PROTOBUF_C_ERROR_UNAVAILABLE,
				   nghttp2_strerror((int) sid), !fast);
		goto out;
	}
	c->s.stream_id = sid;
	conn_note_streams(c->s.conn);
out:
	if (!fast)
		call_unref(&c->s);			/* the reference it was waiting with */
}

void
protobuf_c_grpc__tell_begin(const ProtobufCGrpc__Target *t, int64_t call_id,
			     const ProtobufCSvcMethodDescriptor *method)
{
	ProtobufCGrpcAuthCallInfo auth;
	ProtobufCGrpcBeginCallInfo info = { sizeof info, call_id, &auth };

	memset(&auth, 0, sizeof auth);
	auth.struct_size = sizeof auth;
	auth.service = t->handle->descriptor;
	auth.method = method;
	auth.call_id = call_id;
	t->begin_call(&info, t->begin_data);
}

int64_t
protobuf_c_grpc_conn_call_next_id(const ProtobufCGrpcConn *conn)
{
	return conn != NULL ? conn->last_call_id + 1 : 0;
}

/* An ID for a new call. */
static int64_t
new_call_id(const ProtobufCGrpc__Target *t)
{
	if (t->client != NULL)
		return protobuf_c_grpc__client_new_call_id(t->client);
	return ++((ClientService *) t->handle)->conn->last_call_id;
}

void
protobuf_c_grpc__refuse_requests(ProtobufCPushStream *requests)
{
	if (requests == NULL)
		return;
	protobuf_c_push_stream_discard(requests);
	protobuf_c_push_stream_cancel(requests);
}

void
protobuf_c_grpc__fail_unstarted_why(const ProtobufCGrpc__Target *t,
				     ProtobufCGrpcCallDoneFunc on_call_done,
				     void *user_data,
				     const ProtobufCSvcMethodDescriptor *method,
				     const ProtobufCAsyncInvokeData *data,
				     int code, const char *message,
				     const ProtobufCGrpc__Failure *why)
{
	ProtobufCError error;
	/* a call that fails as unavailable never reached a server */
	int unprocessed = code == PROTOBUF_C_ERROR_UNAVAILABLE && !t->cancelled
		? PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT : PROTOBUF_C_GRPC_PROCESSED;

	if (t->call_id == 0) {
		/* every call takes an ID, wanted or not: see _client_call_next_id() */
		int64_t id = new_call_id(t);

		if (t->begin_call != NULL)
			protobuf_c_grpc__tell_begin(t, id, method);
	}
	if (t->cancelled) {
		code = PROTOBUF_C_ERROR_CANCELLED;
		message = "cancelled";
	}
	protobuf_c_error_init(&error);
	error.code = (ProtobufCErrorCode) code;
	error.message = message;
	if (why != NULL && !t->cancelled)
		protobuf_c_grpc__error_add_failure(&error, why);
	if (on_call_done != NULL)
		protobuf_c_grpc__call_done(on_call_done, method, code, message,
					    &error, unprocessed, user_data);
	if (data->responses != NULL)
		protobuf_c_push_stream_error(data->responses, &error);
	else if (data->closure != NULL)
		data->closure(NULL, &error, data->closure_data);
	if (t->status_func != NULL)
		protobuf_c_grpc__tell_status(t->status_func, code, message, &error,
					      unprocessed, t->status_data);
	protobuf_c_error_clear(&error);
}

void
protobuf_c_grpc__fail_unstarted(const ProtobufCGrpc__Target *t,
				 ProtobufCGrpcCallDoneFunc on_call_done,
				 void *user_data,
				 const ProtobufCSvcMethodDescriptor *method,
				 const ProtobufCAsyncInvokeData *data,
				 int code, const char *message)
{
	protobuf_c_grpc__fail_unstarted_why(t, on_call_done, user_data, method,
					     data, code, message, NULL);
}

static void
client_call_cancel(ClientCall *cc, int code, const char *message)
{
	CallAttempt *a;
	bool live = false;

	if (cc->waiting) {
		/* the wait ends the call, from the loop: no callback runs from in here */
		if (!cc->cancelled && !cc->finished) {
			ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

			cc->cancelled = true;
			cc->cancel_code = code;
			cc->cancel_message = message;
			io->timer_start(io, cc->timer, 0);
		}
		return;
	}
	for (a = cc->attempts; a != NULL; a = a->next_attempt)
		if (!a->s.done && a->s.conn != NULL)
			live = true;
	if (!live || cc->cancelled || cc->finished)
		return;
	/* handle_expiry() finishes the job, so that no callback runs from in
	 * here: make each attempt due at once */
	cc->cancelled = true;
	cc->cancel_code = code;
	cc->cancel_message = message;
	cc->deadline_ns = 1;
	if (cc->hedge_running) {
		ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

		io->timer_stop(io, cc->timer);
		cc->hedge_running = false;
		client_call_unref(cc);	/* the timer's: the attempts hold the call */
	}
	for (a = cc->attempts; a != NULL; a = a->next_attempt)
		if (!a->s.done && a->s.conn != NULL) {
			a->s.deadline_ns = 1;
			(void) ng_out(a->s.conn);	/* have the connection looked at */
		}
}

/* End one attempt, and not the call: the loop completes it with `code`, as
 * handle_expiry() does a cancelled one, so that no callback runs from in here.
 * What the call does of that is for it to say: it is told of the end like any. */
static void
client_attempt_abort(CallAttempt *a, int code, const char *message)
{
	if (a->s.done || a->aborted || a->s.conn == NULL)
		return;
	a->aborted = true;
	a->abort_code = code;
	a->abort_message = message;
	a->s.deadline_ns = 1;
	(void) ng_out(a->s.conn);		/* have the connection looked at */
}

static void
call_cancel_with(CallAttempt *c, int code, const char *message)
{
	client_call_cancel(c->call, code, message);
}

static void
attempt_cancel(CallAttempt *c)
{
	call_cancel_with(c, PROTOBUF_C_ERROR_CANCELLED, "cancelled");
}

void
protobuf_c_grpc__call_cancel(ClientCall *call)
{
	client_call_cancel(call, PROTOBUF_C_ERROR_CANCELLED, "cancelled");
}

void
protobuf_c_grpc__conn_set_accept_state(ProtobufCGrpcConn *conn,
					ProtobufCGrpc__AcceptState *state)
{
	conn->accept = state;
}

void
protobuf_c_grpc__conn_set_ids(ProtobufCGrpcConn *conn,
			       ProtobufCGrpc__IdMap *ids)
{
	conn->ids = ids;
}

void
protobuf_c_grpc_conn_call_cancel(ProtobufCGrpcConn *conn, int64_t call_id)
{
	ClientCall *call;

	if (conn == NULL)
		return;
	call = protobuf_c_grpc__idmap_get(conn->ids, call_id);
	if (call != NULL)
		protobuf_c_grpc__call_cancel(call);
}

/* Send an attempt whose request is queued, once its credentials are in. It may
 * end the attempt (and drop its reference) if it cannot. */
static void
client_attempt_send(CallAttempt *c, ClientService *cs, uint64_t timeout_ms)
{
	ProtobufCGrpcConn *conn = c->s.conn;
	const ProtobufCSvcDescriptor *d = cs->base.descriptor;
	const ProtobufCSvcMethodDescriptor *m = c->s.method;
	ProtobufCGrpcCallCredentials *creds;
	int64_t sid;

	creds = cs->client != NULL ? protobuf_c_grpc__client_credentials(cs->client)
				   : NULL;
	if (c->call->cancelled) {
		/* from begin_call: nothing is sent; the loop completes it */
	} else if (creds == NULL && !conn_has_stream_slot(conn)) {
		/* the server allows no more streams now: this one waits for one */
		if (!client_queue_for_stream(c, 0, NULL)) {
			c->s.stream_gone = true;
			client_complete(c, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			call_unref(&c->s);
		}
	} else if (creds == NULL) {
		sid = client_submit(c, timeout_ms, 0, NULL);
		if (sid < 0) {
			c->s.stream_gone = true;
			c->unprocessed = PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT;
			client_complete(c, PROTOBUF_C_ERROR_UNAVAILABLE,
					nghttp2_strerror((int) sid));
			call_unref(&c->s);
			return;
		}
		c->s.stream_id = sid;
		conn_note_streams(conn);
	} else {
		ProtobufCGrpcAuthCallInfo info;

		memset(&info, 0, sizeof info);
		info.struct_size = sizeof info;
		info.service = d;
		info.method = m;
		info.call_id = c->s.call_id;
		c->cred_state = CRED_CHECKING;
		creds->get(creds, protobuf_c_grpc__client_io(cs->client), &info,
			   client_credentials_done, c);
		if (c->cred_state == CRED_CHECKING) {
			/* not answered yet: the call waits, with a reference
			 * for the answer to drop */
			c->cred_state = CRED_PENDING;
			c->s.refs++;
		} else if (c->s.done) {
			/* answered at once, with a failure: reported by now */
			call_unref(&c->s);
		}
	}
}

/* A uniform number from 0 to `max`. Only for spreading out retries. */
static uint64_t
random_share(uint64_t max)
{
	if (max == 0)
		return 0;
	return (uint64_t) (((double) rand() / ((double) RAND_MAX + 1.0)) * (double) (max + 1));
}

/* Make an attempt of the call now, on the connection that the client has, from
 * the request that the call keeps. False if there is none to make it on or no
 * time left: nothing has been made then. */
static bool
client_call_start_attempt(ClientCall *cc)
{
	ClientService *cs = cc->service;
	const ProtobufCSvcDescriptor *d = cs->base.descriptor;
	ProtobufCGrpcConn *conn;
	ProtobufCGrpcObservers *obs;
	CallAttempt *n;
	uint64_t left_ms;

	if (cc->request == NULL || cc->path == NULL)
		return false;
	if (!client_call_time_left_ms(cc, now_ns(), &left_ms))
		return false;
	conn = cs->client ? protobuf_c_grpc__client_acquire_conn(cs->client) : cs->conn;
	if (conn == NULL || conn->ng == NULL || conn->drain != DRAIN_NONE)
		return false;		/* nowhere to go */
	n = attempt_new(conn, cc);
	if (n == NULL)
		return false;
	n->req_path = xstrdup(cc->path);
	if (n->req_path == NULL) {
		n->s.stream_gone = true;
		call_mark_done(&n->s, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		call_unref(&n->s);
		return false;
	}
	obs = cs->client ? protobuf_c_grpc__client_obs(cs->client) : conn->obs;
	n->s.call_id = cc->call_id;
	call_count_start(&n->s, obs, d, cc->method_index, cc->n_req_headers, cc->req_headers);
	call_hook_begin(&n->s, d);
	n->s.method = cc->method;
	n->s.method_index = cc->method_index;
	n->s.vreq = cc->vreq;
	n->s.vresp = cc->vresp;
	n->s.stream_flags = cc->stream_flags;
	n->s.out_comp = choose_compressor(conn, cc->compression, conn->accept->known,
					conn->accept->mask);
	n->s.deadline_ns = cc->deadline_ns;
	if (call_queue_packed(&n->s, cc->request_len, cc->request) != 0) {
		n->s.stream_gone = true;
		client_complete(n, PROTOBUF_C_ERROR_INTERNAL, "cannot send request");
		call_unref(&n->s);
		return true;
	}
	n->s.out_finished = true;		/* one request: no more is queued */
	if (cc->paused)
		attempt_set_paused(n, true);
	client_attempt_send(n, cs, left_ms);
	return true;
}

/* An attempt of the call ended with `status`: it counts for the client's retry
 * throttling, if it is on, by whether the policy lists the status. */
static void
client_call_throttle_note(ClientCall *cc, const CallAttempt *a, int status)
{
	const ProtobufCGrpcRetryPolicyOptions *o;

	if (cc->policy == NULL || cc->service->client == NULL || cc->cancelled || a->aborted ||
	    a->unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED ||
	    (cc->wait_for_ready && a->unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT))
		return;
	o = protobuf_c_grpc_retry_policy_get_options(cc->policy);
	if (status == PROTOBUF_C_ERROR_OK)
		protobuf_c_grpc__client_throttle_success(cc->service->client);
	else if (status > 0 && status <= PROTOBUF_C_ERROR_UNAUTHENTICATED &&
		 (o->retryable_codes & PROTOBUF_C_GRPC_RETRY_CODE(status)) != 0)
		protobuf_c_grpc__client_throttle_failure(cc->service->client);
}

/* How many attempts of the call have not ended. */
static unsigned
client_call_live_attempts(const ClientCall *cc)
{
	const CallAttempt *a;
	unsigned n = 0;

	for (a = cc->attempts; a != NULL; a = a->next_attempt)
		n += !a->s.done;
	return n;
}

/* Would the policy have the call try again after a wait, if an attempt ended
 * with `status`? `counted`: the attempt has been counted by the throttle
 * already (else it is told what it will be, once it is). */
static bool
client_call_retries_after(const ClientCall *cc, int status, bool counted)
{
	const ProtobufCGrpcRetryPolicyOptions *o;

	if (cc->policy == NULL || cc->request == NULL || cc->cancelled || cc->finished ||
	    cc->winner != NULL || cc->service->client == NULL)
		return false;
	o = protobuf_c_grpc_retry_policy_get_options(cc->policy);
	if (o->transparent_only)
		return false;
	if (!(status > 0 && status <= PROTOBUF_C_ERROR_UNAUTHENTICATED &&
	      (o->retryable_codes & PROTOBUF_C_GRPC_RETRY_CODE(status)) != 0))
		return false;
	if (o->allow_hedging) {
		/* the call goes on with the attempts that are under way, or one more */
		unsigned live = client_call_live_attempts(cc) - (counted ? 0 : 1);

		if (live > 0)
			return true;
	} else if (cc->attempts_made >= o->max_attempts) {
		return false;
	}
	if (o->allow_hedging && cc->attempts_made >= o->max_attempts)
		return false;
	return counted ? protobuf_c_grpc__client_throttle_allows(cc->service->client)
		       : protobuf_c_grpc__client_throttle_would_allow_after_failure(
				cc->service->client);
}

static void client_call_wait_over(void *data);

/* Hedging: (re)start the delay to the next attempt, if the policy has one more. */
static void
client_call_hedge_schedule(ClientCall *cc)
{
	const ProtobufCGrpcRetryPolicyOptions *o = protobuf_c_grpc_retry_policy_get_options(cc->policy);
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

	if (cc->finished || cc->winner != NULL || cc->cancelled || cc->attempts_made >= o->max_attempts)
		return;
	if (cc->timer == NULL)
		cc->timer = io->timer_new(io, client_call_wait_over, cc);
	if (cc->timer == NULL)
		return;
	if (!cc->hedge_running) {
		cc->hedge_running = true;
		cc->refs++;		/* the timer's, until it runs or the call is committed */
	}
	io->timer_start(io, cc->timer, o->hedging_delay_ms);
}

/* Make one more attempt of a hedged call now. False if there is none to make:
 * the policy has no more, or the throttle holds them back, or there is nowhere
 * to make it. */
static bool
client_call_hedge_now(ClientCall *cc)
{
	const ProtobufCGrpcRetryPolicyOptions *o = protobuf_c_grpc_retry_policy_get_options(cc->policy);

	if (cc->finished || cc->winner != NULL || cc->cancelled ||
	    cc->attempts_made >= o->max_attempts ||
	    !protobuf_c_grpc__client_throttle_allows(cc->service->client))
		return false;
	if (!client_call_start_attempt(cc))
		return false;
	cc->attempts_made++;
	cc->n_hedges++;
	client_call_emit_retry(cc, PROTOBUF_C_GRPC_RETRY_REASON_HEDGE, cc->n_started, 0, 0, NULL);
	return true;
}

/* The first attempt of a call that may hedge has been made: the others follow,
 * all at once if the delay is 0, else one after another. */
static void
client_call_hedge_begin(ClientCall *cc)
{
	const ProtobufCGrpcRetryPolicyOptions *o;

	if (cc->policy == NULL || cc->request == NULL || cc->service->client == NULL)
		return;
	o = protobuf_c_grpc_retry_policy_get_options(cc->policy);
	if (!o->allow_hedging || o->max_attempts < 2)
		return;
	if (o->hedging_delay_ms == 0) {
		while (client_call_hedge_now(cc))
			;
	} else {
		client_call_hedge_schedule(cc);
	}
}

/* The delay has passed with no attempt committed to: make the next. */
static void
client_call_hedge_fire(ClientCall *cc)
{
	cc->hedge_running = false;
	if (client_call_hedge_now(cc))
		client_call_hedge_schedule(cc);
	client_call_unref(cc);		/* the timer's */
}

/* End a call that has no attempt, because it was waiting to make one. */
static void
client_call_end(ClientCall *cc, int status, const char *message, int unprocessed)
{
	const ProtobufCGrpcConnOptions *o;
	ProtobufCError error;

	if (cc->finished)
		return;
	cc->last_unprocessed = unprocessed;
	protobuf_c_error_init(&error);
	error.code = (ProtobufCErrorCode) status;
	error.message = message;
	o = protobuf_c_grpc__client_options(cc->service->client);
	if (o != NULL && o->on_call_done != NULL)
		protobuf_c_grpc__call_done(o->on_call_done, cc->method, status, message,
					    &error, unprocessed, o->user_data);
	client_call_finish(cc, NULL, status, message, &error);
}

/* ---- wait for ready ---- */

static void
client_call_park_link(ClientCall *cc)
{
	ClientCall **l = protobuf_c_grpc__client_parked(cc->service->client);

	cc->park_prev = l[1];
	cc->park_next = NULL;
	if (l[1] != NULL)
		l[1]->park_next = cc;
	else
		l[0] = cc;
	l[1] = cc;
}

static void
client_call_park_unlink(ClientCall *cc)
{
	ClientCall **l = protobuf_c_grpc__client_parked(cc->service->client);

	if (cc->park_prev != NULL)
		cc->park_prev->park_next = cc->park_next;
	else
		l[0] = cc->park_next;
	if (cc->park_next != NULL)
		cc->park_next->park_prev = cc->park_prev;
	else
		l[1] = cc->park_prev;
	cc->park_next = cc->park_prev = NULL;
}

/* Hold a call that has no connection to make an attempt on, until there is one, or its time is up, or it is
 * cancelled, or the client is freed (`code`, `why` and `unprocessed` are how it ends then). False, and nothing
 * is changed, if it cannot (no timer). The call needs a reference of its own for this. */
static bool
client_call_park(ClientCall *cc, int code, const char *why, int unprocessed)
{
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);
	uint64_t left_ms;
	char *copy;

	if (cc->parked)
		return true;
	if (cc->timer == NULL)
		cc->timer = io->timer_new(io, client_call_wait_over, cc);
	if (cc->timer == NULL)
		return false;
	copy = why != NULL ? xstrdup(why) : NULL;
	free(cc->last_message);
	cc->last_message = copy;
	cc->last_code = code;
	cc->last_unprocessed = unprocessed;
	cc->waiting = true;
	cc->parked = true;
	cc->refs++;			/* the park's, until it makes an attempt or ends */
	client_call_park_link(cc);
	client_call_emit_retry(cc, PROTOBUF_C_GRPC_RETRY_REASON_WAIT_FOR_READY, cc->n_started + 1, 0, code, why);
	protobuf_c_grpc__client_schedule_wake(cc->service->client);
	if (!client_call_time_left_ms(cc, now_ns(), &left_ms))
		io->timer_start(io, cc->timer, 0);	/* its time is up already (or it was cancelled): from the loop */
	else if (cc->deadline_ns != 0)
		io->timer_start(io, cc->timer, left_ms);
	return true;
}

/* It leaves the list, to make an attempt or to end; the park's reference is the caller's to drop. */
static void
client_call_unpark(ClientCall *cc)
{
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc__client_io(cc->service->client);

	client_call_park_unlink(cc);
	cc->parked = false;
	cc->waiting = false;
	io->timer_stop(io, cc->timer);
}

/* The deadline of a parked call has come, or it was cancelled. */
static void
client_call_park_fire(ClientCall *cc)
{
	client_call_unpark(cc);
	if (cc->cancelled) {
		client_call_end(cc, cc->cancel_code, cc->cancel_message, PROTOBUF_C_GRPC_PROCESSED);
	} else {
		char text[600];

		snprintf(text, sizeof text, "deadline exceeded while waiting for a connection%s%s",
			 cc->last_message != NULL ? ": " : "", cc->last_message != NULL ? cc->last_message : "");
		client_call_end(cc, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED, text, PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT);
	}
	client_call_unref(cc);		/* the park's */
}

/* The connections changed, and calls are waiting for one: make the first attempt of each, oldest first, while
 * there is a connection to make it on. */
void
protobuf_c_grpc__client_wake_parked(ProtobufCGrpcClient *client)
{
	ClientCall **l = protobuf_c_grpc__client_parked(client);
	ClientCall *cc;
	size_t n = 0;

	for (cc = l[0]; cc != NULL; cc = cc->park_next)
		n++;
	/* (a call that ends at once with nothing sent parks again, at the end: there are at most `n` turns) */
	while (n-- > 0 && (cc = l[0]) != NULL) {
		ProtobufCGrpcConn *conn = protobuf_c_grpc__client_acquire_conn(client);
		uint64_t left_ms;

		if (!cc->cancelled && (conn == NULL || conn->ng == NULL || conn->drain != DRAIN_NONE))
			break;			/* nowhere yet: the next change tells */
		cc->refs++;		/* the attempt may end the call, and the program may free the client */
		client_call_unpark(cc);
		if (cc->cancelled) {
			client_call_end(cc, cc->cancel_code, cc->cancel_message, PROTOBUF_C_GRPC_PROCESSED);
		} else if (client_call_start_attempt(cc)) {
			if (cc->policy != NULL)
				cc->attempts_made++;
			if (!cc->finished)
				client_call_hedge_begin(cc);
		} else if (!client_call_time_left_ms(cc, now_ns(), &left_ms)) {
			client_call_end(cc, PROTOBUF_C_ERROR_DEADLINE_EXCEEDED,
					"deadline exceeded while waiting for a connection",
					PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT);
		} else if (!client_call_park(cc, cc->last_code, cc->last_message, cc->last_unprocessed)) {
			client_call_end(cc, cc->last_code, cc->last_message, cc->last_unprocessed);
		}
		client_call_unref(cc);	/* the park's */
		client_call_unref(cc);	/* ours */
	}
}

/* The wait is over: make the next attempt, or end the call as it ended (or as
 * the program cancelled it, meanwhile). */
static void
client_call_wait_over(void *data)
{
	ClientCall *cc = data;

	if (cc->parked) {
		client_call_park_fire(cc);
		return;
	}
	if (cc->hedge_running) {
		client_call_hedge_fire(cc);
		return;
	}
	cc->waiting = false;
	if (cc->wait_started_ns != 0) {		/* time with no attempt under way */
		cc->retry_delay_ns += now_ns() - cc->wait_started_ns;
		cc->wait_started_ns = 0;
	}
	if (cc->cancelled)
		client_call_end(cc, cc->cancel_code, cc->cancel_message,
				PROTOBUF_C_GRPC_PROCESSED);
	else if (client_call_start_attempt(cc)) {
		cc->attempts_made++;
		cc->n_retries++;
	} else
		client_call_end(cc, cc->last_code, cc->last_message, cc->last_unprocessed);
	client_call_unref(cc);		/* the timer's */
}

bool
protobuf_c_grpc__call_is_waiting(const ClientCall *cc)
{
	return cc->waiting;
}

/* Called as the client is freed, for a call that is waiting: it will not make
 * another attempt, and ends as the last did. */
void
protobuf_c_grpc__call_abandon_wait(ClientCall *cc)
{
	ProtobufCGrpcIoSystem *io;

	if (!cc->waiting)
		return;
	io = protobuf_c_grpc__client_io(cc->service->client);
	io->timer_stop(io, cc->timer);
	cc->waiting = false;
	if (cc->parked) {
		client_call_park_unlink(cc);
		cc->parked = false;
	}
	cc->refs++;			/* the callbacks may drop the program's */
	client_call_end(cc, cc->last_code, cc->last_message, cc->last_unprocessed);
	client_call_unref(cc);		/* the timer's */
	client_call_unref(cc);
}

/* The attempt `a` ended with `status` and the call is not committed to any. If
 * the policy has the call try again, do so: the server refused the attempt
 * (which says that it processed nothing), at once and only once; or the status
 * is one that the policy lists, after a wait. True if that is so: the call is
 * then not over with this attempt, and the program is told nothing of it. */
static bool
client_call_retry(ClientCall *cc, CallAttempt *a, int status, const char *message)
{
	ClientService *cs = cc->service;
	const ProtobufCGrpcRetryPolicyOptions *o;
	ProtobufCGrpcIoSystem *io;
	uint64_t left_ms, delay;

	if (cc->wait_for_ready && a->unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT && !cc->parked &&
	    cc->request != NULL && !cc->cancelled && !cc->finished && cc->winner == NULL &&
	    client_call_live_attempts(cc) == 0 &&
	    client_call_time_left_ms(cc, now_ns(), &left_ms)) {
		/* it never left the client: it waits for a connection, and this was not an attempt: not
		 * for the policy, and not for the number of the next one (which the server is told of) */
		if (cc->n_started > 0)
			cc->n_started--;
		if (client_call_park(cc, status, message, PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT)) {
			if (cc->policy != NULL && cc->attempts_made > 0)
				cc->attempts_made--;
			return true;
		}
		cc->n_started++;
	}
	if (cc->policy == NULL || cc->request == NULL || cc->cancelled || cc->finished ||
	    cc->winner != NULL)
		return false;
	o = protobuf_c_grpc_retry_policy_get_options(cc->policy);
	if (a->unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED) {
		if (cc->transparent_retries < 1) {
			cc->transparent_retries++;
			if (client_call_start_attempt(cc)) {
				cc->n_transparent++;
				client_call_emit_retry(cc, PROTOBUF_C_GRPC_RETRY_REASON_TRANSPARENT, cc->n_started, 0,
						       status, message);
				return true;
			}
		}
		/* a hedged call has its other attempts to go on with */
		return o->allow_hedging && client_call_live_attempts(cc) > 0;
	}
	if (o->allow_hedging) {
		/* a status that the policy lists is not the call's end: the next attempt is
		 * made at once, and the delay to the one after it starts again; or, if
		 * there is no next, the call goes on with those that are under way */
		if (!(status > 0 && status <= PROTOBUF_C_ERROR_UNAUTHENTICATED &&
		      (o->retryable_codes & PROTOBUF_C_GRPC_RETRY_CODE(status)) != 0))
			return false;
		if (client_call_hedge_now(cc)) {
			client_call_hedge_schedule(cc);
			return true;
		}
		return client_call_live_attempts(cc) > 0;
	}
	if (!client_call_retries_after(cc, status, true))
		return false;
	if (!client_call_time_left_ms(cc, now_ns(), &left_ms))
		return false;
	/* the wait is a random share of the backoff, which then grows */
	if (cc->backoff_ms == 0)
		cc->backoff_ms = o->initial_backoff_ms;
	delay = random_share(cc->backoff_ms);
	if (left_ms != 0 && delay >= left_ms)
		return false;		/* there would be no time to try again */
	cc->backoff_ms = (uint64_t) ((double) cc->backoff_ms * o->backoff_multiplier);
	if (cc->backoff_ms > o->max_backoff_ms)
		cc->backoff_ms = o->max_backoff_ms;
	io = protobuf_c_grpc__client_io(cs->client);
	if (cc->timer == NULL)
		cc->timer = io->timer_new(io, client_call_wait_over, cc);
	if (cc->timer == NULL)
		return false;
	free(cc->last_message);
	cc->last_message = message != NULL ? xstrdup(message) : NULL;
	cc->last_code = status;
	cc->last_unprocessed = a->unprocessed;
	cc->waiting = true;
	cc->refs++;			/* the timer's, until it runs */
	cc->wait_started_ns = now_ns();
	io->timer_start(io, cc->timer, delay);
	client_call_emit_retry(cc, PROTOBUF_C_GRPC_RETRY_REASON_RETRY, cc->n_started + 1,
			       delay * UINT64_C(1000000), status, message);
	return true;
}

/* the responses of a call that has no attempt yet (or has more than one): its cancel and pause are the call's */
static void
client_call_responses_pause(ProtobufCPushStream *st, protobuf_c_boolean paused)
{
	ClientCall *cc = st->producer_data;
	CallAttempt *a;

	cc->paused = paused != 0;
	for (a = cc->attempts; a != NULL; a = a->next_attempt)
		if (!a->s.done)
			attempt_set_paused(a, paused != 0);
}

static void
client_call_responses_cancel(ProtobufCPushStream *st)
{
	client_call_cancel(st->producer_data, PROTOBUF_C_ERROR_CANCELLED, "cancelled");
}

/* Is the call to wait for a connection? The caller's say counts first, then the method's, then the service's. */
static bool
client_wait_for_ready(const ProtobufCGrpc__Target *t, const ClientService *cs, unsigned index)
{
	ProtobufCGrpcWaitForReady w = t->wait_for_ready;

	if (w == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT && cs->method_wait_for_ready != NULL &&
	    index < cs->base.descriptor->n_methods)
		w = cs->method_wait_for_ready[index];
	if (w == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT)
		w = cs->wait_for_ready;
	return w == PROTOBUF_C_GRPC_WAIT_FOR_READY_YES;
}

/* A call that waits for a connection, and has none: made as a call is, but with no attempt, which the first
 * connection to come will make. False (nothing is changed) if it cannot be: the call then fails as it does
 * without wait for ready. */
static bool
client_invoke_park(const ProtobufCGrpc__Target *t, const ProtobufCAsyncInvokeData *data, ClientService *cs,
		   unsigned index, uint64_t timeout_ms, const char *why, ProtobufCGrpcObservers *obs, bool foreign)
{
	const ProtobufCSvcDescriptor *d = cs->base.descriptor;
	const ProtobufCSvcMethodDescriptor *m = &d->methods[index];
	const char *prefix = cs->path;
	size_t plen = (prefix != NULL ? strlen(prefix) : strlen(d->name) + 1) + strlen(m->name) + 2;
	size_t len = protobuf_c_message_get_packed_size(data->input);
	ProtobufCGrpcRetryPolicy *policy = t->retry != NULL ? t->retry
		: protobuf_c_grpc_client_service_retry_policy(&cs->base, index);
	ClientCall *cc = calloc(1, sizeof *cc);
	uint8_t *bytes = malloc(len ? len : 1);
	char *path = malloc(plen);

	if (cc == NULL || bytes == NULL || path == NULL) {
		free(cc);
		free(bytes);
		free(path);
		return false;
	}
	if (prefix != NULL)
		snprintf(path, plen, "%s/%s", prefix, m->name);
	else
		snprintf(path, plen, "/%s/%s", d->name, m->name);
	protobuf_c_message_pack(data->input, bytes);
	cc->request = bytes;
	cc->request_len = len;
	cc->path = path;
	cc->service = cs;
	cc->compression = t->compression;
	cc->policy = protobuf_c_grpc_retry_policy_ref(policy);
	cc->obs = obs;
	if (obs != NULL && obs->wants_duration)
		cc->start_ns = now_ns();
	cc->call_id = t->call_id != 0 ? t->call_id : new_call_id(t);
	cc->method = m;
	cc->method_index = index;
	cc->stream_flags = m->flags;
	if (cs->validators != NULL) {
		cc->vreq = cs->validators[index].req;
		cc->vresp = cs->validators[index].resp;
	}
	cc->status_func = t->status_func;
	cc->status_data = t->status_data;
	cc->headers_func = t->headers_func;
	cc->headers_data = t->headers_data;
	cc->wait_for_ready = true;
	cc->ids = protobuf_c_grpc__client_ids(cs->client);
	if (t->n_request_headers > 0) {
		bool nomem;

		cc->req_headers = protobuf_c_grpc__headers_copy(t->n_request_headers, t->request_headers, &nomem);
		if (nomem)
			goto fail;
		cc->n_req_headers = t->n_request_headers;
	}
	if (timeout_ms > 0)
		cc->deadline_ns = add_sat(now_ns(), timeout_ms > UINT64_MAX / 1000000u ? UINT64_MAX
										   : timeout_ms * 1000000u);
	if (protobuf_c_grpc__idmap_insert(cc->ids, cc->call_id, cc) != 0)
		goto fail;
	if (!client_call_park(cc, PROTOBUF_C_ERROR_UNAVAILABLE, why, PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT)) {
		protobuf_c_grpc__idmap_remove(cc->ids, cc->call_id);
		goto fail;
	}
	/* from here on the call sees to the outcome, which is the program's to be told once */
	if (data->responses != NULL) {
		cc->responses = data->responses;
		if (!foreign) {		/* else wired on the calling thread */
			cc->responses->cancel = client_call_responses_cancel;
			cc->responses->pause = client_call_responses_pause;
			cc->responses->producer_data = cc;
		}
	} else {
		cc->closure = data->closure;
		cc->closure_data = data->closure_data;
	}
	cc->refs++;				/* the program may free the client from what follows */
	if (t->call_id == 0 && t->begin_call != NULL)
		protobuf_c_grpc__tell_begin(t, cc->call_id, m);
	if (t->cancelled && !cc->finished)
		client_call_cancel(cc, PROTOBUF_C_ERROR_CANCELLED, "cancelled");
	client_call_unref(cc);
	return true;
fail:
	/* (not yet in the table or the list, and no reference: refs is 0, which unref takes as the last) */
	cc->refs = 1;
	client_call_unref(cc);
	return false;
}

void
protobuf_c_grpc__client_invoke_local(const ProtobufCGrpc__Target *t,
				      const ProtobufCAsyncInvokeData *data,
				      bool foreign)
{
	ProtobufCAsyncSvc *service = t->handle;
	uint64_t timeout_ms = t->timeout_ms;
	ClientService *cs = (ClientService *) service;
	ProtobufCGrpcConn *conn = cs->client
		? protobuf_c_grpc__client_acquire_conn(cs->client) : cs->conn;
	unsigned index = data->method_index;
	const ProtobufCSvcDescriptor *d = service->descriptor;
	const ProtobufCSvcMethodDescriptor *m = &d->methods[index];
	const ProtobufCMessage *input = data->input;
	/* waits for a connection, if it has none: a call with one request, of a client (not a connection) */
	bool wfr = cs->client != NULL && input != NULL && !(m->flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) &&
		   client_wait_for_ready(t, cs, index);

	/* the method's own timeout counts where it is sooner than the handle's or caller's */
	if (cs->method_timeouts_ms != NULL && index < d->n_methods) {
		uint64_t mt = cs->method_timeouts_ms[index];

		if (mt > 0 && (timeout_ms == 0 || mt < timeout_ms))
			timeout_ms = mt;
	}
	CallAttempt *c;
	char *path;
	const char *prefix;
	size_t plen;
	ProtobufCGrpcObservers *obs = cs->client
		? protobuf_c_grpc__client_obs(cs->client) : conn != NULL ? conn->obs : NULL;
	size_t hi;

	for (hi = 0; hi < t->n_request_headers; hi++)
		if (!credential_header_ok(&t->request_headers[hi])) {
			char text[120];

			snprintf(text, sizeof text, "invalid request header \"%.60s\"",
				 t->request_headers[hi].name != NULL
				 ? t->request_headers[hi].name : "(null)");
			count_instant_failure(obs, d, index,
					      PROTOBUF_C_ERROR_INVALID_ARGUMENT, text, false);
			protobuf_c_grpc__refuse_requests(data->requests);
			protobuf_c_grpc__fail_unstarted(
				t, NULL, NULL, m, data,
				PROTOBUF_C_ERROR_INVALID_ARGUMENT, text);
			return;
		}
	if (input != NULL && cs->validators != NULL && cs->validators[index].req != NULL) {
		/* a request that breaks the rules does not go: it fails here, as a call that
		 * cannot start does */
		ProtobufCGrpcValidationFailure f;

		if (protobuf_c_grpc__validators_run(cs->validators[index].req, input, &f) != 0) {
			const char *text = f.message != NULL ? f.message : "invalid request";

			count_instant_failure(obs, d, index, f.status, text, true);
			protobuf_c_grpc__refuse_requests(data->requests);
			protobuf_c_grpc__fail_unstarted(t, NULL, NULL, m, data, f.status, text);
			free(f.message);
			free(f.status_details);
			return;
		}
	}
	if (conn == NULL && cs->client != NULL && m->name != NULL) {
		/* the client is backing off after a failed connection attempt */
		const ProtobufCGrpcConnOptions *o =
			protobuf_c_grpc__client_options(cs->client);
		const char *nowhere = protobuf_c_grpc__client_unavailable_reason(cs->client);
		const ProtobufCGrpc__Failure *why = nowhere != NULL ? NULL :
			protobuf_c_grpc__client_last_failure(cs->client);
		char text[700];

		if (nowhere != NULL)	/* a balancer with no address to go to */
			snprintf(text, sizeof text, "%s", nowhere);
		else if (why != NULL && (why->has_tls || why->has_io))
			snprintf(text, sizeof text, "%s (backing off)", why->text);
		else
			snprintf(text, sizeof text, "connection failed; backing off");
		if (wfr && client_invoke_park(t, data, cs, index, timeout_ms, text, obs, foreign))
			return;
		count_instant_failure(obs, d, index, PROTOBUF_C_ERROR_UNAVAILABLE, text, false);
		protobuf_c_grpc__refuse_requests(data->requests);
		protobuf_c_grpc__fail_unstarted_why(
			t, o->on_call_done, o->user_data, m, data,
			PROTOBUF_C_ERROR_UNAVAILABLE, text, why);
		return;
	}
	if (conn == NULL || conn->ng == NULL || m->name == NULL || d->name == NULL) {
		if (wfr && m->name != NULL && d->name != NULL &&
		    client_invoke_park(t, data, cs, index, timeout_ms, "no connection", obs, foreign))
			return;
		count_instant_failure(obs, d, index, PROTOBUF_C_ERROR_UNAVAILABLE,
				      "no connection", false);
		protobuf_c_grpc__refuse_requests(data->requests);
		protobuf_c_grpc__fail_unstarted(
			t, NULL, NULL, m, data,
			PROTOBUF_C_ERROR_UNAVAILABLE, "no connection");
		return;
	}
	prefix = cs->path;
	plen = (prefix != NULL ? strlen(prefix) : strlen(d->name) + 1) +
	       strlen(m->name) + 2;
	path = malloc(plen);
	c = attempt_new(conn, NULL);
	if (path == NULL || c == NULL) {
		count_instant_failure(obs, d, index, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				      "out of memory", false);
		free(path);
		if (c != NULL)
			call_unref(&c->s);
		protobuf_c_grpc__refuse_requests(data->requests);
		protobuf_c_grpc__fail_unstarted(
			t, NULL, NULL, m, data,
			PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	if (prefix != NULL)
		snprintf(path, plen, "%s/%s", prefix, m->name);
	else
		snprintf(path, plen, "/%s/%s", d->name, m->name);
	/* a call from another thread has its ID, and may have heard it */
	c->s.call_id = t->call_id != 0 ? t->call_id : new_call_id(t);
	call_count_start(&c->s, obs, d, index, t->n_request_headers, t->request_headers);
	call_hook_begin(&c->s, d);
	c->s.method = m;
	c->s.method_index = index;
	if (cs->validators != NULL) {
		c->s.vreq = cs->validators[index].req;
		c->s.vresp = cs->validators[index].resp;
	}
	c->s.stream_flags = d->methods[index].flags;
	c->call->status_func = t->status_func;
	c->call->status_data = t->status_data;
	c->call->service = cs;
	c->call->compression = t->compression;
	c->call->obs = obs;
	if (obs != NULL && obs->wants_duration)
		c->call->start_ns = now_ns();
	c->call->call_id = c->s.call_id;
	c->call->method = m;
	c->call->method_index = index;
	c->call->stream_flags = c->s.stream_flags;
	c->call->vreq = c->s.vreq;
	c->call->vresp = c->s.vresp;
	c->s.out_comp = choose_compressor(conn, t->compression, conn->accept->known,
					conn->accept->mask);
	c->call->headers_func = t->headers_func;
	c->call->headers_data = t->headers_data;
	if (t->n_request_headers > 0) {
		bool nomem;

		c->call->req_headers = protobuf_c_grpc__headers_copy(
			t->n_request_headers, t->request_headers, &nomem);
		if (nomem) {
			ProtobufCGrpc__Target known = *t;

			known.call_id = c->s.call_id;
			if (t->call_id == 0 && t->begin_call != NULL)
				protobuf_c_grpc__tell_begin(t, c->s.call_id, m);
			free(path);
			call_mark_done(&c->s, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			call_unref(&c->s);
			protobuf_c_grpc__refuse_requests(data->requests);
			protobuf_c_grpc__fail_unstarted(
				&known, NULL, NULL, m, data,
				PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			return;
		}
		c->call->n_req_headers = t->n_request_headers;
	}
	if (protobuf_c_grpc__idmap_insert(conn->ids, c->s.call_id, c->call) != 0) {
		ProtobufCGrpc__Target known = *t;

		known.call_id = c->s.call_id;
		if (t->call_id == 0 && t->begin_call != NULL)
			protobuf_c_grpc__tell_begin(t, c->s.call_id, m);
		/* already counted as started: count its end */
		call_mark_done(&c->s, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "call ID in use");
		free(path);
		call_unref(&c->s);
		protobuf_c_grpc__refuse_requests(data->requests);
		protobuf_c_grpc__fail_unstarted(
			&known, NULL, NULL, m, data,
			PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	c->req_path = path;		/* owned by the call from here on */
	c->call->ids = conn->ids;
	/* From here on the call sees to the outcome and to both streams. */
	if (data->requests != NULL) {
		ProtobufCPushStream *s = data->requests;

		s->message = client_requests_message;
		s->end = client_requests_end;
		s->error = client_requests_error;
		s->consumer_data = c;
		s->consumer_destroy = client_requests_destroy;
		c->s.requests = s;
		c->s.refs++;
	}
	if (data->responses != NULL) {
		c->call->responses = data->responses;
		if (!foreign) {		/* else wired on the calling thread */
			c->call->responses->cancel = client_responses_cancel;
			c->call->responses->pause = client_responses_pause;
			c->call->responses->producer_data = c;
		}
	} else {
		c->call->closure = data->closure;
		c->call->closure_data = data->closure_data;
	}
	if (timeout_ms > 0)
		c->call->deadline_ns = add_sat(now_ns(),
					       timeout_ms > UINT64_MAX / 1000000u
						       ? UINT64_MAX
						       : timeout_ms * 1000000u);
	if (t->cancelled) {
		c->call->cancelled = true;
		c->call->cancel_code = PROTOBUF_C_ERROR_CANCELLED;
		c->call->cancel_message = "cancelled";
		c->call->deadline_ns = 1;
		(void) ng_out(conn);
	}
	c->s.deadline_ns = c->call->deadline_ns;
	if (t->call_id == 0 && t->begin_call != NULL) {
		c->s.refs++;
		protobuf_c_grpc__tell_begin(t, c->s.call_id, m);
		if (c->s.done) {	/* it freed the client, say */
			call_unref(&c->s);
			return;
		}
		call_unref(&c->s);
	}

	if (input != NULL && !(c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING)) {
		/* a policy keeps the request, packed once, for another attempt */
		ProtobufCGrpcRetryPolicy *policy = t->retry != NULL ? t->retry :
			protobuf_c_grpc_client_service_retry_policy(service, index);

		if (policy != NULL || wfr) {
			size_t len = protobuf_c_message_get_packed_size(input);
			uint8_t *bytes = malloc(len ? len : 1);

			c->call->path = bytes != NULL ? xstrdup(c->req_path) : NULL;
			if (bytes != NULL && c->call->path != NULL) {
				protobuf_c_message_pack(input, bytes);
				c->call->request = bytes;
				c->call->request_len = len;
				c->call->wait_for_ready = wfr;
				if (policy != NULL) {
					c->call->policy = protobuf_c_grpc_retry_policy_ref(policy);
					c->call->attempts_made = 1;
				}
			} else {
				free(bytes);
				free(c->call->path);
				c->call->path = NULL;
			}
		}
	}
	if ((c->call->request != NULL ? call_queue_packed(&c->s, c->call->request_len,
							  c->call->request) != 0 :
	     input != NULL ? call_queue_message(&c->s, input) != 0 :
	     t->request_bytes != NULL &&
	     call_queue_packed(&c->s, t->request_len, t->request_bytes) != 0)) {
		/* can't happen before submission except for size/ENOMEM */
		c->s.stream_gone = true;
		client_complete(c, PROTOBUF_C_ERROR_INTERNAL, "cannot send request");
		call_unref(&c->s);
		return;
	}
	if (!(c->s.stream_flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING))
		c->s.out_finished = true;

	{
		ClientCall *cc = c->call;

		cc->refs++;		/* sending may end the attempt, and the call with it */
		client_attempt_send(c, cs, timeout_ms);
		if (!cc->finished)
			client_call_hedge_begin(cc);
		client_call_unref(cc);
	}
}

static void client_invoke(ProtobufCAsyncSvc *service,
			  const ProtobufCAsyncInvokeData *data);
static void caller_invoke(ProtobufCAsyncSvc *service,
			  const ProtobufCAsyncInvokeData *data);

int
protobuf_c_grpc__resolve(ProtobufCAsyncSvc *service, ProtobufCGrpc__Target *t)
{
	ClientService *cs;

	memset(t, 0, sizeof *t);
	if (service == NULL)
		return -1;
	if (service->invoke == caller_invoke) {
		ProtobufCGrpcClientCaller caller;
		const ProtobufCGrpcClientCaller *given =
			(const ProtobufCGrpcClientCaller *) service;

		/* the program may have been built with a shorter struct */
		memset(&caller, 0, sizeof caller);
		memcpy(&caller, given, given->struct_size < sizeof caller
			? given->struct_size : sizeof caller);
		t->handle = caller.handle;
		t->timeout_ms = caller.timeout_ms;
		t->begin_call = caller.begin_call;
		t->begin_data = caller.data;
		t->status_func = caller.status;
		t->status_data = caller.data;
		t->request_headers = caller.request_headers;
		t->n_request_headers = caller.n_request_headers;
		t->headers_func = caller.headers;
		t->headers_data = caller.data;
		t->compression = caller.compression;
		t->retry = caller.retry;
		t->wait_for_ready = caller.wait_for_ready;
	} else if (service->invoke == client_invoke) {
		t->handle = service;
		t->timeout_ms = ((ClientService *) service)->timeout_ms;
	} else {
		return -1;
	}
	cs = (ClientService *) t->handle;
	t->client = cs->client;
	return 0;
}

void
protobuf_c_grpc__invoke(const ProtobufCGrpc__Target *t,
			 const ProtobufCAsyncInvokeData *given)
{
	const ProtobufCSvcDescriptor *d = t->handle->descriptor;
	ProtobufCAsyncInvokeData data;
	unsigned flags;

	/* the program may have been built with a shorter struct, and members
	 * the method has no use for may hold anything */
	memset(&data, 0, sizeof data);
	memcpy(&data, given, given->struct_size < sizeof data
		? given->struct_size : sizeof data);
	data.struct_size = sizeof data;
	assert(data.method_index < d->n_methods);
	flags = d->methods[data.method_index].flags;
	if (flags & PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING) {
		assert(data.requests != NULL);
		data.input = NULL;
	} else {
		data.requests = NULL;
	}
	if (flags & PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) {
		assert(data.responses != NULL);
		data.closure = NULL;
	} else {
		data.responses = NULL;
	}
	if (t->client != NULL && protobuf_c_grpc__client_is_foreign(t->client))
		protobuf_c_grpc__client_invoke_foreign(t, &data);
	else
		protobuf_c_grpc__client_invoke_local(t, &data, false);
}

static void
client_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	ProtobufCGrpc__Target t;

	protobuf_c_grpc__resolve(service, &t);
	protobuf_c_grpc__invoke(&t, data);
}

static void
caller_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	client_invoke(service, data);
}

/* a caller owns nothing */
static void
caller_destroy(ProtobufCAsyncSvc *service)
{
	(void) service;
}

int
protobuf_c_grpc_client_caller_init_sized(ProtobufCGrpcClientCaller *caller,
					  size_t struct_size,
					  ProtobufCAsyncSvc *handle)
{
	if (caller == NULL || struct_size < sizeof(ProtobufCGrpcClientCaller))
		return -1;
	memset(caller, 0, struct_size);
	if (handle == NULL || handle->invoke != client_invoke)
		return -1;
	caller->service.descriptor = handle->descriptor;
	caller->service.invoke = caller_invoke;
	caller->service.destroy = caller_destroy;
	caller->struct_size = struct_size;
	caller->timeout_ms = ((ClientService *) handle)->timeout_ms;
	caller->handle = handle;
	return 0;
}

static void
client_service_destroy(ProtobufCAsyncSvc *service)
{
	(void) service;		/* owned by the connection */
}

ProtobufCAsyncSvc *
protobuf_c_grpc_conn_client_service(ProtobufCGrpcConn *conn,
			  const ProtobufCSvcDescriptor *descriptor)
{
	ClientService *cs;

	if (conn == NULL || conn->is_server || descriptor == NULL)
		return NULL;
	cs = calloc(1, sizeof(*cs));
	if (cs == NULL)
		return NULL;
	cs->base.descriptor = descriptor;
	cs->timeout_ms = conn->options.default_timeout_ms;
	cs->base.invoke = client_invoke;
	cs->base.destroy = client_service_destroy;
	cs->conn = conn;
	cs->next = conn->client_services;
	conn->client_services = cs;
	return &cs->base;
}

ProtobufCAsyncSvc *
protobuf_c_grpc__client_service_new(ProtobufCGrpcClient *client,
				     const ProtobufCSvcDescriptor *descriptor,
				     uint64_t timeout_ms)
{
	ClientService *cs = calloc(1, sizeof(*cs));

	if (cs == NULL)
		return NULL;
	cs->base.descriptor = descriptor;
	cs->base.invoke = client_invoke;
	cs->base.destroy = client_service_destroy;
	cs->timeout_ms = timeout_ms;
	cs->client = client;
	return &cs->base;
}

void
protobuf_c_grpc__client_service_free(ProtobufCAsyncSvc *service)
{
	ClientService *cs = (ClientService *) service;
	size_t i;

	protobuf_c_grpc__validators_free(service->descriptor->n_methods, cs->validators);
	protobuf_c_grpc_retry_policy_unref(cs->retry);
	for (i = 0; cs->method_retries != NULL && i < service->descriptor->n_methods; i++)
		protobuf_c_grpc_retry_policy_unref(cs->method_retries[i]);
	free(cs->method_retries);
	free(cs->method_timeouts_ms);
	free(cs->method_wait_for_ready);
	free(cs->path);
	free(service);
}

int
protobuf_c_grpc__client_service_set_retry(ProtobufCAsyncSvc *service,
					  ProtobufCGrpcRetryPolicy *retry, size_t n,
					  ProtobufCGrpcRetryPolicy *const *method_retries)
{
	ClientService *cs = (ClientService *) service;
	size_t i;

	if (method_retries != NULL) {
		cs->method_retries = calloc(n, sizeof *cs->method_retries);
		if (cs->method_retries == NULL)
			return -1;
		for (i = 0; i < n; i++)
			cs->method_retries[i] =
				protobuf_c_grpc_retry_policy_ref(method_retries[i]);
	}
	cs->retry = protobuf_c_grpc_retry_policy_ref(retry);
	return 0;
}

int
protobuf_c_grpc__client_service_set_method_timeouts(ProtobufCAsyncSvc *service, size_t n,
						    const uint64_t *timeouts_ms)
{
	ClientService *cs = (ClientService *) service;
	size_t i;

	if (timeouts_ms == NULL)
		return 0;
	for (i = 0; i < n && timeouts_ms[i] == 0; i++)
		;
	if (i == n)
		return 0;		/* none has one: nothing to keep */
	cs->method_timeouts_ms = malloc(n * sizeof *cs->method_timeouts_ms);
	if (cs->method_timeouts_ms == NULL)
		return -1;
	memcpy(cs->method_timeouts_ms, timeouts_ms, n * sizeof *cs->method_timeouts_ms);
	return 0;
}

int
protobuf_c_grpc__client_service_set_wait_for_ready(ProtobufCAsyncSvc *service, ProtobufCGrpcWaitForReady all,
						   size_t n, const ProtobufCGrpcWaitForReady *methods)
{
	ClientService *cs = (ClientService *) service;
	size_t i;

	cs->wait_for_ready = all;
	if (methods == NULL)
		return 0;
	for (i = 0; i < n && methods[i] == PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT; i++)
		;
	if (i == n)
		return 0;		/* none says: nothing to keep */
	cs->method_wait_for_ready = malloc(n * sizeof *cs->method_wait_for_ready);
	if (cs->method_wait_for_ready == NULL)
		return -1;
	memcpy(cs->method_wait_for_ready, methods, n * sizeof *cs->method_wait_for_ready);
	return 0;
}

ProtobufCGrpcWaitForReady
protobuf_c_grpc_client_service_wait_for_ready(const ProtobufCAsyncSvc *service, unsigned method_index)
{
	const ClientService *cs = (const ClientService *) service;

	if (cs->method_wait_for_ready != NULL && method_index < service->descriptor->n_methods &&
	    cs->method_wait_for_ready[method_index] != PROTOBUF_C_GRPC_WAIT_FOR_READY_DEFAULT)
		return cs->method_wait_for_ready[method_index];
	return cs->wait_for_ready;
}

uint64_t
protobuf_c_grpc_client_service_method_timeout_ms(const ProtobufCAsyncSvc *service,
						 unsigned method_index)
{
	const ClientService *cs = (const ClientService *) service;

	return cs->method_timeouts_ms != NULL && method_index < service->descriptor->n_methods ?
		cs->method_timeouts_ms[method_index] : 0;
}

ProtobufCGrpcRetryPolicy *
protobuf_c_grpc_client_service_retry_policy(const ProtobufCAsyncSvc *service,
					    unsigned method_index)
{
	const ClientService *cs = (const ClientService *) service;

	if (cs->method_retries != NULL)
		return method_index < service->descriptor->n_methods ?
			cs->method_retries[method_index] : NULL;
	return cs->retry;
}

const char *
protobuf_c_grpc__client_service_path(const ProtobufCAsyncSvc *service)
{
	return ((const ClientService *) service)->path;
}

void
protobuf_c_grpc__client_service_set_path(ProtobufCAsyncSvc *service, char *path)
{
	((ClientService *) service)->path = path;	/* freed with the handle */
}

void
protobuf_c_grpc__client_service_set_validators(ProtobufCAsyncSvc *service,
					       ProtobufCGrpcMethodValidators *mv)
{
	((ClientService *) service)->validators = mv;
}

int
protobuf_c_grpc_client_service_set_timeout_ms(ProtobufCAsyncSvc *service,
					       uint64_t timeout_ms)
{
	if (service == NULL || service->invoke != client_invoke)
		return -1;
	((ClientService *) service)->timeout_ms = timeout_ms;
	return 0;
}

/* ------------------------------------------------------------------ */
/* nghttp2 callbacks */

static int
begin_headers_cb(nghttp2_conn *ng, int64_t stream_id, void *conn_ud,
		 void *stream_ud)
{
	ProtobufCGrpcConn *conn = conn_ud;

	if (conn->is_server && stream_ud == NULL) {
		Invocation *c = invocation_new(conn);
		if (c == NULL)
			return NGHTTP2_ERR_CALLBACK_FAILURE;
		c->s.stream_id = stream_id;
		nghttp2_conn_set_stream_user_data(ng, stream_id, c);
		conn_note_streams(conn);
	} else if (!conn->is_server && stream_ud != NULL) {
		Stream *c = stream_ud;

		rcv_clear(CLIENT_OF(c));
		CLIENT_OF(c)->rcv_trailers = false;
		CLIENT_OF(c)->rcv_informational = false;
	}
	return 0;
}

/* ---- the headers of a response, for the caller's `headers` ---- */

/* The most that a part of a response may collect, in name and value bytes: more
 * is dropped (nghttp2 has its own limit on a whole header block). */
#define MAX_COLLECTED_HEADER_BYTES ((size_t) 64 * 1024)

/* What the library reads itself, or that is no header at all. */
static bool
header_is_ours(const nghttp2_vec *n)
{
	return (n->len > 0 && n->base[0] == ':') ||
	       (n->len == 11 && memcmp(n->base, "grpc-status", 11) == 0) ||
	       (n->len == 12 && memcmp(n->base, "grpc-message", 12) == 0) ||
	       (n->len == 23 && memcmp(n->base, "grpc-status-details-bin", 23) == 0);
}

/* A header of the response arrived: keep it, if the call's caller wants them. */
static void
client_collect_header(CallAttempt *c, const nghttp2_vec *n, const nghttp2_vec *v)
{
	char *name, *value;

	if (c->s.hook_end != NULL && !c->s.done && n->len == 25 &&
	    memcmp(n->base, "endpoint-load-metrics-bin", 25) == 0) {
		free(c->orca_b64);		/* the last one counts */
		c->orca_b64 = xstrndup(v->len, v->base);
	}
	if ((c->call->headers_func == NULL &&
	     !call_wants(&c->s, PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, PROTOBUF_C_GRPC_LOG_DEBUG)) ||
	    c->s.done || c->call->cancelled || header_is_ours(n))
		return;
	if (c->rcv_bytes + n->len + v->len > MAX_COLLECTED_HEADER_BYTES)
		return;
	if (c->n_rcv == c->cap_rcv) {
		size_t cap = c->cap_rcv ? c->cap_rcv * 2 : 8;
		ProtobufCGrpcHeader *p = realloc(c->rcv, cap * sizeof *p);

		if (p == NULL)
			return;
		c->rcv = p;
		c->cap_rcv = cap;
	}
	name = xstrndup(n->len, n->base);
	value = xstrndup(v->len, v->base);
	if (name == NULL || value == NULL) {
		free(name);
		free(value);
		return;
	}
	c->rcv[c->n_rcv].name = name;
	c->rcv[c->n_rcv].value = value;
	c->n_rcv++;
	c->rcv_bytes += n->len + v->len;
}

/* The server has answered: what it accepts is known (to the connection's later
 * calls) from a response that lists it, and the latest list is the one that
 * counts. A response without the header says nothing: servers may leave it out
 * (an error from a proxy, a server that does not say), and that must not undo
 * what was learned. Only a response of a gRPC server (HTTP 200) is believed. */
static void
client_learn_accept(CallAttempt *c)
{
	if (c->accept_applied || c->s.conn == NULL || c->http_status != 200 ||
	    !c->s.accept_seen)
		return;
	c->accept_applied = true;
	c->s.conn->accept->known = true;
	c->s.conn->accept->mask = c->s.accept_mask;
}

/* An attempt's headers (or trailers) have come in: tell the program, if it asked. */
static void
client_call_headers(ClientCall *cc, CallAttempt *a, ProtobufCGrpcHeadersKind kind)
{
	ProtobufCGrpcHeadersInfo info;
	PeerAddress remote;
	char *identity = NULL;

	if (a->rcv_informational)	/* a 1xx: nobody is told, and nothing is decided */
		return;
	if (!client_call_speaks(cc, a))
		return;			/* its headers are heard by none */
	if (cc->headers_func == NULL || a->n_rcv == 0 || a->s.done || cc->cancelled)
		return;
	memset(&info, 0, sizeof info);
	info.struct_size = sizeof info;
	info.call_id = a->s.call_id;
	info.kind = kind;
	info.headers = a->rcv;
	info.n_headers = a->n_rcv;
	if (a->s.conn != NULL) {
		/* copies: cancelling may free the connection */
		remote = a->s.conn->remote;
		identity = a->s.conn->peer != NULL ? strdup(a->s.conn->peer) : NULL;
		if (remote.text[0] != 0)
			info.peer_address = remote.text;
		if (remote.len > 0) {
			info.peer_sockaddr = &remote.addr;
			info.peer_sockaddr_len = remote.len;
		}
		info.peer_identity = identity;
	}
	a->s.refs++;		/* it may cancel the call, or free the client */
	cc->headers_func(&info, cc->headers_data);
	call_unref(&a->s);
	free(identity);
}

/* A part of the response is complete: tell the caller (if it has headers),
 * before anything that could end the call. */
static void
client_deliver_headers(CallAttempt *c, ProtobufCGrpcHeadersKind kind)
{
	if (c->n_rcv > 0 && !c->s.done && !c->call->cancelled && !c->rcv_informational)
		call_note_headers(&c->s, kind == PROTOBUF_C_GRPC_HEADERS_INITIAL ? "initial" : "trailers",
				  c->n_rcv, c->rcv);
	client_call_headers(c->call, c, kind);
	rcv_clear(c);
}

/* A request header arrived: keep it for the handler (see
 * ProtobufCGrpcServerOptions::max_request_header_bytes). */
static void
server_collect_request_header(Invocation *c, const nghttp2_vec *n, const nghttp2_vec *v)
{
	size_t limit = c->s.conn != NULL && c->s.conn->options.max_request_header_bytes
		? c->s.conn->options.max_request_header_bytes
		: MAX_COLLECTED_HEADER_BYTES;
	size_t need = n->len + v->len + 2;

	if ((n->len > 0 && n->base[0] == ':') || c->dispatched ||
	    c->rq_len - 2 * c->rq_n + n->len + v->len > limit)
		return;
	if (c->rq_len + need > c->rq_cap) {
		size_t cap = c->rq_cap ? c->rq_cap * 2 : 256;
		char *p;

		while (cap < c->rq_len + need)
			cap *= 2;
		p = realloc(c->rq_buf, cap);
		if (p == NULL)
			return;
		c->rq_buf = p;
		c->rq_cap = cap;
	}
	memcpy(c->rq_buf + c->rq_len, n->base, n->len);
	c->rq_buf[c->rq_len + n->len] = 0;
	memcpy(c->rq_buf + c->rq_len + n->len + 1, v->base, v->len);
	c->rq_buf[c->rq_len + need - 1] = 0;
	c->rq_len += need;
	c->rq_n++;
}

static int
begin_trailers_cb(nghttp2_conn *ng, int64_t stream_id, void *conn_ud,
		  void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) conn_ud;

	if (c != NULL && !c->is_server) {
		rcv_clear(CLIENT_OF(c));
		CLIENT_OF(c)->rcv_trailers = true;
		CLIENT_OF(c)->rcv_informational = false;
	}
	return 0;
}

static int
recv_header_cb(nghttp2_conn *ng, int64_t stream_id, int32_t token,
	       nghttp2_rcbuf *name, nghttp2_rcbuf *value, uint8_t flags,
	       void *conn_ud, void *stream_ud)
{
	Stream *c = stream_ud;
	nghttp2_vec n = nghttp2_rcbuf_get_buf(name);
	nghttp2_vec v = nghttp2_rcbuf_get_buf(value);
	(void) ng; (void) stream_id; (void) flags; (void) conn_ud;

	if (c == NULL)
		return 0;
	if (c->is_server) {
		server_collect_request_header(SERVER_OF(c), &n, &v);
		if (token == NGHTTP2_HPACK_TOKEN__PATH) {
			free(SERVER_OF(c)->path);
			SERVER_OF(c)->path = xstrndup(v.len, v.base);
		} else if (token == NGHTTP2_HPACK_TOKEN__METHOD) {
			if (v.len == 3 && memcmp(v.base, "GET", 3) == 0)
				SERVER_OF(c)->page_method = 'G';
			else if (v.len == 4 && memcmp(v.base, "HEAD", 4) == 0)
				SERVER_OF(c)->page_method = 'H';
			if (!(v.len == 4 && memcmp(v.base, "POST", 4) == 0) &&
			    SERVER_OF(c)->http_error == 0)
				SERVER_OF(c)->http_error = 405;
		} else if (n.len == 12 && memcmp(n.base, "grpc-timeout", 12) == 0) {
			/* a malformed value is ignored (no deadline) */
			SERVER_OF(c)->has_timeout =
				parse_grpc_timeout(v.len, v.base, &SERVER_OF(c)->timeout_ns) == 0;
		} else if (n.len == 13 && memcmp(n.base, "grpc-encoding", 13) == 0) {
			if (!(v.len == 8 && memcmp(v.base, "identity", 8) == 0)) {
				c->in_comp = c->conn != NULL
					? conn_find_compressor(c->conn, v.len, v.base) : NULL;
				c->bad_encoding = c->in_comp == NULL;
			}
		} else if (n.len == 20 && memcmp(n.base, "grpc-accept-encoding", 20) == 0) {
			/* the response is compressed only in what the client reads */
			c->accept_seen = true;
			if (c->conn != NULL)
				c->accept_mask |= accept_mask_of(c->conn, v.len, v.base);
		} else if (n.len == 12 && memcmp(n.base, "content-type", 12) == 0) {
			SERVER_OF(c)->saw_content_type = true;
			if (!(v.len >= 16 &&
			      memcmp(v.base, "application/grpc", 16) == 0))
				SERVER_OF(c)->http_error = 415;	/* wins over 405 */
		} else if (c->conn != NULL && c->conn->server != NULL &&
			   c->conn->server->n_auth_names > 0) {
			/* a header the authenticator wants (names are lower
			 * case on both sides) */
			const ProtobufCGrpcServer *srv = c->conn->server;
			size_t i;

			for (i = 0; i < srv->n_auth_names; i++) {
				char **nn, **vv;

				if (strlen(srv->auth_names[i]) != n.len ||
				    memcmp(srv->auth_names[i], n.base, n.len) != 0)
					continue;
				nn = realloc(SERVER_OF(c)->auth_names,
					     (SERVER_OF(c)->n_auth_headers + 1) * sizeof(char *));
				if (nn == NULL)
					break;
				SERVER_OF(c)->auth_names = nn;
				vv = realloc(SERVER_OF(c)->auth_values,
					     (SERVER_OF(c)->n_auth_headers + 1) * sizeof(char *));
				if (vv == NULL)
					break;
				SERVER_OF(c)->auth_values = vv;
				SERVER_OF(c)->auth_names[SERVER_OF(c)->n_auth_headers] =
					xstrndup(n.len, n.base);
				SERVER_OF(c)->auth_values[SERVER_OF(c)->n_auth_headers] =
					xstrndup(v.len, v.base);
				if (SERVER_OF(c)->auth_names[SERVER_OF(c)->n_auth_headers] != NULL &&
				    SERVER_OF(c)->auth_values[SERVER_OF(c)->n_auth_headers] != NULL)
					SERVER_OF(c)->n_auth_headers++;
				else {
					free(SERVER_OF(c)->auth_names[SERVER_OF(c)->n_auth_headers]);
					free(SERVER_OF(c)->auth_values[SERVER_OF(c)->n_auth_headers]);
				}
				break;
			}
		}
		return 0;
	}
	client_collect_header(CLIENT_OF(c), &n, &v);
	if (token == NGHTTP2_HPACK_TOKEN__STATUS) {
		CLIENT_OF(c)->http_status = atoi((const char *) v.base);
		/* a 1xx answer is no part of the response: another follows */
		CLIENT_OF(c)->rcv_informational = CLIENT_OF(c)->http_status >= 100 && CLIENT_OF(c)->http_status < 200;
	} else if (n.len == 11 && memcmp(n.base, "grpc-status", 11) == 0) {
		char *s = xstrndup(v.len, v.base);
		if (s != NULL) {
			CLIENT_OF(c)->grpc_status = atoi(s);
			if (CLIENT_OF(c)->grpc_status > PROTOBUF_C_ERROR_UNAUTHENTICATED)
				CLIENT_OF(c)->grpc_status = PROTOBUF_C_ERROR_UNKNOWN;
			free(s);
		}
	} else if (n.len == 13 && memcmp(n.base, "grpc-encoding", 13) == 0) {
		if (!(v.len == 8 && memcmp(v.base, "identity", 8) == 0)) {
			c->in_comp = c->conn != NULL
				? conn_find_compressor(c->conn, v.len, v.base) : NULL;
			c->bad_encoding = c->in_comp == NULL;
		}
	} else if (n.len == 20 && memcmp(n.base, "grpc-accept-encoding", 20) == 0) {
		/* what the server reads: the calls that follow send in that */
		c->accept_seen = true;
		if (c->conn != NULL)
			c->accept_mask |= accept_mask_of(c->conn, v.len, v.base);
	} else if (n.len == 12 && memcmp(n.base, "grpc-message", 12) == 0) {
		free(CLIENT_OF(c)->grpc_message);
		CLIENT_OF(c)->grpc_message = pct_decode(v.len, v.base);
#if PROTOBUF_C_GRPC_HAVE_REGISTRY
	} else if (n.len == 23 && memcmp(n.base, "grpc-status-details-bin", 23) == 0) {
		/* the status's details, as messages of the types the client knows; a header
		 * that does not parse is no details (the code and message stand) */
		ProtobufCGrpcStatus *st = protobuf_c_grpc_status_unpack_base64(
			v.len, (const char *) v.base,
			c->conn != NULL ? (const ProtobufCRegistry *) c->conn->options.status_registry : NULL,
			NULL);

		protobuf_c_grpc_status_free(CLIENT_OF(c)->grpc_details);
		CLIENT_OF(c)->grpc_details = st;
#endif
	}
	return 0;
}

static int
end_headers_cb(nghttp2_conn *ng, int64_t stream_id, int fin, void *conn_ud,
	       void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) conn_ud;

	if (c == NULL)
		return 0;
	if (c->is_server) {
		if (!SERVER_OF(c)->headers_done && c->conn != NULL) {
			SERVER_OF(c)->headers_done = true;
			server_on_headers_end(SERVER_OF(c), fin);
		}
		return 0;
	}
	if (CLIENT_OF(c)->rcv_informational) {	/* not the response yet */
		rcv_clear(CLIENT_OF(c));
		return 0;
	}
	client_learn_accept(CLIENT_OF(c));
	if (fin) {
		/* the headers and the trailers in one: a status that the call is to
		 * try again after is not a response, and the program hears nothing of it */
		if (CLIENT_OF(c)->grpc_status >= 0 && client_call_retries_after(CLIENT_OF(c)->call, CLIENT_OF(c)->grpc_status, false))
			rcv_clear(CLIENT_OF(c));
		else
			client_deliver_headers(CLIENT_OF(c), PROTOBUF_C_GRPC_HEADERS_TRAILERS_ONLY);
		c->remote_ended = true;
		client_finish_from_trailers(CLIENT_OF(c));
	} else {
		client_deliver_headers(CLIENT_OF(c), PROTOBUF_C_GRPC_HEADERS_INITIAL);
	}
	return 0;
}

static int
end_trailers_cb(nghttp2_conn *ng, int64_t stream_id, int fin, void *conn_ud,
		void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) fin; (void) conn_ud;

	if (c != NULL && !c->is_server) {
		client_learn_accept(CLIENT_OF(c));
		client_deliver_headers(CLIENT_OF(c), PROTOBUF_C_GRPC_HEADERS_TRAILING);
		client_finish_from_trailers(CLIENT_OF(c));
	}
	return 0;
}

static int
recv_data_cb(nghttp2_conn *ng, int64_t stream_id, const uint8_t *data,
	     size_t datalen, void *conn_ud, void *stream_ud)
{
	Stream *c = stream_ud;
	int rv;
	(void) conn_ud;

	if (c != NULL && c->is_server && SERVER_OF(c)->auth_state == AUTH_PENDING &&
	    !c->done && c->conn != NULL) {
		/* waiting for the authenticator: keep the data, and the
		 * flow-control credit for it, until the verdict is in */
		if (SERVER_OF(c)->held_len + datalen > HELD_MAX) {
			server_finish(SERVER_OF(c), PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
				      "too much data before authentication");
			nghttp2_conn_extend_max_stream_offset(ng, stream_id, datalen);
			nghttp2_conn_extend_max_offset(ng, datalen);
			return 0;
		}
		if (SERVER_OF(c)->held_len + datalen > SERVER_OF(c)->held_cap) {
			size_t cap = SERVER_OF(c)->held_cap ? SERVER_OF(c)->held_cap : 1024;
			uint8_t *nb;

			while (cap < SERVER_OF(c)->held_len + datalen)
				cap *= 2;
			nb = realloc(SERVER_OF(c)->held, cap);
			if (nb == NULL) {
				server_finish(SERVER_OF(c), PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
					      "out of memory");
				nghttp2_conn_extend_max_stream_offset(ng, stream_id, datalen);
				nghttp2_conn_extend_max_offset(ng, datalen);
				return 0;
			}
			SERVER_OF(c)->held = nb;
			SERVER_OF(c)->held_cap = cap;
		}
		memcpy(SERVER_OF(c)->held + SERVER_OF(c)->held_len, data, datalen);
		SERVER_OF(c)->held_len += datalen;
		return 0;
	}
	/* A paused call keeps its own stream's window, so that the server
	 * stops after what that allows; the connection's is given back at
	 * once, so that other calls go on. */
	if (c != NULL && !c->is_server && CLIENT_OF(c)->paused && !c->done)
		CLIENT_OF(c)->held_credit += datalen;
	else if (c != NULL && c->is_server && SERVER_OF(c)->req_paused && !c->done)
		SERVER_OF(c)->req_held_credit += datalen;
	else
		nghttp2_conn_extend_max_stream_offset(ng, stream_id, datalen);
	nghttp2_conn_extend_max_offset(ng, datalen);
	if (c == NULL || c->done || c->conn == NULL)
		return 0;
	if (c->is_server) {
		if (!SERVER_OF(c)->dispatched)
			return 0;
		rv = call_feed(c, datalen, data, server_on_message);
		if (rv != 0) {
			const char *why = c->val_msg != NULL ? c->val_msg : "bad request message";

			call_message_error(c, rv);
			server_finish(SERVER_OF(c), rv, why);
			server_abort(SERVER_OF(c), rv, why);
		}
	} else if (CLIENT_OF(c)->http_status != 200) {
		return 0;		/* an HTTP error page, not gRPC messages */
	} else {
		rv = call_feed(c, datalen, data, client_on_message);
		if (rv != 0) {
			call_message_error(c, rv);
			client_complete(CLIENT_OF(c), rv, c->val_msg != NULL ? c->val_msg : "bad response message");
			nghttp2_conn_shutdown_stream(ng, 0, stream_id, HTTP2_CANCEL);
		}
	}
	return 0;
}

static int
end_stream_remote_cb(nghttp2_conn *ng, int64_t stream_id, void *conn_ud,
		     void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id; (void) conn_ud;

	if (c == NULL)
		return 0;
	if (c->is_server)
		server_on_remote_end(SERVER_OF(c));
	else
		c->remote_ended = true;
	return 0;
}

static int
stream_close_cb(nghttp2_conn *ng, uint32_t flags, int64_t stream_id,
		uint32_t error_code, void *conn_ud, void *stream_ud)
{
	Stream *c = stream_ud;
	(void) ng; (void) stream_id;

	if (!((ProtobufCGrpcConn *) conn_ud)->is_server && ((ProtobufCGrpcConn *) conn_ud)->n_open > 0)
		((ProtobufCGrpcConn *) conn_ud)->n_open--;	/* whether or not its call still holds it */
	if (c == NULL)
		return 0;
	c->stream_gone = true;
	if ((flags & (NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET_LOCAL |
		      NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET_REMOTE)) != 0) {
		ProtobufCGrpcEvent ev;
		int remote = (flags & NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET_REMOTE) != 0;
		/* the peer cancelling is routine; anything else is not */
		ProtobufCGrpcLogLevel level = remote && (error_code == 0 || error_code == HTTP2_CANCEL)
			? PROTOBUF_C_GRPC_LOG_DEBUG : PROTOBUF_C_GRPC_LOG_WARN;

		if (call_wants(c, PROTOBUF_C_GRPC_EVENT_STREAM_RESET, level)) {
			call_event_init(c, &ev, PROTOBUF_C_GRPC_EVENT_STREAM_RESET, level);
			ev.remote = remote;
			ev.http2_error = error_code;
			ev.message = nghttp2_http2_strerror(error_code);
			call_emit(c, &ev);
		}
	}
	if (c->is_server) {
		if (!c->done) {
			server_note_cancelled(SERVER_OF(c));
			call_mark_done(c, PROTOBUF_C_ERROR_CANCELLED, "stream closed");
			call_report_done(c, PROTOBUF_C_ERROR_CANCELLED, "stream closed");
		}
		server_abort(SERVER_OF(c), PROTOBUF_C_ERROR_CANCELLED, "stream closed");
		/* No more responses can be sent; the closure's reference goes
		 * only when the handler has finished with it. */
	} else if (!c->done) {
		if ((flags & NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET_REMOTE) != 0 &&
		    error_code == NGHTTP2_REFUSED_STREAM)
			CLIENT_OF(c)->unprocessed = PROTOBUF_C_GRPC_UNPROCESSED_REFUSED;
		if (CLIENT_OF(c)->grpc_status >= 0)
			client_complete(CLIENT_OF(c), CLIENT_OF(c)->grpc_status, CLIENT_OF(c)->grpc_message);
		else if (CLIENT_OF(c)->http_status != 200 && CLIENT_OF(c)->http_status != 0) {
			char text[32];
			snprintf(text, sizeof text, "HTTP %d", CLIENT_OF(c)->http_status);
			client_complete(CLIENT_OF(c), status_from_http(CLIENT_OF(c)->http_status), text);
		} else if (flags & NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET) {
			/* a local cancel, or the peer's RST_STREAM */
			client_complete(CLIENT_OF(c), status_from_http2_error(error_code),
					nghttp2_http2_strerror(error_code));
		} else {
			client_complete(CLIENT_OF(c), PROTOBUF_C_ERROR_INTERNAL,
					"stream closed without a status");
		}
	}
	call_unref(c);
	conn_note_streams(conn_ud);
	return 0;
}

/* ------------------------------------------------------------------ */
/* keepalive, and winding connections down */

/* Is a call still using the connection? */
static bool
conn_has_streams(const ProtobufCGrpcConn *conn)
{
	const Stream *c;

	for (c = conn->calls; c != NULL; c = c->next)
		if (!c->stream_gone)
			return true;
	return false;
}

/* Keep track of idleness, and close a drained connection soon. To be called
 * when streams come and go. */
static void
conn_note_streams(ProtobufCGrpcConn *conn)
{
	bool busy = conn_has_streams(conn);

	if (busy)
		conn->idle_since_ns = 0;
	else if (conn->idle_since_ns == 0)
		conn->idle_since_ns = now_ns();
	if (!busy && conn->drain == DRAIN_CALLS) {
		conn->drain = DRAIN_LINGER;
		conn->drain_at_ns = add_sat(now_ns(), DRAIN_LINGER_NS);
		(void) ng_out(conn);		/* have the timer set */
	}
}

static bool
conn_wants_ping(const ProtobufCGrpcConn *conn)
{
	const Stream *c;

	if (conn->options.keepalive_time_ms == 0 || conn->drain == DRAIN_LINGER)
		return false;
	if (conn->options.keepalive_without_calls)
		return true;
	for (c = conn->calls; c != NULL; c = c->next)
		if (!c->done)
			return true;
	return false;
}

static uint64_t
conn_ping_timeout_at(const ProtobufCGrpcConn *conn)
{
	uint64_t ms = conn->options.keepalive_timeout_ms;
	/* anything received since the PING shows the peer is there */
	uint64_t from = conn->last_recv_ns > conn->ping_sent_ns
		? conn->last_recv_ns : conn->ping_sent_ns;

	return ms_after(from, ms != 0 ? ms : DEFAULT_KEEPALIVE_TIMEOUT_MS);
}

/* When the connection itself next needs attention; UINT64_MAX: never. */
static uint64_t
conn_own_expiry(const ProtobufCGrpcConn *conn)
{
	const ProtobufCGrpcConnOptions *o = &conn->options;
	uint64_t best = UINT64_MAX, t;

#define SOONER(x) do { t = (x); if (t < best) best = t; } while (0)
	if (conn->ping_sent_ns != 0)
		SOONER(conn_ping_timeout_at(conn));
	else if (conn_wants_ping(conn))
		SOONER(ms_after(conn->last_recv_ns, o->keepalive_time_ms));
	if (conn->is_server && conn->drain == DRAIN_NONE) {
		if (o->max_connection_age_ms != 0)
			SOONER(ms_after(conn->created_ns,
					o->max_connection_age_ms));
		if (o->max_connection_idle_ms != 0 && conn->idle_since_ns != 0)
			SOONER(ms_after(conn->idle_since_ns,
					o->max_connection_idle_ms));
	}
	if (conn->drain_at_ns != 0)
		SOONER(conn->drain_at_ns);
	if (conn->is_server && o->max_connection_age_ms != 0 &&
	    o->max_connection_age_grace_ms != 0 && conn->drain != DRAIN_NONE)
		SOONER(ms_after(ms_after(conn->created_ns,
					 o->max_connection_age_ms),
				o->max_connection_age_grace_ms));
#undef SOONER
	return best;
}

/* Returns -1 when the connection is to be closed now. */
/* A server connection starts to wind down: the first GOAWAY (a notice, which names no last stream, so that
 * what is in flight is not refused); DRAIN_NOTICE_NS later the final one; then the calls finish, and the
 * connection closes shortly after the last. (Its expiry does the steps.) */
static void
conn_start_drain(ProtobufCGrpcConn *conn, const char *why)
{
	nghttp2_conn_submit_shutdown_notice(ng_out(conn));
	conn->drain = DRAIN_NOTICE;
	conn->drain_at_ns = add_sat(now_ns(), DRAIN_NOTICE_NS);
	conn_note(conn, PROTOBUF_C_GRPC_EVENT_DRAIN, PROTOBUF_C_GRPC_LOG_INFO, why);
	if (OBS_WANTS(conn->obs, PROTOBUF_C_GRPC_EVENT_GOAWAY)) {
		ProtobufCGrpcEvent ev;

		conn_event_init(conn, &ev, PROTOBUF_C_GRPC_EVENT_GOAWAY,
				PROTOBUF_C_GRPC_LOG_INFO);
		ev.message = "shutdown notice";
		protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
	}
}

void
protobuf_c_grpc__conn_load(const ProtobufCGrpcConn *conn, size_t *open_streams, size_t *max_streams,
			   size_t *buffered, size_t *max_buffered)
{
	const Stream *c;
	size_t n = 0, cmax = conn->options.max_connection_buffered_bytes
		? conn->options.max_connection_buffered_bytes
		: PROTOBUF_C_GRPC_DEFAULT_MAX_CONNECTION_BUFFERED_BYTES;

	for (c = conn->calls; c != NULL; c = c->next)
		if (!c->stream_gone)
			n++;
	*open_streams = n;
	*max_streams = conn->options.max_concurrent_streams != 0 ? conn->options.max_concurrent_streams
		: PROTOBUF_C_GRPC_DEFAULT_MAX_CONCURRENT_STREAMS;
	*buffered = conn->out_buffered;
	*max_buffered = cmax == SIZE_MAX ? 0 : cmax;
}

void
protobuf_c_grpc__conn_set_call_hooks(ProtobufCGrpcConn *conn,
				     void (*started)(void *arg, const ProtobufCSvcDescriptor *service),
				     void (*ended)(void *arg, const ProtobufCSvcDescriptor *service,
						   ProtobufCErrorCode status, const char *orca_b64),
				     void *arg)
{
	conn->call_started = started;
	conn->call_ended = ended;
	conn->call_hook_arg = arg;
}

int64_t
protobuf_c_grpc__conn_reserve_call_id(ProtobufCGrpcConn *conn, ProtobufCGrpcClient *client)
{
	int64_t id = protobuf_c_grpc__client_new_call_id(client);

	conn->last_call_id = id - 1;		/* the next call that the connection's service makes is this one */
	return id;
}

#if !PROTOBUF_C_GRPC_HAVE_REGISTRY
struct Xds__Data__Orca__V3__OrcaLoadReport *
protobuf_c_grpc__orca_parse_trailer(const char *b64)
{
	(void) b64;
	return NULL;
}
#endif

void
protobuf_c_grpc__conn_begin_drain(ProtobufCGrpcConn *conn, const char *why)
{
	if (conn == NULL || !conn->is_server || conn->ng == NULL || conn->drain != DRAIN_NONE)
		return;
	conn_start_drain(conn, why);
}

static int
conn_own_handle_expiry(ProtobufCGrpcConn *conn, uint64_t now)
{
	const ProtobufCGrpcConnOptions *o = &conn->options;

	if (conn->ping_sent_ns != 0) {
		if (conn_ping_timeout_at(conn) <= now) {
			conn_note(conn, PROTOBUF_C_GRPC_EVENT_KEEPALIVE,
				  PROTOBUF_C_GRPC_LOG_ERROR, "timeout");
			return -1;		/* nobody there */
		}
	} else if (conn_wants_ping(conn) &&
		   ms_after(conn->last_recv_ns, o->keepalive_time_ms) <= now) {
		nghttp2_ping_data data = { { 'k', 'e', 'e', 'p', 0, 0, 0, 0 } };

		if (nghttp2_conn_submit_ping(ng_out(conn), &data) == 0) {
			conn->ping_sent_ns = now;
			conn_note(conn, PROTOBUF_C_GRPC_EVENT_KEEPALIVE,
				  PROTOBUF_C_GRPC_LOG_DEBUG, "ping");
		}
	}
	if (conn->is_server && conn->drain == DRAIN_NONE &&
	    ((o->max_connection_age_ms != 0 &&
	      ms_after(conn->created_ns, o->max_connection_age_ms) <= now) ||
	     (o->max_connection_idle_ms != 0 && conn->idle_since_ns != 0 &&
	      ms_after(conn->idle_since_ns,
		       o->max_connection_idle_ms) <= now))) {
		const char *why = o->max_connection_age_ms != 0 &&
			ms_after(conn->created_ns, o->max_connection_age_ms) <= now
			? "age" : "idle";

		conn_start_drain(conn, why);
	}
	if (conn->is_server && o->max_connection_age_ms != 0 &&
	    o->max_connection_age_grace_ms != 0 && conn->drain != DRAIN_NONE &&
	    ms_after(ms_after(conn->created_ns, o->max_connection_age_ms),
		     o->max_connection_age_grace_ms) <= now) {
		conn_note(conn, PROTOBUF_C_GRPC_EVENT_DRAIN, PROTOBUF_C_GRPC_LOG_WARN,
			  "age grace period over: closing with calls under way");
		return -1;
	}
	if (conn->drain_at_ns != 0 && conn->drain_at_ns <= now) {
		conn->drain_at_ns = 0;
		if (conn->drain == DRAIN_NOTICE) {
			nghttp2_conn_shutdown(ng_out(conn));
			if (OBS_WANTS(conn->obs, PROTOBUF_C_GRPC_EVENT_GOAWAY)) {
				ProtobufCGrpcEvent ev;

				conn_event_init(conn, &ev, PROTOBUF_C_GRPC_EVENT_GOAWAY,
						PROTOBUF_C_GRPC_LOG_INFO);
				ev.message = "shutdown";
				protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
			}
			conn->drain = DRAIN_CALLS;
			conn_note_streams(conn);
		} else if (conn->drain == DRAIN_LINGER) {
			return -1;
		}
	}
	return 0;
}

static int
recv_ping_ack_cb(nghttp2_conn *ng, const nghttp2_ping_data *data,
		 nghttp2_duration rtt, void *conn_ud)
{
	ProtobufCGrpcConn *conn = conn_ud;
	(void) ng; (void) data; (void) rtt;

	conn->ping_sent_ns = 0;
	return 0;
}

static int
shutdown_cb(nghttp2_conn *ng, int64_t last_stream_id, uint32_t error_code,
	    void *conn_ud)
{
	ProtobufCGrpcConn *conn = conn_ud;
	(void) ng;

	if (!conn->is_server) {
		/* A stream above the last one that the server processed has not
		 * been, and never will be: end its call, as one that was refused.
		 * (It is the loop that completes it: no callback runs from here.) */
		Stream *c;

		for (c = conn->calls; c != NULL; c = c->next)
			if (!c->is_server && !c->done && !CLIENT_OF(c)->aborted &&
			    (c->stream_id > last_stream_id || CLIENT_OF(c)->queued)) {
				CLIENT_OF(c)->unprocessed = PROTOBUF_C_GRPC_UNPROCESSED_REFUSED;
				client_attempt_abort(CLIENT_OF(c), PROTOBUF_C_ERROR_UNAVAILABLE,
						     "the server is going away");
			}
	}
	if (OBS_WANTS(conn->obs, PROTOBUF_C_GRPC_EVENT_GOAWAY)) {
		ProtobufCGrpcEvent ev;

		conn_event_init(conn, &ev, PROTOBUF_C_GRPC_EVENT_GOAWAY,
				error_code == 0 ? PROTOBUF_C_GRPC_LOG_INFO : PROTOBUF_C_GRPC_LOG_WARN);
		ev.remote = 1;
		ev.http2_error = error_code;
		ev.message = nghttp2_http2_strerror(error_code);
		protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
	}
	/* a client's connection takes no more calls: finish and close */
	if (!conn->is_server && conn->drain == DRAIN_NONE) {
		conn->drain = DRAIN_CALLS;
		if (conn->goaway != NULL)
			conn->goaway(conn->goaway_data);
		conn_note_streams(conn);
	}
	return 0;
}

void
protobuf_c_grpc__conn_set_goaway(ProtobufCGrpcConn *conn,
				  void (*goaway)(void *), void *data)
{
	conn->goaway = goaway;
	conn->goaway_data = data;
}

static void
fill_callbacks(nghttp2_callbacks *cb)
{
	memset(cb, 0, sizeof(*cb));
	cb->rand = rand_cb;
	cb->write_stream_data_offset = write_stream_data_offset_cb;
	cb->begin_headers = begin_headers_cb;
	cb->recv_header = recv_header_cb;
	cb->end_headers = end_headers_cb;
	cb->begin_trailers = begin_trailers_cb;
	cb->recv_trailer = recv_header_cb;
	cb->end_trailers = end_trailers_cb;
	cb->recv_data = recv_data_cb;
	cb->end_stream_remote = end_stream_remote_cb;
	cb->stream_close = stream_close_cb;
	cb->recv_ping_ack = recv_ping_ack_cb;
	cb->shutdown = shutdown_cb;
}

/* ------------------------------------------------------------------ */
/* public connection API */

static ProtobufCGrpcConn *
conn_new(ProtobufCGrpcServer *server, const ProtobufCGrpcConnOptions *options, bool is_server)
{
	ProtobufCGrpcConn *conn = calloc(1, sizeof(*conn));
	nghttp2_callbacks cb;
	nghttp2_settings settings;
	int rv;

	if (conn == NULL)
		return NULL;
	if (options != NULL) {
		if (PROTOBUF_C_GRPC__COPY_OPTIONS(&conn->options, options) != 0) {
			free(conn);
			return NULL;
		}
	} else {
		conn->options.struct_size = sizeof conn->options;
	}
	conn->is_server = is_server;
	conn->server = server;
	if (server != NULL) {
		conn->obs = &server->obs;
	} else if (conn->options.n_observers > 0) {
		if (protobuf_c_grpc__obs_init_plain(&conn->own_obs, conn->options.n_observers,
						    conn->options.observers) != 0) {
			free(conn);
			return NULL;
		}
		conn->obs = &conn->own_obs;
	}
	conn->options.observers = NULL;	/* the set has them; the array may go away */
	conn->options.n_observers = 0;
	conn->accept = &conn->own_accept;
	conn->ids = &conn->own_ids;
	conn->max_message_size = conn->options.max_message_size
		? conn->options.max_message_size : DEFAULT_MAX_MESSAGE_SIZE;
	conn->authority = xstrdup(conn->options.authority
				  ? conn->options.authority : "localhost");
	conn->scheme = xstrdup(conn->options.scheme
			       ? conn->options.scheme : "http");
	conn->accept_enc = build_accept_encoding(&conn->options);
	if (conn->authority == NULL || conn->scheme == NULL ||
	    (conn->options.n_compressors > 0 && conn->accept_enc == NULL)) {
		free(conn->accept_enc);
		free(conn->authority);
		free(conn->scheme);
		free(conn);
		return NULL;
	}

	fill_callbacks(&cb);
	nghttp2_settings_default(&settings);
	settings.initial_ts = now_ns();
	conn->created_ns = conn->last_recv_ns = conn->idle_since_ns =
		settings.initial_ts;
	if (conn->options.glitch_ratelim_burst != 0)
		settings.glitch_ratelim_burst = conn->options.glitch_ratelim_burst;
	if (conn->options.glitch_ratelim_rate != 0)
		settings.glitch_ratelim_rate = conn->options.glitch_ratelim_rate;
	/* The server lets clients open streams; clients refuse pushes. */
	/* The library clamps the limit that a server announces to this one, which is only meant for the time before
	 * its SETTINGS arrive, so it is high; that time is handled by conn_has_stream_slot(). */
	if (!is_server)
		settings.max_concurrent_streams_local = CLIENT_MAX_STREAMS_CAP;
	settings.max_concurrent_streams_remote = !is_server ? 0
		: conn->options.max_concurrent_streams != 0 ? conn->options.max_concurrent_streams
		: PROTOBUF_C_GRPC_DEFAULT_MAX_CONCURRENT_STREAMS;
	if (is_server)
		rv = nghttp2_conn_server_new(&conn->ng, &cb, &settings, NULL, conn);
	else
		rv = nghttp2_conn_client_new(&conn->ng, &cb, &settings, NULL, conn);
	if (rv != 0) {
		free(conn->authority);
		free(conn->scheme);
		free(conn->accept_enc);
		free(conn);
		return NULL;
	}
	return conn;
}

ProtobufCGrpcConn *
protobuf_c_grpc_conn_server_new(ProtobufCGrpcServer *server, const ProtobufCGrpcConnOptions *options)
{
	return conn_new(server, options, 1);
}

ProtobufCGrpcConn *
protobuf_c_grpc_conn_client_new(const ProtobufCGrpcConnOptions *options)
{
	return conn_new(NULL, options, 0);
}

void
protobuf_c_grpc__conn_set_tls_failure(ProtobufCGrpcConn *conn,
				       const ProtobufCGrpcTlsFailure *f)
{
	protobuf_c_grpc__failure_set_tls(&conn->failure, f);
}

void
protobuf_c_grpc__conn_describe_io_failure(ProtobufCGrpcConn *conn,
					   ProtobufCGrpcIoSystem *io, int error,
					   ProtobufCGrpcIoOperation operation,
					   const char *host, unsigned port)
{
	if (!conn->is_server)	/* a server's calls have no one to tell */
		protobuf_c_grpc__failure_describe_io(&conn->failure, io, error,
						      operation, host, port);
}

void
protobuf_c_grpc__conn_set_connect_timeout(ProtobufCGrpcConn *conn,
					   const char *host, unsigned port)
{
	protobuf_c_grpc__failure_set_connect_timeout(&conn->failure, host, port);
}

const ProtobufCGrpc__Failure *
protobuf_c_grpc__conn_failure(const ProtobufCGrpcConn *conn)
{
	return &conn->failure;
}

void
protobuf_c_grpc_conn_free(ProtobufCGrpcConn *conn)
{
	ClientService *cs, *next;

	if (conn == NULL)
		return;
	/* Complete or cancel every live call, then detach it. */
	while (conn->calls != NULL) {
		Stream *c = conn->calls;
		int stream_ref = !c->stream_gone;	/* else already dropped */
		c->stream_gone = true;
		if (c->is_server) {
			if (!c->done) {
				server_note_cancelled(SERVER_OF(c));
				call_mark_done(c, PROTOBUF_C_ERROR_CANCELLED, "connection closed");
				call_report_done(c, PROTOBUF_C_ERROR_CANCELLED,
						 "connection closed");
			}
			server_abort(SERVER_OF(c), PROTOBUF_C_ERROR_CANCELLED,
				     "connection closed");
		} else {
			/* a connection that never opened has sent nothing; on one that
			 * did, the request may have been (and is not claimed unprocessed) */
			if (!conn->opened)
				CLIENT_OF(c)->unprocessed = PROTOBUF_C_GRPC_UNPROCESSED_NOT_SENT;
			if (CLIENT_OF(c)->aborted)		/* it was told how to end: the connection does not change that */
				client_complete(CLIENT_OF(c), CLIENT_OF(c)->abort_code, CLIENT_OF(c)->abort_message);
			else if (conn->failure.has_tls || conn->failure.has_io)
				client_complete_fail(CLIENT_OF(c), PROTOBUF_C_ERROR_UNAVAILABLE,
						     conn->failure.text, &conn->failure);
			else
				client_complete(CLIENT_OF(c), PROTOBUF_C_ERROR_UNAVAILABLE,
						"connection closed");
		}
		call_unlink(c);
		/* A server handler may still call its response closure later;
		 * the closure's reference (if any) keeps the CallAttempt alive until
		 * that final invocation. */
		if (stream_ref)
			call_unref(c);	/* the stream's reference */
	}
	if (conn->opened && OBS_WANTS(conn->obs, PROTOBUF_C_GRPC_EVENT_CONN_CLOSED)) {
		ProtobufCGrpcEvent ev;
		int failed = conn->failure.has_tls || conn->failure.has_io;

		conn_event_init(conn, &ev, PROTOBUF_C_GRPC_EVENT_CONN_CLOSED,
				failed ? PROTOBUF_C_GRPC_LOG_WARN : PROTOBUF_C_GRPC_LOG_INFO);
		ev.message = failed ? conn->failure.text : NULL;
		ev.duration_ns = now_ns() - conn->created_ns;
		ev.bytes_in = conn->bytes_in;
		ev.bytes_out = conn->bytes_out;
		ev.n_calls = conn->n_calls;
		protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
	}
	for (cs = conn->client_services; cs != NULL; cs = next) {
		next = cs->next;
		free(cs);
	}
	nghttp2_conn_del(conn->ng);
	protobuf_c_grpc__idmap_clear(&conn->own_ids);
	free(conn->authority);
	free(conn->scheme);
	free(conn->accept_enc);
	free(conn->peer);
	free(conn->address);
	free(conn);
}

int
protobuf_c_grpc_conn_read(ProtobufCGrpcConn *conn, size_t len, const uint8_t *data)
{
	uint64_t now = now_ns();
	int rv;

	if (len > 0)
		conn->last_recv_ns = now;
	conn->bytes_in += len;
	rv = nghttp2_conn_read(conn->ng, data, len, now);
	if (rv < 0)
		conn_note(conn, PROTOBUF_C_GRPC_EVENT_PROTOCOL_ERROR,
			  PROTOBUF_C_GRPC_LOG_ERROR, nghttp2_strerror(rv));
	else if (conn->sq_head != NULL)
		conn_drain_stream_queue(conn);	/* streams ended, or the SETTINGS allow more */
	return rv;
}

ssize_t
protobuf_c_grpc_conn_write(ProtobufCGrpcConn *conn, size_t len, uint8_t *buf)
{
	ssize_t n;

	if (conn->sq_head != NULL)
		conn_drain_stream_queue(conn);	/* a stream that was reset has gone */
	n = nghttp2_conn_write(conn->ng, buf, len, now_ns());

	if (n > 0)
		conn->bytes_out += (uint64_t) n;
	return n;
}

/* Earliest call deadline, or 0 if no live call has one. */
static uint64_t
earliest_deadline(const ProtobufCGrpcConn *conn)
{
	const Stream *c;
	uint64_t best = 0;

	for (c = conn->calls; c != NULL; c = c->next)
		if (!c->done && c->deadline_ns != 0 &&
		    (best == 0 || c->deadline_ns < best))
			best = c->deadline_ns;
	return best;
}

int64_t
protobuf_c_grpc_conn_get_timeout_ns(const ProtobufCGrpcConn *conn)
{
	nghttp2_tstamp expiry = nghttp2_conn_get_expiry(conn->ng);
	uint64_t dl = earliest_deadline(conn);
	uint64_t own = conn_own_expiry(conn);
	nghttp2_tstamp now;

	if (own < expiry)
		expiry = own;

	if (dl != 0 && dl < expiry)
		expiry = dl;
	if (expiry == UINT64_MAX)
		return -1;
	now = now_ns();
	if (expiry <= now)
		return 0;
	return (expiry - now > (nghttp2_tstamp) INT64_MAX)
		? INT64_MAX : (int64_t) (expiry - now);
}

uint64_t
protobuf_c_grpc_conn_get_expiry(const ProtobufCGrpcConn *conn)
{
	int64_t t = protobuf_c_grpc_conn_get_timeout_ns(conn);
	return t < 0 ? UINT64_MAX : add_sat(now_ns(), (uint64_t) t);
}

static Stream *
find_expired_call(const ProtobufCGrpcConn *conn, uint64_t now)
{
	Stream *c;

	for (c = conn->calls; c != NULL; c = c->next)
		if (!c->done && c->deadline_ns != 0 && c->deadline_ns <= now)
			return c;
	return NULL;
}

static void
expire_calls(ProtobufCGrpcConn *conn, uint64_t now)
{
	Stream *c;

	/* Fire expired deadlines one at a time: the callbacks they cause may
	 * change the list of calls. */
	while ((c = find_expired_call(conn, now)) != NULL) {
		c->deadline_ns = 0;
		if (c->is_server) {
			c->refs++;
			server_note_cancelled(SERVER_OF(c));
			server_finish(SERVER_OF(c), PROTOBUF_C_ERROR_DEADLINE_EXCEEDED,
				      "deadline exceeded");
			server_abort(SERVER_OF(c), PROTOBUF_C_ERROR_DEADLINE_EXCEEDED,
				     "deadline exceeded");
			call_unref(c);
		} else {
			/* cancel the stream, then tell the application */
			if (!c->stream_gone && c->stream_id >= 0)
				nghttp2_conn_shutdown_stream(ng_out(conn), 0,
							     c->stream_id,
							     HTTP2_CANCEL);
			c->out_finished = true;
			if (CLIENT_OF(c)->aborted)
				client_complete(CLIENT_OF(c), CLIENT_OF(c)->abort_code, CLIENT_OF(c)->abort_message);
			else
				client_complete(CLIENT_OF(c), PROTOBUF_C_ERROR_DEADLINE_EXCEEDED,
						"deadline exceeded");
			if (c->stream_id < 0 && !c->stream_gone) {
				/* still waiting for its credentials: there is
				 * no stream to close, so let go of it here */
				c->stream_gone = true;
				call_unref(c);
			}
		}
	}
}

int
protobuf_c_grpc_conn_handle_expiry(ProtobufCGrpcConn *conn)
{
	uint64_t now = now_ns();
	int rv = nghttp2_conn_handle_expiry(conn->ng, now);

	expire_calls(conn, now);
	if (conn->sq_head != NULL)
		conn_drain_stream_queue(conn);
	if (rv == 0)
		rv = conn_own_handle_expiry(conn, now);
	return rv;
}

/* No call is under way on the connection. */
bool
protobuf_c_grpc__conn_is_idle(const ProtobufCGrpcConn *conn)
{
	return conn != NULL && conn->idle_since_ns != 0;
}

int64_t
protobuf_c_grpc__conn_calls_timeout_ns(const ProtobufCGrpcConn *conn)
{
	uint64_t dl = earliest_deadline(conn), now;

	if (dl == 0)
		return -1;
	now = now_ns();
	if (dl <= now)
		return 0;
	return dl - now > (uint64_t) INT64_MAX ? INT64_MAX : (int64_t) (dl - now);
}

void
protobuf_c_grpc__conn_expire_calls(ProtobufCGrpcConn *conn)
{
	expire_calls(conn, now_ns());
}

void
protobuf_c_grpc__conn_set_obs(ProtobufCGrpcConn *conn, ProtobufCGrpcObservers *obs)
{
	conn->obs = obs;
}

void
protobuf_c_grpc__conn_opened(ProtobufCGrpcConn *conn)
{
	conn->opened = true;
	if (OBS_WANTS(conn->obs, PROTOBUF_C_GRPC_EVENT_CONN_OPENED)) {
		ProtobufCGrpcEvent ev;

		conn_event_init(conn, &ev, PROTOBUF_C_GRPC_EVENT_CONN_OPENED,
				PROTOBUF_C_GRPC_LOG_INFO);
		protobuf_c_grpc__obs_emit(conn->obs, &ev, NULL);
	}
}

/* "192.0.2.1:5555", "[2001:db8::1]:5555" (an IPv4 address in IPv6 form is shown as IPv4),
 * "unix:/path" or "unix" */
static void
format_peer_address(PeerAddress *p)
{
	const struct sockaddr *sa = (const struct sockaddr *) &p->addr;
	char host[48], port[8];

	p->text[0] = 0;
	if (p->len == 0)
		return;
	if (sa->sa_family == AF_UNIX) {
		const struct sockaddr_un *un = (const struct sockaddr_un *) sa;
		size_t off = offsetof(struct sockaddr_un, sun_path);

		if (p->len > off && un->sun_path[0] != 0)
			snprintf(p->text, sizeof p->text, "unix:%.*s", (int) (p->len - off), un->sun_path);
		else
			snprintf(p->text, sizeof p->text, "unix");
		return;
	}
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *) sa;

		if (IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
			struct sockaddr_in a4;

			memset(&a4, 0, sizeof a4);
			a4.sin_family = AF_INET;
			a4.sin_port = a6->sin6_port;
			memcpy(&a4.sin_addr, &a6->sin6_addr.s6_addr[12], 4);
			if (getnameinfo((struct sockaddr *) &a4, sizeof a4, host, sizeof host, port,
					sizeof port, NI_NUMERICHOST | NI_NUMERICSERV) == 0)
				snprintf(p->text, sizeof p->text, "%s:%s", host, port);
			return;
		}
	}
	if ((sa->sa_family == AF_INET || sa->sa_family == AF_INET6) &&
	    getnameinfo(sa, p->len, host, sizeof host, port, sizeof port,
			NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
		if (sa->sa_family == AF_INET6)
			snprintf(p->text, sizeof p->text, "[%s]:%s", host, port);
		else
			snprintf(p->text, sizeof p->text, "%s:%s", host, port);
	}
}

void
protobuf_c_grpc__conn_set_loopback(ProtobufCGrpcConn *conn)
{
	conn->loopback = true;
}

void
protobuf_c_grpc__conn_set_remote(ProtobufCGrpcConn *conn, const struct sockaddr_storage *addr,
				 socklen_t len)
{
	memset(&conn->remote, 0, sizeof conn->remote);
	if (addr == NULL || len == 0 || len > sizeof conn->remote.addr)
		return;
	memcpy(&conn->remote.addr, addr, len);
	conn->remote.len = len;
	format_peer_address(&conn->remote);
}

void
protobuf_c_grpc__conn_set_address(ProtobufCGrpcConn *conn, const char *address)
{
	free(conn->address);
	conn->address = address != NULL ? xstrdup(address) : NULL;
}

uint64_t
protobuf_c_grpc__conn_id(ProtobufCGrpcConn *conn)
{
	return conn_id_of(conn);
}

void
protobuf_c_grpc__conn_set_peer(ProtobufCGrpcConn *conn, const char *peer)
{
	free(conn->peer);
	conn->peer = peer != NULL ? xstrdup(peer) : NULL;
}

/* ------------------------------------------------------------------ */
/* server registry */

void
protobuf_c_grpc_server_free(ProtobufCGrpcServer *server)
{
	if (server == NULL)
		return;
	if (server->io != NULL) {
		/* I/O servers shut down asynchronously. */
		protobuf_c_grpc__server_io_free(server);
		return;
	}
	protobuf_c_grpc__server_release_auth(server);
	protobuf_c_grpc__server_free_registry(server);
	free(server);
}

/* A usable URL prefix: "/", segments, no trailing "/", nothing that a request line
 * cannot carry. */
bool
protobuf_c_grpc__service_path_ok(const char *p)
{
	size_t i, n = strlen(p);

	if (n < 2 || p[0] != '/' || p[n - 1] == '/')
		return false;
	for (i = 0; i < n; i++) {
		unsigned char ch = (unsigned char) p[i];

		if (ch <= ' ' || ch == 0x7f || ch == '?' || ch == '#' || ch == '%')
			return false;
		if (ch == '/' && p[i + 1] == '/')
			return false;
	}
	return true;
}

static int server_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
			      const ProtobufCGrpcAddServiceOptions *options, ProtobufCError *error);

int
protobuf_c_grpc_server_try_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
				   const ProtobufCGrpcAddServiceOptions *options,
				ProtobufCError *error)
{
	bool take = options != NULL &&
		options->struct_size >= offsetof(ProtobufCGrpcAddServiceOptions, take_ownership) +
					sizeof options->take_ownership &&
		options->take_ownership;
	ProtobufCAsyncSvc **owned = NULL;

	if (take) {
		/* room for it first, so that it is either taken over or refused, and never registered and not taken */
		if (service->destroy == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"take_ownership needs a service with a destroy function");
			return -1;
		}
		owned = realloc(server->owned_services, (server->n_owned_services + 1) * sizeof *owned);
		if (owned == NULL) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			return -1;
		}
		server->owned_services = owned;
	}
	if (server_add_service(server, service, options, error) != 0)
		return -1;
	if (take)
		server->owned_services[server->n_owned_services++] = service;
	return 0;
}

static int
server_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
		   const ProtobufCGrpcAddServiceOptions *options, ProtobufCError *error)
{
	const char *name = service->descriptor->name;
	ProtobufCAsyncSvc **n;
	ProtobufCGrpcMethodValidators *mv = NULL, **vn;
	char *path, **pn;
	size_t i;

	if (name == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"the descriptor of the service has no name");
		return -1;
	}
	if (options != NULL && options->struct_size < offsetof(ProtobufCGrpcAddServiceOptions, path) +
						      sizeof options->path)
		options = NULL;
	if (options != NULL && options->path != NULL) {
		if (!protobuf_c_grpc__service_path_ok(options->path)) {
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
				"bad path \"%s\"", options->path);
			return -1;
		}
		path = xstrdup(options->path);
	} else {
		size_t len = strlen(name);

		path = malloc(len + 2);
		if (path != NULL) {
			path[0] = '/';
			memcpy(path + 1, name, len + 1);
		}
	}
	if (path == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return -1;
	}
	for (i = 0; i < server->n_services; i++)
		if (strcmp(server->services[i]->descriptor->name, name) == 0 ||
		    strcmp(server->service_paths[i], path) == 0) {
			if (server->services[i] == server->replaceable)
				break;
			protobuf_c_grpc__error_set(error,
				PROTOBUF_C_ERROR_ALREADY_EXISTS,
				"%s: the service or its path %s is already served",
				name, path);
			free(path);
			return -1;
		}
	if (protobuf_c_grpc__validators_new(server->vfactory, true, service->descriptor, &mv) != 0) {
		free(path);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"%s: cannot make its validators", name);
		return -1;
	}
	if (i < server->n_services) {	/* in place of the replaceable one */
		protobuf_c_grpc__validators_free(
			server->services[i]->descriptor->n_methods,
			server->validators[i]);
		free(server->service_paths[i]);
		server->services[i] = service;
		server->validators[i] = mv;
		server->service_paths[i] = path;
		server->replaceable = NULL;
		return 0;
	}
	n = realloc(server->services, (server->n_services + 1) * sizeof(*n));
	if (n != NULL)
		server->services = n;
	vn = realloc(server->validators, (server->n_services + 1) * sizeof(*vn));
	if (vn != NULL)
		server->validators = vn;
	pn = realloc(server->service_paths, (server->n_services + 1) * sizeof(*pn));
	if (pn != NULL)
		server->service_paths = pn;
	if (n == NULL || vn == NULL || pn == NULL ||
	    protobuf_c_grpc__obs_service_added(&server->obs, service->descriptor) != 0) {
		protobuf_c_grpc__validators_free(service->descriptor->n_methods, mv);
		free(path);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return -1;
	}
	vn[server->n_services] = mv;
	pn[server->n_services] = path;
	n[server->n_services++] = service;
	return 0;
}

void
protobuf_c_grpc_server_add_service(ProtobufCGrpcServer *server, ProtobufCAsyncSvc *service,
				   const ProtobufCGrpcAddServiceOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	if (protobuf_c_grpc_server_try_add_service(server, service, options, &error) != 0)
		protobuf_c_grpc__fatal("server_add_service", &error);
}
