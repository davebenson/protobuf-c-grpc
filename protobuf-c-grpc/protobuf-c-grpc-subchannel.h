/**
 * @file
 * A subchannel: one address's connection, as a client keeps it: connecting (with a timeout), ready,
 * backing off after a failure, and the connections that the server asked to wind down (GOAWAY) while
 * their calls finish. It is what a client does to have a connection, apart from what it does with calls,
 * so that the client and whatever picks connections for it (a load balancer, one day) need not
 * do it twice. A client has one, for its address; it is internal.
 *
 * Everything runs on the loop thread.
 */
#ifndef PROTOBUF_C_GRPC_SUBCHANNEL_H
#define PROTOBUF_C_GRPC_SUBCHANNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protobuf-c-grpc-internal.h"

/* What subchannels of one client share, which the client fills in. */
typedef struct SubchannelEnv {
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	const char *server_name;		/* of the TLS session */
	const ProtobufCGrpcConnOptions *conn_options;
	ProtobufCGrpc__IdMap *calls;		/* under way, whatever connection */
	ProtobufCGrpcObservers *obs;
	ProtobufCGrpc__AcceptState *accept;	/* what the server accepts, kept from one connection to the next */
	uint64_t backoff_initial_ms, backoff_max_ms, connect_timeout_ms;
	const bool *shutting_down;		/* the client's */
	/* called before the first connection attempt: what the client makes when it first needs it (its hook of the
	 * loop); -1 if it cannot */
	int (*setup)(void *owner);
	/* a connection or an attempt is over: the client may have been waiting for that to finish */
	void (*changed)(void *owner);
	/* a subchannel was added or retired, or changed state: the counts below are up to date (may be NULL) */
	void (*state_changed)(void *owner);
	/* the subchannels that are announced and not retired, and those of them that are READY */
	size_t n_connections, n_ready;
	/* connect at once, and again whenever a subchannel is IDLE (after a backoff, a lost connection or a GOAWAY),
	 * whether or not there are calls: the client's `keep_connected` */
	bool keep_connected;
	void *owner;
} SubchannelEnv;

typedef ProtobufCGrpcSubchannelState SubchannelState;
#define SUBCHANNEL_IDLE PROTOBUF_C_GRPC_SUBCHANNEL_IDLE
#define SUBCHANNEL_CONNECTING PROTOBUF_C_GRPC_SUBCHANNEL_CONNECTING
#define SUBCHANNEL_READY PROTOBUF_C_GRPC_SUBCHANNEL_READY
#define SUBCHANNEL_BACKOFF PROTOBUF_C_GRPC_SUBCHANNEL_BACKOFF
#define SUBCHANNEL_GONE PROTOBUF_C_GRPC_SUBCHANNEL_GONE

typedef struct Subchannel Subchannel;
struct Subchannel {
	SubchannelEnv *env;
	char *host;				/* owned */
	char *address;				/* "host:port", for the events (owned) */
	uint64_t attempt_id;			/* the id of the connection of the last attempt (0: none yet) */
	unsigned port;
	const char *server_name;		/* of the TLS session, if not the client's: the owner's */
	/* optional: an attempt failed, or a working connection was lost, and the owner is not winding it down (a load
	 * balancer asks its resolver to look again) */
	void (*trouble)(void *arg);
	void *trouble_arg;
	/* optional: a call began on a connection of the subchannel, and one ended (`orca_b64`: the report of its trailers).
	 * Calls of connections that are winding down are told too. */
	void (*call_started)(void *arg, struct Subchannel *s, const ProtobufCSvcDescriptor *service);
	void (*call_ended)(void *arg, struct Subchannel *s, const ProtobufCSvcDescriptor *service,
			   ProtobufCErrorCode status, const char *orca_b64);
	void *call_arg;
	bool announced;				/* the observers know of it (SUBCHANNEL_STATE events are for the subchannels that are used) */
	bool retired;				/* no more calls: it closes when its calls are done */
	SubchannelState state;
	ProtobufCGrpcConn *conn;		/* while CONNECTING or READY */
	ConnPump *pump;
	void *connect_handle;
	void *connect_timer, *backoff_timer;
	void *call_timer;			/* call deadlines while there is no stream */
	uint64_t backoff_ms;			/* the current backoff delay */
	ProtobufCGrpc__Failure last_failure;	/* what the last attempt died of */
	size_t pending_closes;			/* pumps still closing */
	ConnPump *draining;			/* connections finishing their last calls */
};

/* `host` is the subchannel's from now on. */
void protobuf_c_grpc__subchannel_init(Subchannel *s, SubchannelEnv *env, char *host, unsigned port);

/* Tell the observers that this subchannel exists (SUBCHANNEL_STATE, from GONE to IDLE); their statistics count it from
 * then until protobuf_c_grpc__subchannel_release(). A client that has a provider has a subchannel that it does not use,
 * and does not announce it. */
void protobuf_c_grpc__subchannel_announce(Subchannel *s);

/* Make the timers (once): -1 if out of memory. */
int protobuf_c_grpc__subchannel_setup(Subchannel *s);

/* The connection for a new call, starting one if there is none; NULL while backing off (or shutting down). */
ProtobufCGrpcConn *protobuf_c_grpc__subchannel_acquire(Subchannel *s);

/* Once an iteration of the loop: flush what is to be sent, and arm the timer for the deadlines of calls that
 * wait for a connection. */
void protobuf_c_grpc__subchannel_flush(Subchannel *s);

/* The client is being freed: end the attempt and close the connections (their calls complete). */
void protobuf_c_grpc__subchannel_shutdown(Subchannel *s);

/* Is something still closing, or connecting? (The client may not be freed yet.) */
bool protobuf_c_grpc__subchannel_busy(const Subchannel *s);

/* The client is freed: the timers and the host. */
void protobuf_c_grpc__subchannel_release(Subchannel *s);

/* No more calls are to be given to it: an attempt is ended, and the connection is closed as soon as no call is on it
 * (the loop's next iteration sees to that). */
void protobuf_c_grpc__subchannel_retire(Subchannel *s);

/* Retired, and nothing of it is left: it may be freed (after protobuf_c_grpc__subchannel_release()). */
bool protobuf_c_grpc__subchannel_gone(const Subchannel *s);

/* Why the last attempt failed, or NULL. */
const ProtobufCGrpc__Failure *protobuf_c_grpc__subchannel_last_failure(const Subchannel *s);


/*
 * What gives the calls of a client their connections. A client has its own subchannel, and so is its own
 * provider; a load balancer (lb/) makes the client with one of its own, which holds the subchannels of
 * several addresses. The functions are called on the loop thread.
 */
typedef struct ClientProvider {
	void *self;
	/* the connection for a new call, which may still be connecting; NULL if there is none now */
	ProtobufCGrpcConn *(*acquire)(void *self);
	/* once an iteration of the loop */
	void (*flush)(void *self);
	/* the client is freed: stop connecting, close the connections (their calls complete) */
	void (*shutdown)(void *self);
	/* is something still closing or connecting? */
	bool (*busy)(const void *self);
	/* why the last attempt failed, or NULL */
	const ProtobufCGrpc__Failure *(*last_failure)(const void *self);
	/* optional: when `acquire` gives no connection because there is nowhere to connect (no addresses yet, or none at
	 * all), what to tell the call, as a sentence; NULL if it is for the usual reason (the connections are backing off).
	 * The string is valid until the provider is next called. */
	const char *(*unavailable_reason)(const void *self);
	/* the client is gone: free `self` */
	void (*destroy)(void *self);
} ClientProvider;

/*
 * A client whose connections come from `provider` (copied; owned by the client from now on, if this succeeds).
 * The options are those of protobuf_c_grpc_client_new(), with these differences: `host` and `port` do not name a
 * server to connect to, but only what the client says of itself (`:authority` and the name of the TLS session,
 * unless `authority` and `server_name` are given); `target` is how it says what it calls (the `grpc.target`
 * label: "dns:///host:port" if NULL). `*env` is what the provider's subchannels share, valid as long as the client.
 * NULL on failure, and then nothing was taken.
 */
ProtobufCGrpcClient *protobuf_c_grpc__client_new_with_provider(const ProtobufCGrpcClientOptions *options,
							       const char *target,
							       const ClientProvider *provider,
							       SubchannelEnv **env,
							       ProtobufCError *error);

/* The provider of a client (to tell which kind it is, and to reach its `self`). */
const ClientProvider *protobuf_c_grpc__client_provider(const ProtobufCGrpcClient *client);

#endif
