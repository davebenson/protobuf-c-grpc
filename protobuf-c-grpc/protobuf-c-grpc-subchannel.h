/*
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
	void *owner;
} SubchannelEnv;

typedef enum { SUBCHANNEL_IDLE, SUBCHANNEL_CONNECTING, SUBCHANNEL_READY, SUBCHANNEL_BACKOFF } SubchannelState;

typedef struct Subchannel {
	SubchannelEnv *env;
	char *host;				/* owned */
	unsigned port;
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
} Subchannel;

/* `host` is the subchannel's from now on. */
void protobuf_c_grpc__subchannel_init(Subchannel *s, SubchannelEnv *env, char *host, unsigned port);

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

/* Why the last attempt failed, or NULL. */
const ProtobufCGrpc__Failure *protobuf_c_grpc__subchannel_last_failure(const Subchannel *s);

#endif
