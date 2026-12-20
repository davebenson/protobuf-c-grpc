/**
 * @file
 * epoll(7) adapter for protobuf-c-grpc (library: protobuf-c-grpc-epoll).
 * Linux.
 *
 * The same kind of loop as the poll(2) adapter (protobuf-c-grpc-poll.h), for
 * programs that have many connections: the loop's own work does not grow with
 * their number.
 *
 * The loop is single-threaded, except that the I/O system's `post` function
 * (used by thread safe clients) may be called from other threads; it wakes the
 * loop through an eventfd that the loop owns.
 *
 * Limitations: host names given to `connect` are resolved with a blocking
 * getaddrinfo() call (numeric addresses never block); `listen` takes address
 * literals only, like the other adapters.
 */
#ifndef PROTOBUF_C_GRPC_EPOLL_H
#define PROTOBUF_C_GRPC_EPOLL_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProtobufCGrpcEpollLoop ProtobufCGrpcEpollLoop;

/** Create an event loop. Stops the program if it cannot. */
ProtobufCGrpcEpollLoop *protobuf_c_grpc_epoll_loop_new(void);
/** protobuf_c_grpc_epoll_loop_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcEpollLoop *protobuf_c_grpc_epoll_loop_try_new(ProtobufCError *error);

/**
 * Options for protobuf_c_grpc_io_system_new_epoll(). Like the other options
 * structs of this library, set `struct_size` to sizeof the struct (the _INIT
 * macro does) and leave the fields you do not use zeroed.
 *
 *   ProtobufCGrpcEpollOptions o = PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT;
 *   o.loop = loop;
 *   io = protobuf_c_grpc_io_system_new_epoll(&o);
 */
typedef struct ProtobufCGrpcEpollOptions {
	/** sizeof(ProtobufCGrpcEpollOptions). */
	size_t struct_size;
	/** Required: the loop to run on. */
	ProtobufCGrpcEpollLoop *loop;
	/** How many jobs of run_in_background() run at once, on threads of a
	 *  pool of this I/O system's own; 0 means 4. Further jobs wait. */
	unsigned thread_pool_size;
} ProtobufCGrpcEpollOptions;

#define PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT { sizeof(ProtobufCGrpcEpollOptions) }

/**
 * An I/O system that runs on `options->loop`. It is created floating: the first
 * server or client to take it claims the creation reference, and further ones
 * share it. If you use it without one, call `ref` and later `destroy`.
 * The loop must outlive it.
 */
ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_epoll(const ProtobufCGrpcEpollOptions *options);
/** protobuf_c_grpc_io_system_new_epoll(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcIoSystem *protobuf_c_grpc_io_system_try_new_epoll(
	const ProtobufCGrpcEpollOptions *options, ProtobufCError *error);

/**
 * Run the loop until nothing is left to wait for (no active connection,
 * listener or timer) or protobuf_c_grpc_epoll_loop_stop() is called.
 */
void protobuf_c_grpc_epoll_loop_run(ProtobufCGrpcEpollLoop *loop);

/**
 * Run one iteration: dispatch whatever is due and ready, waiting at most
 * `timeout_ms` milliseconds for something to happen (0: do not wait, -1:
 * wait as long as it takes). Returns nonzero if the loop still has something
 * to wait for. Useful to drive the loop from another one.
 */
int protobuf_c_grpc_epoll_loop_run_once(ProtobufCGrpcEpollLoop *loop,
					int timeout_ms);

/** Make a running protobuf_c_grpc_epoll_loop_run() return. */
void protobuf_c_grpc_epoll_loop_stop(ProtobufCGrpcEpollLoop *loop);

/**
 * Free the loop. Returns 0, or -1 (and does nothing) if I/O systems,
 * streams, listeners or timers created on it are still alive, as for
 * uv_loop_close().
 */
int protobuf_c_grpc_epoll_loop_close(ProtobufCGrpcEpollLoop *loop);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_EPOLL_H */
