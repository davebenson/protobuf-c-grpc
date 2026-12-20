/**
 * @file
 * io_uring adapter for protobuf-c-grpc (library: protobuf-c-grpc-uring).
 *
 * A small single-threaded event loop on Linux's io_uring (through liburing),
 * for programs that have no event loop of their own. As with the poll adapter,
 * the I/O system and its loop are one object, which any number of servers and
 * clients share.
 *
 * Accepting, connecting, receiving and sending (when the socket's buffer is
 * full) are io_uring operations, submitted together once per iteration of the
 * loop, so a busy loop makes about one system call per iteration however many
 * connections it serves. Timers are kept by the loop and bound the time it
 * waits.
 *
 * The loop is single-threaded, except that the I/O system's `post` function
 * (used by thread safe clients) may be called from other threads; it wakes the
 * loop through an eventfd that the loop owns.
 *
 * Requires Linux 5.6 or later. protobuf_c_grpc_io_system_try_new_uring()
 * returns NULL (with `errno` set, ENOSYS or EPERM typically) where io_uring is
 * missing or forbidden (some container runtimes block it), so that a program
 * can fall back to the poll adapter.
 *
 * Limitations: host names given to `connect` are resolved with a blocking
 * getaddrinfo() call (numeric addresses never block); `listen` takes address
 * literals only, like the other adapters.
 */
#ifndef PROTOBUF_C_GRPC_URING_H
#define PROTOBUF_C_GRPC_URING_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Options for protobuf_c_grpc_io_system_new_uring(). Like the other options
 * structs of this library, set `struct_size` to sizeof the struct (the _INIT
 * macro does) and leave the fields you do not use zeroed.
 */
typedef struct ProtobufCGrpcUringOptions {
	/** sizeof(ProtobufCGrpcUringOptions). */
	size_t struct_size;
	/** How many jobs of run_in_background() run at once, on threads of a
	 *  pool of this I/O system's own; 0 means 4. Further jobs wait. */
	unsigned thread_pool_size;
	/** The number of entries of the submission queue (rounded up to a
	 *  power of two by the kernel); 0 means 256. Operations beyond it are
	 *  not lost: the loop submits early when the queue is full. */
	unsigned entries;
} ProtobufCGrpcUringOptions;

#define PROTOBUF_C_GRPC_URING_OPTIONS_INIT { sizeof(ProtobufCGrpcUringOptions) }

/**
 * An I/O system with an event loop of its own. `options` may be NULL. Stops the
 * program if it cannot. The try_ form leaves
 * `errno` set when it fails.
 *
 * Any number of servers and clients may share one. It is created floating: the
 * first to take it claims the creation reference, and further ones add theirs.
 * If you go on using it after giving it to them (to run it, say), that is
 * fine: it is only freed by protobuf_c_grpc_uring_close().
 */
ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_uring(const ProtobufCGrpcUringOptions *options);
/** protobuf_c_grpc_io_system_new_uring(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcIoSystem *protobuf_c_grpc_io_system_try_new_uring(
	const ProtobufCGrpcUringOptions *options, ProtobufCError *error);

/**
 * Run the loop until nothing is left to wait for (no active connection,
 * listener or timer) or protobuf_c_grpc_uring_stop() is called. `io`, here and
 * below, is one made by protobuf_c_grpc_io_system_new_uring().
 *
 * Neither this nor protobuf_c_grpc_uring_run_once() may be called from a callback
 * of the same loop (a handler, a timer, a hook): that aborts the program.
 */
void protobuf_c_grpc_uring_run(ProtobufCGrpcIoSystem *io);

/**
 * Run one iteration: dispatch whatever is due and ready, waiting at most
 * `timeout_ms` milliseconds for something to happen (0: do not wait, -1:
 * wait as long as it takes). Returns nonzero if the loop still has something
 * to wait for. Useful to drive the loop from another one.
 */
int protobuf_c_grpc_uring_run_once(ProtobufCGrpcIoSystem *io, int timeout_ms);

/** Make a running protobuf_c_grpc_uring_run() return. */
void protobuf_c_grpc_uring_stop(ProtobufCGrpcIoSystem *io);

/**
 * Free the I/O system and its loop, once everything on it is gone: run the loop
 * after freeing the servers and clients, so that their connections finish
 * closing, and release any reference you took. Returns 0, or -1 (and does
 * nothing) if it is still in use, as uv_loop_close() does. A program that is
 * about to exit need not call it.
 */
int protobuf_c_grpc_uring_close(ProtobufCGrpcIoSystem *io);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_URING_H */
