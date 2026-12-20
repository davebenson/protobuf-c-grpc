/**
 * @file
 * A small thread pool, for I/O systems that have none of their own (see
 * ProtobufCGrpcIoSystem::run_in_background), and for anyone else who wants
 * to run blocking work off the event loop's thread.
 *
 * Threads are started when work arrives and there is no idle thread to take
 * it, up to a limit, and exit after being idle for a while. A pool with no
 * work has no threads.
 */
#ifndef PROTOBUF_C_GRPC_THREADPOOL_H
#define PROTOBUF_C_GRPC_THREADPOOL_H

#include "protobuf-c-grpc-io.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProtobufCGrpcThreadPool ProtobufCGrpcThreadPool;

typedef struct ProtobufCGrpcThreadPoolOptions {
	size_t struct_size;		/* sizeof(ProtobufCGrpcThreadPoolOptions) */
	/** At most this many jobs run at once; more wait in a queue.
	 *  0: 4. */
	unsigned max_threads;
	/** How long a thread waits for work before exiting. 0: 10000. */
	unsigned idle_timeout_ms;
} ProtobufCGrpcThreadPoolOptions;

#define PROTOBUF_C_GRPC_THREAD_POOL_OPTIONS_INIT \
	{ sizeof(ProtobufCGrpcThreadPoolOptions), 0, 0 }

/** `options` may be NULL. Stops the program if it cannot. */
ProtobufCGrpcThreadPool *protobuf_c_grpc_thread_pool_new(
	const ProtobufCGrpcThreadPoolOptions *options);
/** protobuf_c_grpc_thread_pool_new(), but a failure is returned: NULL,
 *  with the reason in `error` (may be NULL). */
ProtobufCGrpcThreadPool *protobuf_c_grpc_thread_pool_try_new(
	const ProtobufCGrpcThreadPoolOptions *options, ProtobufCError *error);

/**
 * Queue a job. A pool thread calls `run(data)`, then, if `done` is not NULL,
 * `done(output, done_data)` (on that same thread), where `output` is what
 * `run` returned. Jobs start in the order they were submitted. Callable from
 * any thread, including a job of the same pool. Returns 0, or -1 (and then
 * neither function will be called).
 */
int protobuf_c_grpc_thread_pool_submit(ProtobufCGrpcThreadPool *pool,
					void *(*run)(void *data), void *data,
					void (*done)(void *output,
						     void *done_data),
					void *done_data);

/**
 * Wait for every job submitted so far to finish (jobs do not get dropped),
 * then free the pool. Do not submit during or after this, and do not call it
 * from a job of the same pool.
 */
void protobuf_c_grpc_thread_pool_free(ProtobufCGrpcThreadPool *pool);

/**
 * What an I/O system's `run_in_background` can be made of, if it has `post`:
 * `run(data)` on a thread of `pool`, then `done(output, done_data)` on the
 * loop's thread, delivered with io->post(). Returns 0, or -1 (and then
 * neither function will be called), also if `io` has no `post`.
 */
int protobuf_c_grpc_thread_pool_run_for_loop(ProtobufCGrpcThreadPool *pool,
					      ProtobufCGrpcIoSystem *io,
					      void *(*run)(void *data),
					      void *data,
					      void (*done)(void *output,
							   void *done_data),
					      void *done_data);

/**
 * A pool shared by the whole process, made on first use with the default
 * options. It is never freed. Returns NULL on failure.
 */
ProtobufCGrpcThreadPool *protobuf_c_grpc_thread_pool_default(void);

#ifdef __cplusplus
}
#endif

#endif
