/**
 * @file
 * protobuf-c-grpc-pipe: feeding a ProtobufCPushStream (a server's stream of
 * responses, say, or a client's of requests) from a ProtobufCPullStream, as
 * fast as the push stream's consumer takes it. Part of the core library.
 */
#ifndef PROTOBUF_C_GRPC_PIPE_H
#define PROTOBUF_C_GRPC_PIPE_H

#include <protobuf-c-grpc/protobuf-c-grpc-common.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * How a pipe asks to go on later: arrange for `func(arg)` to be called, soon, on
 * the thread the streams belong to, and not from inside this call. Returns 0,
 * or -1 if it cannot (and then `func` is not called).
 */
typedef int (*ProtobufCGrpcScheduleFunc)(void *data, void (*func)(void *),
					void *arg);

/** A ProtobufCGrpcScheduleFunc for the loop of an I/O system, which is `data`
 *  (a ProtobufCGrpcIoSystem with `post`). */
int protobuf_c_grpc_schedule_post(void *data, void (*func)(void *), void *arg);

/**
 * Send what `source` yields to `sink`, then end() it, or, if the source
 * fails, give it the source's error(). The pipe is the producer of `sink` and
 * the consumer of `source`: it finishes the one and closes the other, once,
 * and frees itself. It obeys the sink's consumer: it stops while paused, and
 * on cancel() finishes with CANCELLED.
 *
 * Nothing is written from inside this call, but from `schedule`d ones. So for
 * the requests of a client call, which must have their producer's part filled
 * in before the call is made, pipe into the stream and then make the call, both
 * on the loop thread:
 *
 *     requests = protobuf_c_push_stream_alloc(&file__descriptor, NULL);
 *     protobuf_c_grpc_pipe(source, requests,
 *                           protobuf_c_grpc_schedule_post, io);
 *     files__upload(service, requests, on_uploaded, data);
 *
 * and in a handler, with its responses:
 *
 *     protobuf_c_grpc_pipe(source, responses,
 *                           protobuf_c_grpc_schedule_post, io);
 *
 * A source that says BLOCKED must call its ready() on the same thread. One
 * that never does either is read until the sink pauses it, a few dozen
 * messages at a time, so that the loop is not kept from other things.
 *
 * Returns 0; or -1, leaving both streams to the caller, if their types differ,
 * there is no memory, or `schedule` fails. Should `schedule` fail later, the
 * pipe goes no further: on a call, its deadline or the connection's end then
 * decides.
 */
int protobuf_c_grpc_pipe(ProtobufCPullStream *source,
			  ProtobufCPushStream *sink,
			  ProtobufCGrpcScheduleFunc schedule, void *data);

/**
 * The same all at once, for a source and sink that are both ready to go as
 * fast as asked: such as a call that waits and a file, in a program with no
 * loop to come back to. Everything in `source` is written to `sink`, which is
 * then finished, and `source` closed, before this returns; how it went is for
 * the sink's consumer to say. If the sink calls cancel(), it stops there. A
 * source that says BLOCKED, and pause(), are not waited for: the first fails
 * the sink, and the second is ignored.
 */
void protobuf_c_grpc_copy(ProtobufCPullStream *source,
			   ProtobufCPushStream *sink);

#ifdef __cplusplus
}
#endif

#endif
