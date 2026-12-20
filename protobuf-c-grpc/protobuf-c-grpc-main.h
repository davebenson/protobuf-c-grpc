/**
 * @file
 * The program's default I/O system, for programs that do not want to choose one.
 *
 * A server or client (or load-balanced client, or Prometheus endpoint) whose
 * `io` is NULL uses it: epoll on Linux, poll(2) elsewhere, made when first
 * needed, unless protobuf_c_grpc_main_set_io() has named another.
 */
#ifndef PROTOBUF_C_GRPC_MAIN_H
#define PROTOBUF_C_GRPC_MAIN_H

#include "protobuf-c-grpc-io.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Use `io` as the default I/O system, instead of one made by the library. Call
 * it before anything has used the default. The system must have `ref` (a
 * reference is taken and kept for the life of the program), and `run_once` if
 * protobuf_c_grpc_main_run() is to run it. Returns 0; or -1 if there is a
 * default already, or `io` is unfit.
 */
int protobuf_c_grpc_main_set_io(ProtobufCGrpcIoSystem *io);

/** The default I/O system (for timers, say), made now if there is none. The
 *  reference is not the caller's. NULL if it cannot be made. */
ProtobufCGrpcIoSystem *protobuf_c_grpc_main_get_io(void);

/**
 * Run the default I/O system's loop, until there is nothing left to wait for or
 * protobuf_c_grpc_main_stop() is called. Returns 0, or -1 if there is no loop to
 * run.
 */
int protobuf_c_grpc_main_run(void);

/**
 * Call `callback(data)` every `millis` milliseconds (the first time that long
 * from now) while the default loop runs, for the life of the program. Call it
 * on the loop's thread, or before the loop runs. Returns 0, or -1.
 */
int protobuf_c_grpc_main_add_periodic(uint64_t millis, void (*callback)(void *data),
				      void *data);

/** Make protobuf_c_grpc_main_run() return; from any thread. */
void protobuf_c_grpc_main_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_MAIN_H */
