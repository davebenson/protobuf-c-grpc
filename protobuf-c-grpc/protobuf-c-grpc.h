/**
 * @file
 * protobuf-c-grpc: gRPC over HTTP/2 for protobuf-c, built on nghttp2-v2.
 *
 * Servers and clients are both described using the standard ProtobufCAsyncSvc
 * interface; streaming methods use ProtobufCPushStream (see
 * protobuf-c-streams.h). Most programs give a server or client an I/O system and
 * let it run its own connections (see docs/USING.md).
 *
 * This header includes protobuf-c-grpc-server.h and protobuf-c-grpc-client.h;
 * a program that is only one of the two may include just that.
 *
 * Two parts have headers of their own:
 *  - protobuf-c-grpc-synchronous.h: calls that wait for their answers;
 *  - protobuf-c-grpc-conn.h: the protocol without I/O, for a caller that
 *    owns the sockets itself.
 *
 * Nothing in this library is thread safe unless it says so: a connection, and
 * every call made through it, must be used from one thread (or with external
 * locking). The exceptions are a client created with `thread_safe` (see
 * ProtobufCGrpcClientOptions), which can be called from any thread, and a
 * server created with `thread_safe` (see ProtobufCGrpcServerOptions), whose
 * handlers can answer from any thread.
 *
 * The functions that set a program up (making servers and clients, adding
 * services, listening) stop the program, with a message, if they fail: there is
 * no result to check. Each has a `try_` form that returns the failure, with a
 * ProtobufCError saying why, for programs that have something else to do then.
 *
 * Getting a service handle from a client is the exception, as a program may do
 * it at any time: protobuf_c_grpc_client_get_service() returns the failure, and
 * _get_service_or_die() is the one that stops the program.
 */
#ifndef PROTOBUF_C_GRPC_H
#define PROTOBUF_C_GRPC_H

#include <protobuf-c-grpc/protobuf-c-grpc-server.h>
#include <protobuf-c-grpc/protobuf-c-grpc-client.h>

#endif /* PROTOBUF_C_GRPC_H */
