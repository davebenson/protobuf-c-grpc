/**
 * @file
 * A small HTTP/1.1 client (library: protobuf-c-grpc-http1), on the same I/O
 * and TLS plugins as the rest of protobuf-c-grpc, with llhttp (vendored, in
 * third-party/llhttp) doing the parsing. It has no threads and needs no HTTP
 * stack of its own: connect, send one request, read one response, close.
 *
 * Deliberately little:
 *  - one request per connection ("Connection: close"): no keep-alive, no
 *    pipelining, no connection pool;
 *  - the whole response is buffered (up to `max_response_bytes`), and it is
 *    handed over when it is complete; redirects are not followed;
 *  - the body of a request is sent as it is (a Content-Length): no chunked
 *    uploads, no "Expect: 100-continue"; responses may be chunked, or
 *    delimited by the close of the connection.
 *
 * Everything runs on the loop's thread, and `done` is called from it exactly
 * once, never from inside protobuf_c_grpc_http1_request() unless that fails.
 * https needs a ProtobufCGrpcSecureTransportSystem, which verifies the server
 * as it has been set up to (see the TLS adapters); without one an https URL
 * is refused.
 */
#ifndef PROTOBUF_C_GRPC_HTTP1_H
#define PROTOBUF_C_GRPC_HTTP1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protobuf-c-grpc-auth.h"
#include "protobuf-c-grpc-io.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ProtobufCGrpcHttp1Options {
	/** sizeof(ProtobufCGrpcHttp1Options). */
	size_t struct_size;
	/** Required. A request takes a reference (ProtobufCGrpcIoSystem::ref)
	 *  for as long as it runs, if the system has `ref`: the caller must
	 *  already hold one of its own, so that the first reference does not
	 *  "claim" a floating system. A system without `ref` must outlive the
	 *  requests. */
	ProtobufCGrpcIoSystem *io;
	/** For https. NULL: only http. Referenced like `io`. */
	ProtobufCGrpcSecureTransportSystem *secure_transport;
	/** Total time allowed from the start to the whole answer; 0 means 10
	 *  seconds. */
	unsigned timeout_ms;
	/** An answer (headers and body) larger than this fails the request; 0
	 *  means 1 MiB. */
	size_t max_response_bytes;
} ProtobufCGrpcHttp1Options;

#define PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT { sizeof(ProtobufCGrpcHttp1Options) }

typedef struct ProtobufCGrpcHttp1Request {
	/** sizeof(ProtobufCGrpcHttp1Request). */
	size_t struct_size;
	/** "GET", "POST"...; NULL means "GET". */
	const char *method;
	/** "http://host[:port]/path?query" or "https://...". */
	const char *url;
	/** Headers to send besides Host, Connection, User-Agent and
	 *  Content-Length (which are always set, and must not be given here).
	 *  A name or value with a control character is refused. */
	size_t n_headers;
	const ProtobufCGrpcHeader *headers;
	/** The body, if any: `body_len` bytes. Sent with a Content-Length,
	 *  also if empty for a POST or PUT. */
	size_t body_len;
	const void *body;
} ProtobufCGrpcHttp1Request;

/**
 * The answer: the HTTP status and the body (`body_len` bytes, valid only
 * during the call; a NUL follows it). If no HTTP answer could be had
 * (connection refused, timeout, TLS failure, a malformed or oversize
 * answer...), `http_status` is 0 and the body is a NUL terminated description
 * of the problem.
 */
typedef void (*ProtobufCGrpcHttp1Done)(void *done_data, int http_status,
					size_t body_len, const char *body);

/**
 * Start a request. Everything the arguments hold is copied. Returns 0, with
 * `done` to be called later; or -1 if the request cannot be made (bad
 * options, an unusable URL or header, https without a TLS system, out of
 * memory), in which case `done` is not called.
 */
int protobuf_c_grpc_http1_request(const ProtobufCGrpcHttp1Options *options,
				   const ProtobufCGrpcHttp1Request *request,
				   ProtobufCGrpcHttp1Done done, void *done_data);

#ifdef __cplusplus
}
#endif

#endif /* PROTOBUF_C_GRPC_HTTP1_H */
