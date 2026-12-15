/*
 * libuv-client: a trivial gRPC client using libuv and protobuf-c-grpc.
 *
 *   usage: libuv-client [host [port [name [ca.pem]]]]
 *          (defaults: 127.0.0.1 50051 world, and no TLS)
 *
 * Connects to libuv-server and makes three calls at the same time over the
 * one HTTP/2 connection: SayHello (unary), SayHelloMany (server streaming)
 * and Collect (client streaming). Exits when all three have finished; the
 * exit status is nonzero if any call failed.
 *
 * With a fourth argument the connection uses TLS, verifying the server's
 * certificate against that CA file and the name given as `host`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <uv.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-uv.h>
#ifdef HAVE_OPENSSL
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#endif

#include "greeter.svc.pb-c.h"

static ProtobufCGrpcClient *client;
static uv_timer_t finish_timer;
static int calls_pending;
static int calls_failed;
static const char *name = "world";

static void
finish_cb(uv_timer_t *t)
{
	/* Freeing the client from inside one of its own callbacks would be
	 * unwise, so this runs from a timer on the next loop turn. */
	(void) t;
	protobuf_c_grpc_client_free(client);
	uv_close((uv_handle_t *) &finish_timer, NULL);
}

/* Called once for every finished call, whatever its type. This is also
 * where this program reports errors. */
static void
on_call_done(const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCGrpcCallStatus *call_status, void *user_data)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	(void) user_data;

	printf("client: %s finished: %s%s%s\n", method->name,
	       protobuf_c_grpc_status_name(status), message ? " - " : "",
	       message ? message : "");
	if (status != PROTOBUF_C_ERROR_OK)
		calls_failed++;
	if (--calls_pending == 0)
		uv_timer_start(&finish_timer, finish_cb, 0, 0);
}

/* A unary call's outcome: the reply, or why there is none. */
static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error,
	 void *closure_data)
{
	const char *what = closure_data;

	(void) error;		/* on_call_done() reports it */
	if (reply != NULL)
		printf("client: %s reply: %s\n", what, reply->message);
}

/* The consumer's part of a stream of replies. */
static void
many_message(ProtobufCPushStream *replies, const ProtobufCMessage *message)
{
	on_reply((const Example__HelloReply *) message, NULL,
		 replies->consumer_data);
}

static void
many_end(ProtobufCPushStream *replies)
{
	(void) replies;
}

static void
many_error(ProtobufCPushStream *replies, const ProtobufCError *error)
{
	(void) replies; (void) error;
}

static void
start_calls(void)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCAsyncSvc *greeter = protobuf_c_grpc_client_get_service(
		client, &example__greeter__svc_descriptor);
	ProtobufCPushStream *requests, *replies;
	static const char *const friends[] = { "alice", "bob", "carol" };
	size_t i;

	calls_pending = 3;	/* set up front: calls may finish synchronously */

	/* The first call makes the client connect. Calls made before the
	 * connection is up are queued. */
	req.name = (char *) name;
	example__greeter__async_svc__say_hello(greeter, &req, on_reply, "SayHello");

	/* server streaming: we make the stream the replies are written to */
	req.count = 3;
	replies = protobuf_c_push_stream_alloc(&example__hello_reply__descriptor,
					       NULL);
	replies->message = many_message;
	replies->end = many_end;
	replies->error = many_error;
	replies->consumer_data = "SayHelloMany";
	example__greeter__async_svc__say_hello_many(greeter, &req, replies);

	/* client streaming: we make the stream, the call reads it */
	requests = protobuf_c_push_stream_alloc(
		&example__hello_request__descriptor, NULL);
	example__greeter__async_svc__collect(greeter, requests, on_reply, "Collect");
	for (i = 0; i < sizeof friends / sizeof friends[0]; i++) {
		req.name = (char *) friends[i];
		protobuf_c_push_stream_message(requests, &req.base);
	}
	/* end of requests; this also frees the stream */
	protobuf_c_push_stream_end(requests);
}

int
main(int argc, char **argv)
{
	const char *host = argc > 1 ? argv[1] : "127.0.0.1";
	unsigned port = argc > 2 ? (unsigned) atoi(argv[2]) : 50051;
	uv_loop_t *loop = uv_default_loop();
	ProtobufCGrpcClientOptions opts = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcUvOptions uvo = PROTOBUF_C_GRPC_UV_OPTIONS_INIT;

	if (argc > 3)
		name = argv[3];

	opts.host = host;
	opts.port = port;
	uvo.loop = loop;
	opts.io = protobuf_c_grpc_io_system_new_uv(&uvo);
	opts.on_call_done = on_call_done;

	if (argc > 4) {
#ifdef HAVE_OPENSSL
		ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
		SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
		if (SSL_CTX_load_verify_locations(ctx, argv[4], NULL) != 1) {
			fprintf(stderr, "cannot load CA file %s\n", argv[4]);
			return 2;
		}
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
		ssl.ctx = ctx;
		opts.secure_transport =
			protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
		SSL_CTX_free(ctx);	/* the transport holds its own reference */
#else
		fprintf(stderr, "built without OpenSSL: no TLS\n");
		return 2;
#endif
	}

	client = protobuf_c_grpc_client_new(&opts);
	if (client == NULL) {
		fprintf(stderr, "cannot create the client\n");
		return 2;
	}
	uv_timer_init(loop, &finish_timer);
	start_calls();
	uv_run(loop, UV_RUN_DEFAULT);
	return calls_failed != 0;
}
