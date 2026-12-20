/*
 * libuv-server: a trivial gRPC server using libuv and protobuf-c-grpc.
 *
 *   usage: libuv-server [port [cert.pem key.pem]]   (default port 50051)
 *
 * Implements the Greeter service from greeter.proto:
 *   SayHello      unary; the name "details" is refused with a google.rpc.Status, to
 *                 show what a client can be told about a failure
 *   SayHelloMany  server streaming; replies come from a libuv timer, which
 *                 shows a handler answering asynchronously
 *   Collect       client streaming; greets everybody in the request stream
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <uv.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-uv.h>
#include <protobuf-c-grpc/protobuf-c-grpc-features.h>
#if PROTOBUF_C_GRPC_USE_FEATURES
#include <protobuf-c-grpc/protobuf-c-grpc-status.h>
#include <protobuf-c-grpc/google/rpc/error_details.pb-c.h>
#include <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>
#endif
#ifdef HAVE_ZLIB
#include <protobuf-c-grpc/protobuf-c-grpc-zlib.h>
#endif
#ifdef HAVE_ZSTD
#include <protobuf-c-grpc/protobuf-c-grpc-zstd.h>
#endif
#ifdef HAVE_SNAPPY
#include <protobuf-c-grpc/protobuf-c-grpc-snappy.h>
#endif
#ifdef HAVE_OPENSSL
#include <protobuf-c-grpc/protobuf-c-grpc-openssl.h>
#endif
#include "greeter.svc.pb-c.h"

/* ---- SayHello: unary ---- */

#if PROTOBUF_C_GRPC_USE_FEATURES
/* The call fails, and grpc-status-details-bin says why: a standard detail, one of this
 * service's own messages (which a client learns of by reflection), and one of a type
 * that a client is not likely to know. */
static void
refuse_with_details(Example__HelloReply_AsyncSvcClosure closure, void *closure_data)
{
	ProtobufCError error;
	ProtobufCGrpcStatus *st = protobuf_c_grpc_status_new(PROTOBUF_C_ERROR_INVALID_ARGUMENT,
							      "that name is not acceptable");
	Google__Rpc__BadRequest__FieldViolation violation = GOOGLE__RPC__BAD_REQUEST__FIELD_VIOLATION__INIT;
	Google__Rpc__BadRequest__FieldViolation *violations[1] = { &violation };
	Google__Rpc__BadRequest bad = GOOGLE__RPC__BAD_REQUEST__INIT;
	Example__HelloRequest instead = EXAMPLE__HELLO_REQUEST__INIT;
	Google__Protobuf__SourceCodeInfo other = GOOGLE__PROTOBUF__SOURCE_CODE_INFO__INIT;

	if (st == NULL) {
		closure(NULL, NULL, closure_data);
		return;
	}
	violation.field = "name";
	violation.description = "\"details\" asks for this";
	bad.n_field_violations = 1;
	bad.field_violations = violations;
	instead.name = "world";
	protobuf_c_grpc_status_add_detail(st, &bad.base);
	protobuf_c_grpc_status_add_detail(st, &instead.base);
	protobuf_c_grpc_status_add_detail(st, &other.base);

	protobuf_c_error_init(&error);
	error.code = (ProtobufCErrorCode) st->code;
	error.message = st->message;
	protobuf_c_error_add_detail(&error, &protobuf_c_grpc_status_key, st);	/* the error's now */
	closure(NULL, &error, closure_data);
	protobuf_c_error_clear(&error);
}
#endif

static void
greeter_say_hello(Example__Greeter_AsyncSvc *service, const Example__HelloRequest *req,
	  Example__HelloReply_AsyncSvcClosure closure, void *closure_data)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[256];
	ProtobufCGrpcServerCall *call = protobuf_c_grpc_current_call(&req->base);
	static const ProtobufCGrpcHeader initial[] = { { "x-greeter", "libuv-server" } };
	ProtobufCGrpcHeader trailer[1];
	(void) service;

#if PROTOBUF_C_GRPC_USE_FEATURES
	if (strcmp(req->name, "details") == 0) {
		refuse_with_details(closure, closure_data);
		return;
	}
#endif
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	/* headers go before the reply, trailers after it: metadata, as for any
	 * gRPC server (grpcurl-clone -v shows them) */
	protobuf_c_grpc_server_call_set_headers(call, 1, initial);
	trailer[0].name = "x-greeted";
	trailer[0].value = req->name;
	protobuf_c_grpc_server_call_set_trailers(call, 1, trailer);
	closure(&reply, NULL, closure_data);	/* a unary reply ends the call */
}

/* ---- SayHelloMany: server streaming, driven by a timer ---- */

typedef struct {
	uv_timer_t timer;
	char *name;
	int sent, total;
	int cancelled;
	ProtobufCPushStream *responses;
} ManyState;

static void
many_closed(uv_handle_t *h)
{
	ManyState *st = (ManyState *) h;
	free(st->name);
	free(st);
}

static void
many_tick(uv_timer_t *t)
{
	ManyState *st = (ManyState *) t;

	if (st->cancelled) {		/* the call is over: stop */
		ProtobufCError error =
			PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
					      NULL);

		protobuf_c_push_stream_error(st->responses, &error);
	} else if (st->sent < st->total) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
		char text[256];
		snprintf(text, sizeof text, "Hello #%d, %s!", ++st->sent, st->name);
		reply.message = text;
		protobuf_c_push_stream_message(st->responses, &reply.base);
		return;
	} else {
		protobuf_c_push_stream_end(st->responses);
	}
	uv_close((uv_handle_t *) &st->timer, many_closed);
}

/* grpc calls this if the call ends first (the client went away, say). The
 * stream must still be finished, but not from in here: the timer does it. */
static void
many_cancel(ProtobufCPushStream *responses)
{
	ManyState *st = responses->producer_data;

	st->cancelled = 1;
}

static void
greeter_say_hello_many(Example__Greeter_AsyncSvc *service,
	       const Example__HelloRequest *req,
	       ProtobufCPushStream *responses)
{
	ManyState *st = calloc(1, sizeof(*st));
	(void) service;

	st->name = strdup(req->name);
	st->total = req->count;
	st->responses = responses;
	responses->cancel = many_cancel;
	responses->producer_data = st;
	uv_timer_init(uv_default_loop(), &st->timer);
	uv_timer_start(&st->timer, many_tick, 200, 200);
}

/* ---- Collect: client streaming ---- */

typedef struct {
	char *names;			/* "a, b, c" */
	Example__HelloReply_AsyncSvcClosure closure;
	void *closure_data;
} Collect;

static void
collect_message(ProtobufCPushStream *requests, const ProtobufCMessage *msg)
{
	Collect *cs = requests->consumer_data;
	const Example__HelloRequest *req = (const Example__HelloRequest *) msg;
	size_t old = cs->names ? strlen(cs->names) : 0;
	size_t len = old + strlen(req->name) + 3;

	cs->names = realloc(cs->names, len);
	snprintf(cs->names + old, len - old, "%s%s", old ? ", " : "",
		 req->name);
}

/* The client sent all it meant to: send the one reply. */
static void
collect_end(ProtobufCPushStream *requests)
{
	Collect *cs = requests->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[1024];

	snprintf(text, sizeof text, "Hello, %s!",
		 cs->names ? cs->names : "nobody");
	reply.message = text;
	cs->closure(&reply, NULL, cs->closure_data);
}

/* The requests were cut off: do not act on the part that arrived. */
static void
collect_error(ProtobufCPushStream *requests, const ProtobufCError *error)
{
	Collect *cs = requests->consumer_data;

	cs->closure(NULL, error, cs->closure_data);
}

static void
collect_destroy(ProtobufCPushStream *requests)
{
	Collect *cs = requests->consumer_data;

	free(cs->names);
	free(cs);
}

static void
greeter_collect(Example__Greeter_AsyncSvc *service, ProtobufCPushStream *requests,
	Example__HelloReply_AsyncSvcClosure closure, void *closure_data)
{
	Collect *cs = calloc(1, sizeof(*cs));
	(void) service;

	cs->closure = closure;
	cs->closure_data = closure_data;
	requests->message = collect_message;
	requests->end = collect_end;
	requests->error = collect_error;
	requests->consumer_data = cs;
	requests->consumer_destroy = collect_destroy;
}

/* ---- assembling the server ---- */

static void
on_call_done(const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCGrpcCallStatus *call_status, void *user_data)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	(void) user_data;
	fprintf(stderr, "server: %s finished: %s%s%s\n",
		method ? method->name : "(unknown method)",
		protobuf_c_grpc_status_name(status), message ? " - " : "",
		message ? message : "");
}

int
main(int argc, char **argv)
{
	/* The INIT macro takes a prefix and appends the lower-cased method
	 * names: greeter_say_hello, greeter_say_hello_many, greeter_collect. */
	Example__Greeter_AsyncSvc greeter = EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	uv_loop_t *loop = uv_default_loop();
	/* the first argument is a port, or "unix:/path" for a unix-domain socket */
	const char *listen_host = argc > 1 && strncmp(argv[1], "unix:", 5) == 0 ? argv[1] : "127.0.0.1";
	int port = argc > 1 && strncmp(argv[1], "unix:", 5) != 0 ? atoi(argv[1]) : argc > 1 ? 0 : 50051;
	ProtobufCGrpcServerOptions opts = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcUvOptions uvo = PROTOBUF_C_GRPC_UV_OPTIONS_INIT;
	ProtobufCGrpcServer *server;

	opts.services = services;
	opts.n_services = 1;
	opts.server_header = "libuv-server";
#ifdef HAVE_ZLIB
	{	/* reads them all, best first; answers in the best that the client reads */
		static ProtobufCGrpcCompressor *const known[] = {
			&protobuf_c_grpc_zlib_gzip, &protobuf_c_grpc_zlib_deflate,
#ifdef HAVE_ZSTD
			&protobuf_c_grpc_zstd,
#endif
#ifdef HAVE_SNAPPY
			&protobuf_c_grpc_snappy,
#endif
		};

		opts.compressors = known;	/* best first */
		opts.n_compressors = sizeof known / sizeof known[0];
	}
#endif
	opts.reflection = true;		/* so that grpcurl and examples/grpcurl-clone can ask */
	uvo.loop = loop;
	opts.io = protobuf_c_grpc_io_system_new_uv(&uvo);
	opts.on_call_done = on_call_done;

	if (argc > 3) {
#ifdef HAVE_OPENSSL
		/* Optional TLS: libuv-server PORT CERT.pem KEY.pem */
		ProtobufCGrpcOpensslOptions ssl = PROTOBUF_C_GRPC_OPENSSL_OPTIONS_INIT;
		SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
		if (SSL_CTX_use_certificate_chain_file(ctx, argv[2]) != 1 ||
		    SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1) {
			fprintf(stderr, "cannot load certificate/key\n");
			return 1;
		}
		ssl.ctx = ctx;
		opts.secure_transport =
			protobuf_c_grpc_secure_transport_system_new_openssl(&ssl);
		SSL_CTX_free(ctx);	/* the transport holds its own reference */
#else
		fprintf(stderr, "built without OpenSSL: no TLS\n");
		return 1;
#endif
	}

	server = protobuf_c_grpc_server_new(&opts);
	if (server == NULL ||
	    protobuf_c_grpc_server_listen(server, listen_host, (unsigned) port) != 0) {
		fprintf(stderr, "cannot listen on port %d\n", port);
		return 1;
	}
	if (port == 0)
		fprintf(stderr, "server: listening on %s%s\n", listen_host, argc > 3 ? " (TLS)" : "");
	else
		fprintf(stderr, "server: listening on 127.0.0.1:%d%s\n", port,
			argc > 3 ? " (TLS)" : "");
	uv_run(loop, UV_RUN_DEFAULT);
	protobuf_c_grpc_server_free(server);
	uv_run(loop, UV_RUN_DEFAULT);	/* let the shutdown complete */
	return 0;
}
