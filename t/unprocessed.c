/*
 * What a client knows of whether a server can have seen a failed call
 * (ProtobufCGrpcCallStatus::unprocessed), and a request given as bytes that
 * are packed already.
 *
 * A raw HTTP/2 peer, in a child process, answers the first request with a
 * RST_STREAM of REFUSED_STREAM, or with a GOAWAY that names no stream: both
 * say that the server did not process it. A real server takes the packed
 * request.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static TestLoop *loop;

/* ---- the raw peer ---- */

enum { REFUSE_STREAM, GO_AWAY };

static void
write_full(int fd, const void *p, size_t n)
{
	const uint8_t *b = p;

	while (n > 0) {
		ssize_t w = write(fd, b, n);

		test_assert(w > 0);
		b += w;
		n -= (size_t) w;
	}
}

static int
read_full(int fd, void *p, size_t n)
{
	uint8_t *b = p;

	while (n > 0) {
		ssize_t r = read(fd, b, n);

		if (r <= 0)
			return -1;
		b += r;
		n -= (size_t) r;
	}
	return 0;
}

static void
send_frame(int fd, unsigned type, unsigned flags, uint32_t stream,
	   const uint8_t *payload, size_t len)
{
	uint8_t h[9] = { (uint8_t) (len >> 16), (uint8_t) (len >> 8), (uint8_t) len,
			 (uint8_t) type, (uint8_t) flags,
			 (uint8_t) (stream >> 24), (uint8_t) (stream >> 16),
			 (uint8_t) (stream >> 8), (uint8_t) stream };

	write_full(fd, h, sizeof h);
	if (len > 0)
		write_full(fd, payload, len);
}

/* accept one client, wait for its request, answer it as `mode` says, and
 * wait for the client to hang up */
static void
raw_peer(int listen_fd, int mode)
{
	int fd = accept(listen_fd, NULL, NULL);
	uint8_t preface[24], h[9], sink[16384];
	uint32_t stream = 0;

	if (fd < 0 || read_full(fd, preface, sizeof preface) != 0)
		_exit(1);
	send_frame(fd, 4, 0, 0, NULL, 0);		/* our SETTINGS */
	for (;;) {
		size_t len;

		if (read_full(fd, h, sizeof h) != 0)
			_exit(1);
		len = ((size_t) h[0] << 16) | ((size_t) h[1] << 8) | h[2];
		if (len > sizeof sink || (len > 0 && read_full(fd, sink, len) != 0))
			_exit(1);
		if (h[3] == 4 && !(h[4] & 1))
			send_frame(fd, 4, 1, 0, NULL, 0);	/* ack theirs */
		if (h[3] == 1) {			/* the request's HEADERS */
			stream = (((uint32_t) h[5] << 24) | ((uint32_t) h[6] << 16) |
				  ((uint32_t) h[7] << 8) | h[8]) & 0x7fffffffu;
			break;
		}
	}
	if (mode == REFUSE_STREAM) {
		static const uint8_t refused[4] = { 0, 0, 0, 7 };

		send_frame(fd, 3, 0, stream, refused, sizeof refused);
	} else {
		static const uint8_t none[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

		send_frame(fd, 7, 0, 0, none, sizeof none);	/* last stream 0 */
	}
	while (read(fd, sink, sizeof sink) > 0)
		;
	_exit(0);
}

/* ---- the client's side ---- */

typedef struct {
	int calls;
	ProtobufCErrorCode code;
	ProtobufCGrpcUnprocessed unprocessed;
	size_t struct_size;
	char message[96];
} Outcome;

static void
on_status(const ProtobufCGrpcCallStatus *status, void *data)
{
	Outcome *o = data;

	o->calls++;
	o->code = status->code;
	o->struct_size = status->struct_size;
	o->unprocessed = status->unprocessed;
	snprintf(o->message, sizeof o->message, "%s",
		 status->message != NULL ? status->message : "");
	test_loop_stop(loop);
}

static void
on_reply(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) r; (void) error; (void) d;
}

static void
test_refused(int mode, const char *what)
{
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a;
	socklen_t alen = sizeof a;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	Outcome o;
	pid_t pid;
	int status;

	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	test_assert(lfd >= 0 && bind(lfd, (struct sockaddr *) &a, sizeof a) == 0 &&
		    listen(lfd, 1) == 0 &&
		    getsockname(lfd, (struct sockaddr *) &a, &alen) == 0);
	pid = fork();
	test_assert(pid >= 0);
	if (pid == 0)
		raw_peer(lfd, mode);
	close(lfd);

	memset(&o, 0, sizeof o);
	loop = test_loop_new();
	co.host = "127.0.0.1";
	co.port = ntohs(a.sin_port);
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	test_assert(protobuf_c_grpc_client_caller_init(&caller,
		protobuf_c_grpc_client_add_service(client,
			&example__greeter__svc_descriptor, NULL)) == 0);
	caller.status = on_status;
	caller.data = &o;
	req.name = "x";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_loop_run(loop);

	test_assert(o.calls == 1);
	test_assert(o.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(o.struct_size >= offsetof(ProtobufCGrpcCallStatus, unprocessed) +
				      sizeof o.unprocessed);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED);
	if (mode == GO_AWAY)	/* the attempt was ended by the connection, not cancelled */
		test_assert(strcmp(o.message, "the server is going away") == 0);
	protobuf_c_grpc_client_free(client);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(waitpid(pid, &status, 0) == pid);
	test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	printf("unprocessed: %s ok\n", what);
}

/* ---- a request that is packed already ---- */

static char reply_text[128];

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	char text[128];

	(void) s;
	snprintf(text, sizeof text, "Hello, %s!", req->name);
	reply.message = text;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	(void) s; (void) req;
	protobuf_c_push_stream_end(responses);
}

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	cl(NULL, NULL, d);
}

static void
on_reply_text(const Example__HelloReply *r, const ProtobufCError *error, void *d)
{
	(void) error; (void) d;
	if (r != NULL)
		snprintf(reply_text, sizeof reply_text, "%s", r->message);
}

static void
test_packed_request(void)
{
	Example__Greeter__AsyncSvc greeter =
		(Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *svc;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	ProtobufCGrpc__Target t;
	ProtobufCAsyncInvokeData data;
	Outcome o;
	unsigned port = test_free_port();
	size_t len;
	uint8_t *bytes;

	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	/* the request goes as the bytes that it packs to, not as a message */
	req.name = "packed";
	len = example__hello_request__get_packed_size(&req);
	bytes = malloc(len);
	test_assert(bytes != NULL);
	example__hello_request__pack(&req, bytes);

	memset(&o, 0, sizeof o);
	test_assert(protobuf_c_grpc__resolve(svc, &t) == 0);
	t.status_func = on_status;
	t.status_data = &o;
	t.request_len = len;
	t.request_bytes = bytes;
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = 0;		/* SayHello */
	data.closure = (ProtobufCAsyncSvcClosure) on_reply_text;
	protobuf_c_grpc__invoke(&t, &data);
	test_loop_run(loop);

	test_assert(o.calls == 1 && o.code == PROTOBUF_C_ERROR_OK);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_PROCESSED);
	test_assert(strcmp(reply_text, "Hello, packed!") == 0);
	free(bytes);
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_server_free(server);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	puts("unprocessed: a request given as packed bytes ok");
}

int
main(void)
{
	alarm(60);		/* a hang is a failure */
	signal(SIGPIPE, SIG_IGN);
	test_refused(REFUSE_STREAM, "a refused stream");
	test_refused(GO_AWAY, "a GOAWAY that names no stream");
	test_packed_request();
	return 0;
}
