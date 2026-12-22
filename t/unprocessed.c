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
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-retry.h"
#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

static TestLoop *loop;

/* ---- the raw peer ---- */

/* What the peer does with each request, in turn, whichever connection it is
 * on; ACT_END ends the script, and the peer with the last connection. */
enum { ACT_END, ACT_REFUSE, ACT_GOAWAY, ACT_OK };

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

/* A response to a stream: `:status 200`, `content-type: application/grpc`, one
 * HelloReply, and `grpc-status: 0`, with the headers as HPACK has them. */
static void
send_ok(int fd, uint32_t stream, const char *text)
{
	static const uint8_t headers[] = {
		0x88,				/* :status 200 */
		0x0f, 0x10, 16,			/* content-type, literal, 16 bytes: */
		'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/',
		'g', 'r', 'p', 'c'
	};
	static const uint8_t trailers[] = {
		0x00, 11, 'g', 'r', 'p', 'c', '-', 's', 't', 'a', 't', 'u', 's', 1, '0'
	};
	uint8_t data[96];
	size_t len = strlen(text);

	test_assert(len < 64);
	data[0] = 0;				/* not compressed */
	data[1] = data[2] = data[3] = 0;
	data[4] = (uint8_t) (len + 2);		/* the message: field 1, a string */
	data[5] = 0x0a;
	data[6] = (uint8_t) len;
	memcpy(data + 7, text, len);
	send_frame(fd, 1, 0x4, stream, headers, sizeof headers);
	send_frame(fd, 0, 0, stream, data, 7 + len);
	send_frame(fd, 1, 0x5, stream, trailers, sizeof trailers);
}

static void
raw_peer(int listen_fd, const int *actions)
{
	size_t next = 0;
	uint8_t preface[24], h[9], sink[16384];

	for (;;) {
		int fd = accept(listen_fd, NULL, NULL);
		int hung_up = 0;

		if (fd < 0 || read_full(fd, preface, sizeof preface) != 0)
			_exit(1);
		send_frame(fd, 4, 0, 0, NULL, 0);		/* our SETTINGS */
		while (!hung_up) {
			size_t len;
			uint32_t stream;

			if (read_full(fd, h, sizeof h) != 0)
				break;
			len = ((size_t) h[0] << 16) | ((size_t) h[1] << 8) | h[2];
			if (len > sizeof sink || (len > 0 && read_full(fd, sink, len) != 0))
				_exit(1);
			if (h[3] == 4 && !(h[4] & 1))
				send_frame(fd, 4, 1, 0, NULL, 0);	/* ack theirs */
			if (h[3] != 1)
				continue;
			/* a request's HEADERS */
			stream = (((uint32_t) h[5] << 24) | ((uint32_t) h[6] << 16) |
				  ((uint32_t) h[7] << 8) | h[8]) & 0x7fffffffu;
			switch (actions[next++]) {
			case ACT_REFUSE: {
				static const uint8_t refused[4] = { 0, 0, 0, 7 };

				send_frame(fd, 3, 0, stream, refused, sizeof refused);
				break;
			}
			case ACT_GOAWAY: {
				static const uint8_t none[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

				send_frame(fd, 7, 0, 0, none, sizeof none);	/* last stream 0 */
				usleep(200000);	/* let the client see it, and then go */
				hung_up = 1;
				break;
			}
			case ACT_OK:
				send_ok(fd, stream, "Hello, x!");
				break;
			default:
				_exit(1);
			}
		}
		close(fd);
		if (actions[next] == ACT_END)
			_exit(0);
		{
			/* there is more to do, so the client should come back: if it does
			 * not, the script was not used up, which is a failure */
			struct pollfd p = { listen_fd, POLLIN, 0 };

			if (poll(&p, 1, 1500) <= 0)
				_exit(2);
		}
	}
}

/* ---- the client's side ---- */

typedef struct {
	int calls;
	ProtobufCErrorCode code;
	ProtobufCGrpcUnprocessed unprocessed;
	size_t struct_size;
	char message[96];
	char reply[96];
	/* what an observer heard of retries */
	int n_retry_events, retry_reason, next_attempt;
	ProtobufCErrorCode retry_status;
	unsigned fin_retries, fin_transparent, fin_hedges;
} Outcome;

static Outcome *reply_to;

static void
observe_retries(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	if (reply_to == NULL)
		return;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_RETRY) {
		reply_to->n_retry_events++;
		reply_to->retry_reason = ev->retry_reason;
		reply_to->next_attempt = ev->attempt;
		reply_to->retry_status = ev->status;
	} else if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) {
		reply_to->fin_retries = ev->n_retries;
		reply_to->fin_transparent = ev->n_transparent_retries;
		reply_to->fin_hedges = ev->n_hedges;
	}
}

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
	(void) error; (void) d;
	if (r != NULL && reply_to != NULL)
		snprintf(reply_to->reply, sizeof reply_to->reply, "%s", r->message);
}

/* One call to the raw peer, which does `actions`; the client has a retry policy
 * if `retry` (which asks for nothing but transparent retries). */
static void
run_peer(const int *actions, bool retry, Outcome *o)
{
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a;
	socklen_t alen = sizeof a;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClientAddServiceOptions so = PROTOBUF_C_GRPC_CLIENT_ADD_SERVICE_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicyOptions po = PROTOBUF_C_GRPC_RETRY_POLICY_OPTIONS_INIT;
	ProtobufCGrpcRetryPolicy *policy = NULL;
	ProtobufCGrpcClient *client;
	ProtobufCGrpcClientCaller caller;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	pid_t pid;
	int status;

	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	test_assert(lfd >= 0 && bind(lfd, (struct sockaddr *) &a, sizeof a) == 0 &&
		    listen(lfd, 4) == 0 &&
		    getsockname(lfd, (struct sockaddr *) &a, &alen) == 0);
	pid = fork();
	test_assert(pid >= 0);
	if (pid == 0)
		raw_peer(lfd, actions);
	close(lfd);

	memset(o, 0, sizeof *o);
	reply_to = o;
	loop = test_loop_new();
	co.host = "127.0.0.1";
	co.port = ntohs(a.sin_port);
	co.io = test_loop_new_io(loop);
	{
		static ProtobufCGrpcObserver observer;
		static ProtobufCGrpcObserver *list[1] = { &observer };

		observer.interest = PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_RETRY) |
				    PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_FINISHED);
		observer.event = observe_retries;
		co.observers = list;
		co.n_observers = 1;
	}
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	if (retry) {
		po.transparent_only = true;
		policy = protobuf_c_grpc_retry_policy_new(&po);
		so.retry = policy;
	}
	test_assert(protobuf_c_grpc_client_caller_init(&caller,
		protobuf_c_grpc_client_add_service(client,
			&example__greeter__svc_descriptor, &so)) == 0);
	protobuf_c_grpc_retry_policy_unref(policy);	/* the client has its own */
	caller.status = on_status;
	caller.data = o;
	req.name = "x";
	example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
	test_loop_run(loop);

	test_assert(o->calls == 1);
	test_assert(o->struct_size >= offsetof(ProtobufCGrpcCallStatus, unprocessed) +
				      sizeof o->unprocessed);
	protobuf_c_grpc_client_free(client);
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(waitpid(pid, &status, 0) == pid);
	test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	reply_to = NULL;
}

static void
test_unprocessed_status(void)
{
	static const int refuse[] = { ACT_REFUSE, ACT_END };
	static const int goaway[] = { ACT_GOAWAY, ACT_END };
	Outcome o;

	/* no policy: the call ends as it is, and says that no server processed it */
	run_peer(refuse, false, &o);
	test_assert(o.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED);
	puts("unprocessed: a refused stream ok");
	run_peer(goaway, false, &o);
	test_assert(o.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED);
	/* the attempt was ended by the connection, not cancelled */
	test_assert(strcmp(o.message, "the server is going away") == 0);
	puts("unprocessed: a GOAWAY that names no stream ok");
}

static void
test_transparent_retry(void)
{
	static const int refuse_then_ok[] = { ACT_REFUSE, ACT_OK, ACT_END };
	static const int refuse_twice[] = { ACT_REFUSE, ACT_REFUSE, ACT_END };
	static const int goaway_then_ok[] = { ACT_GOAWAY, ACT_OK, ACT_END };
	Outcome o;

	/* refused once, and then the server takes it: the program sees only that */
	run_peer(refuse_then_ok, true, &o);
	test_assert(o.code == PROTOBUF_C_ERROR_OK);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_PROCESSED);
	test_assert(strcmp(o.reply, "Hello, x!") == 0);
	/* the retry is told (as a transparent one: no wait, and no retry of the policy's), and counted */
	test_assert(o.n_retry_events == 1 && o.retry_reason == PROTOBUF_C_GRPC_RETRY_REASON_TRANSPARENT);
	test_assert(o.next_attempt == 2 && o.retry_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(o.fin_transparent == 1 && o.fin_retries == 0 && o.fin_hedges == 0);
	puts("retry: a refused stream is tried again ok");

	/* refused again: it is tried once, and then the call ends as it did */
	run_peer(refuse_twice, true, &o);
	test_assert(o.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(o.unprocessed == PROTOBUF_C_GRPC_UNPROCESSED_REFUSED);
	test_assert(o.n_retry_events == 1 && o.fin_transparent == 1);	/* the second refusal was not tried again */
	puts("retry: only once ok");

	/* sent away by a GOAWAY: tried again, on a new connection */
	run_peer(goaway_then_ok, true, &o);
	test_assert(o.code == PROTOBUF_C_ERROR_OK);
	test_assert(strcmp(o.reply, "Hello, x!") == 0);
	test_assert(o.n_retry_events == 1 && o.retry_reason == PROTOBUF_C_GRPC_RETRY_REASON_TRANSPARENT &&
		    o.fin_transparent == 1);
	puts("retry: after a GOAWAY, on another connection ok");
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
	setvbuf(stdout, NULL, _IONBF, 0);	/* so that a hang shows how far it got */
	alarm(60);		/* a hang is a failure */
	signal(SIGPIPE, SIG_IGN);
	test_unprocessed_status();
	test_transparent_retry();
	test_packed_request();
	return 0;
}
