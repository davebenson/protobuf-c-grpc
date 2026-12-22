/*
 * HTTP/1.1 requests to a server with `http1`: a unary method called with a JSON or a
 * protobuf body, content negotiation, the errors, keep-alive and pipelining, chunked bodies, the
 * headers as metadata, the validators, and a gRPC client on the same port. A client thread
 * speaks raw HTTP over a socket while the server runs on the test loop.
 */
#define _GNU_SOURCE
#include "t/test-assert.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"

/* ---- the validator: the name "bad" is refused ---- */

static int
bad_name_validate(ProtobufCGrpcValidator *self, const ProtobufCMessage *message,
		  ProtobufCGrpcValidationFailure *failure)
{
	const Example__HelloRequest *r = (const Example__HelloRequest *) message;

	(void) self;
	if (r->name != NULL && strcmp(r->name, "bad") == 0) {
		failure->status = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
		failure->message = strdup("name is bad");
		return -1;
	}
	return 0;
}

static void
bad_name_destroy(ProtobufCGrpcValidator *self)
{
	free(self);
}

static ProtobufCGrpcValidator *
make_validator(ProtobufCGrpcValidatorFactory *self, bool server, const ProtobufCSvcDescriptor *service,
	       const ProtobufCSvcMethodDescriptor *method, ProtobufCGrpcValidatorSide side)
{
	ProtobufCGrpcValidator *v;

	(void) self; (void) server; (void) service;
	if (side != PROTOBUF_C_GRPC_VALIDATE_REQUEST || strcmp(method->name, "SayHello") != 0)
		return NULL;
	v = calloc(1, sizeof *v);
	test_assert(v != NULL);
	v->validate = bad_name_validate;
	v->destroy = bad_name_destroy;
	return v;
}

static ProtobufCGrpcValidatorFactory factory = { make_validator };

/* ---- the Greeter ---- */

static char reply_text[256];

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	(void) s;
	reply.message = (char *) req->name;
	if (strcmp(req->name, "who") == 0) {
		/* the handler sees the headers as metadata, and the peer of the connection */
		ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();
		size_t n = 0, i;
		const ProtobufCGrpcHeader *h;
		const char *who = "-", *peer;

		test_assert(call != NULL);
		h = protobuf_c_grpc_invocation_request_headers(call, &n);
		for (i = 0; i < n; i++)
			if (strcmp(h[i].name, "x-who") == 0)
				who = h[i].value;
		peer = protobuf_c_grpc_invocation_peer_address_string(call);
		snprintf(reply_text, sizeof reply_text, "%s|%s", who,
			 peer != NULL && strncmp(peer, "127.0.0.1", 9) == 0 ? "peer" : "nopeer");
		reply.message = reply_text;
	}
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
	(void) s; (void) requests; (void) cl; (void) d;
	test_assert(0);
}

static Example__Greeter__AsyncSvc greeter;

/* ---- a gRPC call on the same port ---- */

static volatile int grpc_done;
static int grpc_code = -1;
static char grpc_message[64];

static void
on_grpc_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *data)
{
	(void) data;
	grpc_code = error != NULL ? (int) error->code : 0;
	if (reply != NULL && reply->message != NULL)
		snprintf(grpc_message, sizeof grpc_message, "%s", reply->message);
	grpc_done = 1;
}

/* ---- the raw HTTP client (a thread) ---- */

typedef struct {
	int status;
	char head[2048];
	size_t body_len;
	uint8_t body[2048];
	bool closed;			/* the server closed the connection */
} Resp;

static int
dial(unsigned port)
{
	struct sockaddr_in a;
	int tries;

	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	a.sin_port = htons((uint16_t) port);
	for (tries = 0; tries < 200; tries++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);

		test_assert(fd >= 0);
		if (connect(fd, (struct sockaddr *) &a, sizeof a) == 0)
			return fd;
		close(fd);
		usleep(10000);
	}
	test_assert(0);
	return -1;
}

static void
send_all(int fd, size_t n, const char *s)
{
	while (n > 0) {
		ssize_t w = write(fd, s, n);

		test_assert(w > 0);
		s += w;
		n -= (size_t) w;
	}
}

static const char *
find_ci(const char *h, const char *needle)
{
	size_t n = strlen(needle);

	for (; *h != 0; h++)
		if (strncasecmp(h, needle, n) == 0)
			return h;
	return NULL;
}

/* what was read from a connection and not yet used: a response may be followed by the next */
static char rbuf[8192];
static size_t rgot;

/* One response (the server speaks Content-Length only). */
static void
read_response(int fd, Resp *r)
{
	size_t head_end = 0, want = 0;

	memset(r, 0, sizeof *r);
	for (;;) {
		ssize_t n;

		if (head_end == 0) {
			char *e = memmem(rbuf, rgot, "\r\n\r\n", 4);

			if (e != NULL) {
				const char *cl;

				head_end = (size_t) (e - rbuf) + 4;
				test_assert(head_end < sizeof r->head);
				memcpy(r->head, rbuf, head_end);
				r->head[head_end] = 0;
				test_assert(sscanf(r->head, "HTTP/1.1 %d", &r->status) == 1);
				cl = find_ci(r->head, "content-length:");
				test_assert(cl != NULL);
				want = (size_t) atol(cl + 15);
				test_assert(want <= sizeof r->body);
			}
		}
		if (head_end != 0 && rgot >= head_end + want) {
			memcpy(r->body, rbuf + head_end, want);
			r->body_len = want;
			memmove(rbuf, rbuf + head_end + want, rgot - head_end - want);
			rgot -= head_end + want;
			return;
		}
		n = read(fd, rbuf + rgot, sizeof rbuf - rgot);
		if (n <= 0) {
			r->closed = true;
			return;
		}
		rgot += (size_t) n;
	}
}

#define BODY_IS(r, s) ((r)->body_len == strlen(s) && memcmp((r)->body, (s), strlen(s)) == 0)

/* a request with a Content-Length body */
static void
post(int fd, const char *path, const char *headers, size_t len, const char *body, Resp *r)
{
	char head[1024];
	int n = snprintf(head, sizeof head, "POST %s HTTP/1.1\r\nHost: t\r\nContent-Length: %zu\r\n%s\r\n",
			 path, len, headers);

	send_all(fd, (size_t) n, head);
	send_all(fd, len, body);
	read_response(fd, r);
}

#define JSON "Content-Type: application/json\r\n"
#define PROTO "Content-Type: application/x-protobuf\r\n"
#define SAY "/example.Greeter/SayHello"
#define S(x) strlen(x), (x)

static unsigned port, port2;
static volatile int client_done;

#define STAGE() do { if (getenv("HTTP1_TRACE")) fprintf(stderr, "line %d\n", __LINE__); } while (0)

static void *
client_thread(void *unused)
{
	Resp r;
	int fd;

	(void) unused;
	/* JSON in, JSON out; and the connection stays open for the next ones */
	fd = dial(port);
	post(fd, SAY, JSON, 14, "{\"name\":\"ann\"}", &r);
	if (r.status != 200)
		fprintf(stderr, "%s%.*s\n", r.head, (int) r.body_len, (char *) r.body);
	test_assert(r.status == 200);
	test_assert(find_ci(r.head, "content-type: application/json\r\n") != NULL);
	test_assert(BODY_IS(&r, "{\"message\":\"ann\"}"));
	/* a charset parameter, and the empty body as the empty message */
	post(fd, SAY, "Content-Type: application/json; charset=utf-8\r\n", 0, "", &r);
	test_assert(r.status == 200 && BODY_IS(&r, "{}"));
	/* protobuf in, protobuf out: field 1 is the name */
	post(fd, SAY, PROTO, 5, "\x0a\x03" "bob", &r);
	if (r.status != 200)
		fprintf(stderr, "%s%.*s\n", r.head, (int) r.body_len, (char *) r.body);
	test_assert(r.status == 200);
	test_assert(find_ci(r.head, "content-type: application/x-protobuf\r\n") != NULL);
	test_assert(r.body_len == 5 && memcmp(r.body, "\x0a\x03" "bob", 5) == 0);
	/* JSON in, protobuf out, by Accept */
	post(fd, SAY, JSON "Accept: application/x-protobuf\r\n", 13, "{\"name\":\"cy\"}", &r);
	test_assert(r.status == 200 && r.body_len == 4 && memcmp(r.body, "\x0a\x02" "cy", 4) == 0);
	/* the highest q wins; a wildcard is the request's type */
	post(fd, SAY, PROTO "Accept: application/json;q=0.5, application/x-protobuf;q=0.9\r\n",
	     3, "\x0a\x01" "d", &r);
	test_assert(r.status == 200 && r.body_len == 3);
	post(fd, SAY, PROTO "Accept: */*\r\n", 3, "\x0a\x01" "e", &r);
	test_assert(r.status == 200 && r.body_len == 3 && r.body[0] == 0x0a);
	/* an Accept with nothing we write */
	post(fd, SAY, JSON "Accept: text/html\r\n", 2, "{}", &r);
	test_assert(r.status == 406);
	test_assert(find_ci((char *) r.body, "\"code\":\"invalid_argument\"") != NULL);
	/* the other names of the protobuf type */
	post(fd, SAY, "Content-Type: application/vnd.google.protobuf\r\n", 3, "\x0a\x01" "f", &r);
	test_assert(r.status == 200);

	/* the errors */
	post(fd, SAY, "Content-Type: text/plain\r\n", 1, "x", &r);
	test_assert(r.status == 415 && find_ci(r.head, "accept-post:") != NULL);
	post(fd, SAY, "", 1, "x", &r);
	test_assert(r.status == 415);
	post(fd, SAY, JSON "Content-Encoding: gzip\r\n", 2, "{}", &r);
	test_assert(r.status == 415);
	post(fd, SAY, JSON, 8, "{\"name\":", &r);
	test_assert(r.status == 400 && find_ci((char *) r.body, "invalid_argument") != NULL);
	post(fd, SAY, JSON, 12, "{\"nome\":\"x\"}", &r);	/* a field it has not */
	test_assert(r.status == 400);
	post(fd, SAY, PROTO, 3, "\x0a\x09" "x", &r);		/* a length that is not there */
	test_assert(r.status == 400);
	post(fd, "/example.Greeter/Nope", JSON, 2, "{}", &r);
	test_assert(r.status == 404 && find_ci((char *) r.body, "\"code\":\"unimplemented\"") != NULL);
	post(fd, "/example.Nobody/SayHello", JSON, 2, "{}", &r);
	test_assert(r.status == 404);
	post(fd, "/SayHello", JSON, 2, "{}", &r);
	test_assert(r.status == 404);
	post(fd, "/example.Greeter/SayHello?x=1", JSON, 12, "{\"name\":\"q\"}", &r);	/* the query is ignored */
	test_assert(r.status == 200);
	post(fd, "/example.Greeter/SayHelloMany", JSON, 2, "{}", &r);
	test_assert(r.status == 501 && find_ci((char *) r.body, "streaming") != NULL);
	post(fd, "/example.Greeter/Collect", JSON, 2, "{}", &r);
	test_assert(r.status == 501);
	/* a validator refuses it */
	post(fd, SAY, JSON, 14, "{\"name\":\"bad\"}", &r);
	test_assert(r.status == 400 && find_ci((char *) r.body, "name is bad") != NULL);
	/* the timeout headers */
	post(fd, SAY, JSON "grpc-timeout: 5S\r\n", 2, "{}", &r);
	test_assert(r.status == 200);
	post(fd, SAY, JSON "grpc-timeout: soon\r\n", 2, "{}", &r);
	test_assert(r.status == 400);
	post(fd, SAY, JSON "connect-timeout-ms: 5000\r\n", 2, "{}", &r);
	test_assert(r.status == 200);
	post(fd, SAY, JSON "connect-timeout-ms: x\r\n", 2, "{}", &r);
	test_assert(r.status == 400);
	/* the headers are the call's metadata, and the peer is the real one */
	post(fd, SAY, JSON "X-Who: zed\r\n", 14, "{\"name\":\"who\"}", &r);
	test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"zed|peer\"}"));
	/* only POST calls a method */
	send_all(fd, S("GET /example.Greeter/SayHello HTTP/1.1\r\nHost: t\r\n\r\n"));
	read_response(fd, &r);
	test_assert(r.status == 405 && find_ci(r.head, "allow: POST") != NULL);

	/* pipelined: two requests in one write, answered in order */
	{
		static const char two[] =
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 13\r\n\r\n{\"name\":\"p1\"}"
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 13\r\n\r\n{\"name\":\"p2\"}";

		send_all(fd, sizeof two - 1, two);
		read_response(fd, &r);
		test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"p1\"}"));
		read_response(fd, &r);
		test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"p2\"}"));
	}
	/* a chunked body, in pieces, with Expect */
	{
		static const char head[] = "POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON
					   "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n";
		char cont[64];
		ssize_t n;

		send_all(fd, sizeof head - 1, head);
		n = read(fd, cont, sizeof cont - 1);
		test_assert(n == 25 && memcmp(cont, "HTTP/1.1 100 Continue\r\n\r\n", 25) == 0);
		send_all(fd, S("6\r\n{\"name\r\n"));
		usleep(20000);
		send_all(fd, S("5\r\n\":\"ch\r\n5\r\nunks\"\r\n1\r\n}\r\n0\r\n\r\n"));
		read_response(fd, &r);
		test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"chunks\"}"));
	}
	STAGE();
	/* Connection: close is honoured */
	post(fd, SAY, JSON "Connection: close\r\n", 2, "{}", &r);
	test_assert(r.status == 200 && find_ci(r.head, "connection: close") != NULL);
	{
		char c;

		test_assert(read(fd, &c, 1) == 0);
	}
	close(fd);
	rgot = 0;

	STAGE();
	/* framing that is refused, each on a connection of its own, which the server then closes */
	{
		static const char *const bad[] = {
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: -1\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 99999999999\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Transfer-Encoding: gzip, chunked\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON " folded: x\r\nContent-Length: 0\r\n\r\n",
			"POST " SAY " HTTP/1.1\nHost: t\n\n",
			"POST " SAY " HTTP/2.0\r\nHost: t\r\n\r\n",
			"POST  HTTP/1.1\r\nHost: t\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost t\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nBad Name: x\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Transfer-Encoding: chunked\r\n\r\nZZ\r\n",
		};
		static const int want[] = { 400, 400, 400, 413, 501, 400, 400, 505, 400, 400, 400, 400 };
		size_t i;

		for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
			int f = dial(port);

			rgot = 0;
			if (getenv("HTTP1_TRACE"))
				fprintf(stderr, "bad %zu\n", i);
			send_all(f, S(bad[i]));
			read_response(f, &r);
			if (r.status != want[i])
				fprintf(stderr, "bad request %zu: status %d, wanted %d\n", i, r.status, want[i]);
			test_assert(r.status == want[i]);
			test_assert(find_ci(r.head, "connection: close") != NULL);
			close(f);
		}
	}
	STAGE();
	/* a head that never ends */
	{
		int f = dial(port);
		char junk[1024];
		size_t i;

		rgot = 0;
		memset(junk, 'a', sizeof junk);
		send_all(f, S("POST /x HTTP/1.1\r\nX: "));
		for (i = 0; i < 20; i++)
			if (write(f, junk, sizeof junk) <= 0)
				break;
		read_response(f, &r);
		test_assert(r.status == 431 || r.closed);
		close(f);
	}
	STAGE();
	/* mutated requests: whatever they are, the server answers or closes, and goes on serving */
	{
		static const char *const seeds[] = {
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Content-Length: 14\r\n\r\n{\"name\":\"ann\"}",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" PROTO "Accept: application/json;q=0.5, */*\r\n"
				"Content-Length: 5\r\n\r\n\x0a\x03" "bob",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "Transfer-Encoding: chunked\r\n\r\n"
				"6\r\n{\"name\r\n8\r\n\":\"ann\"}\r\n0\r\nX: y\r\n\r\n",
			"POST " SAY " HTTP/1.1\r\nHost: t\r\n" JSON "grpc-timeout: 5S\r\nExpect: 100-continue\r\n"
				"X-Who: a\r\nContent-Length: 2\r\n\r\n{}",
		};
		static const char interesting[] = "\r\n\n\r :;,0189-fFxX\"{}\\%?/*\0\xff\x80";
		uint32_t rng = 12345;
		int round;

		for (round = 0; round < 600; round++) {
			char m[512];
			const char *seed = seeds[round % 4];
			size_t len, n_mut, k;
			struct timeval tv = { 3, 0 };
			int f;

#define RND() (rng = rng * 1664525u + 1013904223u, rng >> 8)
			len = strlen(seed);
			if (len > sizeof m - 8)
				len = sizeof m - 8;
			memcpy(m, seed, len);
			n_mut = 1 + RND() % 4;
			for (k = 0; k < n_mut; k++) {
				size_t at = RND() % len;

				switch (RND() % 4) {
				case 0: m[at] = interesting[RND() % (sizeof interesting - 1)]; break;
				case 1: m[at] = (char) RND(); break;
				case 2: len = at + 1; break;			/* truncate */
				default:					/* insert */
					if (len < sizeof m - 8) {
						memmove(m + at + 1, m + at, len - at);
						m[at] = interesting[RND() % (sizeof interesting - 1)];
						len++;
					}
				}
			}
			f = dial(port);
			setsockopt(f, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
			(void) !write(f, m, len);
			shutdown(f, SHUT_WR);
			for (;;) {
				char sink[4096];
				ssize_t got = read(f, sink, sizeof sink);

				if (got <= 0)
					break;
			}
			close(f);
		}
	}
	fd = dial(port);
	rgot = 0;
	post(fd, SAY, JSON, 16, "{\"name\":\"still\"}", &r);
	test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"still\"}"));
	close(fd);
	STAGE();

	/* HTTP/1.0: closes unless asked not to */
	fd = dial(port);
	rgot = 0;
	send_all(fd, S("POST " SAY " HTTP/1.0\r\n" JSON "Content-Length: 2\r\n\r\n{}"));
	read_response(fd, &r);
	test_assert(r.status == 200 && find_ci(r.head, "connection: close") != NULL);
	close(fd);

	STAGE();
	/* a service under a path of its own, on the second server */
	fd = dial(port2);
	rgot = 0;
	post(fd, "/api/v1/greeter/SayHello", JSON, 13, "{\"name\":\"pa\"}", &r);
	test_assert(r.status == 200 && BODY_IS(&r, "{\"message\":\"pa\"}"));
	post(fd, SAY, JSON, 2, "{}", &r);
	test_assert(r.status == 404);
	post(fd, "/api/v1/greeter", JSON, 2, "{}", &r);
	test_assert(r.status == 404);
	close(fd);

	client_done = 1;
	return NULL;
}

/* ---- the loop ---- */

static TestLoop *loop;
static ProtobufCGrpcServer *server, *server2;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;
static int ticks;

static void
tick(void *unused)
{
	(void) unused;
	if (++ticks > 1500) {
		fprintf(stderr, "stuck\n");
		test_assert(0);
	}
	if (client_done && grpc_done) {
		tio->timer_free(tio, tick_timer);
		tio->destroy(tio);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_server_free(server);
		protobuf_c_grpc_server_free(server2);
		return;
	}
	tio->timer_start(tio, tick_timer, 20);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcAddServiceOptions svo = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	pthread_t th;

	port = test_free_port();
	port2 = test_free_port();
	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	services[0] = &greeter.base;
	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	so.validator_factory = &factory;
	so.http1 = true;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);

	/* the second: the same service under a path of its own */
	so.io = test_loop_new_io(loop);
	server2 = protobuf_c_grpc_server_new(&so);
	test_assert(server2 != NULL);
	svo.path = "/api/v1/greeter";
	test_assert(protobuf_c_grpc_server_try_add_service(server2, &greeter.base, &svo, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server2, "127.0.0.1", port2, NULL) == 0);

	/* a gRPC client on the first one's port: it is still HTTP/2 there */
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);
	req.name = "grpc";
	example__greeter__async_svc__say_hello(svc, &req, on_grpc_reply, NULL);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	test_assert(pthread_create(&th, NULL, client_thread, NULL) == 0);
	test_loop_run(loop);
	pthread_join(th, NULL);
	test_assert(test_loop_close(loop) == 0);
	test_assert(client_done == 1);
	test_assert(grpc_code == 0 && strcmp(grpc_message, "grpc") == 0);
	return 0;
}
