/*
 * The Prometheus plugin: a server and a client count into one registry
 * (unary calls, one failing, a server stream and a client stream); the text
 * format is checked; and the HTTP endpoint is asked three things (the metrics,
 * a path it does not have, a method it does not allow).
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-prometheus.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- the Greeter ---- */

static void
greeter_say_hello(Example__Greeter_AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply_AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	static const ProtobufCError nope =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "no such person");

	(void) s;
	if (strcmp(req->name, "fail") == 0) {
		cl(NULL, &nope, d);
		return;
	}
	reply.message = (char *) req->name;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter_AsyncSvc *s, const Example__HelloRequest *req,
		       ProtobufCPushStream *responses)
{
	int i;

	(void) s;
	for (i = 0; i < req->count; i++) {
		Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

		reply.message = (char *) req->name;
		protobuf_c_push_stream_message(responses, &reply.base);
	}
	protobuf_c_push_stream_end(responses);
}

typedef struct {
	Example__HelloReply_AsyncSvcClosure cl;
	void *d;
} Collecting;

static void
collecting_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	(void) s; (void) m;
}

static void
collecting_end(ProtobufCPushStream *s)
{
	Collecting *c = s->consumer_data;
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;

	reply.message = "collected";
	c->cl(&reply, NULL, c->d);
}

static void
collecting_error(ProtobufCPushStream *s, const ProtobufCError *error)
{
	Collecting *c = s->consumer_data;

	c->cl(NULL, error, c->d);
}

static void
collecting_destroy(ProtobufCPushStream *s)
{
	free(s->consumer_data);
}

static void
greeter_collect(Example__Greeter_AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply_AsyncSvcClosure cl, void *d)
{
	Collecting *c = malloc(sizeof *c);

	(void) s;
	c->cl = cl;
	c->d = d;
	requests->message = collecting_message;
	requests->end = collecting_end;
	requests->error = collecting_error;
	requests->consumer_data = c;
	requests->consumer_destroy = collecting_destroy;
}

static Example__Greeter_AsyncSvc greeter;

/* ---- the program ---- */

static TestLoop *loop;
static ProtobufCGrpcPrometheus *prom;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCGrpcPrometheusEndpoint *endpoint;
static ProtobufCGrpcIoSystem *io;		/* the endpoint's and the raw client's */
static ProtobufCGrpcIoSystem *tio;		/* timers */
static void *step_timer;
static unsigned metrics_port;
static int n_done;
static int phase;

static void step(void *unused);

static void
call_done(void)
{
	if (++n_done == 5)
		tio->timer_start(tio, step_timer, 0);
}

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *d)
{
	(void) reply; (void) error; (void) d;
	call_done();
}

static void
on_stream(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	(void) d;
	if (m == NULL)		/* the end, or an error */
		call_done();
	(void) error;
}

static void
issue_calls(ProtobufCAsyncSvc *svc)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	TestUp *up;
	int i;

	req.name = "ann";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	req.name = "fail";
	example__greeter__async_svc__say_hello(svc, &req, on_reply, NULL);
	req.name = "bob";
	req.count = 3;
	example__greeter__async_svc__say_hello_many(svc, &req,
		test_responses(&example__hello_reply__descriptor, on_stream, NULL));
	up = test_up(&example__hello_request__descriptor);
	example__greeter__async_svc__collect(svc, up->stream, on_reply, NULL);
	for (i = 0; i < 2; i++) {
		Example__HelloRequest m = EXAMPLE__HELLO_REQUEST__INIT;

		m.name = "x";
		test_assert(protobuf_c_push_stream_message(up->stream, &m.base));
	}
	test_end(up);
}

/* ---- a raw HTTP client on the loop ---- */

typedef struct {
	char text[16384];
	size_t n;
	ProtobufCGrpcIoSystem *io;
	void *stream;
	const char *request;
	void (*done)(const char *response);
	bool closing;
} Http;

static void
http_received(void *data, const uint8_t *bytes, size_t len)
{
	Http *h = data;

	test_assert(h->n + len < sizeof h->text);
	memcpy(h->text + h->n, bytes, len);
	h->n += len;
	h->text[h->n] = 0;
}

static void
http_closed(void *data)
{
	Http *h = data;
	void (*done)(const char *) = h->done;
	char *text = strdup(h->text);

	free(h);
	done(text);
	free(text);
}

static void
http_eof(void *data, int error)
{
	Http *h = data;

	(void) error;
	if (!h->closing) {
		h->closing = true;
		h->io->stream_close(h->io, h->stream);
	}
}

static void
http_connected(void *data, void *stream, int error)
{
	Http *h = data;
	ProtobufCGrpcIoHandler handler;

	test_assert(error == 0 && stream != NULL);
	h->stream = stream;
	memset(&handler, 0, sizeof handler);
	handler.received = http_received;
	handler.eof = http_eof;
	handler.closed = http_closed;
	handler.data = h;
	test_assert(h->io->stream_start(h->io, stream, &handler) == 0);
	test_assert(h->io->stream_write(h->io, stream, (const uint8_t *) h->request,
					strlen(h->request)) == 0);
}

static void
http(const char *request, void (*done)(const char *response))
{
	Http *h = calloc(1, sizeof *h);
	void *handle;

	h->io = io;
	h->request = request;
	h->done = done;
	test_assert(io->connect(io, "127.0.0.1", metrics_port, http_connected, h, &handle) == 0);
}

#define HAS(text, what) do { \
		if (strstr((text), (what)) == NULL) { \
			fprintf(stderr, "missing: %s\n--- in:\n%s\n", (what), (text)); \
			test_assert(0); \
		} \
	} while (0)

static void
got_405(const char *r)
{
	HAS(r, "HTTP/1.1 405 Method Not Allowed");
	HAS(r, "Allow: GET, HEAD");
	puts("prometheus: 405 ok");
	phase = 5;
	tio->timer_start(tio, step_timer, 0);
}

static void
got_404(const char *r)
{
	HAS(r, "HTTP/1.1 404 Not Found");
	puts("prometheus: 404 ok");
	http("POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", got_405);
}

static void
got_metrics(const char *r)
{
	HAS(r, "HTTP/1.1 200 OK\r\n");
	HAS(r, "Content-Type: text/plain; version=0.0.4; charset=utf-8");
	HAS(r, "Connection: close");
	HAS(r, "grpc_server_started_total{grpc_type=\"unary\",grpc_service=\"example.Greeter\",grpc_method=\"SayHello\"} 3");
	puts("prometheus: GET /metrics ok");
	http("GET /nothing HTTP/1.1\r\nHost: x\r\n\r\n", got_404);
}

/* ---- checks of the text ---- */

#define GS "grpc_service=\"example.Greeter\""

static void
check_text(void)
{
	char *t = protobuf_c_grpc_prometheus_render(prom);

	test_assert(t != NULL);
	if (getenv("PROMETHEUS_DUMP") != NULL)
		fputs(t, stdout);
	/* the server */
	HAS(t, "# TYPE grpc_server_started_total counter");
	HAS(t, "grpc_server_started_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\"} 3\n");
	HAS(t, "grpc_server_started_total{grpc_type=\"server_stream\"," GS ",grpc_method=\"SayHelloMany\"} 1\n");
	HAS(t, "grpc_server_started_total{grpc_type=\"client_stream\"," GS ",grpc_method=\"Collect\"} 1\n");
	HAS(t, "grpc_server_handled_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\",grpc_code=\"OK\"} 2\n");
	HAS(t, "grpc_server_handled_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\",grpc_code=\"NOT_FOUND\"} 1\n");
	HAS(t, "grpc_server_msg_received_total{grpc_type=\"client_stream\"," GS ",grpc_method=\"Collect\"} 2\n");
	HAS(t, "grpc_server_msg_sent_total{grpc_type=\"server_stream\"," GS ",grpc_method=\"SayHelloMany\"} 3\n");
	/* a method that had no call is there, at zero, with only the OK code */
	HAS(t, "grpc_server_started_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\"}");
	/* the histogram: all three calls, cumulative buckets, +Inf last */
	HAS(t, "# TYPE grpc_server_handling_seconds histogram");
	HAS(t, "grpc_server_handling_seconds_bucket{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\",le=\"+Inf\"} 3\n");
	HAS(t, "grpc_server_handling_seconds_count{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\"} 3\n");
	HAS(t, "grpc_server_handling_seconds_sum{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\"} ");
	HAS(t, "le=\"0.005\"");
	HAS(t, "le=\"10\"");
	/* connections */
	HAS(t, "grpc_server_connections_opened_total 1\n");
	/* the client */
	HAS(t, "grpc_client_started_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\"} 3\n");
	HAS(t, "grpc_client_handled_total{grpc_type=\"unary\"," GS ",grpc_method=\"SayHello\",grpc_code=\"NOT_FOUND\"} 1\n");
	HAS(t, "grpc_client_msg_received_total{grpc_type=\"server_stream\"," GS ",grpc_method=\"SayHelloMany\"} 3\n");
	HAS(t, "grpc_client_msg_sent_total{grpc_type=\"client_stream\"," GS ",grpc_method=\"Collect\"} 2\n");
	HAS(t, "grpc_client_connections_opened_total 1\n");
	HAS(t, "grpc_client_connect_failures_total 0\n");
	/* every family has a HELP and a TYPE once, before its samples */
	{
		const char *p = strstr(t, "# TYPE grpc_server_handled_total");

		test_assert(p != NULL && strstr(p + 1, "# TYPE grpc_server_handled_total") == NULL);
		test_assert(strstr(t, "# HELP grpc_server_handled_total") < p);
	}
	free(t);
	/* the ordinary statistics go on working */
	{
		ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);

		test_assert(st != NULL && st->completed == 5 && st->failed == 1 && st->has_timings);
		protobuf_c_grpc_server_free_stats(server, st);
	}
	puts("prometheus: text ok");
}

static void
step(void *unused)
{
	(void) unused;
	if (phase == 0) {
		phase = 1;
		check_text();
		http("GET /metrics?debug=1 HTTP/1.1\r\nHost: x\r\n\r\n", got_metrics);
		return;
	}
	/* phase 5: everything is checked; let the loop end */
	protobuf_c_grpc_prometheus_endpoint_free(endpoint);
	protobuf_c_grpc_client_free(client);
	protobuf_c_grpc_server_free(server);
	tio->timer_free(tio, step_timer);
	tio->destroy(tio);
	io->destroy(io);
}

int
main(void)
{
	ProtobufCAsyncSvc *services[] = { &greeter.base };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	unsigned port = test_free_port();
	ProtobufCGrpcPrometheusOptions po = PROTOBUF_C_GRPC_PROMETHEUS_OPTIONS_INIT;
	static const double backwards[] = { 1, 0.5 };
	static const double mine[] = { 0.001, 0.1 };

	greeter = (Example__Greeter_AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);

	/* options: buckets must ascend */
	po.buckets = backwards;
	po.n_buckets = 2;
	test_assert(protobuf_c_grpc_prometheus_new(&po) == NULL);
	po.buckets = mine;
	{
		ProtobufCGrpcPrometheus *p2 = protobuf_c_grpc_prometheus_new(&po);
		char *t;

		test_assert(p2 != NULL);
		t = protobuf_c_grpc_prometheus_render(p2);
		test_assert(t != NULL && t[0] == 0);	/* nothing counted: nothing said */
		free(t);
		protobuf_c_grpc_prometheus_free(p2);
	}

	prom = protobuf_c_grpc_prometheus_new(NULL);
	test_assert(prom != NULL);
	loop = test_loop_new();
	so.services = services;
	so.n_services = 1;
	so.io = test_loop_new_io(loop);
	so.stats_factory = protobuf_c_grpc_prometheus_factory(prom);
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_listen(server, "127.0.0.1", port) == 0);

	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.stats_factory = protobuf_c_grpc_prometheus_factory(prom);
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);

	io = test_loop_new_io(loop);
	io->ref(io);
	metrics_port = test_free_port();
	endpoint = protobuf_c_grpc_prometheus_listen(prom, io, "127.0.0.1", metrics_port, NULL);
	test_assert(endpoint != NULL);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	step_timer = tio->timer_new(tio, step, NULL);
	issue_calls(protobuf_c_grpc_client_get_service(client, &example__greeter__svc_descriptor));
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	protobuf_c_grpc_prometheus_free(prom);
	test_assert(phase == 5);
	puts("prometheus: ok");
	return 0;
}
