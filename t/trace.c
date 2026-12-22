/*
 * Tracing: a server and a client that are asked, for every call, whether to
 * trace it (`get_optional_tracer`), by the headers of the request. A traced
 * call tells its tracer every event, messages and headers included, whatever
 * the other observers want; the other calls tell nobody; credentials are not
 * written to a log.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-log.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- the Greeter: it sets a header and a trailer of its own ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	Example__HelloReply reply = EXAMPLE__HELLO_REPLY__INIT;
	static const ProtobufCGrpcHeader hello = { "x-hello", "1" }, bye = { "x-bye", "2" };
	ProtobufCGrpcInvocation *call = protobuf_c_grpc_current_invocation();

	(void) s;
	test_assert(protobuf_c_grpc_invocation_set_headers(call, 1, &hello) == PROTOBUF_C_ERROR_OK);
	test_assert(protobuf_c_grpc_invocation_set_trailers(call, 1, &bye) == PROTOBUF_C_ERROR_OK);
	reply.message = (char *) req->name;
	cl(&reply, NULL, d);
}

static void
greeter_say_hello_many(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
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

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
{
	(void) s; (void) cl; (void) d;
	protobuf_c_push_stream_discard(requests);
}

static Example__Greeter__AsyncSvc greeter;

/* ---- the tracers ---- */

typedef struct {
	ProtobufCGrpcEventKind kind;
	ProtobufCGrpcLogLevel level;
	int is_server;
	char message[80], method[64], headers[300];
	size_t message_bytes;
} Rec;

#define MAX_RECS 256
static Rec recs[MAX_RECS];
static int n_recs;
static int n_released[2];		/* by is_server */

static void
join_headers(size_t size, char *out, size_t n, const ProtobufCGrpcHeader *h)
{
	size_t i, at = 0;

	out[0] = 0;
	for (i = 0; i < n && at + 2 < size; i++)
		at += (size_t) snprintf(out + at, size - at, "%s=%s;", h[i].name, h[i].value);
}

static void
record(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	Rec *r;

	(void) self;
	if (n_recs == MAX_RECS)
		return;
	r = &recs[n_recs++];
	memset(r, 0, sizeof *r);
	r->kind = ev->kind;
	r->level = ev->level;
	r->is_server = ev->is_server;
	snprintf(r->message, sizeof r->message, "%s", ev->message != NULL ? ev->message : "");
	if (ev->service != NULL)
		snprintf(r->method, sizeof r->method, "%s", ev->service->methods[ev->method_index].name);
	join_headers(sizeof r->headers, r->headers, ev->n_headers, ev->headers);
	r->message_bytes = ev->message_bytes;
}

/* A tracer made for one call, and freed when the call lets it go: an event after
 * that would be a use of freed memory (the sanitizers would say). */
typedef struct {
	ProtobufCGrpcObserver base;		/* must be first */
	int released;
} CallTracer;

static void
call_tracer_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	test_assert(!((CallTracer *) self)->released);
	record(self, ev);
}

static ProtobufCGrpcObserver *
call_tracer_new(void)
{
	CallTracer *t = calloc(1, sizeof *t);

	test_assert(t != NULL);
	t->base.interest = PROTOBUF_C_GRPC_EVENT_ALL;
	t->base.wants_duration = 1;
	t->base.event = call_tracer_event;
	return &t->base;
}

static char json_log[1 << 16], text_log[1 << 16];
static size_t json_n, text_n;
static ProtobufCGrpcObserver *json_sink, *text_sink;

static void
json_write(void *d, size_t len, const char *line)
{
	(void) d;
	test_assert(json_n + len < sizeof json_log);
	memcpy(json_log + json_n, line, len);
	json_n += len;
	json_log[json_n] = 0;
}

static void
text_write(void *d, size_t len, const char *line)
{
	(void) d;
	test_assert(text_n + len < sizeof text_log);
	memcpy(text_log + text_n, line, len);
	text_n += len;
	text_log[text_n] = 0;
}

/* what the callbacks were asked */
typedef struct {
	int calls;
	int traced;
	char last_method[64];
	char last_headers[400];
	int last_is_server, last_n, saw_stream_id_ok, saw_conn_id_ok;
} Asked;

static Asked asked[2];			/* [1] server, [0] client */

static const char *
header_value(size_t n, const ProtobufCGrpcHeader *h, const char *name)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(h[i].name, name) == 0)
			return h[i].value;
	return NULL;
}

static ProtobufCGrpcObserver *
get_tracer(void *data, const ProtobufCGrpcCallInfo *info)
{
	Asked *a = &asked[info->is_server ? 1 : 0];
	const char *want = header_value(info->n_request_headers, info->request_headers, "x-trace");

	test_assert(data == &asked[0] && info->struct_size == sizeof *info);
	a->calls++;
	a->last_is_server = info->is_server;
	a->last_n = (int) info->n_request_headers;
	snprintf(a->last_method, sizeof a->last_method, "%s/%s", info->service->name,
		 info->service->methods[info->method_index].name);
	join_headers(sizeof a->last_headers, a->last_headers, info->n_request_headers,
		     info->request_headers);
	if (info->is_server)
		a->saw_stream_id_ok += info->stream_id > 0 && info->conn_id >= 1;
	else
		a->saw_stream_id_ok += info->stream_id == -1;
	if (want == NULL)
		return NULL;
	a->traced++;
	return strcmp(want, "json") == 0 ? json_sink : strcmp(want, "text") == 0 ? text_sink
		: call_tracer_new();
}

static void
release_tracer(void *data, ProtobufCGrpcObserver *tracer)
{
	(void) data;
	/* the call is over: the last of its events have been told */
	n_released[0]++;
	if (tracer->event == call_tracer_event) {
		((CallTracer *) tracer)->released = 1;
		free(tracer);			/* made for the call */
	}
}

/* an observer of the server that wants warnings only: the traced calls, at DEBUG, must not reach it */
static int n_global, n_global_low;

static void
global_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	n_global++;
	if (ev->level < PROTOBUF_C_GRPC_LOG_WARN)
		n_global_low++;
}

static ProtobufCGrpcObserver global = { PROTOBUF_C_GRPC_EVENT_ALL, 0, global_event, NULL, NULL,
					PROTOBUF_C_GRPC_LOG_WARN };

/* ---- the program ---- */

static TestLoop *loop;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;
static ProtobufCGrpcServer *server;
static ProtobufCGrpcClient *client;
static ProtobufCAsyncSvc *svc;
static int n_done, ticks, phase;

static void
on_reply(const Example__HelloReply *reply, const ProtobufCError *error, void *d)
{
	(void) reply; (void) error; (void) d;
	n_done++;
}

static void
on_stream(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	(void) error; (void) d;
	if (m == NULL)
		n_done++;
}

static int
count(ProtobufCGrpcEventKind kind, int side)
{
	int i, n = 0;

	for (i = 0; i < n_recs; i++)
		if (recs[i].kind == kind && recs[i].is_server == side)
			n++;
	return n;
}

static const Rec *
nth(ProtobufCGrpcEventKind kind, int side, int n)
{
	int i;

	for (i = 0; i < n_recs; i++)
		if (recs[i].kind == kind && recs[i].is_server == side && n-- == 0)
			return &recs[i];
	return NULL;
}

#define HAS(text, what) do { \
		if (strstr((text), (what)) == NULL) { \
			fprintf(stderr, "missing: %s\n--- in:\n%s\n", (what), (text)); \
			test_assert(0); \
		} \
	} while (0)
#define LACKS(text, what) do { \
		if (strstr((text), (what)) != NULL) { \
			fprintf(stderr, "should not be there: %s\n", (what)); \
			test_assert(0); \
		} \
	} while (0)

static void
check(void)
{
	const Rec *r;

	/* asked once for every call, on both ends, with the request's headers */
	test_assert(asked[1].calls == 4 && asked[0].calls == 4);
	test_assert(asked[1].traced == 3 && asked[0].traced == 3);
	test_assert(asked[1].saw_stream_id_ok == 4 && asked[0].saw_stream_id_ok == 4);
	/* (the last call is the streaming one; a server sees what arrived, a client what was given) */
	test_assert(strcmp(asked[1].last_method, "example.Greeter/SayHelloMany") == 0);
	HAS(asked[1].last_headers, "x-trace=json;");
	HAS(asked[1].last_headers, "content-type=application/grpc");
	HAS(asked[1].last_headers, "authorization=Bearer topsecret;");	/* the program sees it all */
	LACKS(asked[1].last_headers, ":path");				/* but no pseudo-headers */
	test_assert(strcmp(asked[0].last_method, "example.Greeter/SayHelloMany") == 0);
	test_assert(asked[0].last_n == 2);				/* what the caller gave, and no more */
	HAS(asked[0].last_headers, "x-trace=json;authorization=Bearer topsecret;");

	/* the first call (traced, to the recorder): everything about it, on the server */
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 1, 0);
	test_assert(r != NULL && strcmp(r->method, "SayHello") == 0);
	HAS(r->headers, "x-trace=rec;");
	test_assert(count(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, 1) == 1);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT, 1) == 1);
	r = nth(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, 1, 0);
	test_assert(r->level == PROTOBUF_C_GRPC_LOG_DEBUG && r->message_bytes == 5);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 1) == 1);
	/* the handler's header and trailer, as they were sent */
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, 1, 0);
	test_assert(r != NULL && strcmp(r->message, "initial") == 0 && strcmp(r->headers, "x-hello=1;") == 0);
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, 1, 1);
	test_assert(r != NULL && strcmp(r->message, "trailers") == 0 && strcmp(r->headers, "x-bye=2;") == 0);
	/* and the client's tracer heard the same, from the other side, as they came */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 0) == 1);
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 0, 0);
	HAS(r->headers, "x-trace=rec;");
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, 0, 0);
	test_assert(r != NULL && strcmp(r->message, "initial") == 0);
	HAS(r->headers, "x-hello=1;");
	r = nth(PROTOBUF_C_GRPC_EVENT_CALL_HEADERS, 0, 1);
	test_assert(r != NULL && strcmp(r->message, "trailers") == 0);
	HAS(r->headers, "x-bye=2;");
	test_assert(count(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT, 0) == 1 &&
		    count(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, 0) == 1);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 0) == 1);
	/* the call that was not traced left nothing: one traced call to the recorder per side */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 1) == 1);

	/* the other observer of the server wanted warnings, and was told nothing of the traces */
	test_assert(n_global_low == 0);

	/* the logs: headers are written, credentials are not */
	HAS(json_log, "\"event\":\"call_started\"");
	HAS(json_log, "\"headers\":[[\"x-trace\",\"json\"],");
	HAS(json_log, "[\"authorization\",\"<redacted>\"]");
	HAS(json_log, "\"event\":\"call_headers\"");
	HAS(json_log, "\"message\":\"initial\"");
	LACKS(json_log, "topsecret");
	HAS(text_log, "call_started side=server");
	HAS(text_log, "h.x-trace=text");
	HAS(text_log, "h.authorization=<redacted>");
	LACKS(text_log, "topsecret");

	/* every traced call let its tracer go, once, after the last event: three per side */
	test_assert(n_released[0] == 6);
	puts("trace: ok");
}

static void
call(const char *name, int count_msgs, const char *trace, int secret)
{
	ProtobufCGrpcClientCaller caller;
	ProtobufCGrpcHeader hdr[2];
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	size_t n = 0;

	if (trace != NULL) {
		hdr[n].name = "x-trace";
		hdr[n++].value = trace;
	}
	if (secret) {
		hdr[n].name = "authorization";
		hdr[n++].value = "Bearer topsecret";
	}
	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	caller.request_headers = n > 0 ? hdr : NULL;
	caller.n_request_headers = n;
	req.name = (char *) name;
	req.count = count_msgs;
	if (count_msgs > 0)
		example__greeter__async_svc__say_hello_many(&caller.service, &req,
			test_responses(&example__hello_reply__descriptor, on_stream, NULL));
	else
		example__greeter__async_svc__say_hello(&caller.service, &req, on_reply, NULL);
}

static void
tick(void *unused)
{
	(void) unused;
	if (++ticks > 400) {
		fprintf(stderr, "stuck: %d done, %d released\n", n_done, n_released[0]);
		test_assert(0);
	}
	if (phase == 0 && n_done == 4 && n_released[0] == 6) {
		phase = 1;
		check();
		tio->timer_free(tio, tick_timer);
		tio->destroy(tio);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_server_free(server);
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
	ProtobufCGrpcLogOptions lo = PROTOBUF_C_GRPC_LOG_OPTIONS_INIT;
	ProtobufCGrpcObserver *obs[1] = { &global };
	unsigned port = test_free_port();

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	services[0] = &greeter.base;
	/* sinks for the traces: JSON and text, everything */
	lo.write = json_write;
	lo.format = PROTOBUF_C_GRPC_LOG_JSON;
	lo.min_level = PROTOBUF_C_GRPC_LOG_DEBUG;
	json_sink = protobuf_c_grpc_log_observer_new(&lo);
	lo.write = text_write;
	lo.format = PROTOBUF_C_GRPC_LOG_TEXT;
	text_sink = protobuf_c_grpc_log_observer_new(&lo);
	test_assert(json_sink != NULL && text_sink != NULL);

	loop = test_loop_new();
	so.io = test_loop_new_io(loop);
	so.observers = obs;
	so.n_observers = 1;
	so.get_optional_tracer = get_tracer;
	so.release_tracer = release_tracer;
	so.tracer_data = &asked[0];
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.get_optional_tracer = get_tracer;
	co.release_tracer = release_tracer;
	co.tracer_data = &asked[0];
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_add_service(client, &example__greeter__svc_descriptor, NULL);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	call("ann", 0, "rec", 0);		/* traced, to the recorder */
	call("bob", 0, NULL, 0);		/* not traced */
	call("cat", 0, "text", 1);		/* traced, to the text log, with a credential */
	call("zed", 2, "json", 1);		/* traced, to the JSON log (a stream), with a credential */
	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(phase == 1);
	protobuf_c_grpc_log_observer_free(json_sink);
	protobuf_c_grpc_log_observer_free(text_sink);
	return 0;
}
