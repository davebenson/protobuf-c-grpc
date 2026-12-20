/*
 * Events, observers and the log: a recording observer and two log sinks (text
 * and JSON, different levels) watch a server and a client through calls of
 * every kind, a call to a service that is not there, a message that is too big,
 * a cancelled call, an idle connection that drains, keepalive pings, a client
 * that cannot connect, and a connection that is fed garbage.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "protobuf-c-grpc/protobuf-c-grpc-log.h"
#include "greeter.svc.pb-c.h"
#include "free-port.h"
#include "loop-backend.h"
#include "stream-helpers.h"

/* ---- the Greeter ---- */

static void
greeter_say_hello(Example__Greeter__AsyncSvc *s, const Example__HelloRequest *req,
		  Example__HelloReply__AsyncSvcClosure cl, void *d)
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

typedef struct {
	Example__HelloReply__AsyncSvcClosure cl;
	void *d;
} Collecting;

static void collecting_message(ProtobufCPushStream *s, const ProtobufCMessage *m) { (void) s; (void) m; }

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

static void collecting_destroy(ProtobufCPushStream *s) { free(s->consumer_data); }

static void
greeter_collect(Example__Greeter__AsyncSvc *s, ProtobufCPushStream *requests,
		Example__HelloReply__AsyncSvcClosure cl, void *d)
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

static Example__Greeter__AsyncSvc greeter;

/* ---- what the observers see ---- */

typedef struct {
	ProtobufCGrpcEventKind kind;
	ProtobufCGrpcLogLevel level;
	int is_server, remote;
	uint64_t conn_id;
	int64_t stream_id;
	ProtobufCErrorCode status;
	char message[120], method[64], path[64], peer[32];
	uint32_t h2err;
	uint64_t duration_ns, n_calls, msgs_in, msgs_out, bytes_in, bytes_out;
	size_t message_bytes, wire_bytes;
} Rec;

#define MAX_RECS 4096
static Rec recs[MAX_RECS];
static int n_recs;
static int state_started, state_ended_ok, state_ended_bad;

static void
record(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	Rec *r;

	(void) self;
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_STARTED) {
		/* the per-call pointer of this observer: set here, there at the end */
		test_assert(ev->state != NULL && *ev->state == NULL);
		*ev->state = &state_started;
		state_started++;
	} else if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED && ev->state != NULL) {
		if (*ev->state == &state_started)
			state_ended_ok++;
		else
			state_ended_bad++;
	}
	if (n_recs == MAX_RECS)
		return;
	r = &recs[n_recs++];
	memset(r, 0, sizeof *r);
	r->kind = ev->kind;
	r->level = ev->level;
	r->is_server = ev->is_server;
	r->remote = ev->remote;
	r->conn_id = ev->conn_id;
	r->stream_id = ev->stream_id;
	r->status = ev->status;
	snprintf(r->message, sizeof r->message, "%s", ev->message != NULL ? ev->message : "");
	snprintf(r->path, sizeof r->path, "%s", ev->path != NULL ? ev->path : "");
	snprintf(r->peer, sizeof r->peer, "%s", ev->peer != NULL ? ev->peer : "");
	if (ev->service != NULL)
		snprintf(r->method, sizeof r->method, "%s/%s", ev->service->name,
			 ev->service->methods[ev->method_index].name);
	r->h2err = ev->http2_error;
	r->duration_ns = ev->duration_ns;
	r->n_calls = ev->n_calls;
	r->msgs_in = ev->n_messages_in;
	r->msgs_out = ev->n_messages_out;
	r->bytes_in = ev->bytes_in;
	r->bytes_out = ev->bytes_out;
	r->message_bytes = ev->message_bytes;
	r->wire_bytes = ev->wire_bytes;
}

static ProtobufCGrpcObserver recorder = { PROTOBUF_C_GRPC_EVENT_ALL, 1, record, NULL, NULL };

/* an observer of warnings and worse: it must never hear of anything less */
static int n_warn_events, n_below_warn;

static void
warn_only_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	(void) self;
	if (ev->level < PROTOBUF_C_GRPC_LOG_WARN)
		n_below_warn++;
	n_warn_events++;
}

static ProtobufCGrpcObserver warn_only = { PROTOBUF_C_GRPC_EVENT_ALL, 0, warn_only_event, NULL, NULL,
					   PROTOBUF_C_GRPC_LOG_WARN };

/* the nth event of a kind, from a side (-1: either) */
static const Rec *
nth(ProtobufCGrpcEventKind kind, int side, int n)
{
	int i;

	for (i = 0; i < n_recs; i++)
		if (recs[i].kind == kind && (side < 0 || recs[i].is_server == side) && n-- == 0)
			return &recs[i];
	return NULL;
}

static int
count(ProtobufCGrpcEventKind kind, int side)
{
	int i, n = 0;

	for (i = 0; i < n_recs; i++)
		if (recs[i].kind == kind && (side < 0 || recs[i].is_server == side))
			n++;
	return n;
}

/* the call that ended on a side, with a method, with a status */
static const Rec *
ended(int side, const char *method, ProtobufCErrorCode status)
{
	int i;

	for (i = 0; i < n_recs; i++)
		if (recs[i].kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED && recs[i].is_server == side &&
		    strcmp(recs[i].method, method) == 0 && recs[i].status == status)
			return &recs[i];
	return NULL;
}

static char text_log[1 << 17], json_log[1 << 17];
static size_t text_n, json_n;

static void
text_write(void *data, size_t len, const char *line)
{
	(void) data;
	test_assert(text_n + len < sizeof text_log);
	memcpy(text_log + text_n, line, len);
	text_n += len;
	text_log[text_n] = 0;
}

static void
json_write(void *data, size_t len, const char *line)
{
	(void) data;
	test_assert(json_n + len < sizeof json_log);
	memcpy(json_log + json_n, line, len);
	json_n += len;
	json_log[json_n] = 0;
}

#define HAS(text, what) do { \
		if (strstr((text), (what)) == NULL) { \
			fprintf(stderr, "missing: %s\n", (what)); \
			test_assert(0); \
		} \
	} while (0)
#define LACKS(text, what) do { \
		if (strstr((text), (what)) != NULL) { \
			fprintf(stderr, "should not be there: %s\n", (what)); \
			test_assert(0); \
		} \
	} while (0)

/* ---- the program: phases, run by a timer that ticks ---- */

static TestLoop *loop;
static ProtobufCGrpcIoSystem *tio;
static void *tick_timer;
static ProtobufCGrpcServer *server, *server2;
static ProtobufCGrpcClient *client, *client2, *client3;
static ProtobufCAsyncSvc *svc, *svc_nope;
static ProtobufCGrpcObserver *text_sink, *json_sink;
static int phase, ticks, n_done;
static int64_t cancel_id;
static TestUp *held_up;
static unsigned port, port2;
static ProtobufCSvcDescriptor nope_descriptor;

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

static void
on_begin(const ProtobufCGrpcBeginCallInfo *info, void *d)
{
	(void) d;
	cancel_id = info->call_id;
}

static void
say_hello(ProtobufCAsyncSvc *s, const char *name)
{
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;

	req.name = (char *) name;
	example__greeter__async_svc__say_hello(s, &req, on_reply, NULL);
}

static void
check_calls(void)
{
	const Rec *r;

	/* connections: one of each end, numbered from 1 */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CONN_OPENED, 1) == 1);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CONN_OPENED, 0) == 1);
	r = nth(PROTOBUF_C_GRPC_EVENT_CONN_OPENED, 1, 0);
	test_assert(r->conn_id == 1 && r->level == PROTOBUF_C_GRPC_LOG_INFO);
	/* the calls, as the server saw them */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 1) == 4);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 1) == 4);
	r = ended(1, "example.Greeter/SayHello", PROTOBUF_C_ERROR_OK);
	test_assert(r != NULL && r->level == PROTOBUF_C_GRPC_LOG_INFO && r->duration_ns > 0);
	test_assert(r->msgs_in == 1 && r->msgs_out == 1 && r->bytes_in == 5 && r->bytes_out == 5);
	test_assert(r->conn_id == 1 && r->stream_id > 0);
	r = ended(1, "example.Greeter/SayHello", PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(r != NULL && strcmp(r->message, "no such person") == 0);
	test_assert(r->msgs_out == 0 && r->bytes_out == 0);
	r = ended(1, "example.Greeter/SayHelloMany", PROTOBUF_C_ERROR_OK);
	test_assert(r != NULL && r->msgs_in == 1 && r->msgs_out == 2);
	r = ended(1, "example.Greeter/Collect", PROTOBUF_C_ERROR_OK);
	test_assert(r != NULL && r->msgs_in == 2 && r->msgs_out == 1);
	/* and the client */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_CALL_ENDED, 0) == 4);
	test_assert(ended(0, "example.Greeter/SayHello", PROTOBUF_C_ERROR_NOT_FOUND) != NULL);
	/* every message was told of */
	/* what the server received: ann, fail, bob (many), and two for Collect */
	test_assert(count(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, 1) == 5);
	r = nth(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED, 1, 0);
	test_assert(r != NULL && r->level == PROTOBUF_C_GRPC_LOG_DEBUG && r->message_bytes == 5 &&
		    r->wire_bytes == 5);
	/* the per-call pointers of the observer lived from start to end */
	test_assert(state_ended_bad == 0 && state_ended_ok >= 8);
	/* the statistics are observers too, and count (the first of two answers) */
	{
		ProtobufCGrpcStats *st = protobuf_c_grpc_server_get_stats(server);

		test_assert(st != NULL && st->completed == 4 && st->failed == 1);
		protobuf_c_grpc_server_free_stats(server, st);
	}
	puts("log: calls ok");
}

static void
tick(void *unused)
{
	(void) unused;
	if (++ticks > 600) {
		fprintf(stderr, "stuck in phase %d\n", phase);
		test_assert(0);
	}
	switch (phase) {
	case 0:
		if (n_done < 4)
			break;
		check_calls();
		/* a service that the server does not have; a message that is too big */
		n_done = 0;
		{
			/* the generated stub insists on its own descriptor: do what it does */
			Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
			ProtobufCAsyncInvokeData data = { sizeof(ProtobufCAsyncInvokeData), 0,
				(const ProtobufCMessage *) &req, NULL, NULL,
				(ProtobufCAsyncSvcClosure) on_reply, NULL };

			req.name = "ann";
			svc_nope->invoke(svc_nope, &data);
		}
		{
			char *big = malloc(5001);

			memset(big, 'x', 5000);
			big[5000] = 0;
			say_hello(svc, big);
			free(big);
		}
		phase = 1;
		break;
	case 1: {
		const Rec *r;

		if (n_done < 2)
			break;
		r = nth(PROTOBUF_C_GRPC_EVENT_CALL_REJECTED, 1, 0);
		test_assert(r != NULL && strcmp(r->path, "/example.Nope/SayHello") == 0);
		test_assert(r->status == PROTOBUF_C_ERROR_UNIMPLEMENTED && r->level == PROTOBUF_C_GRPC_LOG_WARN);
		test_assert(strcmp(r->message, "unknown service") == 0);
		r = nth(PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR, 1, 0);
		test_assert(r != NULL && r->status == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
		test_assert(strstr(r->message, "max_message_size") != NULL && r->level == PROTOBUF_C_GRPC_LOG_ERROR);
		puts("log: rejected and message error ok");
		/* a call left open, then cancelled */
		{
			ProtobufCGrpcClientCaller caller;

			held_up = test_up(&example__hello_request__descriptor);
			test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
			caller.begin_call = on_begin;
			n_done = 0;
			example__greeter__async_svc__collect(&caller.service, held_up->stream, on_reply, NULL);
		}
		phase = 2;
		ticks = 0;
		break;
	}
	case 2:
		/* the server has the call (the four, the big one, and this): cancel it */
		if (cancel_id == 0 || count(PROTOBUF_C_GRPC_EVENT_CALL_STARTED, 1) < 6)
			break;
		protobuf_c_grpc_client_call_cancel(client, cancel_id);
		phase = 3;
		break;
	case 3: {
		const Rec *r;

		if (n_done < 1 || count(PROTOBUF_C_GRPC_EVENT_STREAM_RESET, 1) < 1)
			break;
		r = nth(PROTOBUF_C_GRPC_EVENT_STREAM_RESET, 1, 0);
		test_assert(r->remote == 1 && r->h2err == 8 && r->level == PROTOBUF_C_GRPC_LOG_DEBUG);
		test_assert(strstr(r->message, "CANCEL") != NULL);
		r = nth(PROTOBUF_C_GRPC_EVENT_STREAM_RESET, 0, 0);
		test_assert(r != NULL && r->remote == 0);
		test_assert(ended(1, "example.Greeter/Collect", PROTOBUF_C_ERROR_CANCELLED) != NULL);
		puts("log: stream reset ok");
		test_abort(held_up);
		held_up = NULL;
		/* the second pair: an idle connection that is wound down, and keepalive */
		{
			ProtobufCAsyncSvc *services[1] = { &greeter.base };
			ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
			ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
			ProtobufCGrpcObserver *obs[1] = { &recorder };

			so.io = test_loop_new_io(loop);
			so.max_connection_idle_ms = 150;
			so.observers = obs;
			so.n_observers = 1;
			server2 = protobuf_c_grpc_server_new(&so);
			test_assert(server2 != NULL);
			test_assert(protobuf_c_grpc_server_try_add_service(server2,
					services[0], NULL, NULL) == 0);
			test_assert(protobuf_c_grpc_server_try_listen(server2, "127.0.0.1", port2, NULL) == 0);
			co.host = "127.0.0.1";
			co.port = port2;
			co.io = test_loop_new_io(loop);
			co.keepalive_time_ms = 40;
			co.keepalive_without_calls = true;
			co.observers = obs;
			co.n_observers = 1;
			client2 = protobuf_c_grpc_client_new(&co);
			test_assert(client2 != NULL);
			n_done = 0;
			say_hello(protobuf_c_grpc_client_get_service_or_die(client2,
				&example__greeter__svc_descriptor), "ann");
		}
		phase = 4;
		ticks = 0;
		break;
	}
	case 4: {
		const Rec *r;
		int i, ping = 0, drain = 0, goaway_local = 0, goaway_remote = 0;

		for (i = 0; i < n_recs; i++) {
			if (recs[i].kind == PROTOBUF_C_GRPC_EVENT_KEEPALIVE && strcmp(recs[i].message, "ping") == 0)
				ping = 1;
			if (recs[i].kind == PROTOBUF_C_GRPC_EVENT_DRAIN && recs[i].is_server)
				drain = 1;
			if (recs[i].kind == PROTOBUF_C_GRPC_EVENT_GOAWAY)
				recs[i].remote ? (goaway_remote = 1) : (goaway_local = 1);
		}
		if (!(ping && drain && goaway_local && goaway_remote))
			break;
		r = nth(PROTOBUF_C_GRPC_EVENT_DRAIN, 1, 0);
		test_assert(strcmp(r->message, "idle") == 0 && r->level == PROTOBUF_C_GRPC_LOG_INFO);
		r = nth(PROTOBUF_C_GRPC_EVENT_KEEPALIVE, 0, 0);
		test_assert(r != NULL && r->level == PROTOBUF_C_GRPC_LOG_DEBUG && !r->is_server);
		puts("log: keepalive, drain and goaway ok");
		/* a client that cannot connect */
		{
			ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
			ProtobufCGrpcObserver *obs[1] = { &recorder };

			co.host = "127.0.0.1";
			co.port = test_free_port();
			co.io = test_loop_new_io(loop);
			co.observers = obs;
			co.n_observers = 1;
			client3 = protobuf_c_grpc_client_new(&co);
			test_assert(client3 != NULL);
			n_done = 0;
			say_hello(protobuf_c_grpc_client_get_service_or_die(client3,
				&example__greeter__svc_descriptor), "ann");
		}
		phase = 5;
		ticks = 0;
		break;
	}
	case 5: {
		const Rec *r = nth(PROTOBUF_C_GRPC_EVENT_CONNECT_FAILED, 0, 0);

		if (r == NULL || n_done < 1)
			break;
		test_assert(r->level == PROTOBUF_C_GRPC_LOG_WARN && r->message[0] != 0 && r->conn_id == 0);
		test_assert(protobuf_c_grpc_client_get_stats(client3) == NULL);	/* opt-in */
		puts("log: connect failed ok");
		phase = 6;
		tio->timer_free(tio, tick_timer);
		tio->destroy(tio);
		protobuf_c_grpc_client_free(client3);
		protobuf_c_grpc_client_free(client2);
		protobuf_c_grpc_server_free(server2);
		protobuf_c_grpc_client_free(client);
		protobuf_c_grpc_server_free(server);
		return;
	}
	}
	if (phase < 6)
		tio->timer_start(tio, tick_timer, 20);
}

/* a connection with nothing around it, fed what is not HTTP/2 */
static void
test_protocol_error(void)
{
	ProtobufCGrpcObserver *obs[1] = { &recorder };
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *reg;
	ProtobufCGrpcConn *conn;
	static const char garbage[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\n\r\n";
	const Rec *r;
	int before = count(PROTOBUF_C_GRPC_EVENT_PROTOCOL_ERROR, 1);

	so.observers = obs;
	so.n_observers = 1;
	reg = protobuf_c_grpc_server_new(&so);
	test_assert(reg != NULL);
	conn = protobuf_c_grpc_conn_server_new(reg, NULL);
	test_assert(conn != NULL);
	test_assert(protobuf_c_grpc_conn_read(conn, sizeof garbage - 1, (const uint8_t *) garbage) < 0);
	test_assert(count(PROTOBUF_C_GRPC_EVENT_PROTOCOL_ERROR, 1) == before + 1);
	r = nth(PROTOBUF_C_GRPC_EVENT_PROTOCOL_ERROR, 1, before);
	test_assert(r->level == PROTOBUF_C_GRPC_LOG_ERROR && r->message[0] != 0);
	protobuf_c_grpc_conn_free(conn);
	protobuf_c_grpc_server_free(reg);
	puts("log: protocol error ok");
}

static void
test_limits_and_format(void)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcObserver *many[PROTOBUF_C_GRPC_MAX_OBSERVERS + 1];
	ProtobufCGrpcEvent ev = { .struct_size = sizeof ev, .kind = PROTOBUF_C_GRPC_EVENT_CALL_ENDED,
				  .level = PROTOBUF_C_GRPC_LOG_INFO, .is_server = 1, .conn_id = 7,
				  .stream_id = 3, .status = PROTOBUF_C_ERROR_OK,
				  .message = "a \"quoted\"\nmessage" };
	char small[16], big[512];
	size_t need;
	int i;

	/* more observers than there is room for: refused, and nothing is kept */
	for (i = 0; i < PROTOBUF_C_GRPC_MAX_OBSERVERS + 1; i++)
		many[i] = &recorder;
	so.observers = many;
	so.n_observers = PROTOBUF_C_GRPC_MAX_OBSERVERS + 1;
	test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
	so.n_observers = PROTOBUF_C_GRPC_MAX_OBSERVERS;		/* statistics are opt-in: all eight are ours */
	{
		ProtobufCGrpcServer *s = protobuf_c_grpc_server_new(&so);

		test_assert(s != NULL);
		/* and without a stats observer there are none to ask */
		test_assert(protobuf_c_grpc_server_get_stats(s) == NULL);
		protobuf_c_grpc_server_free_stats(s, NULL);
		protobuf_c_grpc_server_free(s);
	}
	/* a stats observer takes one of the places, as any other does */
	{
		ProtobufCGrpcObserver *st_obs = protobuf_c_grpc_stats_observer_new_server_small();
		ProtobufCGrpcObserver *cl_obs = protobuf_c_grpc_stats_observer_new_client_small();
		ProtobufCGrpcServer *s;
		ProtobufCGrpcStats *st;

		test_assert(st_obs != NULL && cl_obs != NULL);
		many[PROTOBUF_C_GRPC_MAX_OBSERVERS] = st_obs;
		so.observers = many;
		so.n_observers = PROTOBUF_C_GRPC_MAX_OBSERVERS + 1;
		test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
		many[PROTOBUF_C_GRPC_MAX_OBSERVERS - 1] = st_obs;
		so.n_observers = PROTOBUF_C_GRPC_MAX_OBSERVERS;
		s = protobuf_c_grpc_server_new(&so);
		test_assert(s != NULL);
		st = protobuf_c_grpc_server_get_stats(s);
		test_assert(st != NULL && st->is_server);
		protobuf_c_grpc_server_free_stats(s, st);
		protobuf_c_grpc_server_free(s);
		/* one that was made for clients is refused by a server */
		many[PROTOBUF_C_GRPC_MAX_OBSERVERS - 1] = cl_obs;
		test_assert(protobuf_c_grpc_server_try_new(&so, NULL) == NULL);
		/* and the observer is good for what is left, after its server is gone */
		st = protobuf_c_grpc_stats_observer_get_stats(st_obs);
		test_assert(st != NULL);
		protobuf_c_grpc_stats_observer_free_stats(st_obs, st);
		protobuf_c_grpc_stats_observer_free(st_obs);
		protobuf_c_grpc_stats_observer_free(cl_obs);
	}
	/* formatting: the length that it needs, as snprintf; JSON escapes */
	need = protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_JSON, sizeof big, big);
	test_assert(need > 0 && need < sizeof big && big[need - 1] == '\n');
	HAS(big, "\"event\":\"call_ended\"");
	HAS(big, "\"message\":\"a \\\"quoted\\\"\\nmessage\"");
	HAS(big, "\"conn\":7");
	test_assert(protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_JSON, sizeof small, small) == need);
	test_assert(strlen(small) == sizeof small - 1);
	need = protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_TEXT, sizeof big, big);
	HAS(big, " INFO call_ended side=server conn=7 stream=3 status=OK");
	HAS(big, "msg=\"a \\\"quoted\\\"\\nmessage\"");
	ev.call_id = 5;
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_TEXT, sizeof big, big);
	HAS(big, " conn=7 call=5 stream=3 ");
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_JSON, sizeof big, big);
	HAS(big, "\"call\":5");
	ev.call_id = 0;
	/* a refused message: what was refused, the validator's status and words */
	ev.kind = PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED;
	ev.level = PROTOBUF_C_GRPC_LOG_WARN;
	ev.status = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	ev.message = "name: too short (string.min_len)";
	ev.response = 0;
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_TEXT, sizeof big, big);
	HAS(big, " WARN validation_failed side=server");
	HAS(big, "status=INVALID_ARGUMENT of=request");
	HAS(big, "msg=\"name: too short (string.min_len)\"");
	ev.response = 1;
	ev.level = PROTOBUF_C_GRPC_LOG_ERROR;
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_JSON, sizeof big, big);
	HAS(big, "\"event\":\"validation_failed\"");
	HAS(big, "\"of\":\"response\"");
	HAS(big, "\"status\":\"INVALID_ARGUMENT\"");
	/* a subchannel's state and a new list of addresses */
	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.stream_id = -1;
	ev.kind = PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE;
	ev.level = PROTOBUF_C_GRPC_LOG_WARN;
	ev.conn_id = 4;
	ev.address = "10.0.0.7:50051";
	ev.subchannel_state = PROTOBUF_C_GRPC_SUBCHANNEL_BACKOFF;
	ev.subchannel_old_state = PROTOBUF_C_GRPC_SUBCHANNEL_CONNECTING;
	ev.message = "connection refused";
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_TEXT, sizeof big, big);
	HAS(big, " WARN subchannel_state side=client conn=4 address=10.0.0.7:50051 state=backoff was=connecting");
	HAS(big, "msg=\"connection refused\"");
	memset(&ev, 0, sizeof ev);
	ev.struct_size = sizeof ev;
	ev.stream_id = -1;
	ev.kind = PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES;
	ev.level = PROTOBUF_C_GRPC_LOG_INFO;
	ev.n_addresses = 3;
	ev.n_added = 1;
	protobuf_c_grpc_event_format(&ev, PROTOBUF_C_GRPC_LOG_JSON, sizeof big, big);
	HAS(big, "\"event\":\"lb_addresses\"");
	HAS(big, "\"addresses\":3");
	HAS(big, "\"added\":1");
	HAS(big, "\"removed\":0");
	puts("log: limits and format ok");
}

int
main(void)
{
	ProtobufCAsyncSvc *services[1];
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcClientOptions co = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcLogOptions lo = PROTOBUF_C_GRPC_LOG_OPTIONS_INIT;
	ProtobufCGrpcObserver *server_obs[6], *client_obs[1];
	ProtobufCGrpcObserver *stats_a, *stats_b;
	Example__HelloRequest req = EXAMPLE__HELLO_REQUEST__INIT;
	TestUp *up;
	int i;

	greeter = (Example__Greeter__AsyncSvc) EXAMPLE__GREETER__ASYNC_SVC_INIT(greeter_);
	services[0] = &greeter.base;
	test_limits_and_format();
	test_protocol_error();

	/* two sinks: text from INFO up, JSON from DEBUG up (every message too) */
	lo.write = text_write;
	text_sink = protobuf_c_grpc_log_observer_new(&lo);
	lo.write = json_write;
	lo.format = PROTOBUF_C_GRPC_LOG_JSON;
	lo.min_level = PROTOBUF_C_GRPC_LOG_DEBUG;
	json_sink = protobuf_c_grpc_log_observer_new(&lo);
	test_assert(text_sink != NULL && json_sink != NULL);
	/* the INFO sink asks only for what it can write: no message or start events */
	test_assert(!(text_sink->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT)));
	test_assert(!(text_sink->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED)));
	test_assert(json_sink->interest & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT));

	loop = test_loop_new();
	port = test_free_port();
	port2 = test_free_port();
	stats_a = protobuf_c_grpc_stats_observer_new_server_default_timed();
	stats_b = protobuf_c_grpc_stats_observer_new_server_small();
	test_assert(stats_a != NULL && stats_b != NULL);
	server_obs[0] = stats_a;		/* the first that keeps statistics answers get_stats() */
	server_obs[1] = stats_b;
	server_obs[2] = &recorder;
	server_obs[3] = text_sink;
	server_obs[4] = json_sink;
	server_obs[5] = &warn_only;
	so.io = test_loop_new_io(loop);
	so.max_message_size = 1000;
	so.observers = server_obs;
	so.n_observers = 6;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server,
			services[0], NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_listen(server, "127.0.0.1", port, NULL) == 0);
	client_obs[0] = &recorder;
	co.host = "127.0.0.1";
	co.port = port;
	co.io = test_loop_new_io(loop);
	co.observers = client_obs;
	co.n_observers = 1;
	client = protobuf_c_grpc_client_new(&co);
	test_assert(client != NULL);
	svc = protobuf_c_grpc_client_get_service_or_die(client, &example__greeter__svc_descriptor);
	nope_descriptor = example__greeter__svc_descriptor;
	nope_descriptor.name = "example.Nope";
	svc_nope = protobuf_c_grpc_client_get_service_or_die(client, &nope_descriptor);
	test_assert(svc != NULL && svc_nope != NULL);

	tio = test_loop_new_io(loop);
	tio->ref(tio);
	tick_timer = tio->timer_new(tio, tick, NULL);
	tio->timer_start(tio, tick_timer, 20);

	say_hello(svc, "ann");
	say_hello(svc, "fail");
	req.name = "bob";
	req.count = 2;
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

	test_loop_run(loop);
	test_assert(test_loop_close(loop) == 0);
	test_assert(phase == 6);

	/* both ends closed their connections, with what happened on them */
	{
		const Rec *r = NULL;
		int k;

		test_assert(count(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED, 1) >= 2 &&
			    count(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED, 0) >= 2);
		/* the busy connection of the first server: its calls, bytes and time */
		for (k = 0; nth(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED, 1, k) != NULL; k++)
			if (nth(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED, 1, k)->n_calls >= 5)
				r = nth(PROTOBUF_C_GRPC_EVENT_CONN_CLOSED, 1, k);
		test_assert(r != NULL && r->duration_ns > 0 && r->bytes_in > 0 && r->bytes_out > 0);
	}
	/* the text log: INFO and up, the lines that a person wants */
	HAS(text_log, " INFO conn_opened side=server conn=1");
	HAS(text_log, " INFO call_ended side=server conn=1 call=");
	HAS(text_log, "method=example.Greeter/SayHello status=OK");
	HAS(text_log, "status=NOT_FOUND");
	HAS(text_log, "msg=\"no such person\"");
	HAS(text_log, " WARN call_rejected side=server");
	HAS(text_log, "path=/example.Nope/SayHello");
	HAS(text_log, " ERROR message_error side=server");
	HAS(text_log, " INFO conn_closed side=server conn=1");
	LACKS(text_log, "message_received");
	LACKS(text_log, "message_sent");
	LACKS(text_log, "call_started");
	LACKS(text_log, " DEBUG ");
	/* the observer that wants WARN and up heard some, and nothing under */
	test_assert(n_warn_events > 0 && n_below_warn == 0);
	/* the JSON log has every message, one object per line */
	HAS(json_log, "\"event\":\"message_received\"");
	HAS(json_log, "\"event\":\"call_started\"");
	HAS(json_log, "\"event\":\"call_ended\"");
	HAS(json_log, "\"level\":\"DEBUG\"");
	{
		const char *p = json_log;
		int lines = 0;

		while (*p != 0) {
			const char *e = strchr(p, '\n');

			test_assert(e != NULL && p[0] == '{' && e[-1] == '}');
			lines++;
			p = e + 1;
		}
		test_assert(lines > 20);
	}
	if (getenv("LOG_DUMP") != NULL) {
		fputs(text_log, stdout);
		fputs(json_log, stdout);
	}
	protobuf_c_grpc_stats_observer_free(stats_a);
	protobuf_c_grpc_stats_observer_free(stats_b);
	protobuf_c_grpc_log_observer_free(text_sink);
	protobuf_c_grpc_log_observer_free(json_sink);
	puts("log: ok");
	return 0;
}
