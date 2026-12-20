/*
 * protobuf_c_grpc_pipe(), with the test as the loop: by itself, and feeding a
 * server's responses and a client's requests over a connection in memory.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "protobuf-c-grpc/protobuf-c-grpc-pipe.h"
#include "t/loopback.svc.pb-c.h"

/* ---- a loop of our own ---- */

#define MAX_TASKS 64
static struct {
	void (*func)(void *);
	void *arg;
} tasks[MAX_TASKS];
static int n_tasks, refuse;

static int
schedule(void *data, void (*func)(void *), void *arg)
{
	test_assert(data == tasks);
	if (refuse)
		return -1;
	test_assert(n_tasks < MAX_TASKS);
	tasks[n_tasks].func = func;
	tasks[n_tasks++].arg = arg;
	return 0;
}

/* run one; false if there was none */
static int
run_one(void)
{
	void (*func)(void *);
	void *arg;

	if (n_tasks == 0)
		return 0;
	func = tasks[0].func;
	arg = tasks[0].arg;
	memmove(tasks, tasks + 1, (size_t) --n_tasks * sizeof tasks[0]);
	func(arg);
	return 1;
}

/* ---- a source of messages numbered from 0 ---- */

typedef struct {
	const ProtobufCMessageDescriptor *type;
	int next, total;
	int block_at;		/* once, before this one (-1: never) */
	int fail;		/* instead of ending */
	int live, closed;
	ProtobufCPullStream *stream;
} Source;

static ProtobufCPullResult
source_get(ProtobufCPullStream *s, ProtobufCMessage **m, ProtobufCError *e)
{
	Source *src = s->producer_data;
	static char text[100];

	test_assert(!src->closed);
	if (src->next == src->block_at) {
		src->block_at = -1;
		return PROTOBUF_C_PULL_BLOCKED;
	}
	if (src->next == src->total) {
		if (!src->fail)
			return PROTOBUF_C_PULL_END;
		e->code = PROTOBUF_C_ERROR_DATA_LOSS;
		e->message = "torn";
		return PROTOBUF_C_PULL_ERROR;
	}
	memset(text, 'p', sizeof text - 1);
	if (src->type == &loopback__rsp__descriptor) {
		Loopback__Rsp *rsp = malloc(sizeof(*rsp));

		loopback__rsp__init(rsp);
		rsp->n = src->next++;
		rsp->text = text;
		*m = &rsp->base;
	} else {
		Loopback__Req *req = malloc(sizeof(*req));

		loopback__req__init(req);
		req->n = 1;
		req->text = text;
		src->next++;
		*m = &req->base;
	}
	src->live++;
	return PROTOBUF_C_PULL_MESSAGE;
}

static void
source_free_message(ProtobufCPullStream *s, ProtobufCMessage *m)
{
	((Source *) s->producer_data)->live--;
	free(m);
}

static void
source_destroy(ProtobufCPullStream *s)
{
	((Source *) s->producer_data)->closed++;
}

static ProtobufCPullStream *
source_open(Source *src, const ProtobufCMessageDescriptor *type, int total)
{
	ProtobufCPullStream *s = protobuf_c_pull_stream_alloc(type, NULL);

	memset(src, 0, sizeof *src);
	src->type = type;
	src->total = total;
	src->block_at = -1;
	src->stream = s;
	s->get_message = source_get;
	s->free_message = source_free_message;
	s->producer_data = src;
	s->producer_destroy = source_destroy;
	return s;
}

/* ---- what arrives ---- */

typedef struct {
	int got, ends, errors;
	ProtobufCErrorCode code;
	int pause_at, cancel_at;
	ProtobufCPushStream *stream;
} Sink;

static void
sink_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	Sink *k = s->consumer_data;

	test_assert(((const Loopback__Rsp *) m)->n == k->got);
	k->got++;
	if (k->got == k->pause_at)
		protobuf_c_push_stream_pause(s, 1);
	if (k->got == k->cancel_at)
		protobuf_c_push_stream_cancel(s);
}

static void
sink_end(ProtobufCPushStream *s)
{
	((Sink *) s->consumer_data)->ends++;
}

static void
sink_error(ProtobufCPushStream *s, const ProtobufCError *e)
{
	((Sink *) s->consumer_data)->errors++;
	((Sink *) s->consumer_data)->code = e->code;
}

static ProtobufCPushStream *
sink_open(Sink *k)
{
	ProtobufCPushStream *s =
		protobuf_c_push_stream_alloc(&loopback__rsp__descriptor, NULL);

	memset(k, 0, sizeof *k);
	k->stream = s;
	s->message = sink_message;
	s->end = sink_end;
	s->error = sink_error;
	s->consumer_data = k;
	return s;
}

static void
test_alone(void)
{
	Source src;
	Sink k;
	ProtobufCPushStream *sink;
	ProtobufCPullStream *source;
	int steps;

	/* all of it, a batch at a time, and nothing from inside pipe() */
	test_assert(protobuf_c_grpc_pipe(
			    source_open(&src, &loopback__rsp__descriptor, 100),
			    sink_open(&k), schedule, tasks) == 0);
	test_assert(k.got == 0 && n_tasks == 1);
	for (steps = 0; run_one(); steps++)
		;
	test_assert(steps > 2 && k.got == 100 && k.ends == 1 && !k.errors);
	test_assert(src.closed == 1 && src.live == 0);

	/* a failure is passed on as one */
	source = source_open(&src, &loopback__rsp__descriptor, 3);
	src.fail = 1;
	test_assert(protobuf_c_grpc_pipe(source, sink_open(&k), schedule,
					  tasks) == 0);
	while (run_one())
		;
	test_assert(k.got == 3 && !k.ends && k.errors == 1);
	test_assert(k.code == PROTOBUF_C_ERROR_DATA_LOSS && src.closed == 1);

	/* paused, then resumed: and nothing from inside pause() */
	sink = sink_open(&k);
	k.pause_at = 5;
	protobuf_c_grpc_pipe(source_open(&src, &loopback__rsp__descriptor, 9),
			      sink, schedule, tasks);
	while (run_one())
		;
	test_assert(k.got == 5 && src.next == 5 && !k.ends);
	protobuf_c_push_stream_pause(sink, 0);
	test_assert(k.got == 5 && n_tasks == 1);
	while (run_one())
		;
	test_assert(k.got == 9 && k.ends == 1 && src.closed == 1);

	/* cancelled while writing, and while paused */
	sink = sink_open(&k);
	k.cancel_at = 4;
	protobuf_c_grpc_pipe(source_open(&src, &loopback__rsp__descriptor, 99),
			      sink, schedule, tasks);
	while (run_one())
		;
	test_assert(k.got == 4 && !k.ends && k.errors == 1);
	test_assert(k.code == PROTOBUF_C_ERROR_CANCELLED && src.closed == 1);
	sink = sink_open(&k);
	k.pause_at = 2;
	protobuf_c_grpc_pipe(source_open(&src, &loopback__rsp__descriptor, 99),
			      sink, schedule, tasks);
	while (run_one())
		;
	protobuf_c_push_stream_cancel(sink);
	protobuf_c_push_stream_pause(sink, 0);	/* as grpc does */
	test_assert(k.errors == 0 && n_tasks == 1);	/* not from inside */
	while (run_one())
		;
	test_assert(k.got == 2 && k.errors == 1 && src.closed == 1);

	/* a blocked source is waited for */
	source = source_open(&src, &loopback__rsp__descriptor, 6);
	src.block_at = 3;
	protobuf_c_grpc_pipe(source, sink_open(&k), schedule, tasks);
	while (run_one())
		;
	test_assert(k.got == 3 && !k.ends);
	protobuf_c_pull_stream_ready(source);
	while (run_one())
		;
	test_assert(k.got == 6 && k.ends == 1 && src.closed == 1);

	/* refused: both streams are still the caller's */
	source = source_open(&src, &loopback__req__descriptor, 1);
	sink = sink_open(&k);
	test_assert(protobuf_c_grpc_pipe(source, sink, schedule, tasks) == -1);
	protobuf_c_pull_stream_close(source);
	source = source_open(&src, &loopback__rsp__descriptor, 1);
	refuse = 1;
	test_assert(protobuf_c_grpc_pipe(source, sink, schedule, tasks) == -1);
	refuse = 0;
	test_assert(sink->pause == NULL && source->ready == NULL);
	protobuf_c_pull_stream_close(source);
	protobuf_c_push_stream_end(sink);
	test_assert(k.ends == 1 && n_tasks == 0);
	puts("pipe alone ok");
}

/* ---- over a connection ---- */

static Source server_source, client_source;
static int uploaded, upload_ends, upload_errors;

static void
impl_wide(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	  ProtobufCPushStream *responses)
{
	(void) s;
	test_assert(protobuf_c_grpc_pipe(
			    source_open(&server_source,
					&loopback__rsp__descriptor, in->n),
			    responses, schedule, tasks) == 0);
}

typedef struct {
	Loopback__Rsp__AsyncSvcClosure cl;
	void *d;
} Up;

static void
up_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	(void) s; (void) m;
	uploaded++;
}

static void
up_end(ProtobufCPushStream *s)
{
	Up *u = s->consumer_data;
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

	upload_ends++;
	rsp.n = uploaded;
	u->cl(&rsp, NULL, u->d);
}

static void
up_error(ProtobufCPushStream *s, const ProtobufCError *e)
{
	Up *u = s->consumer_data;

	upload_errors++;
	u->cl(NULL, e, u->d);
}

static void
up_destroy(ProtobufCPushStream *s)
{
	free(s->consumer_data);
}

static void
impl_up(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	Up *u = malloc(sizeof(*u));
	(void) s;

	u->cl = cl;
	u->d = d;
	requests->message = up_message;
	requests->end = up_end;
	requests->error = up_error;
	requests->consumer_data = u;
	requests->consumer_destroy = up_destroy;
}

static void
move(ProtobufCGrpcConn *a, ProtobufCGrpcConn *b)
{
	uint8_t buf[16384];
	int moved;

	do {
		ssize_t n;

		moved = 0;
		while ((n = protobuf_c_grpc_conn_write(a, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(b, (size_t) n,
							       buf) == 0);
			moved = 1;
		}
		while ((n = protobuf_c_grpc_conn_write(b, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(a, (size_t) n,
							       buf) == 0);
			moved = 1;
		}
	} while (moved);
}

/* move bytes and run tasks until there is nothing more to do */
static void
settle(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc)
{
	int rounds = 0;

	do {
		test_assert(++rounds < 10000);
		move(cc, sc);
	} while (run_one());
}

static int replies, reply_n, failures;
static ProtobufCErrorCode failure_code;

static void
on_rsp(const Loopback__Rsp *r, const ProtobufCError *e, void *d)
{
	(void) d;
	if (r != NULL) {
		replies++;
		reply_n = r->n;
	} else {
		test_assert(e != NULL);
		failures++;
		failure_code = e->code;
	}
}

static void
test_connected(void)
{
	static Loopback__Counter__AsyncSvc impl;	/* only these two are called */
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	ProtobufCGrpcConn *cc, *sc;
	ProtobufCAsyncSvc *client;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	ProtobufCPushStream *requests;
	Sink k;
	int most;

	loopback__counter__async_svc_init(&impl, NULL);
	impl.wide = impl_wide;
	impl.up = impl_up;
	test_assert(protobuf_c_grpc_server_try_add_service(server, &impl.base, NULL, NULL) == 0);
	sc = protobuf_c_grpc_conn_server_new(server, NULL);
	cc = protobuf_c_grpc_conn_client_new(NULL);
	client = protobuf_c_grpc_conn_client_service(cc,
					&loopback__counter__svc_descriptor);

	/* responses: the source is read no faster than they leave */
	req.n = 3000;
	loopback__counter__async_svc__wide(client, &req, sink_open(&k));
	move(cc, sc);
	most = 0;
	while (run_one()) {
		if (server_source.next - k.got > most)
			most = server_source.next - k.got;
		/* send only now and then, so that a queue builds up */
		if (n_tasks == 0)
			move(cc, sc);
	}
	settle(cc, sc);
	test_assert(k.got == 3000 && k.ends == 1 && server_source.closed == 1);
	test_assert(most > 0 && most < 1000);	/* some 64 KiB of them */

	/* a call that is cancelled stops its pipe */
	req.n = 1000000;
	loopback__counter__async_svc__wide(client, &req, sink_open(&k));
	move(cc, sc);
	run_one();
	protobuf_c_push_stream_cancel(k.stream);
	protobuf_c_grpc_conn_handle_expiry(cc);
	settle(cc, sc);
	test_assert(k.errors == 1 && k.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(server_source.closed == 1 && server_source.next < 100000);

	/* requests: piped first, then the call */
	requests = protobuf_c_push_stream_alloc(&loopback__req__descriptor,
						NULL);
	test_assert(protobuf_c_grpc_pipe(
			    source_open(&client_source,
					&loopback__req__descriptor, 3000),
			    requests, schedule, tasks) == 0);
	loopback__counter__async_svc__up(client, requests, on_rsp, NULL);
	settle(cc, sc);
	test_assert(client_source.closed == 1 && uploaded == 3000);
	test_assert(upload_ends == 1 && replies == 1 && reply_n == 3000);

	/* and a source that fails never looks complete to the server */
	uploaded = 0;
	requests = protobuf_c_push_stream_alloc(&loopback__req__descriptor,
						NULL);
	protobuf_c_grpc_pipe(source_open(&client_source,
					  &loopback__req__descriptor, 10),
			      requests, schedule, tasks);
	client_source.fail = 1;
	loopback__counter__async_svc__up(client, requests, on_rsp, NULL);
	settle(cc, sc);
	protobuf_c_grpc_conn_handle_expiry(cc);
	settle(cc, sc);
	test_assert(upload_ends == 1 && upload_errors == 1 && failures == 1);
	/* the call says what was wrong with the source */
	test_assert(failure_code == PROTOBUF_C_ERROR_DATA_LOSS);

	protobuf_c_grpc_conn_free(cc);
	protobuf_c_grpc_conn_free(sc);
	protobuf_c_grpc_server_free(server);
	test_assert(n_tasks == 0);
	puts("pipe over a connection ok");
}

int
main(void)
{
	test_alone();
	test_connected();
	puts("pipe: ok");
	return 0;
}
