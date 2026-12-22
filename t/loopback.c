/*
 * Loopback test: a grpc client connection and a grpc server connection
 * are connected in memory and driven by a simple pump.
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "t/loopback.svc.pb-c.h"
#include "t/stream-helpers.h"

/* ---- server implementation ---- */

/* One call of a method that streams, on the server. */
typedef struct {
	int sum;
	int mode;			/* 0: sum; 1: echo; 2: echo one */
	ProtobufCPushStream *responses;	/* of a bidirectional method */
	Loopback__Rsp__AsyncSvcClosure closure;	/* else */
	void *closure_data;
	int answered;
} ServerStream;

static int server_streams_destroyed;
static int server_ends, server_errors;	/* how the requests finished */
static ProtobufCErrorCode server_error_code;

static void
impl_unary(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	   Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	(void) s;
	rsp.n = in->n + 1;
	rsp.text = in->text;
	cl(&rsp, NULL, d);
}

static void
impl_down(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	  ProtobufCPushStream *responses)
{
	int i;
	(void) s;
	for (i = in->n; i > 0; i--) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
		rsp.n = i;
		protobuf_c_push_stream_message(responses, &rsp.base);
	}
	protobuf_c_push_stream_end(responses);
}

static void
ss_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	ServerStream *ss = st->consumer_data;
	const Loopback__Req *r = (const Loopback__Req *) m;

	ss->sum += r->n;
	if (ss->mode != 0 && !ss->answered) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
		rsp.n = r->n * 10;
		protobuf_c_push_stream_message(ss->responses, &rsp.base);
	}
	if (ss->mode == 2 && !ss->answered) {
		/* finishes the call from inside message() */
		ss->answered = 1;
		protobuf_c_push_stream_end(ss->responses);
	}
}

static void
ss_end(ProtobufCPushStream *st)
{
	ServerStream *ss = st->consumer_data;

	server_ends++;
	if (ss->answered)
		return;
	ss->answered = 1;
	if (ss->mode != 0) {
		protobuf_c_push_stream_end(ss->responses);
	} else {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
		rsp.n = ss->sum;
		ss->closure(&rsp, NULL, ss->closure_data);
	}
}

static void
ss_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	ServerStream *ss = st->consumer_data;

	server_errors++;
	server_error_code = error->code;
	if (ss->answered)
		return;
	ss->answered = 1;
	if (ss->mode != 0)
		protobuf_c_push_stream_error(ss->responses, error);
	else
		ss->closure(NULL, error, ss->closure_data);
}

static void
ss_destroy(ProtobufCPushStream *st)
{
	server_streams_destroyed++;
	free(st->consumer_data);
}

static ServerStream *
new_server_stream(ProtobufCPushStream *requests, int mode)
{
	ServerStream *ss = calloc(1, sizeof(*ss));

	test_assert(ss != NULL);
	ss->mode = mode;
	requests->message = ss_message;
	requests->end = ss_end;
	requests->error = ss_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = ss_destroy;
	return ss;
}

static void
impl_up(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	ServerStream *ss = new_server_stream(requests, 0);

	(void) s;
	ss->closure = cl;
	ss->closure_data = d;
}

static void
impl_both(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	  ProtobufCPushStream *responses)
{
	(void) s;
	new_server_stream(requests, 1)->responses = responses;
}

/*
 * Wide again, as a producer that heeds pause(): it writes until told to stop,
 * and the test, standing in for the loop, has it go on.
 */
typedef struct {
	ProtobufCPushStream *stream;	/* NULL once finished */
	int next, total;
	int paused, pauses, resumes, cancelled;
} Producer;

static Producer flood;

static void
flood_pause(ProtobufCPushStream *s, protobuf_c_boolean paused)
{
	Producer *p = s->producer_data;

	p->paused = paused;
	if (paused)
		p->pauses++;
	else
		p->resumes++;
}

static void
flood_cancel(ProtobufCPushStream *s)
{
	((Producer *) s->producer_data)->cancelled++;
}

static void
flood_run(Producer *p, const ProtobufCMessageDescriptor *type)
{
	static char text[100];

	memset(text, 'p', sizeof text - 1);
	while (p->stream != NULL && !p->paused && p->next < p->total) {
		if (type == &loopback__rsp__descriptor) {
			Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

			rsp.n = p->next++;
			rsp.text = text;
			protobuf_c_push_stream_message(p->stream, &rsp.base);
		} else {
			Loopback__Req req = LOOPBACK__REQ__INIT;

			p->next++;
			req.n = 1;
			req.text = text;
			protobuf_c_push_stream_message(p->stream, &req.base);
		}
	}
	if (p->stream != NULL && !p->paused) {
		protobuf_c_push_stream_end(p->stream);
		p->stream = NULL;
	}
}

static void
flood_start(Producer *p, ProtobufCPushStream *stream, int total)
{
	memset(p, 0, sizeof *p);
	p->stream = stream;
	p->total = total;
	stream->pause = flood_pause;
	stream->cancel = flood_cancel;
	stream->producer_data = p;
}

/* Wide: `n` responses with some bulk to them. */
static void
impl_wide(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	  ProtobufCPushStream *responses)
{
	static char text[100];
	int i;
	(void) s;

	if (in->n < 0) {
		flood_start(&flood, responses, -in->n);
		flood_run(&flood, &loopback__rsp__descriptor);
		return;
	}
	memset(text, 'w', sizeof text - 1);
	for (i = 0; i < in->n; i++) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

		rsp.n = i;
		rsp.text = text;
		protobuf_c_push_stream_message(responses, &rsp.base);
	}
	protobuf_c_push_stream_end(responses);
}

static void
impl_fail(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	  Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	static const ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND,
				      "no such thing");

	(void) s;
	if (in->n < 0)
		cl(NULL, &error, d);	/* a status of the handler's */
	else
		cl(NULL, NULL, d);	/* none given: UNKNOWN */
}

/* Hold: keep the responses, so they can be written after the call died. */
static ProtobufCPushStream *held_responses;
static int held_cancels;

static void
held_cancel(ProtobufCPushStream *s)
{
	(void) s;
	held_cancels++;
}

static void
hold_nothing(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) st; (void) m;
}

static void
impl_hold(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	  ProtobufCPushStream *responses)
{
	(void) s;
	/* the requests are ignored altogether */
	protobuf_c_push_stream_discard(requests);
	requests->message = hold_nothing;
	responses->cancel = held_cancel;
	held_responses = responses;
}

/* Reject: fail immediately, before consuming any of the input stream. */
static void
impl_reject(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	    Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	ServerStream *ss = new_server_stream(requests, 0);

	(void) s;
	ss->answered = 1;
	cl(NULL, NULL, d);
}

/* Early: echoes the first message and finishes the call from inside it. */
static void
impl_early(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	   ProtobufCPushStream *responses)
{
	(void) s;
	new_server_stream(requests, 2)->responses = responses;
}

/* ---- pump ---- */

static void
pump(ProtobufCGrpcConn *a, ProtobufCGrpcConn *b)
{
	uint8_t buf[16384];
	int moved;
	int rounds = 0;

	do {
		ssize_t n;
		moved = 0;
		while ((n = protobuf_c_grpc_conn_write(a, sizeof buf, buf)) > 0) {
			int rv = protobuf_c_grpc_conn_read(b, (size_t) n, buf);
			test_assert(rv == 0);
			moved = 1;
		}
		test_assert(n == 0);
		while ((n = protobuf_c_grpc_conn_write(b, sizeof buf, buf)) > 0) {
			int rv = protobuf_c_grpc_conn_read(a, (size_t) n, buf);
			test_assert(rv == 0);
			moved = 1;
		}
		test_assert(n == 0);
		test_assert(++rounds < 1000);
	} while (moved);
}

/* ---- client side recording ---- */

static int rsp_n[64];
static int rsp_count;
static int rsp_end;
static int rsp_code = -1;	/* of the error delivered, if any */
static int last_status = -1;
static char last_message[128];
static int server_status = -1;
static int server_done_count;

static void
reset(void)
{
	rsp_count = rsp_end = 0;
	rsp_code = -1;
	server_ends = server_errors = 0;
	last_status = -1;
	last_message[0] = 0;
	server_status = -1;
	server_done_count = 0;
}

/* a unary outcome, or what happens to a stream of responses */
static void
on_rsp(const Loopback__Rsp *r, const ProtobufCError *error, void *d)
{
	(void) d;
	if (r == NULL) {
		rsp_end++;
		if (error != NULL)
			rsp_code = error->code;
		return;
	}
	test_assert(error == NULL);
	rsp_n[rsp_count++] = r->n;
}

static ProtobufCPushStream *
responses(void)
{
	return test_responses(&loopback__rsp__descriptor,
			      (ProtobufCAsyncSvcClosure) on_rsp, NULL);
}

static TestUp *
new_up(void)
{
	return test_up(&loopback__req__descriptor);
}

static void
on_server_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	(void) m; (void) message; (void) ud;
	server_status = status;
	server_done_count++;
}

static void
on_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *message = call_status->message;

	(void) m; (void) ud;
	last_status = status;
	snprintf(last_message, sizeof last_message, "%s", message ? message : "");
}

/* ---- teardown and cancellation ---- */

static void
new_pair(ProtobufCGrpcServer *server, const ProtobufCGrpcConnOptions *copts,
	 const ProtobufCGrpcConnOptions *sopts, ProtobufCGrpcConn **cc, ProtobufCGrpcConn **sc,
	 ProtobufCAsyncSvc **client)
{
	*sc = protobuf_c_grpc_conn_server_new(server, sopts);
	*cc = protobuf_c_grpc_conn_client_new(copts);
	test_assert(*sc != NULL && *cc != NULL);
	*client = protobuf_c_grpc_conn_client_service(*cc, &loopback__counter__svc_descriptor);
	test_assert(*client != NULL);
}

static void
check_still_works(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc, ProtobufCAsyncSvc *client)
{
	Loopback__Req req = LOOPBACK__REQ__INIT;

	reset();
	req.n = 1;
	loopback__counter__async_svc__unary(client, &req, on_rsp, NULL);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 2 && last_status == PROTOBUF_C_ERROR_OK);
}

/* ---- a paused consumer of responses ---- */

static ProtobufCPushStream *paused_stream;
static int paused_got, paused_ended;

static void
paused_message(ProtobufCPushStream *r, const ProtobufCMessage *m)
{
	(void) m;
	if (paused_got++ == 0) {
		paused_stream = r;
		protobuf_c_push_stream_pause(r, 1);
	}
}

static void
paused_end(ProtobufCPushStream *r)
{
	(void) r;
	paused_ended++;
}

static void
paused_error(ProtobufCPushStream *r, const ProtobufCError *error)
{
	(void) r; (void) error;
	test_assert(0);
}

/*
 * 3000 responses of some 100 bytes: far more than a stream's window (64 KiB).
 * Paused at the first, the consumer gets no more than the window allows, while
 * the connection goes on serving other calls; resumed, it gets the rest.
 */
static void
test_pause(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc,
	   ProtobufCAsyncSvc *client)
{
	ProtobufCPushStream *r;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	int got;

	r = protobuf_c_push_stream_alloc(&loopback__rsp__descriptor, NULL);
	r->message = paused_message;
	r->end = paused_end;
	r->error = paused_error;
	req.n = 3000;
	paused_got = paused_ended = 0;
	loopback__counter__async_svc__wide(client, &req, r);
	pump(cc, sc);
	got = paused_got;
	test_assert(got > 0 && got < 1500 && !paused_ended);
	check_still_works(cc, sc, client);
	test_assert(paused_got == got);
	protobuf_c_push_stream_pause(paused_stream, 0);
	pump(cc, sc);
	test_assert(paused_got == 3000 && paused_ended == 1);
	check_still_works(cc, sc, client);
	puts("paused responses ok");
}

/* ---- paused producers ---- */

static int many_got, many_ends, many_errors;

static void
many_message(ProtobufCPushStream *r, const ProtobufCMessage *m)
{
	(void) r;
	test_assert(((const Loopback__Rsp *) m)->n == many_got);
	many_got++;
}

static void
many_end(ProtobufCPushStream *r)
{
	(void) r;
	many_ends++;
}

static void
many_error(ProtobufCPushStream *r, const ProtobufCError *error)
{
	(void) r; (void) error;
	many_errors++;
}

static ProtobufCPushStream *
many_responses(void)
{
	ProtobufCPushStream *r =
		protobuf_c_push_stream_alloc(&loopback__rsp__descriptor, NULL);

	r->message = many_message;
	r->end = many_end;
	r->error = many_error;
	many_got = many_ends = many_errors = 0;
	return r;
}

static void
test_paused_producers(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc,
		      ProtobufCAsyncSvc *client)
{
	Loopback__Req req = LOOPBACK__REQ__INIT;
	ProtobufCPushStream *r;
	Producer up;
	TestUp *in;
	int rounds;

	/* a server's responses: stopped at about 64 KiB of 3000 */
	req.n = -3000;
	loopback__counter__async_svc__wide(client, &req, many_responses());
	pump(cc, sc);
	test_assert(flood.pauses == 1 && flood.next < 1000);
	for (rounds = 0; flood.stream != NULL; rounds++) {
		test_assert(rounds < 100);
		test_assert(!flood.paused);	/* drained, so resumed */
		flood_run(&flood, &loopback__rsp__descriptor);
		pump(cc, sc);
	}
	test_assert(rounds > 1 && flood.pauses > 1);
	test_assert(many_got == 3000 && many_ends == 1 && flood.cancelled == 0);
	puts("paused responses producer ok");

	/* the call dies while it is paused: cancelled, and resumed */
	r = many_responses();
	req.n = -3000;
	loopback__counter__async_svc__wide(client, &req, r);
	pump(cc, sc);
	flood.paused = 0;
	flood_run(&flood, &loopback__rsp__descriptor);	/* to a pause */
	test_assert(flood.paused && flood.stream != NULL);
	protobuf_c_push_stream_cancel(r);
	protobuf_c_grpc_conn_handle_expiry(cc);
	pump(cc, sc);
	test_assert(many_errors == 1);
	test_assert(flood.cancelled == 1 && !flood.paused);
	flood.total = flood.next;
	flood_run(&flood, &loopback__rsp__descriptor);	/* finishes */
	check_still_works(cc, sc, client);
	puts("paused producer of a dead call ok");

	/* a client's requests */
	reset();
	in = test_up(&loopback__req__descriptor);
	loopback__counter__async_svc__up(client, in->stream, on_rsp, NULL);
	flood_start(&up, in->stream, 3000);
	flood_run(&up, &loopback__req__descriptor);
	test_assert(up.paused && up.pauses == 1 && up.next < 1000);
	for (rounds = 0; up.stream != NULL; rounds++) {
		test_assert(rounds < 100);
		pump(cc, sc);
		flood_run(&up, &loopback__req__descriptor);
	}
	free(in);
	pump(cc, sc);
	test_assert(rounds > 1 && rsp_count == 1 && rsp_n[0] == 3000);
	test_assert(up.cancelled == 0);
	puts("paused requests producer ok");
	check_still_works(cc, sc, client);
}

static void
test_teardown_and_cancel(ProtobufCGrpcServer *server, const ProtobufCGrpcConnOptions *copts,
			 const ProtobufCGrpcConnOptions *sopts, ProtobufCGrpcConn *cc,
			 ProtobufCGrpcConn *sc, ProtobufCAsyncSvc *client)
{
	ProtobufCGrpcConn *cc2, *sc2;
	ProtobufCAsyncSvc *client2;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	TestUp *in;
	Loopback__Rsp late = LOOPBACK__RSP__INIT;
	int destroyed_before;

	/* 1. client freed with a unary call that was never transmitted */
	new_pair(server, copts, sopts, &cc2, &sc2, &client2);
	reset();
	req.n = 1;
	loopback__counter__async_svc__unary(client2, &req, on_rsp, NULL);
	protobuf_c_grpc_conn_free(cc2);
	test_assert(rsp_count == 0 && rsp_end == 1 && last_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	protobuf_c_grpc_conn_free(sc2);
	puts("teardown: client freed, unary in flight ok");

	/* 2. client freed while the application still holds an input stream */
	new_pair(server, copts, sopts, &cc2, &sc2, &client2);
	reset();
	in = new_up();
	loopback__counter__async_svc__up(client2, in->stream, on_rsp, NULL);
	req.n = 5;
	test_assert(test_send(in, &req.base));
	pump(cc2, sc2);
	protobuf_c_grpc_conn_free(cc2);
	test_assert(rsp_end == 1 && last_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(server_ends == 0);
	test_assert(!test_send(in, &req.base));	/* conn is gone */
	test_assert(!test_end(in));	/* releases it */
	destroyed_before = server_streams_destroyed;
	protobuf_c_grpc_conn_free(sc2);	/* fails the server's requests */
	test_assert(server_streams_destroyed == destroyed_before + 1);
	/* an upload that was cut off is never mistaken for a whole one */
	test_assert(server_ends == 0 && server_errors == 1);
	puts("teardown: client freed, input stream held ok");

	/* 3. server freed with bidirectional calls in flight */
	new_pair(server, copts, sopts, &cc2, &sc2, &client2);
	reset();
	destroyed_before = server_streams_destroyed;
	in = new_up();
	loopback__counter__async_svc__both(client2, in->stream, responses());
	req.n = 1;
	test_send(in, &req.base);
	pump(cc2, sc2);
	test_assert(rsp_count == 1);
	protobuf_c_grpc_conn_free(sc2);
	test_assert(server_streams_destroyed == destroyed_before + 1);
	test_assert(server_ends == 0 && server_errors == 1);
	test_assert(server_done_count == 0 || server_status != PROTOBUF_C_ERROR_OK);
	/* the client notices when it next talks to the dead server; here we
	 * just free it, which completes the call */
	protobuf_c_grpc_conn_free(cc2);
	test_assert(rsp_end == 1 && last_status == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(!test_end(in));	/* releases it */
	puts("teardown: server freed, bidi in flight ok");

	/* 4. the end of the request stream releases the server's stream */
	reset();
	destroyed_before = server_streams_destroyed;
	in = new_up();
	loopback__counter__async_svc__both(client, in->stream, responses());
	req.n = 3;
	test_send(in, &req.base);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 30);
	test_assert(server_streams_destroyed == destroyed_before);
	test_assert(test_end(in));
	pump(cc, sc);
	test_assert(rsp_end == 1 && last_status == PROTOBUF_C_ERROR_OK);
	test_assert(rsp_code == -1 && server_ends == 1 && server_errors == 0);
	test_assert(server_streams_destroyed == destroyed_before + 1);
	test_assert(server_done_count == 1 && server_status == PROTOBUF_C_ERROR_OK);
	check_still_works(cc, sc, client);
	puts("end of stream releases both ends ok");

	/* 5. the handler finishes the call from inside send(msg): its stream
	 * is ended once that returns, not under its feet */
	reset();
	destroyed_before = server_streams_destroyed;
	in = new_up();
	loopback__counter__async_svc__early(client, in->stream, responses());
	req.n = 4;
	test_send(in, &req.base);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 40 && rsp_end == 1);
	test_assert(last_status == PROTOBUF_C_ERROR_OK);
	test_assert(server_streams_destroyed == destroyed_before + 1);
	test_assert(!test_end(in));	/* call is over */
	check_still_works(cc, sc, client);
	puts("handler finishes inside send ok");

	/* 6. server rejects before the client has finished sending */
	reset();
	destroyed_before = server_streams_destroyed;
	in = new_up();
	loopback__counter__async_svc__reject(client, in->stream, on_rsp, NULL);
	pump(cc, sc);
	test_assert(rsp_end == 1 && rsp_count == 0 && last_status == PROTOBUF_C_ERROR_UNKNOWN);
	req.n = 1;
	test_send(in, &req.base);	/* may or may not be accepted */
	pump(cc, sc);
	test_assert(!test_send(in, &req.base));
	test_end(in);	/* releases it */
	pump(cc, sc);
	test_assert(server_streams_destroyed == destroyed_before + 1);
	test_assert(rsp_end == 1);			/* closure not called again */
	check_still_works(cc, sc, client);
	puts("cancel: server rejects early ok");

	/* 7. server connection freed while a handler still holds its closure */
	new_pair(server, copts, sopts, &cc2, &sc2, &client2);
	reset();
	held_responses = NULL;
	held_cancels = 0;
	in = new_up();
	loopback__counter__async_svc__hold(client2, in->stream, responses());
	pump(cc2, sc2);
	test_assert(held_responses != NULL && held_cancels == 0);
	protobuf_c_grpc_conn_free(sc2);
	test_assert(held_cancels == 1);		/* told to stop */
	late.n = 5;
	protobuf_c_push_stream_message(held_responses, &late.base); /* ignored */
	protobuf_c_push_stream_end(held_responses);	/* releases */
	protobuf_c_grpc_conn_free(cc2);
	test_end(in);				/* releases it */
	puts("teardown: stale responses after server freed ok");

	/* 8. the application gives up on an upload: it fails on both ends */
	reset();
	in = new_up();
	loopback__counter__async_svc__up(client, in->stream, on_rsp, NULL);
	req.n = 2;
	test_send(in, &req.base);
	pump(cc, sc);
	test_abort(in);
	test_assert(rsp_end == 0);		/* not from inside error() */
	protobuf_c_grpc_conn_handle_expiry(cc);
	pump(cc, sc);
	test_assert(rsp_count == 0 && rsp_end == 1);
	test_assert(rsp_code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(server_ends == 0 && server_errors == 1);
	test_assert(server_error_code == PROTOBUF_C_ERROR_CANCELLED);
	check_still_works(cc, sc, client);
	puts("cancel: upload given up ok");

	/* 8b. the consumer of the responses cancels: the handler is told */
	reset();
	held_responses = NULL;
	held_cancels = 0;
	in = new_up();
	{
		ProtobufCPushStream *r = responses();

		loopback__counter__async_svc__hold(client, in->stream, r);
		pump(cc, sc);
		protobuf_c_push_stream_cancel(r);
	}
	protobuf_c_grpc_conn_handle_expiry(cc);
	pump(cc, sc);
	test_assert(rsp_end == 1 && rsp_code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(held_responses != NULL && held_cancels == 1);
	protobuf_c_push_stream_end(held_responses);
	test_assert(!test_end(in));
	check_still_works(cc, sc, client);
	puts("cancel: responses cancelled ok");

	/* 9. cancelling an output-streaming call is by destroying the conn
	 * only; a call that completes normally frees everything */
	reset();
	req.n = 3;
	loopback__counter__async_svc__down(client, &req, responses());
	pump(cc, sc);
	test_assert(rsp_count == 3 && rsp_end == 1);
	puts("teardown tests ok");
}

int
main(void)
{
	Loopback__Counter__AsyncSvc impl = LOOPBACK__COUNTER__ASYNC_SVC_INIT(impl_);
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	ProtobufCGrpcConnOptions copts;
	ProtobufCGrpcConnOptions sopts;
	ProtobufCGrpcConn *cc, *sc;
	ProtobufCAsyncSvc *client;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	TestUp *in;
	int i;

	copts = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	sopts = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	copts.on_call_done = on_done;
	sopts.on_call_done = on_server_done;
	test_assert(server != NULL);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &impl.base, NULL, NULL) == 0);
	test_assert(protobuf_c_grpc_server_try_add_service(server, &impl.base, NULL, NULL) == -1);
	{
		/* paths: what a service's methods are under */
		ProtobufCGrpcServer *reg = protobuf_c_grpc_server_new(NULL);
		ProtobufCGrpcAddServiceOptions so = PROTOBUF_C_GRPC_ADD_SERVICE_OPTIONS_INIT;
		static const char *const bad[] = { "", "/", "x", "/a/", "/a//b", "/a b", "/a?b", "/a#b", "/a%2f", "/a\n" };
		size_t k;

		test_assert(reg != NULL);
		for (k = 0; k < sizeof bad / sizeof bad[0]; k++) {
			so.path = bad[k];
			test_assert(protobuf_c_grpc_server_try_add_service(reg, &impl.base, &so, NULL) == -1);
		}
		so.path = "/api/v1/counter";
		test_assert(protobuf_c_grpc_server_try_add_service(reg, &impl.base, &so, NULL) == 0);
		so.path = "/other";
		test_assert(protobuf_c_grpc_server_try_add_service(reg, &impl.base, &so, NULL) == -1);	/* the name is taken */
		protobuf_c_grpc_server_free(reg);
	}

	sc = protobuf_c_grpc_conn_server_new(server, &sopts);
	cc = protobuf_c_grpc_conn_client_new(&copts);
	test_assert(sc != NULL && cc != NULL);
	client = protobuf_c_grpc_conn_client_service(cc, &loopback__counter__svc_descriptor);
	test_assert(client != NULL);

	/* unary */
	reset();
	req.n = 41;
	req.text = "hello";
	loopback__counter__async_svc__unary(client, &req, on_rsp, NULL);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 42 && rsp_end == 0);
	test_assert(last_status == PROTOBUF_C_ERROR_OK);
	puts("unary ok");

	/* server streaming */
	reset();
	req.n = 5;
	loopback__counter__async_svc__down(client, &req, responses());
	pump(cc, sc);
	test_assert(rsp_count == 5 && rsp_end == 1);
	for (i = 0; i < 5; i++)
		test_assert(rsp_n[i] == 5 - i);
	test_assert(last_status == PROTOBUF_C_ERROR_OK);
	puts("server streaming ok");

	/* client streaming; no first message */
	reset();
	in = new_up();
	loopback__counter__async_svc__up(client, in->stream, on_rsp, NULL);
	test_assert(in != NULL);
	for (i = 1; i <= 3; i++) {
		req.n = i;
		test_assert(test_send(in, &req.base));
	}
	pump(cc, sc);
	test_assert(rsp_count == 0);
	test_assert(test_end(in));	/* the end */
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 6);
	test_assert(last_status == PROTOBUF_C_ERROR_OK);
	puts("client streaming ok");

	/* client streaming; first message given to invoke */
	reset();
	req.n = 100;
	in = new_up();
	loopback__counter__async_svc__up(client, in->stream, on_rsp, NULL);
	test_send(in, &req.base);
	req.n = 1;
	test_send(in, &req.base);
	test_end(in);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 101);
	puts("client streaming (message before the first pump) ok");

	/* bidirectional: server answers while client is still sending */
	reset();
	in = new_up();
	loopback__counter__async_svc__both(client, in->stream, responses());
	req.n = 1;
	test_send(in, &req.base);
	pump(cc, sc);
	test_assert(rsp_count == 1 && rsp_n[0] == 10 && rsp_end == 0);
	req.n = 2;
	test_send(in, &req.base);
	pump(cc, sc);
	test_assert(rsp_count == 2 && rsp_n[1] == 20 && rsp_end == 0);
	test_end(in);
	pump(cc, sc);
	test_assert(rsp_end == 1 && last_status == PROTOBUF_C_ERROR_OK);
	puts("bidirectional ok");

	/* failure: the closure gets an error */
	reset();
	loopback__counter__async_svc__fail(client, &req, on_rsp, NULL);
	pump(cc, sc);
	test_assert(rsp_count == 0 && rsp_end == 1);
	test_assert(last_status == PROTOBUF_C_ERROR_UNKNOWN);
	test_assert(rsp_code == PROTOBUF_C_ERROR_UNKNOWN);
	reset();
	req.n = -1;
	loopback__counter__async_svc__fail(client, &req, on_rsp, NULL);
	pump(cc, sc);
	test_assert(rsp_end == 1 && rsp_code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(last_status == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(strcmp(last_message, "no such thing") == 0);
	puts("failure ok");

	/* big message (multiple DATA frames and flow control) */
	{
		size_t big = 300000;
		char *text = malloc(big + 1);
		memset(text, 'x', big);
		text[big] = 0;
		reset();
		req.n = 7;
		req.text = text;
		loopback__counter__async_svc__unary(client, &req, on_rsp, NULL);
		pump(cc, sc);
		test_assert(rsp_count == 1 && rsp_n[0] == 8 && last_status == PROTOBUF_C_ERROR_OK);
		free(text);
		req.text = NULL;
	}
	puts("large message ok");

	test_assert(server_streams_destroyed == 3);

	test_pause(cc, sc, client);
	test_paused_producers(cc, sc, client);

	test_teardown_and_cancel(server, &copts, &sopts, cc, sc, client);

	protobuf_c_grpc_conn_free(cc);
	protobuf_c_grpc_conn_free(sc);
	protobuf_c_grpc_server_free(server);
	puts("loopback: ok");
	return 0;
}
