/*
 * Shared by the fuzz harnesses of the connections: a small service (every
 * method of t/loopback.proto, answered at once, with no state between inputs),
 * the calls that a client makes, and the way an input is fed to a connection.
 *
 * Input format, for both harnesses:
 *   byte 0   bits 0-5: the size of a read, less one (if bit 6 is set; else the
 *            whole input is one read); bit 7: the server harness does not
 *            prepend the HTTP/2 client preface (so that the preface can be fuzzed).
 *   the rest the bytes that the peer sends.
 * Between reads the connection's output is drained (and dropped).
 */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#ifdef FUZZ_ZLIB
#include "protobuf-c-grpc/protobuf-c-grpc-zlib.h"
#endif
#include "t/loopback.svc.pb-c.h"
#include "t/stream-helpers.h"

#define FUZZ_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define FUZZ_PREFACE_LEN 24

/* ---- the service ---- */

typedef struct {
	int mode;			/* 0: sum; 1: echo; 2: echo one */
	ProtobufCPushStream *responses;	/* of a method with a stream of responses */
	Loopback__Rsp__AsyncSvcClosure closure;
	void *closure_data;
	int sum, answered;
} FuzzStream;

static void
fz_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	FuzzStream *ss = st->consumer_data;
	const Loopback__Req *r = (const Loopback__Req *) m;

	ss->sum = (int) ((unsigned) ss->sum + (unsigned) r->n);	/* wraps, as the input may be anything */
	if (ss->mode != 0 && !ss->answered) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

		rsp.n = (int) ((unsigned) r->n * 10u);
		rsp.text = r->text;
		protobuf_c_push_stream_message(ss->responses, &rsp.base);
	}
	if (ss->mode == 2 && !ss->answered) {
		ss->answered = 1;
		protobuf_c_push_stream_end(ss->responses);
	}
}

static void
fz_end(ProtobufCPushStream *st)
{
	FuzzStream *ss = st->consumer_data;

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
fz_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	FuzzStream *ss = st->consumer_data;

	if (ss->answered)
		return;
	ss->answered = 1;
	if (ss->mode != 0)
		protobuf_c_push_stream_error(ss->responses, error);
	else
		ss->closure(NULL, error, ss->closure_data);
}

static void
fz_destroy(ProtobufCPushStream *st)
{
	free(st->consumer_data);
}

static FuzzStream *
fz_new_stream(ProtobufCPushStream *requests, int mode)
{
	FuzzStream *ss = calloc(1, sizeof(*ss));

	if (ss == NULL)
		abort();
	ss->mode = mode;
	requests->message = fz_message;
	requests->end = fz_end;
	requests->error = fz_error;
	requests->consumer_data = ss;
	requests->consumer_destroy = fz_destroy;
	return ss;
}

static void
fz_unary(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	 Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

	(void) s;
	rsp.n = (int) ((unsigned) in->n + 1u);
	rsp.text = in->text;
	cl(&rsp, NULL, d);
}

static void
fz_down(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	ProtobufCPushStream *responses)
{
	int i, n = in->n < 0 ? 0 : in->n > 8 ? 8 : in->n;

	(void) s;
	for (i = 0; i < n; i++) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

		rsp.n = i;
		protobuf_c_push_stream_message(responses, &rsp.base);
	}
	protobuf_c_push_stream_end(responses);
}

static void
fz_up(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
      Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	FuzzStream *ss = fz_new_stream(requests, 0);

	(void) s;
	ss->closure = cl;
	ss->closure_data = d;
}

static void
fz_both(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	ProtobufCPushStream *responses)
{
	(void) s;
	fz_new_stream(requests, 1)->responses = responses;
}

static void
fz_fail(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	static const ProtobufCError error =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "no such thing");

	(void) s;
	cl(NULL, in->n < 0 ? &error : NULL, d);
}

static void
fz_hold(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	ProtobufCPushStream *responses)
{
	(void) s;
	protobuf_c_push_stream_discard(requests);
	protobuf_c_push_stream_end(responses);
}

static void
fz_reject(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	  Loopback__Rsp__AsyncSvcClosure cl, void *d)
{
	FuzzStream *ss = fz_new_stream(requests, 0);

	(void) s;
	ss->answered = 1;
	cl(NULL, NULL, d);
}

static void
fz_early(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	 ProtobufCPushStream *responses)
{
	(void) s;
	fz_new_stream(requests, 2)->responses = responses;
}

static void
fz_wide(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	ProtobufCPushStream *responses)
{
	int i, n = in->n < 0 ? 0 : in->n > 20 ? 20 : in->n;
	static char text[100];

	(void) s;
	memset(text, 'w', sizeof text - 1);
	for (i = 0; i < n; i++) {
		Loopback__Rsp rsp = LOOPBACK__RSP__INIT;

		rsp.n = i;
		rsp.text = text;
		protobuf_c_push_stream_message(responses, &rsp.base);
	}
	protobuf_c_push_stream_end(responses);
}

static ProtobufCGrpcServer *
fuzz_server(void)
{
	static Loopback__Counter__AsyncSvc impl =
		LOOPBACK__COUNTER__ASYNC_SVC_INIT(fz_);
	static ProtobufCGrpcServer *server;

	if (server == NULL) {
		server = protobuf_c_grpc_server_try_new(NULL, NULL);
		if (server == NULL ||
		    protobuf_c_grpc_server_try_add_service(server, &impl.base, NULL, NULL) != 0)
			abort();
	}
	return server;
}

/* options of both ends: the plugin, so that compressed messages are read */
static void
fuzz_conn_options(ProtobufCGrpcConnOptions *o)
{
#ifdef FUZZ_ZLIB
	static ProtobufCGrpcCompressor *const list[] = {
		&protobuf_c_grpc_zlib_gzip, &protobuf_c_grpc_zlib_deflate };
#endif

	*o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	o->max_message_size = 1 << 16;	/* so that the limits are reached */
#ifdef FUZZ_ZLIB
	o->compressors = list;
	o->n_compressors = 2;
#endif
}

/* ---- the calls of a client: one of each method ---- */

static void
fz_on_rsp(const Loopback__Rsp *r, const ProtobufCError *error, void *d)
{
	(void) r; (void) error; (void) d;
}

static void
fz_on_stream(const ProtobufCMessage *m, const ProtobufCError *error, void *d)
{
	(void) m; (void) error; (void) d;
}

static ProtobufCPushStream *
fz_responses(void)
{
	return test_responses(&loopback__rsp__descriptor, fz_on_stream, NULL);
}

/* Write `n` messages to a request stream, which the call has taken, and end it. */
static void
fz_finish_stream(TestUp *up, int n, const char *text)
{
	int i;

	for (i = 0; i < n; i++) {
		Loopback__Req req = LOOPBACK__REQ__INIT;

		req.n = i + 1;
		req.text = (char *) text;
		(void) test_send(up, &req.base);
	}
	(void) test_end(up);
}

static TestUp *
fz_new_up(void)
{
	return test_up(&loopback__req__descriptor);
}

/* `text` is the text of the requests: long, to be compressed. */
static void
fuzz_issue_calls(ProtobufCAsyncSvc *svc, const char *text)
{
	Loopback__Req req = LOOPBACK__REQ__INIT;
	TestUp *up;

	req.n = 1;
	req.text = (char *) text;
	loopback__counter__async_svc__unary(svc, &req, fz_on_rsp, NULL);
	req.n = 3;
	loopback__counter__async_svc__down(svc, &req, fz_responses());
	up = fz_new_up();
	loopback__counter__async_svc__up(svc, up->stream, fz_on_rsp, NULL);
	fz_finish_stream(up, 2, text);
	up = fz_new_up();
	loopback__counter__async_svc__both(svc, up->stream, fz_responses());
	fz_finish_stream(up, 2, text);
	req.n = -1;
	loopback__counter__async_svc__fail(svc, &req, fz_on_rsp, NULL);
	up = fz_new_up();
	loopback__counter__async_svc__hold(svc, up->stream, fz_responses());
	fz_finish_stream(up, 1, text);
	up = fz_new_up();
	loopback__counter__async_svc__reject(svc, up->stream, fz_on_rsp, NULL);
	fz_finish_stream(up, 1, text);
	up = fz_new_up();
	loopback__counter__async_svc__early(svc, up->stream, fz_responses());
	fz_finish_stream(up, 2, text);
	req.n = 4;
	loopback__counter__async_svc__wide(svc, &req, fz_responses());
}

/* ---- feeding a connection ---- */

/* Take what the connection has to say. Returns 0, or -1 if it must be closed. */
static int
fuzz_drain(ProtobufCGrpcConn *conn)
{
	uint8_t out[16384];
	ssize_t n;
	int rounds = 0;

	while ((n = protobuf_c_grpc_conn_write(conn, sizeof out, out)) > 0)
		if (++rounds > 10000)
			abort();	/* it does not stop talking */
	return n < 0 ? -1 : 0;
}

/* Feed `size` bytes of `data` (see the top), after `prefix`, then close. */
static void
fuzz_feed(ProtobufCGrpcConn *conn, size_t size, const uint8_t *data,
	  size_t prefix_len, const uint8_t *prefix)
{
	size_t chunk = 0, off;
	int alive = 1;

	if (size == 0)
		goto done;
	if (data[0] & 0x40)
		chunk = (data[0] & 0x3f) + 1;
	if ((data[0] & 0x80) != 0)
		prefix_len = 0;
	data++;
	size--;
	if (fuzz_drain(conn) < 0)
		goto done;
	if (prefix_len > 0 &&
	    protobuf_c_grpc_conn_read(conn, prefix_len, prefix) < 0)
		goto done;
	for (off = 0; alive && off < size; ) {
		size_t n = chunk ? chunk : size - off;

		if (n > size - off)
			n = size - off;
		if (protobuf_c_grpc_conn_read(conn, n, data + off) < 0)
			alive = 0;
		off += n;
		if (alive && fuzz_drain(conn) < 0)
			alive = 0;
		if (alive && protobuf_c_grpc_conn_handle_expiry(conn) < 0)
			alive = 0;
	}
done:
	protobuf_c_grpc_conn_free(conn);
}

#endif
