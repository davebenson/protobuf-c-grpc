/*
 * Protocol conformance tests, using raw nghttp2 peers.
 *
 * Part 1: a raw nghttp2 *client* sends (mostly malformed) requests to a
 *         ProtobufCGrpcConn server and checks the HTTP/gRPC response.
 * Part 2: a raw nghttp2 *server* sends assorted HTTP statuses and
 *         RST_STREAMs to a ProtobufCGrpcConn client and checks the
 *         gRPC status the application sees.
 */
#include "t/test-assert.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nghttp2v2/nghttp2.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "t/loopback.svc.pb-c.h"

static void
set_nv(nghttp2_nv *nv, const char *name, const char *value)
{
	nv->name = (const uint8_t *) name;
	nv->namelen = strlen(name);
	nv->value = (const uint8_t *) value;
	nv->valuelen = strlen(value);
	nv->flags = NGHTTP2_NV_FLAG_NONE;
}

static nghttp2_tstamp now_ts;

/* ---- the service under test: only Unary is implemented ---- */

static void
impl_unary(Loopback__Counter_AsyncSvc *s, const Loopback__Req *in,
	   Loopback__Rsp_AsyncSvcClosure cl, void *d)
{
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	(void) s;
	rsp.n = in->n + 1;
	cl(&rsp, NULL, d);
}

/* Hold: accepts a request stream and never answers; counts its releases. */
static int sinks_destroyed;

static void
null_message(ProtobufCPushStream *st, const ProtobufCMessage *m)
{
	(void) st; (void) m;
}

static void
null_end(ProtobufCPushStream *st)
{
	(void) st;
}

static void
null_error(ProtobufCPushStream *st, const ProtobufCError *error)
{
	(void) st; (void) error;
}

static void
count_destroyed(ProtobufCPushStream *st)
{
	(void) st;
	sinks_destroyed++;
}

/* the responses of the last Hold call: a handler has to finish them in the
 * end, even if only long after the call is over */
static ProtobufCPushStream *held;

static void
impl_hold(Loopback__Counter_AsyncSvc *s, ProtobufCPushStream *requests,
	  ProtobufCPushStream *responses)
{
	(void) s;
	held = responses;
	requests->message = null_message;
	requests->end = null_end;
	requests->error = null_error;
	requests->consumer_destroy = count_destroyed;
}

/* ---- raw peer plumbing ---- */

typedef struct {
	int status;			/* ":status", 0 if none */
	int grpc_status;		/* -1 if none */
	char grpc_message[128];
	int headers_fin;		/* the response HEADERS ended the stream */
	int got_trailers;		/* a separate trailers block arrived */
	int headers_blocks;
	int reset;			/* RST_STREAM received */
	uint32_t reset_code;
	/* request to send */
	const char *method, *path, *ctype;
	const uint8_t *body;
	size_t bodylen;
	int sent_body;
	/* deadlines (server tests) */
	const char *timeout;			/* grpc-timeout to send */
	const ProtobufCGrpcConnOptions *sopts;	/* options for our server */
	unsigned wait_ms;			/* then handle_expiry() */
	int expect_open;			/* still open after the wait */
	int64_t timeout_seen;			/* get_timeout_ns() before waiting */
	/* for the raw server */
	int mode;
	int closed;
	char timeout_hdr[32];			/* grpc-timeout the client sent */
	/* the fields received that are no pseudo-headers, in order */
	char seen[24][2][80];
	int n_seen;
	int trailer_start;			/* index in seen of the trailers' fields; -1 if none */
	/* extra request headers to send */
	const char *req_name[4], *req_value[4];
	int n_req;
	void (*after)(nghttp2_conn *raw);	/* once, after the first exchange */
} Raw;

static void
raw_rand(uint8_t *dest, size_t n)
{
	memset(dest, 7, n);
}

static void
raw_clear(Raw *r)
{
	r->status = 0;
	r->grpc_status = -1;
	r->grpc_message[0] = 0;
	r->headers_fin = r->got_trailers = r->headers_blocks = r->reset = 0;
	r->reset_code = 0;
	r->closed = 0;
	r->sent_body = 0;
	r->timeout_hdr[0] = 0;
	r->timeout_seen = -2;
	r->n_seen = 0;
	r->trailer_start = -1;
}

static int
raw_recv_field(nghttp2_conn *c, int64_t id, int32_t token, nghttp2_rcbuf *name,
	       nghttp2_rcbuf *value, uint8_t flags, void *cud, void *sud)
{
	Raw *r = cud;
	nghttp2_vec n = nghttp2_rcbuf_get_buf(name);
	nghttp2_vec v = nghttp2_rcbuf_get_buf(value);
	(void) c; (void) id; (void) token; (void) flags; (void) sud;

	if (n.len > 0 && n.base[0] != ':' && r->n_seen < 24) {
		snprintf(r->seen[r->n_seen][0], sizeof r->seen[0][0], "%.*s", (int) n.len, n.base);
		snprintf(r->seen[r->n_seen][1], sizeof r->seen[0][1], "%.*s", (int) v.len, v.base);
		r->n_seen++;
	}
	if (n.len == 7 && memcmp(n.base, ":status", 7) == 0) {
		r->status = atoi((const char *) v.base);
	} else if (n.len == 11 && memcmp(n.base, "grpc-status", 11) == 0) {
		r->grpc_status = atoi((const char *) v.base);
	} else if (n.len == 12 && memcmp(n.base, "grpc-timeout", 12) == 0) {
		snprintf(r->timeout_hdr, sizeof r->timeout_hdr, "%.*s",
			 (int) v.len, v.base);
	} else if (n.len == 12 && memcmp(n.base, "grpc-message", 12) == 0) {
		snprintf(r->grpc_message, sizeof r->grpc_message, "%.*s",
			 (int) v.len, v.base);
	}
	return 0;
}

static int
raw_begin_headers(nghttp2_conn *c, int64_t id, void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) sud;
	r->headers_blocks++;
	return 0;
}

static int
raw_end_headers(nghttp2_conn *c, int64_t id, int fin, void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) sud;
	if (fin)
		r->headers_fin = 1;
	return 0;
}

static int
raw_begin_trailers(nghttp2_conn *c, int64_t id, void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) sud;
	r->got_trailers = 1;
	r->trailer_start = r->n_seen;
	return 0;
}

static int
raw_close(nghttp2_conn *c, uint32_t flags, int64_t id, uint32_t code,
	  void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) sud;
	r->closed = 1;
	if (flags & NGHTTP2_STREAM_CLOSE_FLAG_ERROR_CODE_SET_REMOTE) {
		r->reset = 1;
		r->reset_code = code;
	}
	return 0;
}

static void
raw_callbacks(nghttp2_callbacks *cb)
{
	memset(cb, 0, sizeof *cb);
	cb->rand = raw_rand;
	cb->begin_headers = raw_begin_headers;
	cb->recv_header = raw_recv_field;
	cb->end_headers = raw_end_headers;
	cb->begin_trailers = raw_begin_trailers;
	cb->recv_trailer = raw_recv_field;
	cb->stream_close = raw_close;
}

/* Move bytes both ways until quiet. */
static void
pump_raw(nghttp2_conn *raw, ProtobufCGrpcConn *ours)
{
	uint8_t buf[16384];
	int moved, rounds = 0;

	do {
		nghttp2_ssize n;
		ssize_t m;
		moved = 0;
		while ((n = nghttp2_conn_write(raw, buf, sizeof buf, now_ts += 1000)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(ours, buf, (size_t) n) == 0);
			moved = 1;
		}
		test_assert(n == 0);
		while ((m = protobuf_c_grpc_conn_write(ours, buf, sizeof buf)) > 0) {
			test_assert(nghttp2_conn_read(raw, buf, (size_t) m, now_ts += 1000) == 0);
			moved = 1;
		}
		test_assert(m == 0);
		test_assert(++rounds < 100);
	} while (moved);
}

/* ---- part 1: raw client -> our server ---- */

static nghttp2_ssize
body_reader(nghttp2_conn *c, int64_t id, nghttp2_vec *vec, size_t cnt,
	    uint32_t *flags, void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) cnt; (void) sud;
	if (r->sent_body) {
		*flags |= NGHTTP2_READ_DATA_FLAG_EOF;
		return 0;
	}
	r->sent_body = 1;
	vec[0].base = (uint8_t *) r->body;
	vec[0].len = r->bodylen;
	*flags |= NGHTTP2_READ_DATA_FLAG_EOF;
	return 1;
}

static void
raw_request(ProtobufCGrpcServer *server, Raw *r)
{
	nghttp2_conn *raw;
	nghttp2_callbacks cb;
	nghttp2_settings st;
	ProtobufCGrpcConn *ours;
	nghttp2_nv nva[16];
	size_t n = 0;
	nghttp2_data_reader dr;

	raw_clear(r);
	raw_callbacks(&cb);
	nghttp2_settings_default(&st);
	test_assert(nghttp2_conn_client_new(&raw, &cb, &st, NULL, r) == 0);
	ours = protobuf_c_grpc_conn_server_new(server, r->sopts);

#define NV(nm, val) do { \
	nva[n].name = (const uint8_t *) (nm); nva[n].namelen = strlen(nm); \
	nva[n].value = (const uint8_t *) (val); nva[n].valuelen = strlen(val); \
	nva[n].flags = NGHTTP2_NV_FLAG_NONE; n++; } while (0)
	NV(":method", r->method);
	NV(":scheme", "http");
	NV(":path", r->path);
	NV(":authority", "localhost");
	if (r->timeout != NULL)
		NV("grpc-timeout", r->timeout);
	if (r->ctype != NULL)
		NV("content-type", r->ctype);
	NV("te", "trailers");
	{
		int k;

		for (k = 0; k < r->n_req; k++)
			NV(r->req_name[k], r->req_value[k]);
	}
#undef NV
	dr.read_data = body_reader;
	test_assert(nghttp2_conn_submit_request(raw, nva, n,
					   r->bodylen ? &dr : NULL, NULL) >= 0);
	pump_raw(raw, ours);
	if (r->after != NULL) {
		r->after(raw);
		pump_raw(raw, ours);
	}
	if (r->wait_ms > 0) {
		test_assert(!r->closed);		/* nothing has expired yet */
		r->timeout_seen = protobuf_c_grpc_conn_get_timeout_ns(ours);
		usleep(r->wait_ms * 1000);
		test_assert(protobuf_c_grpc_conn_handle_expiry(ours) == 0);
		pump_raw(raw, ours);
	}
	if (r->expect_open)
		test_assert(!r->closed);
	else
		test_assert(r->closed);
	nghttp2_conn_del(raw);
	protobuf_c_grpc_conn_free(ours);
	if (held != NULL) {
		protobuf_c_push_stream_end(held);
		held = NULL;
	}
}

/* a gRPC message frame around `payload` (a serialized Req) */
static size_t
frame(uint8_t *out, uint8_t compressed, const uint8_t *payload, size_t n)
{
	out[0] = compressed;
	out[1] = (uint8_t) (n >> 24);
	out[2] = (uint8_t) (n >> 16);
	out[3] = (uint8_t) (n >> 8);
	out[4] = (uint8_t) n;
	memcpy(out + 5, payload, n);
	return 5 + n;
}

/* A WINDOW_UPDATE frame (increment 1) for stream `id`. */
static void
window_update_frame(uint8_t f[13], uint32_t id)
{
	static const uint8_t head[5] = { 0, 0, 4, 8, 0 };	/* len 4, type 8, no flags */

	memcpy(f, head, 5);
	f[5] = (uint8_t) (id >> 24);
	f[6] = (uint8_t) (id >> 16);
	f[7] = (uint8_t) (id >> 8);
	f[8] = (uint8_t) id;
	f[9] = f[10] = f[11] = 0;
	f[12] = 1;
}

/* A request that is answered at once (the service is unknown), so stream 1
 * is closed afterwards; then WINDOW_UPDATE frames for that stream, which a
 * peer sends legitimately while the end of the stream is in flight. Returns
 * how many the connection took before it gave up (at most `max`). */
static int
late_window_updates(ProtobufCGrpcServer *server,
		    const ProtobufCGrpcConnOptions *sopts, int max)
{
	Raw r;
	nghttp2_conn *raw;
	nghttp2_callbacks cb;
	nghttp2_settings st;
	ProtobufCGrpcConn *ours;
	nghttp2_nv nva[5];
	uint8_t f[13];
	int i;

	memset(&r, 0, sizeof r);
	raw_clear(&r);
	raw_callbacks(&cb);
	nghttp2_settings_default(&st);
	test_assert(nghttp2_conn_client_new(&raw, &cb, &st, NULL, &r) == 0);
	ours = protobuf_c_grpc_conn_server_new(server, sopts);
#define NV(i, nm, val) do { \
	nva[i].name = (const uint8_t *) (nm); nva[i].namelen = strlen(nm); \
	nva[i].value = (const uint8_t *) (val); nva[i].valuelen = strlen(val); \
	nva[i].flags = NGHTTP2_NV_FLAG_NONE; } while (0)
	NV(0, ":method", "POST");
	NV(1, ":scheme", "http");
	NV(2, ":path", "/nosuch.Service/Method");
	NV(3, ":authority", "localhost");
	NV(4, "content-type", "application/grpc");
#undef NV
	test_assert(nghttp2_conn_submit_request(raw, nva, 5, NULL, NULL) == 1);
	pump_raw(raw, ours);
	test_assert(r.closed);		/* stream 1 is over, on both ends */
	window_update_frame(f, 1);
	for (i = 0; i < max; i++)
		if (protobuf_c_grpc_conn_read(ours, f, sizeof f) < 0)
			break;
	nghttp2_conn_del(raw);
	protobuf_c_grpc_conn_free(ours);
	return i;
}

static void
test_glitch_limits(ProtobufCGrpcServer *server)
{
	ProtobufCGrpcConnOptions o = PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	int n;

	/* by default the bucket holds 10000 tokens, one per frame */
	n = late_window_updates(server, NULL, 30000);
	test_assert(n > 5000 && n < 15000);

	/* a smaller bucket gives up sooner */
	o.glitch_ratelim_burst = 50;
	n = late_window_updates(server, &o, 30000);
	test_assert(n > 20 && n < 100);

	/* a larger one does not give up at all in this many frames */
	o.glitch_ratelim_burst = 1000000;
	o.glitch_ratelim_rate = 1000000;
	n = late_window_updates(server, &o, 30000);
	test_assert(n == 30000);
	puts("protocol: glitch limits ok");
}

/* Hold never answers, so only a deadline can end the call. */
static void
hold_request(ProtobufCGrpcServer *server, Raw *r, const char *timeout,
	     const ProtobufCGrpcConnOptions *sopts, unsigned wait_ms,
	     int expect_open)
{
	memset(r, 0, sizeof *r);
	r->method = "POST";
	r->path = "/loopback.Counter/Hold";
	r->ctype = "application/grpc";
	r->timeout = timeout;
	r->sopts = sopts;
	r->wait_ms = wait_ms;
	r->expect_open = expect_open;
	raw_request(server, r);
}

static void
test_server_deadlines(ProtobufCGrpcServer *server)
{
	Raw r;
	ProtobufCGrpcConnOptions o;
	int before = sinks_destroyed;
	const char *bad[] = { "20x", "123456789m", "m", "", "-5m", "2 0m", "20mm" };
	size_t i;

	/* the header sets the deadline; the server answers DEADLINE_EXCEEDED */
	hold_request(server, &r, "20m", NULL, 40, 0);
	test_assert(r.status == 200 && r.grpc_status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	test_assert(r.timeout_seen >= 0 && r.timeout_seen <= 20 * 1000000);
	test_assert(sinks_destroyed == before + 1);	/* released, once */

	/* "0m" is a valid, already expired deadline */
	hold_request(server, &r, "0m", NULL, 5, 0);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);

	/* default deadline when the client sends none */
	o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	o.default_timeout_ms = 20;
	hold_request(server, &r, NULL, &o, 40, 0);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);

	/* ... but a client's own timeout wins over the default */
	hold_request(server, &r, "100S", &o, 40, 1);
	test_assert(r.grpc_status == -1);

	/* the cap on what clients may ask for */
	o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	o.max_timeout_ms = 20;
	hold_request(server, &r, "100S", &o, 40, 0);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	/* the cap does not invent a deadline for calls that have none */
	hold_request(server, &r, NULL, &o, 40, 1);
	test_assert(r.grpc_status == -1);
	puts("protocol: server deadlines ok");

	/* malformed grpc-timeout values are ignored: no deadline at all */
	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		hold_request(server, &r, bad[i], NULL, 40, 1);
		test_assert(r.grpc_status == -1);
	}
	puts("protocol: malformed grpc-timeout ignored ok");
}

static void
test_server_responses(void)
{
	Loopback__Counter_AsyncSvc impl;
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	Raw r;
	uint8_t body[256], payload[64];
	size_t n, pn;
	Loopback__Req req = LOOPBACK__REQ__INIT;

	loopback__counter__async_svc_init(&impl, NULL);
	impl.unary = impl_unary;
	impl.hold = impl_hold;
	test_assert(protobuf_c_grpc_server_add_service(server, &impl.base, NULL) == 0);
	memset(&r, 0, sizeof r);
	req.n = 1;
	pn = protobuf_c_message_pack(&req.base, payload);

	/* sanity: a valid unary request works */
	r.method = "POST"; r.path = "/loopback.Counter/Unary";
	r.ctype = "application/grpc+proto";
	n = frame(body, 0, payload, pn);
	r.body = body; r.bodylen = n;
	raw_request(server, &r);
	test_assert(r.status == 200 && r.grpc_status == 0 && r.got_trailers);
	test_assert(!r.headers_fin);
	puts("protocol: valid request ok");

	/* unknown service: Trailers-Only (one HEADERS block that ends the stream) */
	r.path = "/loopback.Nope/Unary";
	raw_request(server, &r);
	test_assert(r.status == 200 && r.grpc_status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	test_assert(r.headers_fin && !r.got_trailers && r.headers_blocks == 1);
	puts("protocol: unknown service is a Trailers-Only UNIMPLEMENTED ok");

	/* unknown method */
	r.path = "/loopback.Counter/Nope";
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_UNIMPLEMENTED && r.headers_fin);

	/* a path with no method */
	r.path = "/loopback.Counter";
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_UNIMPLEMENTED && r.headers_fin);
	puts("protocol: unknown method / bad path ok");

	/* not gRPC: wrong or missing content-type -> HTTP 415, wrong method -> 405 */
	r.path = "/loopback.Counter/Unary";
	r.ctype = "text/plain";
	raw_request(server, &r);
	test_assert(r.status == 415 && r.grpc_status == -1 && r.headers_fin);
	r.ctype = NULL;
	raw_request(server, &r);
	test_assert(r.status == 415 && r.headers_fin);
	r.ctype = "application/grpc";
	r.method = "GET";
	raw_request(server, &r);
	test_assert(r.status == 405 && r.headers_fin);
	r.method = "POST";
	puts("protocol: HTTP 415 / 405 for non-gRPC requests ok");

	/* request cardinality: two messages for a unary call -> UNIMPLEMENTED */
	n = frame(body, 0, payload, pn);
	n += frame(body + n, 0, payload, pn);
	r.body = body; r.bodylen = n;
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	/* no message at all (empty body) -> UNIMPLEMENTED */
	r.body = NULL; r.bodylen = 0;
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	puts("protocol: request cardinality violations ok");

	/* a message that does not parse -> INTERNAL (not INVALID_ARGUMENT) */
	{
		static const uint8_t junk[] = { 0x0a, 0xff, 0xff, 0xff };
		n = frame(body, 0, junk, sizeof junk);
		r.body = body; r.bodylen = n;
		raw_request(server, &r);
		test_assert(r.grpc_status == PROTOBUF_C_ERROR_INTERNAL);
	}
	/* a message flagged as compressed, with no `grpc-encoding` to say how
	 * (as in gRPC: INTERNAL; an encoding that is not known is refused
	 * with UNIMPLEMENTED when the request begins: see t/compress.c) */
	n = frame(body, 1, payload, pn);
	r.body = body; r.bodylen = n;
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_INTERNAL);
	/* truncated message (length says more than is sent) -> INTERNAL */
	n = frame(body, 0, payload, pn);
	r.body = body; r.bodylen = n - 1;
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_INTERNAL);
	puts("protocol: bad message payloads ok");

	test_server_deadlines(server);
	test_glitch_limits(server);
	protobuf_c_grpc_server_free(server);
}

/* ---- part 2: our client -> raw server ---- */

enum { M_HTTP_STATUS = 1, M_RST, M_OK_NO_STATUS, M_SILENT };

static int srv_http_status;
static uint32_t srv_rst_code;

static int
fake_end_headers(nghttp2_conn *c, int64_t id, int fin, void *cud, void *sud)
{
	Raw *r = cud;
	(void) fin; (void) sud;

	(void) id;
	if (r->mode == M_SILENT) {
		/* never answer */
	} else if (r->mode == M_RST) {
		nghttp2_conn_shutdown_stream(c, 0, id, srv_rst_code);
	} else if (r->mode == M_HTTP_STATUS) {
		char code[16];
		nghttp2_nv nv[1];
		snprintf(code, sizeof code, "%d", srv_http_status);
		set_nv(&nv[0], ":status", code);
		/* headers only: ends the stream */
		test_assert(nghttp2_conn_submit_response(c, id, nv, 1, NULL) == 0);
	} else {	/* M_OK_NO_STATUS: 200 and a clean end with no grpc-status */
		nghttp2_nv nv[2];
		set_nv(&nv[0], ":status", "200");
		set_nv(&nv[1], "content-type", "application/grpc");
		test_assert(nghttp2_conn_submit_response(c, id, nv, 2, NULL) == 0);
	}
	return 0;
}

static int last_status;
static char last_msg[128];
static char seen_timeout_hdr[32];
static int seen_reset;
static uint32_t seen_reset_code;
static int got_reply;

static void
cb_done(const ProtobufCSvcMethodDescriptor *m,
	const ProtobufCGrpcCallStatus *call_status, void *ud)
{
	ProtobufCErrorCode status = call_status->code;
	const char *msg = call_status->message;

	(void) m; (void) ud;
	last_status = status;
	snprintf(last_msg, sizeof last_msg, "%s", msg ? msg : "");
}

static void
cb_rsp(const Loopback__Rsp *r, const ProtobufCError *error, void *d)
{
	(void) error;
	(void) d;
	if (r != NULL)
		got_reply++;
}

static int
client_sees_timeout(int mode, int http_status, uint32_t rst_code,
		    uint64_t timeout_ms, unsigned wait_ms)
{
	nghttp2_conn *raw;
	nghttp2_callbacks cb;
	nghttp2_settings st;
	ProtobufCGrpcConn *ours;
	ProtobufCGrpcConnOptions o;
	ProtobufCAsyncSvc *svc;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	Raw r;

	memset(&r, 0, sizeof r);
	r.mode = mode;
	srv_http_status = http_status;
	srv_rst_code = rst_code;
	raw_callbacks(&cb);
	cb.end_headers = fake_end_headers;
	nghttp2_settings_default(&st);
	st.max_concurrent_streams_remote = 10;
	test_assert(nghttp2_conn_server_new(&raw, &cb, &st, NULL, &r) == 0);
	o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	o.on_call_done = cb_done;
	ours = protobuf_c_grpc_conn_client_new(&o);
	svc = protobuf_c_grpc_conn_client_service(ours, &loopback__counter__svc_descriptor);

	last_status = -1;
	last_msg[0] = 0;
	got_reply = 0;
	if (timeout_ms > 0)
		test_assert(protobuf_c_grpc_client_service_set_timeout_ms(svc, timeout_ms) == 0);
	req.n = 1;
	loopback__counter__async_svc__unary(svc, &req, cb_rsp, NULL);
	pump_raw(raw, ours);
	if (wait_ms > 0) {
		test_assert(last_status == -1);	/* still waiting */
		usleep(wait_ms * 1000);
		test_assert(protobuf_c_grpc_conn_handle_expiry(ours) == 0);
		pump_raw(raw, ours);		/* delivers the RST_STREAM */
	}
	snprintf(seen_timeout_hdr, sizeof seen_timeout_hdr, "%s", r.timeout_hdr);
	seen_reset = r.reset;
	seen_reset_code = r.reset_code;
	test_assert(got_reply == 0);
	nghttp2_conn_del(raw);
	protobuf_c_grpc_conn_free(ours);
	return last_status;
}

static int
client_sees(int mode, int http_status, uint32_t rst_code)
{
	return client_sees_timeout(mode, http_status, rst_code, 0, 0);
}

static void
test_client_deadlines(void)
{
	/* no timeout: no grpc-timeout header */
	client_sees(M_SILENT, 0, 0);
	test_assert(seen_timeout_hdr[0] == 0);

	/* the header carries the timeout, in a unit that fits 8 digits */
	client_sees_timeout(M_SILENT, 0, 0, 1500, 0);
	test_assert(strcmp(seen_timeout_hdr, "1500m") == 0);
	client_sees_timeout(M_SILENT, 0, 0, 99999999, 0);
	test_assert(strcmp(seen_timeout_hdr, "99999999m") == 0);
	client_sees_timeout(M_SILENT, 0, 0, 100000000, 0);
	test_assert(strcmp(seen_timeout_hdr, "100000S") == 0);
	client_sees_timeout(M_SILENT, 0, 0, (uint64_t) 100000000 * 1000 + 1, 0);
	test_assert(strcmp(seen_timeout_hdr, "1666667M") == 0);

	/* no answer within the timeout: DEADLINE_EXCEEDED, the stream is
	 * cancelled, and the application's callback ran */
	test_assert(client_sees_timeout(M_SILENT, 0, 0, 20, 40) ==
	       PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	test_assert(seen_reset && seen_reset_code == 8);	/* CANCEL */
	test_assert(strcmp(seen_timeout_hdr, "20m") == 0);

	/* a long deadline does not fire early: the call is only completed when
	 * the connection goes away */
	test_assert(client_sees_timeout(M_SILENT, 0, 0, 60000, 20) ==
	       PROTOBUF_C_ERROR_UNAVAILABLE);
	puts("protocol: client deadlines ok");
}

static void
test_client_mapping(void)
{
	/* non-200 HTTP statuses without grpc-status */
	test_assert(client_sees(M_HTTP_STATUS, 400, 0) == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(client_sees(M_HTTP_STATUS, 401, 0) == PROTOBUF_C_ERROR_UNAUTHENTICATED);
	test_assert(client_sees(M_HTTP_STATUS, 403, 0) == PROTOBUF_C_ERROR_PERMISSION_DENIED);
	test_assert(client_sees(M_HTTP_STATUS, 404, 0) == PROTOBUF_C_ERROR_UNIMPLEMENTED);
	test_assert(client_sees(M_HTTP_STATUS, 429, 0) == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(client_sees(M_HTTP_STATUS, 503, 0) == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(client_sees(M_HTTP_STATUS, 418, 0) == PROTOBUF_C_ERROR_UNKNOWN);
	test_assert(strcmp(last_msg, "HTTP 418") == 0);
	puts("protocol: HTTP status mapping ok");

	/* 200 and a clean close but no grpc-status */
	test_assert(client_sees(M_OK_NO_STATUS, 0, 0) == PROTOBUF_C_ERROR_INTERNAL);

	/* RST_STREAM codes sent by the server */
	test_assert(client_sees(M_RST, 0, 7) == PROTOBUF_C_ERROR_UNAVAILABLE);	/* REFUSED_STREAM */
	test_assert(client_sees(M_RST, 0, 8) == PROTOBUF_C_ERROR_CANCELLED);		/* CANCEL */
	test_assert(client_sees(M_RST, 0, 11) == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	test_assert(client_sees(M_RST, 0, 12) == PROTOBUF_C_ERROR_PERMISSION_DENIED);
	test_assert(client_sees(M_RST, 0, 2) == PROTOBUF_C_ERROR_INTERNAL);		/* INTERNAL_ERROR */
	test_assert(client_sees(M_RST, 0, 1) == PROTOBUF_C_ERROR_INTERNAL);		/* PROTOCOL_ERROR */
	puts("protocol: RST_STREAM mapping ok");
}

/* ---- part 4: the headers of a call, as a handler sees and sets them ---- */

enum { S_BASIC = 1, S_ERROR, S_FLUSH, S_GUARDS, S_ASYNC, S_STREAM, S_LATE_FLUSH,
       S_END_OK, S_HOLD, S_LATE_END };

static int smode;
/* what the handler saw and what its calls answered */
static char s_req_headers[400];
static int s_rv[16], s_n_rv;
static ProtobufCGrpcServerCall *s_kept, *s_unreffed;
static Loopback__Rsp_AsyncSvcClosure s_cl;
static void *s_cl_data;

/* what the handler was told about the end of the call */
static int s_end_n, s_end_status = -1;
static int s_has_deadline;
static uint64_t s_remaining;

static void
s_on_end(const ProtobufCGrpcCallStatus *st, void *d)
{
	(void) d;
	s_end_n++;
	s_end_status = st->code;
}

static void
s_note(int rv)
{
	if (s_n_rv < 16)
		s_rv[s_n_rv++] = rv;
}

static void
s_impl_unary(Loopback__Counter_AsyncSvc *s, const Loopback__Req *in,
	     Loopback__Rsp_AsyncSvcClosure cl, void *d)
{
	static const ProtobufCGrpcHeader init[] = { { "x-init", "i1" }, { "x-init", "i2" } };
	static const ProtobufCGrpcHeader trl[] = { { "x-trail", "t1" } };
	ProtobufCGrpcServerCall *call = protobuf_c_grpc_current_call(&in->base);
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	const ProtobufCGrpcHeader *h;
	size_t n, i;
	(void) s;

	test_assert(call != NULL);
	h = protobuf_c_grpc_server_call_request_headers(call, &n);
	s_req_headers[0] = 0;
	for (i = 0; i < n; i++)
		snprintf(s_req_headers + strlen(s_req_headers),
			 sizeof s_req_headers - strlen(s_req_headers), "%s=%s;",
			 h[i].name, h[i].value);
	s_n_rv = 0;
	rsp.n = 7;
	switch (smode) {
	case S_BASIC:
		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
		cl(&rsp, NULL, d);
		break;
	case S_ERROR: {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "nope");

		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
		cl(NULL, &e, d);
		break;
	}
	case S_FLUSH: {
		ProtobufCError e = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_NOT_FOUND, "nope");

		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));
		s_note(protobuf_c_grpc_server_call_send_headers(call));
		/* gone: too late to set them, and once is all */
		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));
		s_note(protobuf_c_grpc_server_call_send_headers(call));
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
		cl(NULL, &e, d);
		break;
	}
	case S_GUARDS: {
		static const ProtobufCGrpcHeader bad[] = { { "Bad", "x" } };
		static const ProtobufCGrpcHeader bad2[] = { { "grpc-x", "x" } };

		/* a request that is not the handler's finds nothing */
		s_note(protobuf_c_grpc_current_call(NULL) == NULL);
		s_note(protobuf_c_grpc_current_call(&rsp.base) == NULL);
		/* invalid headers change nothing, and do not use up the one call */
		s_note(protobuf_c_grpc_server_call_set_headers(call, bad, 1));
		s_note(protobuf_c_grpc_server_call_set_headers(call, bad2, 1));
		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));
		s_note(protobuf_c_grpc_server_call_set_headers(call, init, 2));	/* twice */
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));	/* twice */
		s_note(protobuf_c_grpc_server_call_principal(call) == NULL);
		cl(&rsp, NULL, d);
		/* answered: the status is decided */
		s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
		break;
	}
	case S_END_OK:
		s_has_deadline = protobuf_c_grpc_server_call_remaining_ms(call, &s_remaining);
		s_note(protobuf_c_grpc_server_call_on_end(call, s_on_end, NULL));
		s_note(protobuf_c_grpc_server_call_on_end(call, s_on_end, NULL));	/* once */
		s_note(protobuf_c_grpc_server_call_is_cancelled(call));
		cl(&rsp, NULL, d);
		break;
	case S_LATE_END:
		/* answered first: told at once, before the call returns */
		cl(&rsp, NULL, d);
		s_note(s_end_n);
		s_note(protobuf_c_grpc_server_call_on_end(call, s_on_end, NULL));
		s_note(s_end_n);
		break;
	case S_HOLD:
		/* waits for the end: with a deadline, a reset, the connection going */
		s_has_deadline = protobuf_c_grpc_server_call_remaining_ms(call, &s_remaining);
		s_kept = protobuf_c_grpc_server_call_ref(call);
		s_note(protobuf_c_grpc_server_call_on_end(call, s_on_end, NULL));
		s_note(protobuf_c_grpc_server_call_is_cancelled(call));
		s_cl = cl;
		s_cl_data = d;
		break;
	case S_ASYNC:
		/* answered later: one reference kept, one handle not */
		s_kept = protobuf_c_grpc_server_call_ref(call);
		s_unreffed = call;
		s_cl = cl;
		s_cl_data = d;
		break;
	}
}

static void
s_impl_down(Loopback__Counter_AsyncSvc *s, const Loopback__Req *in,
	    ProtobufCPushStream *responses)
{
	static const ProtobufCGrpcHeader init[] = { { "x-init", "i" } };
	static const ProtobufCGrpcHeader trl[] = { { "x-trail", "t" } };
	ProtobufCGrpcServerCall *call = protobuf_c_grpc_current_call(&in->base);
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	(void) s;

	test_assert(call != NULL);
	s_n_rv = 0;
	s_note(protobuf_c_grpc_server_call_set_headers(call, init, 1));
	s_note(protobuf_c_grpc_server_call_set_trailers(call, trl, 1));
	rsp.n = 1;
	protobuf_c_push_stream_message(responses, &rsp.base);
	/* the headers went with the first message */
	s_note(protobuf_c_grpc_server_call_set_headers(call, init, 1));
	rsp.n = 2;
	protobuf_c_push_stream_message(responses, &rsp.base);
	protobuf_c_push_stream_end(responses);
}

static void
reset_stream(nghttp2_conn *raw)
{
	nghttp2_conn_shutdown_stream(raw, 0, 1, 8);	/* CANCEL */
}

static int
raw_has(const Raw *r, int from, int to, const char *name, const char *value)
{
	int i;

	for (i = from; i < to; i++)
		if (strcmp(r->seen[i][0], name) == 0 && strcmp(r->seen[i][1], value) == 0)
			return 1;
	return 0;
}

static void
test_server_headers(void)
{
	Loopback__Counter_AsyncSvc impl;
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	Raw r;
	uint8_t body[64], payload[16];
	size_t n, pn;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	int end;

	loopback__counter__async_svc_init(&impl, NULL);
	impl.unary = s_impl_unary;
	impl.down = s_impl_down;
	test_assert(protobuf_c_grpc_server_add_service(server, &impl.base, NULL) == 0);
	memset(&r, 0, sizeof r);
	req.n = 1;
	pn = protobuf_c_message_pack(&req.base, payload);
	n = frame(body, 0, payload, pn);
	r.method = "POST"; r.path = "/loopback.Counter/Unary";
	r.ctype = "application/grpc";
	r.body = body; r.bodylen = n;
	r.req_name[0] = "x-req"; r.req_value[0] = "one";
	r.req_name[1] = "x-req"; r.req_value[1] = "two";
	r.req_name[2] = "x-other"; r.req_value[2] = "o";
	r.n_req = 3;
	(void) rsp;

	/* the handler sees the request's headers (all, in order, no pseudo ones),
	 * and sets headers and trailers: both arrive, the headers first, with
	 * the message */
	smode = S_BASIC;
	raw_request(server, &r);
	test_assert(strstr(s_req_headers, "content-type=application/grpc;te=trailers;x-req=one;x-req=two;x-other=o;") != NULL);
	test_assert(strstr(s_req_headers, ":") == NULL);
	test_assert(s_rv[0] == 0 && s_rv[1] == 0);
	test_assert(r.status == 200 && r.grpc_status == 0 && r.got_trailers && !r.headers_fin);
	test_assert(r.headers_blocks == 1 && r.trailer_start >= 0);
	test_assert(raw_has(&r, 0, r.trailer_start, "x-init", "i1") &&
		    raw_has(&r, 0, r.trailer_start, "x-init", "i2"));
	test_assert(raw_has(&r, r.trailer_start, r.n_seen, "x-trail", "t1"));
	test_assert(!raw_has(&r, 0, r.trailer_start, "x-trail", "t1"));
	puts("protocol: server headers and trailers ok");

	/* a call that ends with no message: one HEADERS frame holds all of it */
	smode = S_ERROR;
	raw_request(server, &r);
	test_assert(r.status == 200 && r.grpc_status == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(r.headers_fin && !r.got_trailers && r.headers_blocks == 1);
	test_assert(raw_has(&r, 0, r.n_seen, "x-init", "i1") && raw_has(&r, 0, r.n_seen, "x-init", "i2") &&
		    raw_has(&r, 0, r.n_seen, "x-trail", "t1"));
	puts("protocol: server Trailers-Only with the handler's headers ok");

	/* send_headers() puts the headers out first, so the failure comes in trailers;
	 * and every one of the calls is once only, and too late after it */
	smode = S_FLUSH;
	raw_request(server, &r);
	test_assert(r.grpc_status == PROTOBUF_C_ERROR_NOT_FOUND && r.got_trailers && !r.headers_fin);
	test_assert(raw_has(&r, 0, r.trailer_start, "x-init", "i1") &&
		    raw_has(&r, r.trailer_start, r.n_seen, "x-trail", "t1"));
	test_assert(s_rv[0] == 0 && s_rv[1] == 0);
	test_assert(s_rv[2] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);	/* set_headers again */
	test_assert(s_rv[3] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);	/* send_headers again */
	test_assert(s_rv[4] == 0);					/* trailers: not yet used */
	puts("protocol: server send_headers ok");

	/* the guards */
	smode = S_GUARDS;
	raw_request(server, &r);
	test_assert(s_rv[0] == 1 && s_rv[1] == 1);			/* no such call */
	test_assert(s_rv[2] == PROTOBUF_C_ERROR_INVALID_ARGUMENT &&
		    s_rv[3] == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(s_rv[4] == 0);					/* still allowed once */
	test_assert(s_rv[5] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);	/* twice */
	test_assert(s_rv[6] == 0 && s_rv[7] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	test_assert(s_rv[8] == 1);					/* no principal */
	test_assert(s_rv[9] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);	/* after the answer */
	test_assert(r.grpc_status == 0 && raw_has(&r, 0, r.trailer_start, "x-init", "i2"));
	puts("protocol: server call guards ok");

	/* a handler that answers later holds a reference; the handle of one that
	 * does not is of no use once the handler has returned */
	smode = S_ASYNC;
	s_kept = s_unreffed = NULL;
	s_cl = NULL;
	{
		ProtobufCGrpcHeader trl[1] = { { "x-late", "l" } };

		r.expect_open = 1;		/* the handler has not answered */
		raw_request(server, &r);
		r.expect_open = 0;
		test_assert(s_kept != NULL && s_cl != NULL);
		/* the reference keeps the call, and its request headers, usable
		 * though the handler has returned and the connection is gone */
		test_assert(protobuf_c_grpc_server_call_request_headers(s_kept, &pn) != NULL && pn >= 3);
		test_assert(protobuf_c_grpc_server_call_principal(s_kept) == NULL);
		protobuf_c_grpc_server_call_unref(s_kept);
		/* nothing is held now: it is no one's to use (the pointer is only kept
		 * to see that it says so, as the answer has not been given, so the
		 * call is still there) */
		test_assert(protobuf_c_grpc_server_call_set_headers(s_unreffed, trl, 1) ==
			    PROTOBUF_C_ERROR_FAILED_PRECONDITION);
		test_assert(protobuf_c_grpc_server_call_set_trailers(s_unreffed, trl, 1) ==
			    PROTOBUF_C_ERROR_FAILED_PRECONDITION);
		test_assert(protobuf_c_grpc_server_call_request_headers(s_unreffed, &pn) == NULL && pn == 0);
		test_assert(protobuf_c_grpc_server_call_ref(s_unreffed) == NULL);
		rsp.n = 1;
		s_cl(&rsp, NULL, s_cl_data);	/* releases the call */
	}
	puts("protocol: server call references ok");

	/* told of the end of the call: when the handler answers, ... */
	smode = S_END_OK;
	s_end_n = 0; s_end_status = -1;
	raw_request(server, &r);
	test_assert(s_end_n == 1 && s_end_status == 0 && !s_has_deadline);
	test_assert(s_rv[0] == 0 && s_rv[1] == PROTOBUF_C_ERROR_FAILED_PRECONDITION && s_rv[2] == 0);
	/* ...at once if it is over already */
	smode = S_LATE_END;
	s_end_n = 0;
	raw_request(server, &r);
	test_assert(s_rv[0] == 0 && s_rv[1] == 0 && s_rv[2] == 1 && s_end_n == 1 && s_end_status == 0);

	/* ...when the deadline passes: the time left was told, and the call was
	 * ended from outside */
	smode = S_HOLD;
	s_end_n = 0; s_end_status = -1; s_kept = NULL;
	r.timeout = "200m";
	r.wait_ms = 250;
	raw_request(server, &r);
	r.timeout = NULL;
	r.wait_ms = 0;
	test_assert(s_has_deadline && s_remaining > 0 && s_remaining <= 200);
	test_assert(s_rv[0] == 0 && s_rv[1] == 0);			/* not cancelled yet */
	test_assert(s_end_n == 1 && s_end_status == PROTOBUF_C_ERROR_DEADLINE_EXCEEDED);
	test_assert(protobuf_c_grpc_server_call_is_cancelled(s_kept));
	{
		uint64_t ms;

		test_assert(protobuf_c_grpc_server_call_remaining_ms(s_kept, &ms) == 1 && ms == 0);
	}
	protobuf_c_grpc_server_call_unref(s_kept);
	s_cl(&rsp, NULL, s_cl_data);			/* ignored: and releases the call */

	/* ...when the client cancels it */
	s_end_n = 0; s_end_status = -1; s_kept = NULL;
	r.after = reset_stream;
	raw_request(server, &r);
	r.after = NULL;
	test_assert(s_end_n == 1 && s_end_status == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(protobuf_c_grpc_server_call_is_cancelled(s_kept) && !s_has_deadline);
	protobuf_c_grpc_server_call_unref(s_kept);
	s_cl(&rsp, NULL, s_cl_data);

	/* ...when the connection goes */
	s_end_n = 0; s_end_status = -1; s_kept = NULL;
	r.expect_open = 1;
	raw_request(server, &r);
	r.expect_open = 0;
	test_assert(s_end_n == 1 && s_end_status == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(protobuf_c_grpc_server_call_is_cancelled(s_kept));
	protobuf_c_grpc_server_call_unref(s_kept);
	s_cl(&rsp, NULL, s_cl_data);
	puts("protocol: server deadline and cancellation ok");

	/* a stream of responses: the headers go with the first message */
	smode = S_STREAM;
	r.path = "/loopback.Counter/Down";
	raw_request(server, &r);
	test_assert(s_rv[0] == 0 && s_rv[1] == 0 && s_rv[2] == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	test_assert(r.grpc_status == 0 && r.got_trailers && r.headers_blocks == 1);
	test_assert(raw_has(&r, 0, r.trailer_start, "x-init", "i") &&
		    raw_has(&r, r.trailer_start, r.n_seen, "x-trail", "t"));
	puts("protocol: server stream headers ok");
	(void) end;
	protobuf_c_grpc_server_free(server);
}

/* ---- part 3: the headers of a call, a raw server and our client ---- */

enum { H_FULL = 1, H_TRAILERS_ONLY, H_BARE_TRAILERS_ONLY, H_INITIAL_THEN_HOLD, H_TWO_BLOCKS };

static int hmode;
static const char *h_accept[4];	/* the raw server's grpc-accept-encoding per call */
static int h_call_n;
static uint8_t hbody[64];		/* a framed Rsp, for H_FULL */

static nghttp2_ssize
hrsp_reader(nghttp2_conn *c, int64_t id, nghttp2_vec *vec, size_t cnt,
	    uint32_t *flags, void *cud, void *sud)
{
	Raw *r = cud;
	(void) c; (void) id; (void) cnt; (void) sud;

	if (hmode == H_INITIAL_THEN_HOLD)
		return NGHTTP2_ERR_WOULDBLOCK;
	if (r->sent_body) {
		*flags |= NGHTTP2_READ_DATA_FLAG_EOF;
		return 0;
	}
	r->sent_body = 1;
	vec[0].base = hbody;
	vec[0].len = 5 + 2;
	*flags |= NGHTTP2_READ_DATA_FLAG_EOF;	/* the trailers follow */
	return 1;
}

static int
hdr_end_headers(nghttp2_conn *c, int64_t id, int fin, void *cud, void *sud)
{
	Raw *r = cud;
	nghttp2_nv nv[8];
	nghttp2_data_reader dr;
	(void) fin; (void) sud;

	dr.read_data = hrsp_reader;
	if (hmode == H_TRAILERS_ONLY || hmode == H_BARE_TRAILERS_ONLY) {
		set_nv(&nv[0], ":status", "200");
		set_nv(&nv[1], "content-type", "application/grpc");
		set_nv(&nv[2], "grpc-status", "5");
		set_nv(&nv[3], "grpc-message", "nf");
		if (hmode == H_TRAILERS_ONLY) {
			set_nv(&nv[4], "x-only", "o");
			set_nv(&nv[5], "x-only", "o2");
			test_assert(nghttp2_conn_submit_response(c, id, nv, 6, NULL) == 0);
		} else {
			test_assert(nghttp2_conn_submit_response(c, id, nv, 4, NULL) == 0);
		}
		return 0;
	}
	set_nv(&nv[0], ":status", "200");
	set_nv(&nv[1], "content-type", "application/grpc");
	set_nv(&nv[2], "x-initial", "a");
	set_nv(&nv[3], "x-dup", "1");
	set_nv(&nv[4], "x-dup", "2");
	{
		size_t n_nv = 5;

		/* what the server says it accepts, call by call (NULL: nothing) */
		if (h_accept[h_call_n < 4 ? h_call_n : 3] != NULL)
			set_nv(&nv[n_nv++], "grpc-accept-encoding", h_accept[h_call_n < 4 ? h_call_n : 3]);
		h_call_n++;
		test_assert(nghttp2_conn_submit_response(c, id, nv, n_nv, &dr) == 0);
	}
	if (hmode == H_FULL) {
		set_nv(&nv[0], "grpc-status", "0");
		set_nv(&nv[1], "x-trailer", "t");
		test_assert(nghttp2_conn_submit_trailers(c, id, nv, 2) == 0);
	}
	(void) r;
	return 0;
}

/* what the client's callbacks saw, as text: I[..] initial headers, T[..]
 * trailers, O[..] trailers only, C a response, E an error, S<code> the end */
static char hlog[512];

static void
hlog_add(const char *fmt, ...)
{
	va_list ap;
	size_t n = strlen(hlog);

	va_start(ap, fmt);
	vsnprintf(hlog + n, sizeof hlog - n, fmt, ap);
	va_end(ap);
}

static void
h_headers(const ProtobufCGrpcHeadersInfo *info, void *data)
{
	size_t i;

	test_assert(data == &hlog && info->struct_size >= sizeof *info && info->call_id > 0);
	hlog_add("%c[", info->kind == PROTOBUF_C_GRPC_HEADERS_INITIAL ? 'I'
			: info->kind == PROTOBUF_C_GRPC_HEADERS_TRAILING ? 'T' : 'O');
	for (i = 0; i < info->n_headers; i++)
		hlog_add("%s%s=%s", i ? "," : "", info->headers[i].name, info->headers[i].value);
	hlog_add("]");
}

static void
h_rsp(const Loopback__Rsp *r, const ProtobufCError *error, void *d)
{
	(void) d;
	hlog_add(r != NULL ? "C" : "E");
	test_assert((r != NULL) == (error == NULL));
}

static void
h_status(const ProtobufCGrpcCallStatus *s, void *data)
{
	test_assert(data == &hlog);
	hlog_add("S%d", (int) s->code);
}

/* Make a call with `hdrs`, to a raw server in `mode`; `after` (if not NULL)
 * is called with the raw server after the first exchange, and then they pump
 * once more. */
static void
headers_case(int mode, const ProtobufCGrpcHeader *hdrs, size_t n_hdrs,
	     void (*after)(nghttp2_conn *raw), Raw *seen)
{
	nghttp2_conn *raw;
	nghttp2_callbacks cb;
	nghttp2_settings st;
	ProtobufCGrpcConn *ours;
	ProtobufCGrpcConnOptions o;
	ProtobufCAsyncSvc *svc;
	ProtobufCGrpcClientCaller caller;
	Loopback__Req req = LOOPBACK__REQ__INIT;
	Raw r;

	memset(&r, 0, sizeof r);
	raw_clear(&r);
	hmode = mode;
	raw_callbacks(&cb);
	cb.end_headers = hdr_end_headers;
	nghttp2_settings_default(&st);
	st.max_concurrent_streams_remote = 10;
	test_assert(nghttp2_conn_server_new(&raw, &cb, &st, NULL, &r) == 0);
	o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	ours = protobuf_c_grpc_conn_client_new(&o);
	svc = protobuf_c_grpc_conn_client_service(ours, &loopback__counter__svc_descriptor);
	test_assert(protobuf_c_grpc_client_caller_init(&caller, svc) == 0);
	caller.request_headers = hdrs;
	caller.n_request_headers = n_hdrs;
	caller.headers = h_headers;
	caller.status = h_status;
	caller.data = &hlog;

	hlog[0] = 0;
	req.n = 1;
	loopback__counter__async_svc__unary(&caller.service, &req, h_rsp, NULL);
	pump_raw(raw, ours);
	if (after != NULL) {
		after(raw);
		pump_raw(raw, ours);
	}
	if (seen != NULL)
		*seen = r;
	nghttp2_conn_del(raw);
	protobuf_c_grpc_conn_free(ours);
}

/* compressors that are only names: the calls here are too short to compress */
static int
fake_compress(ProtobufCGrpcCompressor *d, const uint8_t *in, size_t n, uint8_t **out, size_t *len)
{
	(void) d; (void) in; (void) n; (void) out; (void) len;
	return PROTOBUF_C_GRPC_COMPRESS_ERROR;
}

static int
fake_decompress(ProtobufCGrpcCompressor *d, const uint8_t *in, size_t n, size_t max, uint8_t **out, size_t *len)
{
	(void) d; (void) in; (void) n; (void) max; (void) out; (void) len;
	return PROTOBUF_C_GRPC_COMPRESS_ERROR;
}

static ProtobufCGrpcCompressor fake_gzip = { "gzip", fake_compress, fake_decompress, NULL };

/* Make `n` calls, one after another, with the compression `mode` and the one
 * compressor "gzip", to a raw server that says in `accept[i]` what it accepts in
 * its response to call i (NULL: nothing). What the encoding of each request was
 * is stored in `enc[i]` ("" for none). */
static void
learning_case(ProtobufCGrpcCompressionMode mode, const char *const *accept,
	      int n, char enc[4][16])
{
	nghttp2_conn *raw;
	nghttp2_callbacks cb;
	nghttp2_settings st;
	ProtobufCGrpcConn *ours;
	ProtobufCGrpcConnOptions o;
	ProtobufCAsyncSvc *svc;
	ProtobufCGrpcCompressor *list[1];
	Loopback__Req req = LOOPBACK__REQ__INIT;
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	Raw r;
	int i;

	rsp.n = 2;
	hbody[0] = hbody[1] = hbody[2] = hbody[3] = 0;
	hbody[4] = 2;
	test_assert(protobuf_c_message_pack(&rsp.base, hbody + 5) == 2);
	memset(&r, 0, sizeof r);
	raw_clear(&r);
	hmode = H_FULL;
	h_call_n = 0;
	for (i = 0; i < 4; i++)
		h_accept[i] = i < n ? accept[i] : NULL;
	raw_callbacks(&cb);
	cb.end_headers = hdr_end_headers;
	nghttp2_settings_default(&st);
	st.max_concurrent_streams_remote = 10;
	test_assert(nghttp2_conn_server_new(&raw, &cb, &st, NULL, &r) == 0);
	o = (ProtobufCGrpcConnOptions) PROTOBUF_C_GRPC_CONN_OPTIONS_INIT;
	list[0] = &fake_gzip;
	o.compressors = list;
	o.n_compressors = 1;
	o.compression = mode;
	ours = protobuf_c_grpc_conn_client_new(&o);
	svc = protobuf_c_grpc_conn_client_service(ours, &loopback__counter__svc_descriptor);
	for (i = 0; i < n; i++) {
		int before = r.n_seen, k;

		req.n = 1;
		loopback__counter__async_svc__unary(svc, &req, h_rsp, NULL);
		pump_raw(raw, ours);
		enc[i][0] = 0;
		for (k = before; k < r.n_seen; k++)
			if (strcmp(r.seen[k][0], "grpc-encoding") == 0)
				snprintf(enc[i], 16, "%s", r.seen[k][1]);
	}
	nghttp2_conn_del(raw);
	protobuf_c_grpc_conn_free(ours);
	hlog[0] = 0;
	for (i = 0; i < 4; i++)
		h_accept[i] = NULL;
}

#define ENC(a, b, c) do { \
		test_assert(strcmp(enc[0], (a)) == 0); \
		test_assert(n < 2 || strcmp(enc[1], (b)) == 0); \
		test_assert(n < 3 || strcmp(enc[2], (c)) == 0); \
	} while (0)

/* What a client makes of a server that says, or does not say, what it accepts. */
static void
test_compression_learning(void)
{
	char enc[4][16];
	int n = 3;
	const char *none[4] = { NULL, NULL, NULL, NULL };
	const char *gzip_then_none[4] = { "gzip,deflate", NULL, NULL, NULL };
	const char *deflate[4] = { "deflate", NULL, NULL, NULL };
	const char *identity[4] = { "identity", NULL, NULL, NULL };

	/* auto: only in what the server has listed, and a response that does not
	 * list it does not undo what was learned */
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_AUTO, none, n, enc);
	ENC("", "", "");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_AUTO, gzip_then_none, n, enc);
	ENC("", "gzip", "gzip");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_AUTO, identity, n, enc);
	ENC("", "", "");
	/* the first request in the first, then what the server lists; a silent
	 * server never says, so it stays the first */
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST, none, n, enc);
	ENC("gzip", "gzip", "gzip");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST, gzip_then_none, n, enc);
	ENC("gzip", "gzip", "gzip");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_FORCE_FIRST, deflate, n, enc);
	ENC("gzip", "", "");		/* it lists none that we have */
	/* always the first, whatever the server lists */
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_FORCE, none, n, enc);
	ENC("gzip", "gzip", "gzip");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_FORCE, deflate, n, enc);
	ENC("gzip", "gzip", "gzip");
	learning_case(PROTOBUF_C_GRPC_COMPRESSION_NONE, gzip_then_none, n, enc);
	ENC("", "", "");
	puts("protocol: what a client learns of a server's compression ok");
}

static void
hold_then_reset(nghttp2_conn *raw)
{
	nghttp2_conn_shutdown_stream(raw, 0, 1, 8);	/* CANCEL */
}

static void
test_headers(void)
{
	static const ProtobufCGrpcHeader send[] = {
		{ "x-a", "1" }, { "x-b", "two words" }, { "x-a", "3" },
		{ "x-trace-bin", "AAEC" },
	};
	static const ProtobufCGrpcHeader bad[][1] = {
		{ { "X-Upper", "v" } }, { { "grpc-foo", "v" } }, { { ":path", "/x" } },
		{ { "content-type", "text/plain" } }, { { "te", "x" } },
		{ { "user-agent", "x" } }, { { "x-nl", "a\nb" } }, { { "has space", "v" } },
		{ { "", "v" } }, { { "x-null", NULL } },
	};
	Raw seen;
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	size_t i, k;
	int found;

	rsp.n = 2;
	hbody[0] = 0;				/* not compressed */
	hbody[1] = hbody[2] = hbody[3] = 0;
	hbody[4] = 2;
	test_assert(protobuf_c_message_pack(&rsp.base, hbody + 5) == 2);

	/* request headers go out with the request, after the library's own, in
	 * the order given, duplicates included; binary ones as they are */
	headers_case(H_FULL, send, 4, NULL, &seen);
	for (i = 0, found = 0; i < (size_t) seen.n_seen; i++) {
		if (strcmp(seen.seen[i][0], "x-a") == 0 && found == 0) {
			test_assert(strcmp(seen.seen[i][1], "1") == 0);
			test_assert(strcmp(seen.seen[i + 1][0], "x-b") == 0);
			test_assert(strcmp(seen.seen[i + 1][1], "two words") == 0);
			test_assert(strcmp(seen.seen[i + 2][0], "x-a") == 0 &&
				    strcmp(seen.seen[i + 2][1], "3") == 0);
			test_assert(strcmp(seen.seen[i + 3][0], "x-trace-bin") == 0 &&
				    strcmp(seen.seen[i + 3][1], "AAEC") == 0);
			found = 1;
		}
		test_assert(strcmp(seen.seen[i][0], "content-type") != 0 ||
			    strcmp(seen.seen[i][1], "application/grpc") == 0);
	}
	test_assert(found);
	/* the library's: the user-agent is there once, and before them */
	for (i = 0, k = 0; i < (size_t) seen.n_seen; i++)
		k += strcmp(seen.seen[i][0], "user-agent") == 0;
	test_assert(k == 1);
	puts("protocol: request headers ok");

	/* a header that breaks the rules fails the call at once, sending nothing */
	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		headers_case(H_FULL, bad[i], 1, NULL, &seen);
		test_assert(strcmp(hlog, "ES3") == 0);		/* INVALID_ARGUMENT */
		test_assert(seen.headers_blocks == 0);
	}
	puts("protocol: invalid request headers ok");

	/* the response: initial headers, then trailers, before the closure and the
	 * status; what the library reads itself is not among them */
	headers_case(H_FULL, NULL, 0, NULL, NULL);
	test_assert(strcmp(hlog, "I[content-type=application/grpc,x-initial=a,x-dup=1,x-dup=2]"
				 "T[x-trailer=t]CS0") == 0);

	/* a call that is answered with trailers only: one part, both at once */
	headers_case(H_TRAILERS_ONLY, NULL, 0, NULL, NULL);
	test_assert(strcmp(hlog, "O[content-type=application/grpc,x-only=o,x-only=o2]ES5") == 0);

	/* ...and with nothing but the status in it: nothing to tell of */
	headers_case(H_BARE_TRAILERS_ONLY, NULL, 0, NULL, NULL);
	test_assert(strcmp(hlog, "O[content-type=application/grpc]ES5") == 0);

	/* initial headers, then the stream is reset: no trailers, still the
	 * initial ones, before the failure */
	headers_case(H_INITIAL_THEN_HOLD, NULL, 0, hold_then_reset, NULL);
	test_assert(strcmp(hlog, "I[content-type=application/grpc,x-initial=a,x-dup=1,x-dup=2]"
				 "ES1") == 0);		/* CANCELLED */
	puts("protocol: response headers ok");

	test_assert(protobuf_c_grpc_header_is_binary("x-bin"));
	test_assert(protobuf_c_grpc_header_is_binary("grpc-status-details-bin"));
	test_assert(!protobuf_c_grpc_header_is_binary("-bin"));
	test_assert(!protobuf_c_grpc_header_is_binary("x-bind"));
	test_assert(!protobuf_c_grpc_header_is_binary("bin"));
	test_assert(!protobuf_c_grpc_header_is_binary(NULL));
}

int
main(void)
{
	test_server_headers();
	test_headers();
	test_compression_learning();
	test_server_responses();
	test_client_mapping();
	test_client_deadlines();
	puts("protocol: ok");
	return 0;
}
