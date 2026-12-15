/*
 * The HTTP/1.1 client, against scripted servers on the same loop: what it
 * sends, and what it makes of each kind of answer (content-length, chunked,
 * delimited by close, interim 100, HEAD, too large, truncated, garbage, silent,
 * refused), over plain TCP and over TLS.
 */
#include "t/test-assert.h"
#include "t/free-port.h"
#include "t/tls-backend.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-http1.h"
#include "protobuf-c-grpc/protobuf-c-grpc-oauth.h"
#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"

static ProtobufCGrpcPollLoop *loop;
static ProtobufCGrpcIoSystem *io;

/* ---- the scripted server: one answer per connection, in order ---- */

typedef struct {
	const char *reply;
	bool close_after;	/* else it keeps the connection open */
	bool silent;		/* never answers */
} Script;

static const Script *script;
static size_t n_script, next_script;
static char seen[8][1024];
static size_t n_seen;

typedef struct SConn {
	ProtobufCGrpcSecureTransport *tls;
	void *stream;
	char req[1024];
	size_t len;
	bool answered;
} SConn;

static ProtobufCGrpcSecureTransportSystem *server_sts;	/* NULL: plain */

static void
sconn_flush(SConn *s)
{
	uint8_t buf[4096];
	ssize_t n;

	while (s->tls != NULL &&
	       (n = s->tls->vtable->read_ciphertext(s->tls, buf, sizeof buf)) > 0)
		test_assert(io->stream_write(io, s->stream, buf, (size_t) n) == 0);
}

static bool
request_complete(const char *r, size_t len)
{
	const char *e = strstr(r, "\r\n\r\n");
	const char *cl = strcasestr(r, "content-length:");

	if (e == NULL)
		return false;
	return len >= (size_t) (e + 4 - r) + (cl != NULL ? (size_t) atoi(cl + 15) : 0);
}

static void
sconn_data(SConn *s, const uint8_t *b, size_t n)
{
	if (s->answered || s->len + n >= sizeof s->req)
		return;
	memcpy(s->req + s->len, b, n);
	s->len += n;
	s->req[s->len] = '\0';
	if (!request_complete(s->req, s->len))
		return;
	s->answered = true;
	{
		const Script *sc = &script[next_script++ % n_script];

		memcpy(seen[n_seen % 8], s->req, s->len + 1);
		n_seen++;
		if (sc->silent)
			return;
		if (s->tls != NULL) {
			test_assert(s->tls->vtable->write_plaintext(s->tls,
				(const uint8_t *) sc->reply, strlen(sc->reply)) > 0);
			sconn_flush(s);
		} else {
			test_assert(io->stream_write(io, s->stream,
				(const uint8_t *) sc->reply, strlen(sc->reply)) == 0);
		}
		if (sc->close_after)
			io->stream_close(io, s->stream);
	}
}

static void
sconn_received(void *data, const uint8_t *b, size_t n)
{
	SConn *s = data;

	if (s->tls == NULL) {
		sconn_data(s, b, n);
		return;
	}
	if (s->tls->vtable->feed_ciphertext(s->tls, b, n) < 0)
		return;
	if (s->tls->vtable->handshake_state(s->tls) == 1) {
		uint8_t buf[1024];
		ssize_t r;

		while ((r = s->tls->vtable->read_plaintext(s->tls, buf, sizeof buf)) > 0)
			sconn_data(s, buf, (size_t) r);
	}
	sconn_flush(s);
}

static void
sconn_eof(void *data, int error)
{
	SConn *s = data;

	(void) error;
	io->stream_close(io, s->stream);
}

static void
sconn_closed(void *data)
{
	SConn *s = data;

	if (s->tls != NULL)
		s->tls->vtable->destroy(s->tls);
	free(s);
}

static void
accepted(void *arg, void *stream)
{
	SConn *s = calloc(1, sizeof *s);
	ProtobufCGrpcIoHandler h = { sconn_received, sconn_eof, sconn_closed, s };

	(void) arg;
	s->stream = stream;
	if (server_sts != NULL)
		s->tls = server_sts->new_server(server_sts);
	test_assert(io->stream_start(io, stream, &h) == 0);
}

static unsigned
serve(const Script *sc, size_t n, ProtobufCGrpcSecureTransportSystem *sts,
      void **listener)
{
	unsigned port = test_free_port();

	script = sc;
	n_script = n;
	next_script = 0;
	n_seen = 0;
	server_sts = sts;
	test_assert(io->listen(io, "127.0.0.1", port, accepted, NULL, listener) == 0);
	return port;
}

/* ---- the client side ---- */

typedef struct {
	int calls;
	int status;
	char body[8192];
	size_t len;
} Got;

static void
got_done(void *data, int status, const char *body, size_t len)
{
	Got *g = data;

	g->calls++;
	g->status = status;
	g->len = len < sizeof g->body - 1 ? len : sizeof g->body - 1;
	memcpy(g->body, body, g->len);
	g->body[g->len] = '\0';
	test_assert(body[len] == '\0');
	protobuf_c_grpc_poll_loop_stop(loop);
}

static void
settle(void)
{
	int i;

	for (i = 0; i < 20; i++)
		protobuf_c_grpc_poll_loop_run_once(loop, 5);
}

static Got
fetch(const ProtobufCGrpcHttp1Options *o, const char *method, const char *url,
      const ProtobufCGrpcHeader *h, size_t nh, const char *body)
{
	ProtobufCGrpcHttp1Request r = { sizeof r };
	static Got g;

	memset(&g, 0, sizeof g);
	r.method = method;
	r.url = url;
	r.headers = h;
	r.n_headers = nh;
	r.body = body;
	r.body_len = body != NULL ? strlen(body) : 0;
	test_assert(protobuf_c_grpc_http1_request(o, &r, got_done, &g) == 0);
	test_assert(g.calls == 0);		/* never from inside the call */
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(g.calls == 1);
	settle();				/* let the connection close */
	test_assert(g.calls == 1);
	return g;
}

static void
test_plain(void)
{
	char big[1200 + 64];
	const Script sc[] = {
		{ "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false },
		{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
		  "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", false },
		{ "HTTP/1.0 404 Not Found\r\n\r\nbody until close", true },
		{ "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n"
		  "Content-Length: 2\r\n\r\nok", false },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", false },	/* HEAD */
		{ big, true },							/* too large */
		{ "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", true },	/* truncated */
		{ "garbage garbage\r\n\r\n", true },
		{ "", false, true },						/* silent */
	};
	ProtobufCGrpcHttp1Options o = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcHeader hs[] = { { "X-Test", "yes" }, { "Authorization", "Bearer t" } };
	void *listener;
	unsigned port;
	char url[100];
	Got g;

	{
		size_t n = (size_t) snprintf(big, sizeof big,
			"HTTP/1.1 200 OK\r\nContent-Length: 1200\r\n\r\n");

		memset(big + n, 'x', 1200);
		big[n + 1200] = '\0';
	}
	port = serve(sc, sizeof sc / sizeof sc[0], NULL, &listener);
	o.io = io;
	o.max_response_bytes = 1000;
	o.timeout_ms = 300;
	snprintf(url, sizeof url, "http://127.0.0.1:%u/a/b?c=d%%20e#frag", port);

	g = fetch(&o, "GET", url, hs, 2, NULL);
	test_assert(g.status == 200 && strcmp(g.body, "hello") == 0);
	test_assert(strncmp(seen[0], "GET /a/b?c=d%20e HTTP/1.1\r\n", 27) == 0);
	test_assert(strstr(seen[0], "Host: 127.0.0.1:") != NULL);
	test_assert(strstr(seen[0], "Connection: close\r\n") != NULL);
	test_assert(strstr(seen[0], "X-Test: yes\r\n") != NULL);
	test_assert(strstr(seen[0], "Authorization: Bearer t\r\n") != NULL);
	test_assert(strcasestr(seen[0], "content-length") == NULL);

	g = fetch(&o, "POST", url, NULL, 0, "a=b&c=d");	/* chunked answer */
	test_assert(g.status == 200 && strcmp(g.body, "abcde") == 0);
	test_assert(strncmp(seen[1], "POST /a/b", 9) == 0);
	test_assert(strstr(seen[1], "Content-Length: 7\r\n\r\na=b&c=d") != NULL);

	g = fetch(&o, "GET", url, NULL, 0, NULL);		/* delimited by close */
	test_assert(g.status == 404 && strcmp(g.body, "body until close") == 0);

	g = fetch(&o, "POST", url, NULL, 0, "x");		/* 100, then the answer */
	test_assert(g.status == 201 && strcmp(g.body, "ok") == 0);

	g = fetch(&o, "HEAD", url, NULL, 0, NULL);
	test_assert(g.status == 200 && g.len == 0);

	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 0 && strstr(g.body, "too large") != NULL);
	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 0 && strstr(g.body, "closed") != NULL);
	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 0);
	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 0 && strcmp(g.body, "timed out") == 0);

	io->unlisten(io, listener);
	settle();
}

static void
test_refused_and_bad_requests(void)
{
	ProtobufCGrpcHttp1Options o = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcHttp1Request r = { sizeof r };
	char url[100];
	Got g;
	ProtobufCGrpcHeader bad1 = { "X-A", "a\r\nInjected: 1" };
	ProtobufCGrpcHeader bad2 = { "X A", "a" };
	ProtobufCGrpcHeader bad3 = { "Content-Length", "5" };

	o.io = io;
	snprintf(url, sizeof url, "http://127.0.0.1:%u/", test_free_port());
	g = fetch(&o, "GET", url, NULL, 0, NULL);		/* nobody listens */
	test_assert(g.status == 0);

	r.url = "http://127.0.0.1:1/";
	r.n_headers = 1;
	r.headers = &bad1;
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.headers = &bad2;
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.headers = &bad3;
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.n_headers = 0;
	r.method = "GET /x HTTP/1.1\r\nX:";
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.method = NULL;
	r.url = "http://127.0.0.1:1/ x";			/* a space in the target */
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.url = "http://user@127.0.0.1/";			/* userinfo */
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.url = "ftp://127.0.0.1/";
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
	r.url = "https://127.0.0.1:1/";			/* no TLS system */
	test_assert(protobuf_c_grpc_http1_request(&o, &r, got_done, &g) == -1);
}

static void
test_tls(void)
{
	static const Script sc[] = {
		{ "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure", false },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure", false },
	};
	ProtobufCGrpcHttp1Options o = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcSecureTransportSystem *ssts = test_tls_new_server();
	void *listener;
	unsigned port;
	char url[100];
	Got g;

	port = serve(sc, 2, ssts, &listener);
	o.io = io;
	o.timeout_ms = 2000;
	o.secure_transport = test_tls_new_client(1);	/* trusts the server */
	if (o.secure_transport->ref != NULL)
		o.secure_transport->ref(o.secure_transport);
	snprintf(url, sizeof url, "https://localhost:%u/secure", port);
	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 200 && strcmp(g.body, "secure") == 0);
	test_assert(strncmp(seen[0], "GET /secure HTTP/1.1\r\nHost: localhost:", 38) == 0);

	/* a client that does not trust the server's certificate */
	if (o.secure_transport->destroy != NULL)
		o.secure_transport->destroy(o.secure_transport);
	o.secure_transport = test_tls_new_client(0);
	if (o.secure_transport->ref != NULL)
		o.secure_transport->ref(o.secure_transport);
	g = fetch(&o, "GET", url, NULL, 0, NULL);
	test_assert(g.status == 0);
	if (o.secure_transport->destroy != NULL)
		o.secure_transport->destroy(o.secure_transport);
	io->unlisten(io, listener);
	settle();
	if (ssts->ref != NULL && ssts->destroy != NULL) {
		ssts->ref(ssts);
		ssts->destroy(ssts);
	}
}

/* ---- OAuth credentials on this client ---- */

static void
cred_done(void *data, ProtobufCErrorCode status, const char *message,
	  const ProtobufCGrpcHeader *h, size_t n)
{
	char *out = data;

	(void) message;
	snprintf(out, 200, "%d %s", (int) status, status == 0 && n == 1 ? h[0].value : "");
	protobuf_c_grpc_poll_loop_stop(loop);
}

static void
test_oauth(void)
{
	static const Script sc[] = {
		{ "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
		  "Content-Length: 63\r\n\r\n"
		  "{\"access_token\":\"tok-1\",\"token_type\":\"Bearer\",\"expires_in\":600}", false },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 61\r\n\r\n"
		  "{\"access_token\":\"meta\",\"token_type\":\"Bearer\",\"expires_in\":60}", false },
	};
	ProtobufCGrpcHttp1Options ho = PROTOBUF_C_GRPC_HTTP1_OPTIONS_INIT;
	ProtobufCGrpcOAuthOptions oa = PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	ProtobufCGrpcHeader flavor = { "Metadata-Flavor", "Google" };
	ProtobufCGrpcCallCredentials *c;
	void *listener;
	unsigned port = serve(sc, 2, NULL, &listener);
	char url[100], out[200];

	ho.io = io;
	snprintf(url, sizeof url, "http://127.0.0.1:%u/oauth/token", port);
	oa.grant = PROTOBUF_C_GRPC_OAUTH_CLIENT_CREDENTIALS;
	oa.transport = protobuf_c_grpc_token_transport_new_http1(&ho);
	test_assert(oa.transport != NULL);
	oa.token_url = url;
	oa.allow_insecure_http = true;
	oa.client_id = "svc";
	oa.client_secret = "pw";
	oa.scope = "a b";
	c = protobuf_c_grpc_call_credentials_new_oauth(&oa);
	test_assert(c != NULL);
	c->get(c, io, NULL, cred_done, out);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(strcmp(out, "0 Bearer tok-1") == 0);
	test_assert(strncmp(seen[0], "POST /oauth/token HTTP/1.1\r\n", 28) == 0);
	test_assert(strcasestr(seen[0], "authorization: Basic c3ZjOnB3\r\n") != NULL);
	test_assert(strcasestr(seen[0], "content-type: application/x-www-form-urlencoded\r\n") != NULL);
	test_assert(strstr(seen[0], "\r\n\r\ngrant_type=client_credentials&scope=a%20b") != NULL);
	c->destroy(c);
	settle();

	/* a metadata server: GET, the header, no body */
	oa = (ProtobufCGrpcOAuthOptions) PROTOBUF_C_GRPC_OAUTH_OPTIONS_INIT;
	oa.grant = PROTOBUF_C_GRPC_OAUTH_METADATA_SERVER;
	oa.transport = protobuf_c_grpc_token_transport_new_http1(&ho);
	oa.token_url = url;
	oa.allow_insecure_http = true;
	oa.request_headers = &flavor;
	oa.n_request_headers = 1;
	c = protobuf_c_grpc_call_credentials_new_oauth(&oa);
	test_assert(c != NULL);
	c->get(c, io, NULL, cred_done, out);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(strcmp(out, "0 Bearer meta") == 0);
	test_assert(strncmp(seen[1], "GET /oauth/token HTTP/1.1\r\n", 27) == 0);
	test_assert(strcasestr(seen[1], "metadata-flavor: Google\r\n") != NULL);
	test_assert(strcasestr(seen[1], "content-type") == NULL);
	c->destroy(c);
	settle();
	io->unlisten(io, listener);
	settle();
}

int
main(void)
{
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;

	loop = protobuf_c_grpc_poll_loop_new();
	test_assert(loop != NULL);
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	test_assert(io != NULL);
	if (io->ref != NULL)
		io->ref(io);		/* ours, for the whole run */
	test_plain();
	test_refused_and_bad_requests();
	test_tls();
	test_oauth();
	if (io->destroy != NULL)
		io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);
	puts("http1: ok");
	return 0;
}
