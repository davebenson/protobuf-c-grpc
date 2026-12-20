/* A small HTTP/1.1 client: see protobuf-c-grpc-http1.h. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "llhttp.h"
#include "protobuf-c-grpc/protobuf-c-grpc-http1.h"

#define IO_CHUNK 16384

typedef struct Call Call;
struct Call {
	ProtobufCGrpcIoSystem *io;
	ProtobufCGrpcSecureTransportSystem *sts;
	ProtobufCGrpcSecureTransport *tls;
	void *stream;
	void *connect_handle;
	void *timer;
	bool started;			/* stream_start succeeded: `closed` comes */
	bool closing;
	bool answered;			/* done has been called */
	bool request_sent;
	bool informational;		/* the message being parsed is a 1xx */
	bool head;			/* the answer to a HEAD has no body */

	size_t request_len;
	char *request;			/* the bytes to send */

	llhttp_t parser;
	llhttp_settings_t settings;
	char *body;
	size_t body_len, body_cap, max_bytes;
	size_t total;			/* bytes read, for the limit */
	int status;
	bool complete;

	ProtobufCGrpcHttp1Done done;
	void *done_data;
};

/* ---- finishing ---- */

static void
call_free(Call *c)
{
	if (c->timer != NULL)
		c->io->timer_free(c->io, c->timer);
	if (c->tls != NULL)
		c->tls->vtable->destroy(c->tls);
	/* answers can hold tokens */
	if (c->body != NULL) {
		volatile char *p = c->body;
		size_t i;

		for (i = 0; i < c->body_cap; i++)
			p[i] = 0;
	}
	free(c->body);
	if (c->request != NULL) {
		volatile char *p = c->request;
		size_t i;

		for (i = 0; i < c->request_len; i++)
			p[i] = 0;
	}
	free(c->request);
	/* the references taken in protobuf_c_grpc_http1_request() */
	if (c->sts != NULL && c->sts->ref != NULL && c->sts->destroy != NULL)
		c->sts->destroy(c->sts);
	if (c->io->ref != NULL && c->io->destroy != NULL)
		c->io->destroy(c->io);
	free(c);
}

static void
call_closed(void *data)
{
	call_free(data);
}

static void
call_close(Call *c)
{
	if (c->closing)
		return;
	c->closing = true;
	if (c->timer != NULL)
		c->io->timer_stop(c->io, c->timer);
	if (c->stream == NULL) {		/* still connecting */
		if (c->connect_handle != NULL)
			c->io->cancel_connect(c->io, c->connect_handle);
		call_free(c);
		return;
	}
	c->io->stream_close(c->io, c->stream);
	if (!c->started)
		call_free(c);		/* never started: no callback */
}

static void
call_answer(Call *c, int status, size_t len, const char *body)
{
	if (c->answered)
		return;
	c->answered = true;
	c->done(c->done_data, status, len, body);
}

static void
call_fail(Call *c, const char *why)
{
	call_answer(c, 0, strlen(why), why);
	call_close(c);
}

static void
call_succeed(Call *c)
{
	static const char empty[] = "";

	if (c->body != NULL)
		c->body[c->body_len] = '\0';
	call_answer(c, c->status, c->body_len, c->body != NULL ? c->body : empty);
	call_close(c);
}

/* ---- parsing ---- */

static int
on_headers_complete(llhttp_t *p)
{
	Call *c = p->data;

	c->status = llhttp_get_status_code(p);
	c->informational = c->status >= 100 && c->status < 200 && c->status != 101;
	return c->head && !c->informational ? 1 : 0;	/* 1: no body follows */
}

static int
on_body(llhttp_t *p, const char *at, size_t len)
{
	Call *c = p->data;

	if (c->informational)
		return 0;
	if (c->body_len + len > c->max_bytes) {
		llhttp_set_error_reason(p, "response too large");
		return HPE_USER;
	}
	if (c->body_len + len + 1 > c->body_cap) {
		size_t cap = c->body_cap != 0 ? c->body_cap : 512;
		char *nb;

		while (cap < c->body_len + len + 1)
			cap *= 2;
		nb = malloc(cap);
		if (nb == NULL) {
			llhttp_set_error_reason(p, "out of memory");
			return HPE_USER;
		}
		if (c->body_len > 0)
			memcpy(nb, c->body, c->body_len);
		if (c->body != NULL) {
			volatile char *o = c->body;
			size_t i;

			for (i = 0; i < c->body_cap; i++)
				o[i] = 0;
			free(c->body);
		}
		c->body = nb;
		c->body_cap = cap;
	}
	memcpy(c->body + c->body_len, at, len);
	c->body_len += len;
	return 0;
}

static int
on_message_complete(llhttp_t *p)
{
	Call *c = p->data;

	if (c->informational) {		/* "100 Continue": the real one follows */
		c->informational = false;
		return 0;
	}
	c->complete = true;
	return HPE_PAUSED;		/* we want nothing after it */
}

/* Plaintext of the answer. */
static void
call_parse(Call *c, size_t len, const char *data)
{
	llhttp_errno_t e;

	if (c->closing || c->answered)
		return;
	c->total += len;
	if (c->total > c->max_bytes + 65536) {	/* the headers have some room */
		call_fail(c, "response too large");
		return;
	}
	e = llhttp_execute(&c->parser, data, len);
	if (c->complete) {
		call_succeed(c);
	} else if (e != HPE_OK) {
		const char *r = llhttp_get_error_reason(&c->parser);

		call_fail(c, r != NULL && r[0] != '\0' ? r : "malformed HTTP answer");
	}
}

/* The peer is done sending: a body delimited by the close ends here. */
static void
call_peer_closed(Call *c)
{
	if (c->closing || c->answered)
		return;
	if (llhttp_finish(&c->parser) == HPE_OK && c->status != 0 &&
	    !c->informational) {
		c->complete = true;
		call_succeed(c);
	} else if (c->complete) {
		call_succeed(c);
	} else {
		call_fail(c, "the connection closed before the answer was complete");
	}
}

/* ---- the connection ---- */

/* Send what TLS has to say (handshake, encrypted request) to the network. */
static bool
call_flush_tls(Call *c)
{
	uint8_t buf[IO_CHUNK];
	ssize_t n;

	while ((n = c->tls->vtable->read_ciphertext(c->tls, sizeof buf, buf)) > 0)
		if (c->io->stream_write(c->io, c->stream, (size_t) n, buf) != 0) {
			call_fail(c, "could not write to the connection");
			return false;
		}
	return true;
}

static bool
call_send_request(Call *c)
{
	c->request_sent = true;
	if (c->tls != NULL) {
		if (c->tls->vtable->write_plaintext(c->tls, c->request_len,
						    (const uint8_t *) c->request) < 0) {
			call_fail(c, "TLS failure");
			return false;
		}
		return call_flush_tls(c);
	}
	if (c->io->stream_write(c->io, c->stream, c->request_len,
				(const uint8_t *) c->request) != 0) {
		call_fail(c, "could not write to the connection");
		return false;
	}
	return true;
}

static void
call_received(void *data, size_t len, const uint8_t *bytes)
{
	Call *c = data;
	uint8_t buf[IO_CHUNK];

	if (c->closing)
		return;
	if (c->tls == NULL) {
		call_parse(c, len, (const char *) bytes);
		return;
	}
	if (c->tls->vtable->feed_ciphertext(c->tls, len, bytes) < 0) {
		call_fail(c, "TLS failure");
		return;
	}
	{
		int st = c->tls->vtable->handshake_state(c->tls);

		if (st < 0) {
			call_fail(c, "the TLS handshake failed");
			return;
		}
		if (st == 1 && !c->request_sent) {
			const char *alpn = c->tls->vtable->alpn(c->tls);

			if (alpn != NULL && strcmp(alpn, "http/1.1") != 0) {
				call_fail(c, "the server did not choose HTTP/1.1");
				return;
			}
			if (!call_send_request(c))
				return;
		}
	}
	for (;;) {
		ssize_t n;

		if (!c->request_sent)
			break;
		n = c->tls->vtable->read_plaintext(c->tls, sizeof buf, buf);
		if (n < 0) {		/* closed by the peer, or failed */
			call_peer_closed(c);
			return;
		}
		if (n == 0)
			break;
		call_parse(c, (size_t) n, (const char *) buf);
		if (c->closing)
			return;
	}
	call_flush_tls(c);		/* handshake messages, alerts */
}

static void
call_eof(void *data, int error)
{
	Call *c = data;

	if (c->closing)
		return;
	if (error != 0)
		call_fail(c, "the connection failed");
	else
		call_peer_closed(c);
	call_close(c);
}

static void
call_timeout(void *data)
{
	Call *c = data;

	if (!c->closing)
		call_fail(c, "timed out");
}

static void
call_connected(void *data, void *stream, int error)
{
	Call *c = data;
	ProtobufCGrpcIoHandler h;

	c->connect_handle = NULL;
	if (error != 0 || stream == NULL) {
		call_answer(c, 0, 17, "could not connect");
		c->closing = true;
		call_free(c);
		return;
	}
	c->stream = stream;
	h.received = call_received;
	h.eof = call_eof;
	h.closed = call_closed;
	h.data = c;
	if (c->io->stream_start(c->io, stream, &h) != 0) {
		call_answer(c, 0, 28, "could not use the connection");
		c->started = false;
		call_close(c);
		return;
	}
	c->started = true;
	if (c->tls != NULL) {
		if (!call_flush_tls(c))		/* the hello */
			return;
	} else {
		call_send_request(c);
	}
}

/* ---- the request ---- */

typedef struct {
	char host[256];			/* without brackets */
	char hostport[300];		/* as the Host header has it */
	unsigned port;
	bool https;
	const char *path;		/* begins with '/' */
} Url;

static bool
clean(const char *s, bool allow_space)
{
	for (; *s != '\0'; s++) {
		unsigned char ch = (unsigned char) *s;

		if (ch < 0x20 || ch == 0x7f || (ch == ' ' && !allow_space))
			return false;
	}
	return true;
}

static bool
parse_url(const char *u, Url *out, char **path_copy)
{
	const char *p, *auth, *end;
	size_t hl;
	bool v6 = false;

	if (strncmp(u, "https://", 8) == 0) {
		out->https = true;
		p = u + 8;
	} else if (strncmp(u, "http://", 7) == 0) {
		out->https = false;
		p = u + 7;
	} else {
		return false;
	}
	if (!clean(u, false))
		return false;
	auth = p;
	end = auth + strcspn(auth, "/?#");
	if (memchr(auth, '@', (size_t) (end - auth)) != NULL)
		return false;			/* no userinfo */
	if (*auth == '[') {
		const char *rb = memchr(auth, ']', (size_t) (end - auth));

		if (rb == NULL)
			return false;
		hl = (size_t) (rb - auth - 1);
		if (hl == 0 || hl >= sizeof out->host)
			return false;
		memcpy(out->host, auth + 1, hl);
		v6 = true;
		p = rb + 1;
	} else {
		const char *colon = memchr(auth, ':', (size_t) (end - auth));

		hl = (size_t) ((colon != NULL ? colon : end) - auth);
		if (hl == 0 || hl >= sizeof out->host)
			return false;
		memcpy(out->host, auth, hl);
		p = auth + hl;
	}
	out->host[hl] = '\0';
	out->port = out->https ? 443 : 80;
	if (p < end) {
		char *ep;
		unsigned long v;

		if (*p != ':')
			return false;
		v = strtoul(p + 1, &ep, 10);
		if (ep == p + 1 || ep != end || v == 0 || v > 65535)
			return false;
		out->port = (unsigned) v;
	}
	if (out->port == (out->https ? 443u : 80u))
		snprintf(out->hostport, sizeof out->hostport, v6 ? "[%s]" : "%s", out->host);
	else
		snprintf(out->hostport, sizeof out->hostport,
			 v6 ? "[%s]:%u" : "%s:%u", out->host, out->port);
	/* the path, without any fragment; empty means "/" */
	{
		const char *frag = strchr(end, '#');
		size_t n = frag != NULL ? (size_t) (frag - end) : strlen(end);
		char *pc = malloc(n + 2);

		if (pc == NULL)
			return false;
		if (n == 0 || *end == '?') {
			pc[0] = '/';
			memcpy(pc + 1, end, n);
			pc[n + 1] = '\0';
		} else {
			memcpy(pc, end, n);
			pc[n] = '\0';
		}
		*path_copy = pc;
		out->path = pc;
	}
	return true;
}

static bool
valid_method(const char *m)
{
	if (*m == '\0')
		return false;
	for (; *m != '\0'; m++)
		if (!isupper((unsigned char) *m))
			return false;
	return true;
}

static bool
valid_header(const ProtobufCGrpcHeader *h)
{
	const char *n;

	if (h->name == NULL || h->value == NULL || h->name[0] == '\0')
		return false;
	for (n = h->name; *n != '\0'; n++)
		if (!isalnum((unsigned char) *n) && strchr("!#$%&'*+-.^_`|~", *n) == NULL)
			return false;
	return clean(h->value, true);
}

static bool
is_reserved(const char *name)
{
	static const char *const r[] = { "host", "connection", "content-length",
					 "user-agent", "transfer-encoding" };
	size_t i;

	for (i = 0; i < sizeof r / sizeof r[0]; i++)
		if (strcasecmp(name, r[i]) == 0)
			return true;
	return false;
}

int
protobuf_c_grpc_http1_request(const ProtobufCGrpcHttp1Options *options,
			       const ProtobufCGrpcHttp1Request *request,
			       ProtobufCGrpcHttp1Done done, void *done_data)
{
	ProtobufCGrpcHttp1Options o;
	ProtobufCGrpcHttp1Request r;
	const char *method;
	Url url;
	char *path = NULL;
	Call *c = NULL;
	size_t i, cap;
	char *q;
	bool has_body;

	if (done == NULL || options == NULL || request == NULL ||
	    protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0 ||
	    protobuf_c_grpc_options_copy(&r, sizeof r, request) != 0 ||
	    o.io == NULL || o.io->connect == NULL || r.url == NULL ||
	    (r.n_headers > 0 && r.headers == NULL) ||
	    (r.body_len > 0 && r.body == NULL))
		return -1;
	method = r.method != NULL ? r.method : "GET";
	if (!valid_method(method) || !parse_url(r.url, &url, &path))
		return -1;
	/* the server must be asked for HTTP/1.1: a session that can only offer
	 * "h2" would be answered in HTTP/2 */
	if (url.https && (o.secure_transport == NULL ||
			  o.secure_transport->new_client_alpn == NULL))
		goto fail;
	for (i = 0; i < r.n_headers; i++)
		if (!valid_header(&r.headers[i]) || is_reserved(r.headers[i].name))
			goto fail;
	if (!clean(path, false))
		goto fail;

	c = calloc(1, sizeof(*c));
	if (c == NULL)
		goto fail;
	has_body = r.body_len > 0 || strcmp(method, "POST") == 0 ||
		   strcmp(method, "PUT") == 0 || strcmp(method, "PATCH") == 0;
	cap = strlen(method) + strlen(path) + strlen(url.hostport) + 160 + r.body_len;
	for (i = 0; i < r.n_headers; i++)
		cap += strlen(r.headers[i].name) + strlen(r.headers[i].value) + 4;
	c->request = malloc(cap);
	if (c->request == NULL)
		goto fail;
	q = c->request;
	q += sprintf(q, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
			"User-Agent: protobuf-c-grpc\r\n", method, path, url.hostport);
	for (i = 0; i < r.n_headers; i++)
		q += sprintf(q, "%s: %s\r\n", r.headers[i].name, r.headers[i].value);
	if (has_body)
		q += sprintf(q, "Content-Length: %zu\r\n", r.body_len);
	q += sprintf(q, "\r\n");
	if (r.body_len > 0) {
		memcpy(q, r.body, r.body_len);
		q += r.body_len;
	}
	c->request_len = (size_t) (q - c->request);

	c->io = o.io;
	c->sts = url.https ? o.secure_transport : NULL;
	c->max_bytes = o.max_response_bytes != 0 ? o.max_response_bytes : 1024 * 1024;
	c->done = done;
	c->done_data = done_data;
	llhttp_settings_init(&c->settings);
	c->settings.on_headers_complete = on_headers_complete;
	c->settings.on_body = on_body;
	c->settings.on_message_complete = on_message_complete;
	llhttp_init(&c->parser, HTTP_RESPONSE, &c->settings);
	c->parser.data = c;
	c->head = strcmp(method, "HEAD") == 0;

	if (c->tls == NULL && url.https) {
		c->tls = o.secure_transport->new_client_alpn(o.secure_transport,
							     url.host, "http/1.1");
		if (c->tls == NULL)
			goto fail;
	}
	c->timer = c->io->timer_new(c->io, call_timeout, c);
	if (c->timer == NULL)
		goto fail;
	if (c->io->connect(c->io, url.host, url.port, call_connected, c,
			   &c->connect_handle) != 0)
		goto fail;
	/* it runs: reference the systems for as long as it does */
	if (c->io->ref != NULL)
		c->io->ref(c->io);
	if (c->sts != NULL && c->sts->ref != NULL)
		c->sts->ref(c->sts);	/* (a system without `ref` must outlive us) */
	c->io->timer_start(c->io, c->timer, o.timeout_ms != 0 ? o.timeout_ms : 10000);
	free(path);
	return 0;
fail:
	free(path);
	if (c != NULL) {
		if (c->timer != NULL)
			c->io->timer_free(c->io, c->timer);
		if (c->tls != NULL)
			c->tls->vtable->destroy(c->tls);
		free(c->request);
		free(c);
	}
	return -1;
}
