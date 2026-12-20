/*
 * The HTTP/1.1 side of a server that was asked for it (ProtobufCGrpcServerOptions::http1):
 * a request is a call of a unary method, with a protobuf or a JSON body.
 *
 * It is not a second implementation of calls. A connection that turns out to speak
 * HTTP/1.1 gets a client connection of its own, in memory, whose other end is the
 * server connection that the pump made for it; each request becomes a call made on the
 * client end, and what comes back is written as the HTTP response. So the call, as the
 * server sees it, is a gRPC one: authentication, validators, observers, deadlines, the
 * peer, protobuf_c_grpc_current_call() all work as they do for gRPC.
 *
 * The parser is strict, because it faces the network: CRLF line ends only, no folded
 * headers, one framing for the body, sizes that are limited, and it answers one request at a
 * time (a pipelined one waits).
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-conn.h"
#include "protobuf-c-json.h"

#define MAX_HEAD 16384			/* request line and headers */
#define MAX_HEADERS 100
#define MAX_TARGET 2048
#define MAX_TRAILERS 8192
#define DEFAULT_MAX_BODY ((size_t) 4 << 20)
#define REQUEST_TIMEOUT_NS ((uint64_t) 60 * 1000000000u)	/* from its first byte to its last */
#define IDLE_TIMEOUT_NS ((uint64_t) 120 * 1000000000u)		/* between requests */
#define LINGER_NS ((uint64_t) 250 * 1000000u)	/* after a response that closes, for it to go out */

typedef enum { CT_NONE = 0, CT_JSON, CT_PROTO } Encoding;

typedef struct {
	char *name;			/* lower case */
	char *value;
} Header;

typedef enum { ST_HEAD, ST_BODY, ST_BUSY } State;
typedef enum { CH_SIZE, CH_DATA, CH_CRLF, CH_TRAILER } ChunkState;

typedef struct {
	char *method;
	char *target;
	bool http10;
	size_t n_headers;
	Header *headers;
	bool keep_alive;
	bool expect_continue;
	bool chunked;
	size_t content_length;
	uint8_t *body;
	size_t body_len, body_cap;
	ChunkState chunk;
	size_t chunk_left;
	size_t trailer_bytes;
	bool continue_sent;
} Request;

struct Gateway {
	ConnPump *pump;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcConn *cc;		/* the client end of the loopback */
	size_t n_handles;
	ProtobufCAsyncSvc **handles;	/* of the client end, by service index */
	uint8_t *in;			/* received, not yet parsed */
	size_t in_len, in_cap;
	uint8_t *out;			/* to send */
	size_t out_len, out_off, out_cap;
	State state;
	Request req;
	Encoding resp_enc;		/* of the call that is running */
	bool resp_keep_alive;
	bool in_shuttle;
	bool resume;			/* a response was written: go on with the next request */
	bool closing;			/* being freed: ignore what completes */
	bool close_after;		/* close once what is queued is sent */
	uint64_t req_start_ns;		/* of the request that is being received; 0: none */
	uint64_t idle_since_ns;
	uint64_t linger_until_ns;	/* 0: not yet */
};

static uint64_t
now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec;
}

/* ------------------------------------------------------------------ */
/* buffers */

static bool
buf_reserve(uint8_t **buf, size_t *cap, size_t need)
{
	uint8_t *nb;
	size_t nc;

	if (need <= *cap)
		return true;
	nc = *cap ? *cap : 1024;
	while (nc < need) {
		if (nc > SIZE_MAX / 2)
			return false;
		nc *= 2;
	}
	nb = realloc(*buf, nc);
	if (nb == NULL)
		return false;
	*buf = nb;
	*cap = nc;
	return true;
}

static bool
out_append(Gateway *g, size_t len, const void *data)
{
	if (!buf_reserve(&g->out, &g->out_cap, g->out_len + len))
		return false;
	memcpy(g->out + g->out_len, data, len);
	g->out_len += len;
	return true;
}

static bool
out_str(Gateway *g, const char *s)
{
	return out_append(g, strlen(s), s);
}

/* ------------------------------------------------------------------ */
/* statuses */

static const char *
reason_phrase(int status)
{
	switch (status) {
	case 100: return "Continue";
	case 200: return "OK";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 406: return "Not Acceptable";
	case 408: return "Request Timeout";
	case 409: return "Conflict";
	case 411: return "Length Required";
	case 413: return "Content Too Large";
	case 414: return "URI Too Long";
	case 415: return "Unsupported Media Type";
	case 429: return "Too Many Requests";
	case 431: return "Request Header Fields Too Large";
	case 499: return "Client Closed Request";
	case 500: return "Internal Server Error";
	case 501: return "Not Implemented";
	case 503: return "Service Unavailable";
	case 504: return "Gateway Timeout";
	case 505: return "HTTP Version Not Supported";
	default: return "Error";
	}
}

/* The HTTP status and the name of a code, as Connect has them. */
static int
http_status_of(int code)
{
	switch (code) {
	case PROTOBUF_C_ERROR_CANCELLED: return 499;
	case PROTOBUF_C_ERROR_INVALID_ARGUMENT: return 400;
	case PROTOBUF_C_ERROR_DEADLINE_EXCEEDED: return 504;
	case PROTOBUF_C_ERROR_NOT_FOUND: return 404;
	case PROTOBUF_C_ERROR_ALREADY_EXISTS: return 409;
	case PROTOBUF_C_ERROR_PERMISSION_DENIED: return 403;
	case PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED: return 429;
	case PROTOBUF_C_ERROR_FAILED_PRECONDITION: return 400;
	case PROTOBUF_C_ERROR_ABORTED: return 409;
	case PROTOBUF_C_ERROR_OUT_OF_RANGE: return 400;
	case PROTOBUF_C_ERROR_UNIMPLEMENTED: return 501;
	case PROTOBUF_C_ERROR_UNAVAILABLE: return 503;
	case PROTOBUF_C_ERROR_UNAUTHENTICATED: return 401;
	default: return 500;
	}
}

static const char *
code_name(int code)
{
	static const char *const names[] = {
		"ok", "canceled", "unknown", "invalid_argument", "deadline_exceeded", "not_found",
		"already_exists", "permission_denied", "resource_exhausted", "failed_precondition",
		"aborted", "out_of_range", "unimplemented", "internal", "unavailable", "data_loss",
		"unauthenticated"
	};

	return code >= 1 && code <= 16 ? names[code] : "unknown";
}

/* ------------------------------------------------------------------ */
/* responses */

static void
http_date(size_t n, char *out)
{
	static const char *const days[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
	static const char *const months[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
					      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	time_t t = time(NULL);
	struct tm tm;

	gmtime_r(&t, &tm);
	snprintf(out, n, "%s, %02d %s %04d %02d:%02d:%02d GMT", days[tm.tm_wday], tm.tm_mday,
		 months[tm.tm_mon], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* Queue a response. `keep_alive` false closes the connection after it. */
static void
send_response(Gateway *g, int status, const char *content_type, size_t len, const void *body,
	      const char *extra, bool keep_alive)
{
	char head[512], date[40], ctype[96];

	http_date(sizeof date, date);
	ctype[0] = 0;
	if (content_type != NULL)
		snprintf(ctype, sizeof ctype, "Content-Type: %s\r\n", content_type);
	snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\nDate: %s\r\n%sContent-Length: %zu\r\n%s%s\r\n",
		 status, reason_phrase(status), date, ctype, len,
		 keep_alive ? "" : "Connection: close\r\n", extra != NULL ? extra : "");
	if (!out_str(g, head) ||
	    (!(g->req.method != NULL && strcmp(g->req.method, "HEAD") == 0) &&
	     !out_append(g, len, body))) {
		g->close_after = true;		/* out of memory: nothing more can be said */
		return;
	}
	if (!keep_alive)
		g->close_after = true;
}

/* true if every byte of `s` that is not ASCII is part of a UTF-8 sequence */
static bool
utf8_ok(const char *s)
{
	const unsigned char *p = (const unsigned char *) s;

	while (*p != 0) {
		unsigned need;
		uint32_t cp;

		if (*p < 0x80) {
			p++;
			continue;
		}
		if (*p >= 0xc2 && *p <= 0xdf) {
			need = 1;
			cp = *p & 0x1f;
		} else if (*p >= 0xe0 && *p <= 0xef) {
			need = 2;
			cp = *p & 0x0f;
		} else if (*p >= 0xf0 && *p <= 0xf4) {
			need = 3;
			cp = *p & 0x07;
		} else {
			return false;
		}
		p++;
		while (need-- > 0) {
			if ((*p & 0xc0) != 0x80)
				return false;
			cp = (cp << 6) | (*p & 0x3f);
			p++;
		}
		if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
			return false;
	}
	return true;
}

/* {"code": "...", "message": "..."} */
static void
send_error(Gateway *g, int code, int http_status, const char *message, bool keep_alive,
	   const char *extra)
{
	uint8_t pad[256];
	ProtobufCBufferSimple b = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);
	const char *m = message != NULL ? message : "";
	bool ascii_only = !utf8_ok(m);
	char tmp[8];

	protobuf_c_buffer_simple_append(&b.base, 9, (const uint8_t *) "{\"code\":\"");
	protobuf_c_buffer_simple_append(&b.base, strlen(code_name(code)), (const uint8_t *) code_name(code));
	protobuf_c_buffer_simple_append(&b.base, 13, (const uint8_t *) "\",\"message\":\"");
	for (; *m != 0; m++) {
		unsigned char ch = (unsigned char) *m;

		if (ch == '"' || ch == '\\') {
			tmp[0] = '\\';
			tmp[1] = (char) ch;
			protobuf_c_buffer_simple_append(&b.base, 2, (const uint8_t *) tmp);
		} else if (ch < 0x20 || ch == 0x7f) {
			snprintf(tmp, sizeof tmp, "\\u%04x", ch);
			protobuf_c_buffer_simple_append(&b.base, 6, (const uint8_t *) tmp);
		} else if (ch >= 0x80 && ascii_only) {
			tmp[0] = '?';
			protobuf_c_buffer_simple_append(&b.base, 1, (const uint8_t *) tmp);
		} else {
			protobuf_c_buffer_simple_append(&b.base, 1, &ch);
		}
	}
	protobuf_c_buffer_simple_append(&b.base, 2, (const uint8_t *) "\"}");
	send_response(g, http_status, "application/json", b.len, b.data, extra, keep_alive);
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&b);
}

/* ------------------------------------------------------------------ */
/* the request */

static void
request_clear(Request *r)
{
	size_t i;

	for (i = 0; i < r->n_headers; i++) {
		free(r->headers[i].name);
		free(r->headers[i].value);
	}
	free(r->headers);
	free(r->method);
	free(r->target);
	free(r->body);
	memset(r, 0, sizeof *r);
}

static const char *
header_get(const Request *r, const char *name)
{
	size_t i;

	for (i = 0; i < r->n_headers; i++)
		if (strcmp(r->headers[i].name, name) == 0)
			return r->headers[i].value;
	return NULL;
}

static size_t
header_count(const Request *r, const char *name)
{
	size_t i, n = 0;

	for (i = 0; i < r->n_headers; i++)
		if (strcmp(r->headers[i].name, name) == 0)
			n++;
	return n;
}

static bool
is_token_char(unsigned char c)
{
	return isalnum(c) || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

/* does the comma-separated list `v` have `token` (case-insensitively)? */
static bool
list_has(const char *v, const char *token)
{
	size_t n = strlen(token);

	while (*v != 0) {
		const char *e;

		while (*v == ' ' || *v == '\t' || *v == ',')
			v++;
		e = v;
		while (*e != 0 && *e != ',')
			e++;
		{
			const char *t = e;

			while (t > v && (t[-1] == ' ' || t[-1] == '\t'))
				t--;
			if ((size_t) (t - v) == n && strncasecmp(v, token, n) == 0)
				return true;
		}
		v = e;
	}
	return false;
}

/* the media type of a Content-Type or Accept item: lower case, no parameters */
static Encoding
encoding_of(size_t len, const char *start)
{
	char t[64];
	size_t i, n = 0;

	while (len > 0 && (*start == ' ' || *start == '\t')) {
		start++;
		len--;
	}
	for (i = 0; i < len && start[i] != ';' && start[i] != ' ' && start[i] != '\t'; i++) {
		if (n + 1 >= sizeof t)
			return CT_NONE;
		t[n++] = (char) tolower((unsigned char) start[i]);
	}
	t[n] = 0;
	if (strcmp(t, "application/json") == 0)
		return CT_JSON;
	if (strcmp(t, "application/x-protobuf") == 0 || strcmp(t, "application/protobuf") == 0 ||
	    strcmp(t, "application/proto") == 0 || strcmp(t, "application/vnd.google.protobuf") == 0)
		return CT_PROTO;
	return CT_NONE;
}

/* What `Accept` asks for, given what the request was in: CT_NONE if it takes nothing
 * that we have. The highest q wins, then the first listed; a wildcard means `fallback`. */
static Encoding
choose_response(const char *accept, Encoding fallback)
{
	Encoding best = CT_NONE;
	int best_q = -1;
	const char *v = accept;

	if (accept == NULL || accept[0] == 0)
		return fallback;
	while (*v != 0) {
		const char *e = v, *semi;
		Encoding enc;
		int q = 1000;			/* in thousandths */

		while (*e != 0 && *e != ',')
			e++;
		semi = memchr(v, ';', (size_t) (e - v));
		if (semi != NULL) {
			const char *qp = semi;

			while (qp < e && !(qp[0] == 'q' || qp[0] == 'Q'))
				qp++;
			if (qp < e && qp + 1 < e && qp[1] == '=') {
				int whole = qp[2] - '0', frac = 0, digits = 0;
				const char *d = qp + 3;

				if (whole < 0 || whole > 1) {
					q = 0;
				} else {
					if (d < e && *d == '.')
						for (d++; d < e && digits < 3 && isdigit((unsigned char) *d); d++, digits++)
							frac = frac * 10 + (*d - '0');
					while (digits++ < 3)
						frac *= 10;
					q = whole * 1000 + frac;
				}
			}
		}
		{
			size_t n = (size_t) ((semi != NULL ? semi : e) - v);
			const char *s = v;

			while (n > 0 && (*s == ' ' || *s == '\t')) {
				s++;
				n--;
			}
			while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
				n--;
			if ((n == 3 && memcmp(s, "*/*", 3) == 0) ||
			    (n == 13 && strncasecmp(s, "application/*", 13) == 0))
				enc = fallback;
			else
				enc = encoding_of(n, s);
		}
		if (enc != CT_NONE && q > 0 && q > best_q) {
			best = enc;
			best_q = q;
		}
		v = *e == ',' ? e + 1 : e;
	}
	return best;
}

/* `grpc-timeout`: up to 8 digits and a unit; milliseconds, rounded up. -1: malformed. */
static int64_t
parse_grpc_timeout(const char *v)
{
	uint64_t n = 0, ms;
	size_t i = 0;

	while (i < 8 && isdigit((unsigned char) v[i]))
		n = n * 10 + (uint64_t) (v[i++] - '0');
	if (i == 0 || v[i] == 0 || v[i + 1] != 0)
		return -1;
	switch (v[i]) {
	case 'H': ms = n * 3600000u; break;
	case 'M': ms = n * 60000u; break;
	case 'S': ms = n * 1000u; break;
	case 'm': ms = n; break;
	case 'u': ms = (n + 999) / 1000; break;
	case 'n': ms = (n + 999999) / 1000000; break;
	default: return -1;
	}
	return (int64_t) (ms == 0 ? 1 : ms);
}

static size_t
max_body(const Gateway *g)
{
	size_t m = g->server != NULL ? g->server->conn_options.max_message_size : 0;

	return m != 0 ? m : DEFAULT_MAX_BODY;
}

/* ------------------------------------------------------------------ */
/* parsing */

enum { P_MORE = 0, P_OK = 1, P_ERROR = -1 };

typedef struct {
	int http;			/* status to answer with, on P_ERROR */
	const char *why;
} ParseError;

static int
fail(ParseError *e, int http, const char *why)
{
	e->http = http;
	e->why = why;
	return P_ERROR;
}

static bool
add_header(Request *r, char *name, char *value)
{
	Header *nh = realloc(r->headers, (r->n_headers + 1) * sizeof *nh);

	if (nh == NULL)
		return false;
	r->headers = nh;
	nh[r->n_headers].name = name;
	nh[r->n_headers].value = value;
	r->n_headers++;
	return true;
}

static int
parse_request_line(Request *r, size_t len, const char *line, ParseError *e)
{
	const char *sp1 = memchr(line, ' ', len), *sp2;
	size_t i;

	if (sp1 == NULL || sp1 == line)
		return fail(e, 400, "malformed request line");
	sp2 = memchr(sp1 + 1, ' ', len - (size_t) (sp1 + 1 - line));
	if (sp2 == NULL || sp2 == sp1 + 1)
		return fail(e, 400, "malformed request line");
	if (sp1 - line > 16)
		return fail(e, 501, "method too long");
	for (i = 0; i < (size_t) (sp1 - line); i++)
		if (!is_token_char((unsigned char) line[i]))
			return fail(e, 400, "malformed method");
	if ((size_t) (sp2 - sp1 - 1) > MAX_TARGET)
		return fail(e, 414, "request target too long");
	for (i = 0; i < (size_t) (sp2 - sp1 - 1); i++) {
		unsigned char c = (unsigned char) sp1[1 + i];

		if (c <= ' ' || c == 0x7f)
			return fail(e, 400, "malformed request target");
	}
	if (sp1[1] != '/' && !(sp2 - sp1 == 2 && sp1[1] == '*'))
		return fail(e, 400, "malformed request target");
	if (len - (size_t) (sp2 + 1 - line) != 8 || memcmp(sp2 + 1, "HTTP/1.", 7) != 0 ||
	    (sp2[8] != '0' && sp2[8] != '1'))
		return fail(e, 505, "HTTP version not supported");
	r->http10 = sp2[8] == '0';
	r->method = strndup(line, (size_t) (sp1 - line));
	r->target = strndup(sp1 + 1, (size_t) (sp2 - sp1 - 1));
	if (r->method == NULL || r->target == NULL)
		return fail(e, 500, "out of memory");
	return P_OK;
}

static int
parse_header_line(Request *r, size_t len, const char *line, ParseError *e)
{
	const char *colon = memchr(line, ':', len);
	const char *v, *ve;
	char *name, *value;
	size_t i, nlen;

	if (line[0] == ' ' || line[0] == '\t')
		return fail(e, 400, "folded header");
	if (colon == NULL || colon == line)
		return fail(e, 400, "malformed header");
	nlen = (size_t) (colon - line);
	for (i = 0; i < nlen; i++)
		if (!is_token_char((unsigned char) line[i]))
			return fail(e, 400, "malformed header name");
	v = colon + 1;
	ve = line + len;
	while (v < ve && (*v == ' ' || *v == '\t'))
		v++;
	while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
		ve--;
	for (i = 0; i < (size_t) (ve - v); i++) {
		unsigned char c = (unsigned char) v[i];

		if ((c < 0x20 && c != '\t') || c == 0x7f)
			return fail(e, 400, "malformed header value");
	}
	if (r->n_headers >= MAX_HEADERS)
		return fail(e, 431, "too many headers");
	name = strndup(line, nlen);
	value = strndup(v, (size_t) (ve - v));
	if (name == NULL || value == NULL || !add_header(r, name, value)) {
		free(name);
		free(value);
		return fail(e, 500, "out of memory");
	}
	for (i = 0; name[i] != 0; i++)
		name[i] = (char) tolower((unsigned char) name[i]);
	return P_OK;
}

/* The framing of the body, from the headers. */
static int
decide_framing(Gateway *g, Request *r, ParseError *e)
{
	const char *te = header_get(r, "transfer-encoding");
	const char *cl = header_get(r, "content-length");
	const char *conn = header_get(r, "connection");
	const char *ex = header_get(r, "expect");
	size_t i;

	if (header_count(r, "transfer-encoding") > 1 || header_count(r, "content-length") > 1)
		return fail(e, 400, "repeated framing header");
	if (te != NULL) {
		if (cl != NULL)
			return fail(e, 400, "both Transfer-Encoding and Content-Length");
		if (r->http10 || strcasecmp(te, "chunked") != 0)
			return fail(e, 501, "unsupported Transfer-Encoding");
		r->chunked = true;
	} else if (cl != NULL) {
		uint64_t n = 0;

		if (cl[0] == 0)
			return fail(e, 400, "bad Content-Length");
		for (i = 0; cl[i] != 0; i++) {
			if (!isdigit((unsigned char) cl[i]) || i >= 18)
				return fail(e, 400, "bad Content-Length");
			n = n * 10 + (uint64_t) (cl[i] - '0');
		}
		if (n > max_body(g))
			return fail(e, 413, "request body too large");
		r->content_length = (size_t) n;
	}
	r->keep_alive = r->http10 ? (conn != NULL && list_has(conn, "keep-alive"))
				  : !(conn != NULL && list_has(conn, "close"));
	if (ex != NULL) {
		if (strcasecmp(ex, "100-continue") == 0)
			r->expect_continue = !r->http10;
		else
			return fail(e, 400, "unsupported Expect");
	}
	return P_OK;
}

/* Take the head of a request from the input. */
static int
parse_head(Gateway *g, ParseError *e)
{
	size_t start = 0, end, pos, line_start;
	Request *r = &g->req;
	bool first = true;

	while (start < g->in_len && (g->in[start] == '\r' || g->in[start] == '\n'))
		start++;			/* empty lines before a request are allowed */
	for (end = start; end + 3 < g->in_len; end++)
		if (g->in[end] == '\r' && g->in[end + 1] == '\n' && g->in[end + 2] == '\r' &&
		    g->in[end + 3] == '\n')
			break;
	/* only CRLF ends a line: a bare LF or CR is refused as soon as it is seen, not when
	 * (or if) the head ends; the head is all there is, until it has ended */
	for (pos = start; pos < (end + 3 < g->in_len ? end + 4 : g->in_len); pos++)
		if ((g->in[pos] == '\n' && g->in[pos - 1] != '\r') ||
		    (g->in[pos] == '\r' && pos + 1 < g->in_len && g->in[pos + 1] != '\n'))
			return fail(e, 400, "bare CR or LF");
	if (end + 3 >= g->in_len) {
		if (g->in_len - start > MAX_HEAD)
			return fail(e, 431, "request head too large");
		return P_MORE;
	}
	if (end - start > MAX_HEAD)
		return fail(e, 431, "request head too large");
	for (pos = start; pos < end + 2; pos++)	/* a CR or LF is only part of a CRLF */
		if ((g->in[pos] == '\r' && g->in[pos + 1] != '\n') ||
		    (g->in[pos] == '\n' && (pos == start || g->in[pos - 1] != '\r')))
			return fail(e, 400, "bare CR or LF");
	line_start = start;
	for (pos = start; pos <= end + 2; pos++) {
		if (g->in[pos] == '\r' && g->in[pos + 1] == '\n') {
			size_t len = pos - line_start;
			int rv;

			if (first) {
				if (len == 0)
					return fail(e, 400, "empty request line");
				rv = parse_request_line(r, len, (const char *) g->in + line_start, e);
				first = false;
			} else if (len == 0) {
				break;
			} else {
				rv = parse_header_line(r, len, (const char *) g->in + line_start, e);
			}
			if (rv != P_OK)
				return rv;
			line_start = pos + 2;
			pos++;
		}
	}
	if (decide_framing(g, r, e) != P_OK)
		return P_ERROR;
	memmove(g->in, g->in + end + 4, g->in_len - (end + 4));
	g->in_len -= end + 4;
	return P_OK;
}

static bool
body_append(Request *r, size_t n, const uint8_t *p)
{
	if (!buf_reserve(&r->body, &r->body_cap, r->body_len + n + 1))
		return false;
	memcpy(r->body + r->body_len, p, n);
	r->body_len += n;
	r->body[r->body_len] = 0;
	return true;
}

/* Take the body from the input. */
static int
parse_body(Gateway *g, ParseError *e)
{
	Request *r = &g->req;
	size_t used = 0, limit = max_body(g);

	if (!r->chunked) {
		if (g->in_len < r->content_length)
			return P_MORE;
		if (!body_append(r, r->content_length, g->in))
			return fail(e, 500, "out of memory");
		memmove(g->in, g->in + r->content_length, g->in_len - r->content_length);
		g->in_len -= r->content_length;
		return P_OK;
	}
	for (;;) {
		const uint8_t *p = g->in + used;
		size_t avail = g->in_len - used, i;

		switch (r->chunk) {
		case CH_SIZE: {
			uint64_t n = 0;

			for (i = 0; i < avail && p[i] != '\r'; i++) {
				int d;

				if (p[i] >= '0' && p[i] <= '9')
					d = p[i] - '0';
				else if (p[i] >= 'a' && p[i] <= 'f')
					d = p[i] - 'a' + 10;
				else if (p[i] >= 'A' && p[i] <= 'F')
					d = p[i] - 'A' + 10;
				else
					return fail(e, 400, "bad chunk size");
				if (i >= 16)
					return fail(e, 413, "request body too large");
				n = n * 16 + (uint64_t) d;
			}
			if (i + 1 >= avail)		/* the CR and the LF */
				goto more;
			if (i == 0 || p[i + 1] != '\n')
				return fail(e, 400, "bad chunk size");
			if (n > limit || r->body_len + n > limit)
				return fail(e, 413, "request body too large");
			used += i + 2;
			r->chunk_left = (size_t) n;
			r->chunk = n == 0 ? CH_TRAILER : CH_DATA;
			break;
		}
		case CH_DATA: {
			size_t take = r->chunk_left < avail ? r->chunk_left : avail;

			if (take > 0 && !body_append(r, take, p))
				return fail(e, 500, "out of memory");
			used += take;
			r->chunk_left -= take;
			if (r->chunk_left > 0)
				goto more;
			r->chunk = CH_CRLF;
			break;
		}
		case CH_CRLF:
			if (avail < 2)
				goto more;
			if (p[0] != '\r' || p[1] != '\n')
				return fail(e, 400, "bad chunk");
			used += 2;
			r->chunk = CH_SIZE;
			break;
		case CH_TRAILER:
			for (i = 0; i + 1 < avail && !(p[i] == '\r' && p[i + 1] == '\n'); i++)
				;
			if (i + 1 >= avail) {
				if (r->trailer_bytes + avail > MAX_TRAILERS)
					return fail(e, 431, "trailers too large");
				goto more;
			}
			r->trailer_bytes += i + 2;
			if (r->trailer_bytes > MAX_TRAILERS)
				return fail(e, 431, "trailers too large");
			used += i + 2;
			if (i == 0) {			/* the empty line: that was all of it */
				if (r->body == NULL && !buf_reserve(&r->body, &r->body_cap, 1))
					return fail(e, 500, "out of memory");
				memmove(g->in, g->in + used, g->in_len - used);
				g->in_len -= used;
				return P_OK;
			}
			break;
		}
	}
more:
	memmove(g->in, g->in + used, g->in_len - used);
	g->in_len -= used;
	return P_MORE;
}

/* ------------------------------------------------------------------ */
/* the loopback */

static void
gw_wake(void *data)
{
	protobuf_c_grpc__pump_mark(((Gateway *) data)->pump);
}

/* Move bytes between the two ends until neither has any more to say. */
static int
shuttle(Gateway *g)
{
	uint8_t buf[16384];
	ssize_t n;
	bool progress;
	ProtobufCGrpcConn *sc = g->pump->conn;

	if (g->in_shuttle)
		return 0;
	g->in_shuttle = true;
	do {
		progress = false;
		while ((n = protobuf_c_grpc_conn_write(g->cc, sizeof buf, buf)) > 0) {
			progress = true;
			if (protobuf_c_grpc_conn_read(sc, (size_t) n, buf) < 0)
				goto bad;
		}
		if (n < 0)
			goto bad;
		while ((n = protobuf_c_grpc_conn_write(sc, sizeof buf, buf)) > 0) {
			progress = true;
			if (protobuf_c_grpc_conn_read(g->cc, (size_t) n, buf) < 0)
				goto bad;
		}
		if (n < 0)
			goto bad;
	} while (progress);
	g->in_shuttle = false;
	return 0;
bad:
	g->in_shuttle = false;
	return -1;
}

static ProtobufCAsyncSvc *
service_handle(Gateway *g, size_t index)
{
	if (index >= g->n_handles) {
		size_t n = g->server->n_services, i;
		ProtobufCAsyncSvc **nh = realloc(g->handles, n * sizeof *nh);

		if (nh == NULL)
			return NULL;
		for (i = g->n_handles; i < n; i++)
			nh[i] = NULL;
		g->handles = nh;
		g->n_handles = n;
	}
	if (g->handles[index] == NULL)
		g->handles[index] = protobuf_c_grpc_conn_client_service(
			g->cc, g->server->services[index]->descriptor);
	return g->handles[index];
}

/* ------------------------------------------------------------------ */
/* the call */

static void
on_response(const ProtobufCMessage *response, const ProtobufCError *error, void *data)
{
	Gateway *g = data;

	if (g->closing || g->state != ST_BUSY)
		return;
	g->state = ST_HEAD;
	if (error != NULL || response == NULL) {
		int code = error != NULL ? (int) error->code : PROTOBUF_C_ERROR_INTERNAL;

		send_error(g, code, http_status_of(code), error != NULL ? error->message : "no response",
			   g->resp_keep_alive, NULL);
	} else if (g->resp_enc == CT_PROTO) {
		size_t n = protobuf_c_message_get_packed_size(response);
		uint8_t *buf = malloc(n ? n : 1);

		if (buf == NULL) {
			send_error(g, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, 500, "out of memory",
				   g->resp_keep_alive, NULL);
		} else {
			protobuf_c_message_pack(response, buf);
			send_response(g, 200, "application/x-protobuf", n, buf, NULL, g->resp_keep_alive);
			free(buf);
		}
	} else {
		uint8_t pad[512];
		ProtobufCBufferSimple b = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);

		if (!protobuf_c_json_print(response, &b.base, NULL))
			send_error(g, PROTOBUF_C_ERROR_INTERNAL, 500, "the response cannot be written as JSON",
				   g->resp_keep_alive, NULL);
		else
			send_response(g, 200, "application/json", b.len, b.data, NULL, g->resp_keep_alive);
		PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&b);
	}
	g->resume = true;
	protobuf_c_grpc__pump_mark(g->pump);
}

static bool
skip_header(const char *name)
{
	static const char *const skip[] = {
		"host", "connection", "keep-alive", "proxy-connection", "upgrade", "transfer-encoding",
		"content-length", "content-type", "content-encoding", "accept", "accept-encoding", "expect",
		"te", "trailer", "user-agent", "connect-timeout-ms", "connect-protocol-version"
	};
	size_t i, n = strlen(name);

	if (strncmp(name, "grpc-", 5) == 0 || strncmp(name, "proxy-", 6) == 0)
		return true;
	if (n >= 4 && strcmp(name + n - 4, "-bin") == 0)	/* base64 on the wire: not passed on */
		return true;
	for (i = 0; i < sizeof skip / sizeof skip[0]; i++)
		if (strcmp(name, skip[i]) == 0)
			return true;
	return false;
}

/* A request that is all there: answer it, or start its call. */
static void
dispatch(Gateway *g)
{
	Request *r = &g->req;
	ProtobufCGrpcServer *srv = g->server;
	const char *target = r->target, *q, *slash, *ct, *to;
	size_t plen, si = 0, mi = 0, i, j;
	Encoding req_enc, resp_enc;
	const ProtobufCSvcDescriptor *d = NULL;
	ProtobufCGrpcClientCaller caller;
	ProtobufCAsyncInvokeData data;
	ProtobufCAsyncSvc *handle;
	ProtobufCGrpcHeader *hdrs = NULL;
	size_t n_hdrs = 0;
	const ProtobufCMessage *input = NULL;
	ProtobufCMessage *unpacked = NULL;
	ProtobufCJsonParser *jp = NULL;
	int64_t timeout_ms = 0;
	bool keep = r->keep_alive;

	g->resp_keep_alive = keep;
	q = strchr(target, '?');
	plen = q != NULL ? (size_t) (q - target) : strlen(target);
	slash = NULL;
	for (i = plen; i > 0; i--)
		if (target[i - 1] == '/') {
			slash = target + i - 1;
			break;
		}
	if (srv->page != NULL &&
	    (strcmp(r->method, "GET") == 0 || strcmp(r->method, "HEAD") == 0)) {
		ProtobufCGrpcPage page = { 200, "text/plain; charset=utf-8", 0, NULL };
		char path[MAX_TARGET + 1];

		memcpy(path, target, plen);	/* the parser limits the target */
		path[plen] = 0;
		if (srv->page(srv->page_data, path, &page)) {
			send_response(g, page.status, page.content_type, page.body_len,
				      page.body, NULL, keep);
			free(page.body);
			return;
		}
		free(page.body);
	}
	if (strcmp(r->method, "POST") != 0) {
		send_error(g, PROTOBUF_C_ERROR_UNIMPLEMENTED, 405, "only POST calls a method", keep,
			   "Allow: POST\r\n");
		return;
	}
	if (slash == NULL || slash == target || memchr(target, '%', plen) != NULL)
		goto unknown;
	for (i = 0; i < srv->n_services; i++) {
		const char *sp = srv->service_paths[i];

		if (strlen(sp) != (size_t) (slash - target) || strncmp(sp, target, (size_t) (slash - target)) != 0)
			continue;
		d = srv->services[i]->descriptor;
		for (j = 0; j < d->n_methods; j++)
			if (d->methods[j].name != NULL && strlen(d->methods[j].name) == plen - (size_t) (slash + 1 - target) &&
			    strncmp(d->methods[j].name, slash + 1, plen - (size_t) (slash + 1 - target)) == 0)
				break;
		if (j == d->n_methods)
			goto unknown;
		si = i;
		mi = j;
		break;
	}
	if (d == NULL)
		goto unknown;
	if (protobuf_c_svc_descriptor_method_flags(d, (unsigned) mi) &
	    (PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING | PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING)) {
		send_error(g, PROTOBUF_C_ERROR_UNIMPLEMENTED, 501,
			   "streaming methods are not available over HTTP/1.1", keep, NULL);
		return;
	}
	ct = header_get(r, "content-type");
	req_enc = ct != NULL ? encoding_of(strlen(ct), ct) : CT_NONE;
	if (req_enc == CT_NONE) {
		send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 415,
			   "Content-Type must be application/json or application/x-protobuf", keep,
			   "Accept-Post: application/json, application/x-protobuf\r\n");
		return;
	}
	{
		const char *ce = header_get(r, "content-encoding");

		if (ce != NULL && strcasecmp(ce, "identity") != 0) {
			send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 415,
				   "compressed bodies are not supported", keep, NULL);
			return;
		}
	}
	resp_enc = choose_response(header_get(r, "accept"), req_enc);
	if (resp_enc == CT_NONE) {
		send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 406,
			   "Accept names nothing this server writes: application/json, application/x-protobuf",
			   keep, NULL);
		return;
	}
	to = header_get(r, "grpc-timeout");
	if (to != NULL) {
		timeout_ms = parse_grpc_timeout(to);
		if (timeout_ms < 0) {
			send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 400, "bad grpc-timeout", keep, NULL);
			return;
		}
	} else if ((to = header_get(r, "connect-timeout-ms")) != NULL) {
		uint64_t n = 0;

		for (i = 0; to[i] != 0; i++) {
			if (!isdigit((unsigned char) to[i]) || i >= 10) {
				send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 400, "bad connect-timeout-ms",
					   keep, NULL);
				return;
			}
			n = n * 10 + (uint64_t) (to[i] - '0');
		}
		if (i == 0) {
			send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 400, "bad connect-timeout-ms", keep, NULL);
			return;
		}
		timeout_ms = (int64_t) n;
	}
	/* the message */
	if (req_enc == CT_PROTO) {
		unpacked = protobuf_c_message_unpack(d->methods[mi].input, NULL, r->body_len, r->body);
		if (unpacked == NULL) {
			send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 400, "the body is not a valid message", keep, NULL);
			return;
		}
		input = unpacked;
	} else {
		ProtobufCJsonParserOptions jo;
		const char *text = (const char *) r->body;
		size_t len = r->body_len;

		memset(&jo, 0, sizeof jo);
		jo.struct_size = sizeof jo;
		jo.descriptor = d->methods[mi].input;
		jo.max_value_size = max_body(g);
		jp = protobuf_c_json_parser_new(&jo);
		if (jp == NULL) {
			send_error(g, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, 500, "out of memory", keep, NULL);
			return;
		}
		/* an empty body is the empty message, for curl -d '' */
		while (len > 0 && (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')) {
			text++;
			len--;
		}
		if (len == 0) {
			text = "{}";
			len = 2;
		}
		input = protobuf_c_json_parser_feed_document(jp, len, text, NULL);
		if (input == NULL) {
			char why[256];

			snprintf(why, sizeof why, "the body is not valid JSON for the message: %s",
				 protobuf_c_json_parser_error(jp)->message);
			send_error(g, PROTOBUF_C_ERROR_INVALID_ARGUMENT, 400, why, keep, NULL);
			protobuf_c_json_parser_free(jp);
			return;
		}
	}
	/* the headers that go on as metadata */
	hdrs = calloc(r->n_headers + 1, sizeof *hdrs);
	if (hdrs == NULL) {
		send_error(g, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, 500, "out of memory", keep, NULL);
		goto done;
	}
	for (i = 0; i < r->n_headers; i++)
		if (!skip_header(r->headers[i].name)) {
			hdrs[n_hdrs].name = r->headers[i].name;
			hdrs[n_hdrs].value = r->headers[i].value;
			n_hdrs++;
		}
	handle = service_handle(g, si);
	if (handle == NULL || protobuf_c_grpc_client_caller_init(&caller, handle) != 0) {
		send_error(g, PROTOBUF_C_ERROR_INTERNAL, 500, "the call cannot be made", keep, NULL);
		goto done;
	}
	if (timeout_ms > 0)
		caller.timeout_ms = (uint64_t) timeout_ms;
	caller.request_headers = hdrs;
	caller.n_request_headers = n_hdrs;
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = (unsigned) mi;
	data.input = input;
	data.closure = on_response;
	data.closure_data = g;
	g->resp_enc = resp_enc;
	g->state = ST_BUSY;
	caller.service.invoke(&caller.service, &data);
	goto done;
unknown:
	send_error(g, PROTOBUF_C_ERROR_UNIMPLEMENTED, 404, "no such method", keep, NULL);
	return;
done:
	free(hdrs);
	if (unpacked != NULL)
		protobuf_c_message_free_unpacked(unpacked, NULL);
	if (jp != NULL)
		protobuf_c_json_parser_free(jp);
}

/* ------------------------------------------------------------------ */
/* the connection */

/* Parse and answer what the input holds, as far as it goes: one request at a time. */
static void
process(Gateway *g)
{
	while (g->state != ST_BUSY && !g->close_after && !g->closing) {
		ParseError e = { 0, NULL };
		int rv;

		if (g->state == ST_HEAD) {
			if (g->in_len == 0) {
				g->req_start_ns = 0;
				return;
			}
			if (g->req_start_ns == 0)
				g->req_start_ns = now_ns();
			request_clear(&g->req);
			rv = parse_head(g, &e);
			if (rv == P_MORE)
				return;
			if (rv == P_ERROR) {
				send_error(g, e.http == 413 ? PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED
							    : e.http == 501 ? PROTOBUF_C_ERROR_UNIMPLEMENTED
									    : PROTOBUF_C_ERROR_INVALID_ARGUMENT,
					   e.http, e.why, false, NULL);
				return;
			}
			g->state = ST_BODY;
		}
		if (g->state == ST_BODY) {
			if (g->req.expect_continue && !g->req.continue_sent &&
			    (g->req.chunked || g->req.content_length > g->in_len)) {
				g->req.continue_sent = true;
				out_str(g, "HTTP/1.1 100 Continue\r\n\r\n");
			}
			rv = parse_body(g, &e);
			if (rv == P_MORE)
				return;
			if (rv == P_ERROR) {
				send_error(g, e.http == 413 ? PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED
							    : PROTOBUF_C_ERROR_INVALID_ARGUMENT,
					   e.http, e.why, false, NULL);
				return;
			}
			g->req_start_ns = 0;
			g->idle_since_ns = now_ns();
			g->state = ST_HEAD;	/* dispatch() makes it BUSY if a call is started */
			dispatch(g);
		}
	}
}

Gateway *
protobuf_c_grpc__gateway_new(ConnPump *pump)
{
	Gateway *g = calloc(1, sizeof *g);
	ProtobufCGrpcConnOptions co;

	if (g == NULL)
		return NULL;
	memset(&co, 0, sizeof co);
	co.struct_size = sizeof co;
	g->pump = pump;
	g->server = pump->arg;
	co.max_message_size = g->server->conn_options.max_message_size;
	co.scheme = pump->tls != NULL ? "https" : "http";
	g->cc = protobuf_c_grpc_conn_client_new(&co);
	if (g->cc == NULL) {
		free(g);
		return NULL;
	}
	protobuf_c_grpc__conn_set_wake(g->cc, gw_wake, g);
	protobuf_c_grpc__conn_set_loopback(pump->conn);
	g->idle_since_ns = now_ns();
	return g;
}

void
protobuf_c_grpc__gateway_free(Gateway *g)
{
	if (g == NULL)
		return;
	g->closing = true;
	protobuf_c_grpc_conn_free(g->cc);	/* completes its calls: on_response ignores them */
	request_clear(&g->req);
	free(g->handles);
	free(g->in);
	free(g->out);
	free(g);
}

int
protobuf_c_grpc__gateway_read(Gateway *g, size_t len, const uint8_t *bytes)
{
	if (len == 0)
		return 0;
	if (g->close_after)
		return 0;			/* it is being closed: what comes now is not answered */
	/* a pipelined request waits for the call that is running: more than one request's
	 * worth is not held */
	if (g->in_len + len > MAX_HEAD + max_body(g) + 64)
		return -1;
	if (!buf_reserve(&g->in, &g->in_cap, g->in_len + len))
		return -1;
	memcpy(g->in + g->in_len, bytes, len);
	g->in_len += len;
	process(g);
	return 0;
}

ssize_t
protobuf_c_grpc__gateway_write(Gateway *g, size_t len, uint8_t *buf)
{
	size_t n;

	for (;;) {
		if (shuttle(g) < 0)
			return -1;
		if (!g->resume)
			break;
		g->resume = false;
		g->idle_since_ns = now_ns();
		process(g);
	}
	n = g->out_len - g->out_off;
	if (n > len)
		n = len;
	if (n > 0) {
		memcpy(buf, g->out + g->out_off, n);
		g->out_off += n;
		if (g->out_off == g->out_len)
			g->out_off = g->out_len = 0;
		return (ssize_t) n;
	}
	if (g->close_after && g->linger_until_ns == 0)
		g->linger_until_ns = now_ns() + LINGER_NS;
	return 0;
}

static int64_t
until(uint64_t deadline)
{
	uint64_t now = now_ns();

	return deadline <= now ? 0 : (int64_t) (deadline - now);
}

int64_t
protobuf_c_grpc__gateway_get_timeout_ns(Gateway *g)
{
	int64_t t = -1, c;

	c = protobuf_c_grpc_conn_get_timeout_ns(g->pump->conn);
	if (c >= 0)
		t = c;
	c = protobuf_c_grpc_conn_get_timeout_ns(g->cc);
	if (c >= 0 && (t < 0 || c < t))
		t = c;
	if (g->linger_until_ns != 0)
		c = until(g->linger_until_ns);
	else if (g->state == ST_BUSY)
		c = -1;
	else if (g->req_start_ns != 0)
		c = until(g->req_start_ns + REQUEST_TIMEOUT_NS);
	else
		c = until(g->idle_since_ns + IDLE_TIMEOUT_NS);
	if (c >= 0 && (t < 0 || c < t))
		t = c;
	return t;
}

int
protobuf_c_grpc__gateway_handle_expiry(Gateway *g)
{
	uint64_t now = now_ns();

	if (protobuf_c_grpc_conn_handle_expiry(g->pump->conn) < 0 ||
	    protobuf_c_grpc_conn_handle_expiry(g->cc) < 0)
		return -1;
	if (g->linger_until_ns != 0)
		return now >= g->linger_until_ns ? -1 : 0;
	if (g->state == ST_BUSY)
		return 0;
	if (g->req_start_ns != 0 && now >= g->req_start_ns + REQUEST_TIMEOUT_NS)
		return -1;
	if (g->req_start_ns == 0 && now >= g->idle_since_ns + IDLE_TIMEOUT_NS)
		return -1;
	return 0;
}
