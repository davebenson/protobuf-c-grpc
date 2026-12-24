/*
 * The log sink: an observer that writes the events that it is asked for as lines
 * of text or JSON.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-log.h"
#include "protobuf-c-grpc.h"

/* ---- formatting ---- */

typedef struct {
	size_t cap, n;		/* n counts what was wanted, even past cap */
	char *p;
} Out;

static void
out_put(Out *o, size_t len, const char *s)
{
	if (o->n < o->cap) {
		size_t room = o->cap - 1 - o->n < len ? (o->cap > o->n + 1 ? o->cap - 1 - o->n : 0) : len;

		if (room > 0)
			memcpy(o->p + o->n, s, room);
	}
	o->n += len;
}

static void
out_str(Out *o, const char *s)
{
	out_put(o, strlen(s), s);
}

static void
out_printf(Out *o, const char *fmt, ...)
{
	char tmp[128];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(tmp, sizeof tmp, fmt, ap);
	va_end(ap);
	if (n > 0)
		out_put(o, (size_t) n < sizeof tmp ? (size_t) n : sizeof tmp - 1, tmp);
}

/* a string in double quotes, with JSON's escapes (which are also fine in text) */
static void
out_quoted(Out *o, const char *s)
{
	out_put(o, 1, "\"");
	for (; *s != 0; s++) {
		unsigned char c = (unsigned char) *s;

		if (c == '"' || c == '\\') {
			char e[2] = { '\\', (char) c };

			out_put(o, 2, e);
		} else if (c == '\n') {
			out_str(o, "\\n");
		} else if (c == '\r') {
			out_str(o, "\\r");
		} else if (c == '\t') {
			out_str(o, "\\t");
		} else if (c < 0x20) {
			out_printf(o, "\\u%04x", c);
		} else {
			out_put(o, 1, s);
		}
	}
	out_put(o, 1, "\"");
}

static void
out_time(Out *o)
{
	struct timespec ts;
	struct tm tm;
	char buf[40];

	clock_gettime(CLOCK_REALTIME, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%S", &tm);
	out_str(o, buf);
	out_printf(o, ".%03ldZ", ts.tv_nsec / 1000000);
}

/* one field: text `key=value`, JSON `"key":value`; `quote` for a string value */
typedef struct {
	Out *o;
	int json;
	int first;
} Fields;

static void
field_key(Fields *f, const char *key)
{
	if (f->json) {
		out_put(f->o, f->first ? 0 : 1, f->first ? "" : ",");
		out_printf(f->o, "\"%s\":", key);
	} else {
		out_put(f->o, 1, " ");
		out_str(f->o, key);
		out_put(f->o, 1, "=");
	}
	f->first = 0;
}

static void
field_str(Fields *f, const char *key, const char *value)
{
	field_key(f, key);
	/* text: quote only what would not read back as one word */
	if (f->json || value[strcspn(value, " \t\"=\\")] != 0 || value[0] == 0)
		out_quoted(f->o, value);
	else
		out_str(f->o, value);
}

static void
field_u64(Fields *f, const char *key, uint64_t v)
{
	field_key(f, key);
	out_printf(f->o, "%llu", (unsigned long long) v);
}

static void
field_dur(Fields *f, uint64_t ns)
{
	if (f->json) {
		field_u64(f, "duration_ns", ns);
		return;
	}
	field_key(f, "dur");
	if (ns >= 1000000000u)
		out_printf(f->o, "%.3fs", (double) ns / 1e9);
	else if (ns >= 1000000u)
		out_printf(f->o, "%.3fms", (double) ns / 1e6);
	else
		out_printf(f->o, "%.1fus", (double) ns / 1e3);
}

/* Headers that carry credentials: their values are not written. */
static int
header_is_secret(const char *name)
{
	static const char *const secret[] = {
		"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"
	};
	size_t i;

	for (i = 0; i < sizeof secret / sizeof secret[0]; i++)
		if (strcmp(name, secret[i]) == 0)
			return 1;
	return 0;
}

static void
field_headers(Fields *f, size_t n, const ProtobufCGrpcHeader *h)
{
	size_t i;

	if (f->json) {
		field_key(f, "headers");
		out_put(f->o, 1, "[");
		for (i = 0; i < n; i++) {
			out_str(f->o, i == 0 ? "[" : ",[");
			out_quoted(f->o, h[i].name);
			out_put(f->o, 1, ",");
			out_quoted(f->o, header_is_secret(h[i].name) ? "<redacted>" : h[i].value);
			out_put(f->o, 1, "]");
		}
		out_put(f->o, 1, "]");
		return;
	}
	for (i = 0; i < n; i++) {
		char key[200];

		snprintf(key, sizeof key, "h.%.190s", h[i].name);
		field_str(f, key, header_is_secret(h[i].name) ? "<redacted>" : h[i].value);
	}
}

static size_t
format_event(const ProtobufCGrpcEvent *ev, ProtobufCGrpcLogFormat format, size_t size, char *buf)
{
	Out o = { size, 0, buf };
	Fields f = { &o, format == PROTOBUF_C_GRPC_LOG_JSON, 1 };
	const char *kind = protobuf_c_grpc_event_kind_name(ev->kind);
	const char *level = protobuf_c_grpc_log_level_name(ev->level);

	if (f.json) {
		out_str(&o, "{\"time\":\"");
		out_time(&o);
		out_printf(&o, "\",\"level\":\"%s\",\"event\":\"%s\"", level, kind);
		f.first = 0;
	} else {
		out_time(&o);
		out_printf(&o, " %s %s", level, kind);
	}
	field_str(&f, "side", ev->is_server ? "server" : "client");
	if (ev->conn_id != 0)
		field_u64(&f, "conn", ev->conn_id);
	if (ev->call_id > 0)
		field_u64(&f, "call", (uint64_t) ev->call_id);
	if (ev->stream_id >= 0)
		field_u64(&f, "stream", (uint64_t) ev->stream_id);
	if (ev->service != NULL) {
		char name[300];
		const char *m = ev->method_index < ev->service->n_methods
			? ev->service->methods[ev->method_index].name : NULL;

		snprintf(name, sizeof name, "%s/%s",
			 ev->service->name != NULL ? ev->service->name : "?", m != NULL ? m : "?");
		field_str(&f, "method", name);
	}
	if (ev->address != NULL)
		field_str(&f, "address", ev->address);
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_SUBCHANNEL_STATE) {
		field_str(&f, "state", protobuf_c_grpc_subchannel_state_name((ProtobufCGrpcSubchannelState) ev->subchannel_state));
		field_str(&f, "was", protobuf_c_grpc_subchannel_state_name((ProtobufCGrpcSubchannelState) ev->subchannel_old_state));
	}
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_LB_ADDRESSES) {
		field_u64(&f, "addresses", ev->n_addresses);
		field_u64(&f, "added", ev->n_added);
		field_u64(&f, "removed", ev->n_removed);
	}
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED || ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE)
		field_str(&f, "service", ev->health_service != NULL ? ev->health_service : "");
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_CHANGED) {
		static const char *const names[4] = { "unknown", "serving", "not_serving", "service_unknown" };

		field_str(&f, "was", names[(unsigned) ev->health_old_status < 4 ? ev->health_old_status : 0]);
		field_str(&f, "now", names[(unsigned) ev->health_new_status < 4 ? ev->health_new_status : 0]);
	} else if (ev->kind == PROTOBUF_C_GRPC_EVENT_HEALTH_PROBE) {
		static const char *const results[3] = { "passed", "failed", "timed_out" };

		field_str(&f, "result", results[(unsigned) ev->probe_result < 3 ? ev->probe_result : 1]);
	}
	if (ev->path != NULL)
		field_str(&f, "path", ev->path);
	if (ev->headers != NULL && ev->n_headers > 0)
		field_headers(&f, ev->n_headers, ev->headers);
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_FINISHED) {
		field_u64(&f, "attempts", (uint64_t) ev->attempt);
		if (ev->n_retries > 0)
			field_u64(&f, "retries", ev->n_retries);
		if (ev->n_transparent_retries > 0)
			field_u64(&f, "transparent_retries", ev->n_transparent_retries);
		if (ev->n_hedges > 0)
			field_u64(&f, "hedges", ev->n_hedges);
		if (ev->retry_delay_ns > 0)
			field_u64(&f, "retry_delay_ms", ev->retry_delay_ns / 1000000u);
	} else if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_RETRY) {
		field_str(&f, "reason", protobuf_c_grpc_retry_reason_name((ProtobufCGrpcRetryReason) ev->retry_reason));
		field_u64(&f, "next_attempt", (uint64_t) ev->attempt);
		if (ev->retry_delay_ns > 0)
			field_u64(&f, "delay_ms", ev->retry_delay_ns / 1000000u);
		if (ev->status != PROTOBUF_C_ERROR_OK)
			field_str(&f, "status", protobuf_c_grpc_status_name(ev->status));
	} else if (ev->attempt > 1) {		/* the first is the usual one: said when it is not */
		field_u64(&f, "attempt", (uint64_t) ev->attempt);
	}
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED || ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_FINISHED ||
	    ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_REJECTED ||
	    ev->kind == PROTOBUF_C_GRPC_EVENT_MESSAGE_ERROR ||
	    ev->kind == PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED)
		field_str(&f, "status", protobuf_c_grpc_status_name(ev->status));
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_VALIDATION_FAILED)
		field_str(&f, "of", ev->response ? "response" : "request");
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_GOAWAY || ev->kind == PROTOBUF_C_GRPC_EVENT_STREAM_RESET) {
		field_str(&f, "by", ev->remote ? "peer" : "local");
		if (ev->kind == PROTOBUF_C_GRPC_EVENT_STREAM_RESET || ev->remote)
			field_u64(&f, "h2err", ev->http2_error);
	}
	if (ev->peer != NULL)
		field_str(&f, "peer", ev->peer);
	if (ev->duration_ns != 0)
		field_dur(&f, ev->duration_ns);
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_CALL_ENDED || ev->kind == PROTOBUF_C_GRPC_EVENT_CONN_CLOSED) {
		if (ev->kind == PROTOBUF_C_GRPC_EVENT_CONN_CLOSED)
			field_u64(&f, "calls", ev->n_calls);
		else {
			field_u64(&f, "msgs_in", ev->n_messages_in);
			field_u64(&f, "msgs_out", ev->n_messages_out);
		}
		field_u64(&f, "bytes_in", ev->bytes_in);
		field_u64(&f, "bytes_out", ev->bytes_out);
	}
	if (ev->kind == PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED || ev->kind == PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT) {
		field_u64(&f, "size", ev->message_bytes);
		field_u64(&f, "wire", ev->wire_bytes);
	}
	if (ev->message != NULL && ev->message[0] != 0)
		field_str(&f, f.json ? "message" : "msg", ev->message);
	out_str(&o, f.json ? "}\n" : "\n");
	if (o.cap > 0)
		o.p[o.n < o.cap ? o.n : o.cap - 1] = 0;
	return o.n;
}

size_t
protobuf_c_grpc_event_format(const ProtobufCGrpcEvent *event, ProtobufCGrpcLogFormat format,
			     size_t size, char *buf)
{
	return format_event(event, format, size, buf);
}

/* ---- the observer ---- */

typedef struct {
	ProtobufCGrpcObserver base;		/* must be first */
	FILE *file;
	void (*write)(void *, size_t, const char *);
	void *data;
	ProtobufCGrpcLogFormat format;
	ProtobufCGrpcLogLevel min_level;
	int flush;
} Log;

static void
log_event(ProtobufCGrpcObserver *self, const ProtobufCGrpcEvent *ev)
{
	Log *l = (Log *) self;
	char small[1024], *buf = small;
	size_t n;

	if (ev->level < l->min_level)
		return;
	n = format_event(ev, l->format, sizeof small, small);
	if (n >= sizeof small) {		/* a long line: again, with room */
		buf = malloc(n + 1);
		if (buf == NULL)
			return;
		format_event(ev, l->format, n + 1, buf);
	}
	if (l->write != NULL) {
		l->write(l->data, n, buf);
	} else {
		fwrite(buf, 1, n, l->file);
		if (l->flush)
			fflush(l->file);
	}
	if (buf != small)
		free(buf);
}

ProtobufCGrpcObserver *
protobuf_c_grpc_log_observer_try_new(const ProtobufCGrpcLogOptions *options,
			ProtobufCError *error)
{
	Log *l = calloc(1, sizeof(*l));
	uint32_t kinds;

	if (l == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	if (options != NULL) {
		l->file = options->file;
		l->write = options->write;
		l->data = options->data;
		l->format = options->format;
		l->min_level = options->min_level;
		l->flush = options->flush;
	} else {
		l->min_level = PROTOBUF_C_GRPC_LOG_INFO;
		l->flush = 1;
	}
	if (l->file == NULL)
		l->file = stderr;
	kinds = options != NULL && options->kinds != 0 ? options->kinds : PROTOBUF_C_GRPC_EVENT_ALL;
	/* what is never as high as `min_level` is not asked for (it would be built to be dropped) */
	if (l->min_level > PROTOBUF_C_GRPC_LOG_DEBUG)
		kinds &= ~(PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_RECEIVED) |
			   PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_MESSAGE_SENT) |
			   PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_STARTED));
	l->base.interest = kinds;
	l->base.wants_duration = (kinds & PROTOBUF_C_GRPC_EVENT_BIT(PROTOBUF_C_GRPC_EVENT_CALL_ENDED)) != 0;
	l->base.min_level = l->min_level;
	l->base.event = log_event;
	return &l->base;
}

ProtobufCGrpcObserver *
protobuf_c_grpc_log_observer_new(const ProtobufCGrpcLogOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcObserver *made =
		protobuf_c_grpc_log_observer_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("log_observer_new", &error);
	return made;
}

void
protobuf_c_grpc_log_observer_free(ProtobufCGrpcObserver *observer)
{
	free(observer);
}
