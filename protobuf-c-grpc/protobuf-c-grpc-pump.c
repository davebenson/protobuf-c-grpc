/*
 * The connection pump: moves bytes between a pluggable I/O stream, an
 * optional pluggable TLS session and a ProtobufCGrpcConn. The same code
 * serves accepted (server) and outgoing (client) connections.
 */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"

#define IO_CHUNK 16384

void
protobuf_c_grpc__pump_mark(ConnPump *p)
{
	if (p->dirty_list == NULL || p->dirty_pprev != NULL)
		return;
	p->dirty_next = *p->dirty_list;
	if (p->dirty_next != NULL)
		p->dirty_next->dirty_pprev = &p->dirty_next;
	p->dirty_pprev = p->dirty_list;
	*p->dirty_list = p;
}

void
protobuf_c_grpc__pump_unmark(ConnPump *p)
{
	if (p->dirty_pprev == NULL)
		return;
	*p->dirty_pprev = p->dirty_next;
	if (p->dirty_next != NULL)
		p->dirty_next->dirty_pprev = p->dirty_pprev;
	p->dirty_pprev = NULL;
}

static void
pump_timer_cb(void *data)
{
	ConnPump *p = data;
	protobuf_c_grpc__pump_mark(p);
	if (p->closing)
		return;
	if (p->gw != NULL) {
		if (protobuf_c_grpc__gateway_handle_expiry(p->gw) < 0)
			protobuf_c_grpc__pump_close(p);
		return;
	}
	if (protobuf_c_grpc_conn_handle_expiry(p->conn) < 0)
		protobuf_c_grpc__pump_close(p);
}

/* The TLS session has failed: keep its reason for the calls that this ends,
 * and close. (A session that only ended has no failure to report.) */
static void
pump_tls_failed(ConnPump *p)
{
	if (p->tls != NULL && p->tls->vtable->failure != NULL) {
		const ProtobufCGrpcTlsFailure *f = p->tls->vtable->failure(p->tls);

		if (f != NULL)
			protobuf_c_grpc__conn_set_tls_failure(p->conn, f);
	}
	/* the alert that says why goes out before the connection closes, as
	 * the peer is entitled to know */
	if (p->tls != NULL && !p->closing) {
		uint8_t buf[IO_CHUNK];
		ssize_t n;

		while ((n = p->tls->vtable->read_ciphertext(p->tls, buf, sizeof buf)) > 0)
			if (p->io->stream_write(p->io, p->stream, buf, (size_t) n) != 0)
				break;
	}
	protobuf_c_grpc__pump_close(p);
}

/* 1 when application data may flow; closes the connection on failure. */
static int
pump_tls_ready(ConnPump *p)
{
	int st = p->tls->vtable->handshake_state(p->tls);

	if (st < 0) {
		pump_tls_failed(p);
		return 0;
	}
	if (st == 0)
		return 0;
	if (!p->alpn_checked) {
		const char *alpn = p->tls->vtable->alpn(p->tls);
		if (!p->http1 && (alpn == NULL || strcmp(alpn, "h2") != 0)) {
			protobuf_c_grpc__pump_close(p);	/* gRPC needs HTTP/2 */
			return 0;
		}
		p->alpn_checked = 1;
		/* who is on the other end, if it proved it: known before the
		 * first byte of application data is read */
		if (p->tls->vtable->peer_identity != NULL)
			protobuf_c_grpc__conn_set_peer(
				p->conn, p->tls->vtable->peer_identity(p->tls));
	}
	return 1;
}

/* A server that speaks HTTP/1.1 too tells them apart by how the connection begins:
 * HTTP/2's preface is "PRI * HTTP/2.0", and no HTTP/1.1 method is PRI. Returns 1 when
 * it is known (and `p->gw` is set if it is HTTP/1.1), 0 for more bytes, -1 to close. */
static int
pump_decide(ConnPump *p, const uint8_t **bytes, size_t *len)
{
	static const uint8_t pri[3] = { 'P', 'R', 'I' };

	while (*len > 0 && p->n_sniff < 3) {
		p->sniff[p->n_sniff++] = **bytes;
		(*bytes)++;
		(*len)--;
		if (p->sniff[p->n_sniff - 1] != pri[p->n_sniff - 1])
			break;
	}
	if (p->n_sniff == 3 && memcmp(p->sniff, pri, 3) == 0) {
		p->decided = true;		/* HTTP/2: what was held is its beginning */
	} else if (p->n_sniff > 0 && p->sniff[p->n_sniff - 1] != pri[p->n_sniff - 1]) {
		p->gw = protobuf_c_grpc__gateway_new(p);
		if (p->gw == NULL)
			return -1;
		p->decided = true;
	} else {
		return 0;
	}
	return 1;
}

static int
pump_conn_read(ConnPump *p, const uint8_t *bytes, size_t len)
{
	if (len > 0)
		p->established = true;
	if (p->http1 && !p->decided) {
		int d = pump_decide(p, &bytes, &len);

		if (d <= 0)
			return d;
		if (p->gw != NULL) {
			if (protobuf_c_grpc__gateway_read(p->gw, p->sniff, p->n_sniff) < 0)
				return -1;
		} else if (protobuf_c_grpc_conn_read(p->conn, p->sniff, p->n_sniff) < 0) {
			return -1;
		}
	}
	if (p->gw != NULL)
		return protobuf_c_grpc__gateway_read(p->gw, bytes, len);
	return protobuf_c_grpc_conn_read(p->conn, bytes, len);
}

/* What there is to send to the peer: the connection's, or the gateway's. */
static ssize_t
pump_produce(ConnPump *p, uint8_t *buf, size_t len)
{
	/* the server's HTTP/2 SETTINGS wait until it is known that the peer speaks HTTP/2 */
	if (p->http1 && !p->decided)
		return 0;
	if (p->gw != NULL)
		return protobuf_c_grpc__gateway_write(p->gw, buf, len);
	return protobuf_c_grpc_conn_write(p->conn, buf, len);
}

static void
pump_received(void *data, const uint8_t *bytes, size_t len)
{
	ConnPump *p = data;
	uint8_t buf[IO_CHUNK];

	if (p->closing)
		return;
	/* data may have answers to send: ours, or the TLS handshake's */
	protobuf_c_grpc__pump_mark(p);
	if (p->tls == NULL) {
		if (pump_conn_read(p, bytes, len) < 0)
			protobuf_c_grpc__pump_close(p);
		return;
	}
	if (p->tls->vtable->feed_ciphertext(p->tls, bytes, len) < 0) {
		pump_tls_failed(p);
		return;
	}
	if (!pump_tls_ready(p))
		return;
	for (;;) {
		ssize_t n = p->tls->vtable->read_plaintext(p->tls, buf, sizeof buf);
		if (n < 0) {
			pump_tls_failed(p);
			return;
		}
		if (n == 0)
			return;
		if (pump_conn_read(p, buf, (size_t) n) < 0 || p->closing) {
			protobuf_c_grpc__pump_close(p);
			return;
		}
	}
}

static void
pump_eof(void *data, int error)
{
	ConnPump *p = data;

	/* the connection broke (and not just ended): the calls are told how */
	if (error != 0 && !p->closing)
		protobuf_c_grpc__conn_describe_io_failure(
			p->conn, p->io, error, PROTOBUF_C_GRPC_IO_READ, NULL, 0);
	/* the peer gave up in the middle of the TLS handshake, which was not
	 * ours to fail: say so, unless the session has its own reason */
	if (p->tls != NULL && !p->closing &&
	    p->tls->vtable->handshake_state(p->tls) == 0) {
		ProtobufCGrpcTlsFailure f;

		memset(&f, 0, sizeof f);
		f.struct_size = sizeof f;
		f.library = "tls";
		f.message = "the peer closed the connection during the TLS handshake";
		f.alert = -1;
		f.during_handshake = true;
		protobuf_c_grpc__conn_set_tls_failure(p->conn, &f);
	}
	protobuf_c_grpc__pump_close(p);
}

void
protobuf_c_grpc__pump_flush(ConnPump *p)
{
	ProtobufCGrpcIoSystem *io = p->io;
	uint8_t buf[IO_CHUNK];
	ssize_t n;
	int64_t t;

	if (p->closing)
		return;
	if (p->tls == NULL) {
		while ((n = pump_produce(p, buf, sizeof buf)) > 0)
			if (io->stream_write(io, p->stream, buf, (size_t) n) != 0) {
				protobuf_c_grpc__pump_close(p);
				return;
			}
		if (n < 0) {
			protobuf_c_grpc__pump_close(p);
			return;
		}
	} else {
		if (pump_tls_ready(p)) {
			while ((n = pump_produce(p, buf, sizeof buf)) > 0)
				if (p->tls->vtable->write_plaintext(p->tls, buf,
								    (size_t) n) < 0) {
					pump_tls_failed(p);
					return;
				}
			if (n < 0) {
				protobuf_c_grpc__pump_close(p);
				return;
			}
		}
		if (p->closing)
			return;
		while ((n = p->tls->vtable->read_ciphertext(p->tls, buf,
							    sizeof buf)) > 0)
			if (io->stream_write(io, p->stream, buf, (size_t) n) != 0) {
				protobuf_c_grpc__pump_close(p);
				return;
			}
	}
	t = p->gw != NULL ? protobuf_c_grpc__gateway_get_timeout_ns(p->gw)
			  : protobuf_c_grpc_conn_get_timeout_ns(p->conn);
	if (t < 0)
		io->timer_stop(io, p->timer);
	else
		io->timer_start(io, p->timer,
				t > 0 ? (uint64_t) t / 1000000u + 1 : 0);
}

static void
pump_closed(void *data)
{
	ConnPump *p = data;
	void (*on_closed)(void *, bool) = p->on_closed;
	void *arg = p->arg;
	bool established = p->established;

	p->io->timer_free(p->io, p->timer);
	if (p->tls != NULL)
		p->tls->vtable->destroy(p->tls);
	if (p->on_closing != NULL)
		p->on_closing(p, arg);
	/* off the list for good: freeing the connection may still wake it */
	protobuf_c_grpc__pump_unmark(p);
	p->dirty_list = NULL;
	if (p->gw != NULL)
		protobuf_c_grpc__gateway_free(p->gw);	/* its calls, which go through p->conn */
	protobuf_c_grpc_conn_free(p->conn);	/* completes unfinished calls */
	free(p);
	if (on_closed != NULL)
		on_closed(arg, established);
}

void
protobuf_c_grpc__pump_close(ConnPump *p)
{
	if (p->closing)
		return;
	p->closing = 1;
	p->io->stream_close(p->io, p->stream);
}

ConnPump *
protobuf_c_grpc__pump_new(ProtobufCGrpcIoSystem *io, void *stream,
			   ProtobufCGrpcConn *conn,
			   ProtobufCGrpcSecureTransport *tls,
			   void (*on_closing)(ConnPump *, void *),
			   void (*on_closed)(void *, bool), void *arg)
{
	ConnPump *p = calloc(1, sizeof(*p));
	ProtobufCGrpcIoHandler h;

	if (p == NULL) {
		io->stream_close(io, stream);
		return NULL;
	}
	p->io = io;
	p->stream = stream;
	p->conn = conn;
	p->tls = tls;
	p->on_closing = on_closing;
	p->on_closed = on_closed;
	p->arg = arg;
	p->timer = io->timer_new(io, pump_timer_cb, p);
	if (p->timer == NULL) {
		free(p);
		io->stream_close(io, stream);
		return NULL;
	}
	h.received = pump_received;
	h.eof = pump_eof;
	h.closed = pump_closed;
	h.data = p;
	if (io->stream_start(io, stream, &h) != 0) {
		/* the stream was never started: closing it frees it quietly */
		io->timer_free(io, p->timer);
		free(p);
		io->stream_close(io, stream);
		return NULL;
	}
	return p;
}
