/* libuv implementation of ProtobufCGrpcIoSystem. */
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-uv.h"

typedef struct UvPost UvPost;
struct UvPost {
	UvPost *next;
	void (*func)(void *);
	void *data;
};

typedef struct {
	ProtobufCGrpcIoSystem base;	/* must be first */
	uv_loop_t *loop;
	int refs;
	bool floating;		/* the creation reference is not yet claimed */
	/* post(): the only thing other threads touch */
	uv_async_t async;
	uv_mutex_t post_mutex;
	UvPost *post_head, *post_tail;
} UvIo;

typedef struct {
	union { uv_tcp_t tcp; uv_pipe_t pipe; };	/* must be first */
	ProtobufCGrpcIoHandler handler;
	bool started;
	char rbuf[16384];
} UvStream;

typedef struct {
	union { uv_tcp_t tcp; uv_pipe_t pipe; };	/* must be first */
	UvIo *io;
	void (*accepted)(void *data, void *stream);
	void *accepted_data;
	bool is_pipe;			/* a unix-domain socket, not TCP */
} UvListener;

typedef struct {
	uv_timer_t timer;		/* must be first */
	void (*callback)(void *);
	void *data;
} UvTimer;

typedef struct {
	uv_prepare_t prepare;		/* must be first */
	void (*hook)(void *);
	void *data;
} UvHook;

static void
free_handle(uv_handle_t *h)
{
	free(h);
}

/* ---- streams ---- */

static void
stream_closed(uv_handle_t *h)
{
	UvStream *s = (UvStream *) h;
	void (*closed)(void *) = s->handler.closed;
	void *data = s->handler.data;
	bool started = s->started;

	free(s);
	if (started && closed != NULL)
		closed(data);
}

static void
stream_alloc(uv_handle_t *h, size_t suggested, uv_buf_t *buf)
{
	UvStream *s = (UvStream *) h;
	(void) suggested;
	*buf = uv_buf_init(s->rbuf, sizeof s->rbuf);
}

static void
stream_read(uv_stream_t *h, ssize_t nread, const uv_buf_t *buf)
{
	UvStream *s = (UvStream *) h;

	if (nread < 0) {
		uv_read_stop(h);
		s->handler.eof(s->handler.data, nread == UV_EOF ? 0 : (int) nread);
	} else if (nread > 0) {
		s->handler.received(s->handler.data, (size_t) nread,
				    (const uint8_t *) buf->base);
	}
}

static int
uv_stream_start_(ProtobufCGrpcIoSystem *io, void *stream,
		 const ProtobufCGrpcIoHandler *handler)
{
	UvStream *s = stream;
	(void) io;

	s->handler = *handler;
	if (uv_read_start((uv_stream_t *) &s->tcp, stream_alloc, stream_read) != 0)
		return -1;
	s->started = true;		/* only now will `closed` be reported */
	return 0;
}

static void
write_done(uv_write_t *req, int status)
{
	(void) status;
	free(req);
}

static int
uv_stream_write_(ProtobufCGrpcIoSystem *io, void *stream, size_t len,
		 const uint8_t *data)
{
	UvStream *s = stream;
	uv_write_t *req = malloc(sizeof(*req) + len);
	uv_buf_t b;
	(void) io;

	if (req == NULL)
		return -1;
	memcpy(req + 1, data, len);
	b = uv_buf_init((char *) (req + 1), (unsigned) len);
	if (uv_write(req, (uv_stream_t *) &s->tcp, &b, 1, write_done) != 0) {
		free(req);
		return -1;
	}
	return 0;
}

static int
uv_stream_peer_address_(ProtobufCGrpcIoSystem *io, void *stream,
			struct sockaddr_storage *addr, socklen_t *len)
{
	UvStream *s = stream;
	int n = (int) sizeof *addr;

	(void) io;
	memset(addr, 0, sizeof *addr);
	if (((uv_handle_t *) s)->type == UV_TCP) {
		if (uv_tcp_getpeername(&s->tcp, (struct sockaddr *) addr, &n) != 0)
			return -1;
		*len = (socklen_t) n;
		return 0;
	}
	/* a Unix-domain peer: the family, and no path */
	((struct sockaddr *) addr)->sa_family = AF_UNIX;
	*len = (socklen_t) sizeof(sa_family_t);
	return 0;
}

static void
uv_stream_close_(ProtobufCGrpcIoSystem *io, void *stream)
{
	UvStream *s = stream;
	(void) io;

	if (s->started)
		uv_read_stop((uv_stream_t *) &s->tcp);
	uv_close((uv_handle_t *) &s->tcp, stream_closed);
}

/* ---- listening ---- */

static void
on_connection(uv_stream_t *server, int status)
{
	UvListener *l = (UvListener *) server;
	UvStream *s;

	if (status < 0)
		return;
	s = calloc(1, sizeof(*s));
	if (s == NULL)
		return;
	if (l->is_pipe)
		uv_pipe_init(l->io->loop, &s->pipe, 0);
	else
		uv_tcp_init(l->io->loop, &s->tcp);
	if (uv_accept(server, (uv_stream_t *) &s->tcp) != 0) {
		uv_close((uv_handle_t *) &s->tcp, stream_closed);
		return;
	}
	l->accepted(l->accepted_data, s);
}

static int
uv_listen_(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	   void (*accepted)(void *, void *), void *accepted_data, void **out)
{
	UvIo *uvio = (UvIo *) io;
	UvListener *l;
	struct sockaddr_storage addr;
	int rv;

	const char *upath = protobuf_c_grpc_io_unix_path(host);

	if (upath == NULL &&
	    uv_ip4_addr(host, (int) port, (struct sockaddr_in *) &addr) != 0 &&
	    uv_ip6_addr(host, (int) port, (struct sockaddr_in6 *) &addr) != 0)
		return -1;
	l = calloc(1, sizeof(*l));
	if (l == NULL)
		return -1;
	l->io = uvio;
	l->accepted = accepted;
	l->accepted_data = accepted_data;
	if (upath != NULL) {
		/* libuv unlinks the socket file when the pipe is closed */
		protobuf_c_grpc_io_unix_unlink_stale(upath);
		l->is_pipe = true;
		uv_pipe_init(uvio->loop, &l->pipe, 0);
		rv = uv_pipe_bind(&l->pipe, upath);
	} else {
		uv_tcp_init(uvio->loop, &l->tcp);
		rv = uv_tcp_bind(&l->tcp, (const struct sockaddr *) &addr, 0);
	}
	if (rv == 0)
		rv = uv_listen((uv_stream_t *) &l->tcp, 128, on_connection);
	if (rv != 0) {
		uv_close((uv_handle_t *) &l->tcp, free_handle);
		return -1;
	}
	*out = l;
	return 0;
}

static void
uv_unlisten_(ProtobufCGrpcIoSystem *io, void *listener)
{
	UvListener *l = listener;
	(void) io;
	uv_close((uv_handle_t *) &l->tcp, free_handle);
}

/* ---- connecting ---- */

typedef struct UvConnect {
	uv_getaddrinfo_t gai;		/* must be first */
	uv_connect_t creq;
	UvIo *io;
	struct addrinfo *res, *cur;
	UvStream *stream;		/* the attempt in flight */
	void (*connected)(void *, void *, int);
	void *data;
	bool cancelled;
	int outstanding;		/* getaddrinfo / connect requests in flight */
} UvConnect;

static void
connect_destroy_if_idle(UvConnect *uc)
{
	if (uc->outstanding > 0)
		return;
	if (uc->res != NULL)
		uv_freeaddrinfo(uc->res);
	free(uc);
}

static void
connect_try_next(UvConnect *uc);

static void
connect_failed(UvConnect *uc, int error)
{
	void (*cb)(void *, void *, int) = uc->connected;
	void *data = uc->data;

	connect_destroy_if_idle(uc);
	cb(data, NULL, error);
}

static void
on_connect_done(uv_connect_t *req, int status)
{
	UvConnect *uc = req->data;
	UvStream *s = uc->stream;

	uc->outstanding--;
	uc->stream = NULL;
	if (uc->cancelled) {		/* cancel_connect closed the stream */
		connect_destroy_if_idle(uc);
		return;
	}
	if (status == 0) {
		void (*cb)(void *, void *, int) = uc->connected;
		void *data = uc->data;
		connect_destroy_if_idle(uc);
		cb(data, s, 0);
		return;
	}
	uv_close((uv_handle_t *) &s->tcp, stream_closed);	/* never started */
	if (uc->cur != NULL && uc->cur->ai_next != NULL) {
		uc->cur = uc->cur->ai_next;
		connect_try_next(uc);
		return;
	}
	connect_failed(uc, status);
}

static void
connect_try_next(UvConnect *uc)
{
	UvStream *s = calloc(1, sizeof(*s));
	int rv;

	if (s == NULL) {
		connect_failed(uc, UV_ENOMEM);
		return;
	}
	uv_tcp_init(uc->io->loop, &s->tcp);
	uc->stream = s;
	uc->creq.data = uc;
	rv = uv_tcp_connect(&uc->creq, &s->tcp, uc->cur->ai_addr, on_connect_done);
	if (rv != 0) {
		uc->stream = NULL;
		uv_close((uv_handle_t *) &s->tcp, stream_closed);
		if (uc->cur->ai_next != NULL) {
			uc->cur = uc->cur->ai_next;
			connect_try_next(uc);
		} else {
			connect_failed(uc, rv);
		}
		return;
	}
	uc->outstanding++;
}

static void
on_resolved(uv_getaddrinfo_t *req, int status, struct addrinfo *res)
{
	UvConnect *uc = (UvConnect *) req;

	uc->outstanding--;
	uc->res = res;			/* freed with uc */
	if (uc->cancelled) {
		connect_destroy_if_idle(uc);
		return;
	}
	if (status != 0 || res == NULL) {
		connect_failed(uc, status != 0 ? status : UV_EAI_NONAME);
		return;
	}
	uc->cur = res;
	connect_try_next(uc);
}

static int
uv_connect_(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	    void (*connected)(void *, void *, int), void *data, void **handle)
{
	UvConnect *uc = calloc(1, sizeof(*uc));
	struct addrinfo hints;
	char portstr[16];

	if (uc == NULL)
		return -1;
	uc->io = (UvIo *) io;
	uc->connected = connected;
	uc->data = data;
	if (protobuf_c_grpc_io_unix_path(host) != NULL) {
		/* no lookup: the connection is made, and reported, from the loop */
		UvStream *s = calloc(1, sizeof(*s));

		if (s == NULL) {
			free(uc);
			return -1;
		}
		uv_pipe_init(uc->io->loop, &s->pipe, 0);
		uc->stream = s;
		uc->creq.data = uc;
		uc->outstanding = 1;
		uv_pipe_connect(&uc->creq, &s->pipe, protobuf_c_grpc_io_unix_path(host),
				on_connect_done);
		*handle = uc;
		return 0;
	}
	snprintf(portstr, sizeof portstr, "%u", port);
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	uc->outstanding = 1;
	if (uv_getaddrinfo(uc->io->loop, &uc->gai, on_resolved, host, portstr,
			   &hints) != 0) {
		free(uc);
		return -1;
	}
	*handle = uc;
	return 0;
}

static void
uv_cancel_connect_(ProtobufCGrpcIoSystem *io, void *handle)
{
	UvConnect *uc = handle;
	(void) io;

	uc->cancelled = true;
	if (uc->stream != NULL) {
		/* the pending connect request completes with UV_ECANCELED */
		uv_close((uv_handle_t *) &uc->stream->tcp, stream_closed);
	} else if (uc->outstanding > 0) {
		uv_cancel((uv_req_t *) &uc->gai);	/* may be too late: fine */
	}
}

/* ---- timers and hooks ---- */

static void
timer_fired(uv_timer_t *t)
{
	UvTimer *tm = (UvTimer *) t;
	tm->callback(tm->data);
}

static void *
uv_timer_new_(ProtobufCGrpcIoSystem *io, void (*cb)(void *), void *data)
{
	UvTimer *t = calloc(1, sizeof(*t));
	if (t == NULL)
		return NULL;
	t->callback = cb;
	t->data = data;
	uv_timer_init(((UvIo *) io)->loop, &t->timer);
	return t;
}

static void
uv_timer_start_(ProtobufCGrpcIoSystem *io, void *timer, uint64_t ms)
{
	(void) io;
	uv_timer_start(timer, timer_fired, ms, 0);
}

static void
uv_timer_stop_(ProtobufCGrpcIoSystem *io, void *timer)
{
	(void) io;
	uv_timer_stop(timer);
}

static void
uv_timer_free_(ProtobufCGrpcIoSystem *io, void *timer)
{
	(void) io;
	uv_timer_stop(timer);
	uv_close(timer, free_handle);
}

/*
 * A prepare handle runs after the timer callbacks of an iteration and before
 * the loop blocks, so output produced by timers is flushed before waiting.
 * (A check handle would run only after the next wakeup.)
 */
static void
hook_fired(uv_prepare_t *c)
{
	UvHook *h = (UvHook *) c;
	h->hook(h->data);
}

static void *
uv_add_hook_(ProtobufCGrpcIoSystem *io, void (*hook)(void *), void *data)
{
	UvHook *h = calloc(1, sizeof(*h));
	if (h == NULL)
		return NULL;
	h->hook = hook;
	h->data = data;
	uv_prepare_init(((UvIo *) io)->loop, &h->prepare);
	uv_prepare_start(&h->prepare, hook_fired);
	uv_unref((uv_handle_t *) &h->prepare);	/* must not keep the loop alive */
	return h;
}

static void
uv_remove_hook_(ProtobufCGrpcIoSystem *io, void *hook)
{
	UvHook *h = hook;
	(void) io;
	uv_prepare_stop(&h->prepare);
	uv_close((uv_handle_t *) &h->prepare, free_handle);
}

static void
uv_ref_(ProtobufCGrpcIoSystem *io)
{
	UvIo *u = (UvIo *) io;

	/* like g_object_ref_sink(): the first reference claims the creation
	 * reference instead of adding one */
	if (u->floating)
		u->floating = false;
	else
		u->refs++;
}

/* ---- posting from other threads ---- */

static void
async_fired(uv_async_t *a)
{
	UvIo *io = (UvIo *) ((char *) a - offsetof(UvIo, async));
	UvPost *list;

	uv_mutex_lock(&io->post_mutex);
	list = io->post_head;
	io->post_head = io->post_tail = NULL;
	uv_mutex_unlock(&io->post_mutex);
	while (list != NULL) {
		UvPost *p = list;

		list = p->next;
		p->func(p->data);
		free(p);
	}
}

static int
uv_post_(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *data)
{
	UvIo *u = (UvIo *) io;
	UvPost *p = malloc(sizeof(*p));

	if (p == NULL)
		return -1;
	p->next = NULL;
	p->func = func;
	p->data = data;
	uv_mutex_lock(&u->post_mutex);
	if (u->post_tail != NULL)
		u->post_tail->next = p;
	else
		u->post_head = p;
	u->post_tail = p;
	uv_mutex_unlock(&u->post_mutex);
	uv_async_send(&u->async);
	return 0;
}

/* ---- background work: libuv's own thread pool ---- */

typedef struct {
	uv_work_t req;			/* must be first */
	void *(*run)(void *);
	void *data;
	void *output;
	void (*done)(void *, void *);
	void *done_data;
} UvWork;

static void
work_run(uv_work_t *req)
{
	UvWork *w = (UvWork *) req;

	w->output = w->run(w->data);
}

static void
work_done(uv_work_t *req, int status)
{
	UvWork *w = (UvWork *) req;
	void (*done)(void *, void *) = w->done;
	void *output = w->output, *done_data = w->done_data;

	(void) status;			/* it is never cancelled */
	free(w);
	done(output, done_data);
}

static int
uv_run_in_background_(ProtobufCGrpcIoSystem *io, void *(*run)(void *),
		      void *data, void (*done)(void *, void *),
		      void *done_data)
{
	UvWork *w = calloc(1, sizeof(*w));

	if (w == NULL)
		return -1;
	w->run = run;
	w->data = data;
	w->done = done;
	w->done_data = done_data;
	if (uv_queue_work(((UvIo *) io)->loop, &w->req, work_run,
			  work_done) != 0) {
		free(w);
		return -1;
	}
	return 0;
}

static void
io_closed(uv_handle_t *h)
{
	UvIo *io = (UvIo *) ((char *) h - offsetof(UvIo, async));

	while (io->post_head != NULL) {		/* never run: not delivered */
		UvPost *p = io->post_head;

		io->post_head = p->next;
		free(p);
	}
	uv_mutex_destroy(&io->post_mutex);
	free(io);
}

static void
uv_destroy_(ProtobufCGrpcIoSystem *io)
{
	UvIo *u = (UvIo *) io;

	if (--u->refs == 0)
		uv_close((uv_handle_t *) &u->async, io_closed);
}

static void
uv_describe_error_(ProtobufCGrpcIoSystem *io, int error,
		   ProtobufCGrpcIoFailure *out, size_t size, char *buf)
{
	(void) io;
	out->adapter = "uv";
	out->code = error;
	out->message = buf;
	uv_strerror_r(error, buf, size);
	if (error <= -3000 && error > -4000) {
		/* the UV_EAI_* family (-3000 and down): libuv's resolver errors */
		out->operation = PROTOBUF_C_GRPC_IO_RESOLVE;
		out->os_errno = 0;
	} else {
		/* on Unix a UV_E* code is -errno, apart from libuv's own */
		out->os_errno = error < 0 && error > -1000 ? -error : 0;
	}
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_try_new_uv(const ProtobufCGrpcUvOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcUvOptions o;
	uv_loop_t *loop;
	UvIo *io;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	loop = o.loop != NULL ? o.loop : uv_default_loop();
	io = calloc(1, sizeof(*io));

	if (io == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	io->loop = loop;
	if (uv_mutex_init(&io->post_mutex) != 0) {
		free(io);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"cannot make a mutex");
		return NULL;
	}
	if (uv_async_init(loop, &io->async, async_fired) != 0) {
		uv_mutex_destroy(&io->post_mutex);
		free(io);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"cannot make the async handle");
		return NULL;
	}
	/* it must not keep the loop alive: that is up to the application */
	uv_unref((uv_handle_t *) &io->async);
	io->base.listen = uv_listen_;
	io->base.unlisten = uv_unlisten_;
	io->base.connect = uv_connect_;
	io->base.cancel_connect = uv_cancel_connect_;
	io->base.stream_start = uv_stream_start_;
	io->base.stream_write = uv_stream_write_;
	io->base.stream_close = uv_stream_close_;
	io->base.stream_peer_address = uv_stream_peer_address_;
	io->base.timer_new = uv_timer_new_;
	io->base.timer_start = uv_timer_start_;
	io->base.timer_stop = uv_timer_stop_;
	io->base.timer_free = uv_timer_free_;
	io->base.add_iteration_hook = uv_add_hook_;
	io->base.remove_iteration_hook = uv_remove_hook_;
	io->base.destroy = uv_destroy_;
	io->base.ref = uv_ref_;
	io->base.post = uv_post_;
	io->base.run_in_background = uv_run_in_background_;
	io->base.describe_error = uv_describe_error_;
	io->refs = 1;
	io->floating = true;
	return &io->base;
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_uv(const ProtobufCGrpcUvOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcIoSystem *made =
		protobuf_c_grpc_io_system_try_new_uv(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("io_system_new_uv", &error);
	return made;
}
