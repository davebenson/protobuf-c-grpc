/*
 * GLib main-loop implementation of ProtobufCGrpcIoSystem.
 *
 * The mapping onto a GMainContext:
 *   - each socket has one GSource, with its file descriptor added by
 *     g_source_add_unix_fd() while there is anything to wait for;
 *   - timers are GSources with a monotonic deadline (so no wall-clock jumps
 *     and no limit on the delay) that they report as the poll timeout;
 *   - deferred tasks (completion callbacks, deferred frees) are idle sources:
 *     one-shot, and the context does not block while one is pending;
 *   - iteration hooks are sources whose `prepare` function runs the hook. The
 *     context calls it at the start of every iteration, before it works out
 *     what to wait for, and the source has the highest priority so that
 *     nothing ready can keep it from running.
 *
 * `post` attaches an idle source from whichever thread calls it, which GLib
 * allows and which wakes the context.
 *
 * `connect` resolves names with GResolver (GIO), whose lookups run in worker
 * threads and report to the loop, so a slow DNS server does not block it.
 *
 * Objects are never freed from inside a callback: closing something removes
 * its source, closes its descriptor and queues a task that reports completion
 * and frees the memory, so no callback can arrive for a freed object.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <gio/gio.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-glib.h"

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

#define EV_READ  1u
#define EV_WRITE 2u

enum { K_STREAM, K_LISTENER, K_CONNECT };

typedef struct Entry Entry;

/* The source of one descriptor. */
typedef struct {
	GSource base;
	Entry *e;
	gpointer tag;		/* from g_source_add_unix_fd(); NULL: not polled */
} FdSource;

struct Entry {
	int kind;
	int fd;			/* -1 once closed */
	unsigned watched;	/* EV_READ and/or EV_WRITE; 0: not polled */
	bool closing;
	GMainContext *ctx;	/* not owned: the I/O system holds it */
	FdSource *src;		/* NULL until first needed, and once closed */
};

typedef struct {
	ProtobufCGrpcIoSystem base;	/* must be first */
	GMainContext *ctx;
	int refs;
	bool floating;		/* the creation reference is not yet claimed */
	GThreadPool *pool;	/* made when first needed */
} GlibIo;

typedef struct {
	Entry e;			/* must be first */
	ProtobufCGrpcIoHandler handler;
	bool started;
	bool eof_seen;
	uint8_t *wbuf;			/* unsent output */
	size_t wlen, woff, wcap;
	uint8_t rbuf[16384];
} Stream;

typedef struct {
	Entry e;			/* must be first */
	void (*accepted)(void *, void *);
	void *accepted_data;
	char *unix_path;		/* a socket file to remove when it stops */
} Listener;

typedef struct {
	Entry e;			/* must be first; fd: current attempt */
	GList *addrs, *cur;		/* GInetAddress, from the resolver */
	GCancellable *cancellable;	/* while resolving */
	GSource *guard;			/* while resolving: see resolve_guard */
	bool resolving;
	unsigned port;
	void (*connected)(void *, void *, int);
	void *data;
	bool cancelled;
	int last_error;
	char *unix_path;		/* connecting to a socket, not resolving */
} Connect;

/* A timer is its own source: asleep (no deadline) until it is started. */
typedef struct {
	GSource base;
	gint64 deadline;	/* monotonic microseconds; -1: asleep */
	void (*callback)(void *);
	void *data;
} Timer;

typedef struct {
	GSource base;
	void (*hook)(void *);
	void *data;
} Hook;

/* ---- tasks ---- */

typedef struct {
	void (*func)(void *);
	void *arg;
} Task;

static gboolean
task_run(gpointer data)
{
	Task *t = data;
	void (*func)(void *) = t->func;
	void *arg = t->arg;

	free(t);
	func(arg);
	return G_SOURCE_REMOVE;
}

static int
task_post(GMainContext *ctx, void (*func)(void *), void *arg)
{
	Task *t = malloc(sizeof(*t));
	GSource *s;

	if (t == NULL)
		return -1;
	t->func = func;
	t->arg = arg;
	s = g_idle_source_new();
	g_source_set_priority(s, G_PRIORITY_DEFAULT);
	g_source_set_callback(s, task_run, t, NULL);
	g_source_attach(s, ctx);
	g_source_unref(s);
	return 0;
}

/* ---- descriptor sources ---- */

static void entry_event(Entry *e, unsigned events);

static gboolean
fdsrc_check(GSource *s)
{
	FdSource *f = (FdSource *) s;

	return f->tag != NULL && g_source_query_unix_fd(s, f->tag) != 0;
}

static gboolean
fdsrc_dispatch(GSource *s, GSourceFunc callback, gpointer user_data)
{
	FdSource *f = (FdSource *) s;
	Entry *e = f->e;
	GIOCondition rev = f->tag != NULL ? g_source_query_unix_fd(s, f->tag) : 0;
	unsigned ev = 0;
	(void) callback;
	(void) user_data;

	/* an error or hang-up is delivered to whatever was asked for, so that the
	 * read or write that fails reports it */
	if (rev & (G_IO_IN | G_IO_HUP | G_IO_ERR))
		ev |= e->watched & EV_READ;
	if (rev & (G_IO_OUT | G_IO_HUP | G_IO_ERR))
		ev |= e->watched & EV_WRITE;
	if (ev != 0 && !e->closing)
		entry_event(e, ev);
	return G_SOURCE_CONTINUE;
}

static GSourceFuncs fdsrc_funcs = { NULL, fdsrc_check, fdsrc_dispatch, NULL,
				    NULL, NULL };

static void
entry_init(Entry *e, GMainContext *ctx, int kind, int fd)
{
	e->kind = kind;
	e->fd = fd;
	e->watched = 0;
	e->closing = false;
	e->ctx = ctx;
	e->src = NULL;
}

static GIOCondition
conditions(unsigned events)
{
	return (GIOCondition) (((events & EV_READ) ? G_IO_IN : 0) |
			       ((events & EV_WRITE) ? G_IO_OUT : 0));
}

/* Watch for `events` (EV_READ and/or EV_WRITE), or stop watching with 0. A
 * descriptor that is not wanted is not polled at all: a hang-up could
 * otherwise wake the loop again and again with nobody to handle it. */
static void
entry_watch(Entry *e, unsigned events)
{
	FdSource *f;

	if (e->closing || e->fd < 0 || events == e->watched)
		return;
	f = e->src;
	if (events == 0) {
		if (f != NULL && f->tag != NULL) {
			g_source_remove_unix_fd(&f->base, f->tag);
			f->tag = NULL;
		}
		e->watched = 0;
		return;
	}
	if (f == NULL) {
		f = (FdSource *) g_source_new(&fdsrc_funcs, sizeof(FdSource));
		f->e = e;
		g_source_attach(&f->base, e->ctx);
		e->src = f;
	}
	if (f->tag == NULL)
		f->tag = g_source_add_unix_fd(&f->base, e->fd, conditions(events));
	else
		g_source_modify_unix_fd(&f->base, f->tag, conditions(events));
	e->watched = events;
}

/* Take the entry out of the context and close its descriptor. The memory
 * stays valid until the task that frees it runs. */
static void
entry_close(Entry *e)
{
	if (e->closing)
		return;
	e->closing = true;
	e->watched = 0;
	if (e->src != NULL) {
		g_source_destroy(&e->src->base);
		g_source_unref(&e->src->base);
		e->src = NULL;
	}
	if (e->fd >= 0) {
		close(e->fd);
		e->fd = -1;
	}
}

static int
set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
		return -1;
	fl = fcntl(fd, F_GETFD, 0);
	if (fl >= 0)
		fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
	return 0;
}

static void
socket_setup(int fd)
{
	int one = 1;

#ifdef SO_NOSIGPIPE
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

/* ---- streams ---- */

static Stream *
stream_new(GMainContext *ctx, int fd)
{
	Stream *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	entry_init(&s->e, ctx, K_STREAM, fd);
	return s;
}

static void
stream_update_events(Stream *s)
{
	entry_watch(&s->e, ((s->started && !s->eof_seen) ? EV_READ : 0) |
			   (s->woff < s->wlen ? EV_WRITE : 0));
}

/* 0: all sent, 1: would block, -1: failed */
static int
stream_flush(Stream *s)
{
	while (s->woff < s->wlen) {
		ssize_t n = send(s->e.fd, s->wbuf + s->woff, s->wlen - s->woff,
				 SEND_FLAGS);

		if (n > 0) {
			s->woff += (size_t) n;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			return 1;
		} else {
			s->wlen = s->woff = 0;
			return -1;
		}
	}
	s->wlen = s->woff = 0;
	return 0;
}

static int
glib_stream_start(ProtobufCGrpcIoSystem *io, void *stream,
		  const ProtobufCGrpcIoHandler *handler)
{
	Stream *s = stream;
	(void) io;

	if (s->e.closing)
		return -1;
	s->handler = *handler;
	s->started = true;		/* from now on `closed` is reported */
	stream_update_events(s);
	return 0;
}

static int
glib_stream_write(ProtobufCGrpcIoSystem *io, void *stream,
		  size_t len, const uint8_t *data)
{
	Stream *s = stream;
	(void) io;

	if (s->e.closing)
		return -1;
	if (len == 0)
		return 0;
	if (s->woff == s->wlen) {
		/* nothing queued: write directly, queue what does not fit */
		while (len > 0) {
			ssize_t n = send(s->e.fd, data, len, SEND_FLAGS);

			if (n > 0) {
				data += n;
				len -= (size_t) n;
			} else if (n < 0 && errno == EINTR) {
				continue;
			} else if (n < 0 && (errno == EAGAIN ||
					     errno == EWOULDBLOCK)) {
				break;
			} else {
				return -1;
			}
		}
		if (len == 0)
			return 0;
	}
	if (s->wlen + len > s->wcap) {
		size_t cap = s->wcap ? s->wcap : 4096;
		uint8_t *nb;

		if (s->woff > 0) {	/* reclaim the sent prefix first */
			memmove(s->wbuf, s->wbuf + s->woff, s->wlen - s->woff);
			s->wlen -= s->woff;
			s->woff = 0;
		}
		while (cap < s->wlen + len)
			cap *= 2;
		nb = realloc(s->wbuf, cap);
		if (nb == NULL)
			return -1;
		s->wbuf = nb;
		s->wcap = cap;
	}
	memcpy(s->wbuf + s->wlen, data, len);
	s->wlen += len;
	stream_update_events(s);
	return 0;
}

static void
stream_closed_task(void *arg)
{
	Stream *s = arg;
	void (*closed)(void *) = s->handler.closed;
	void *data = s->handler.data;
	bool started = s->started;

	free(s->wbuf);
	free(s);
	if (started && closed != NULL)
		closed(data);
}

static int
glib_stream_peer_address(ProtobufCGrpcIoSystem *io, void *stream,
		      struct sockaddr_storage *addr, socklen_t *len)
{
	(void) io;
	return protobuf_c_grpc_io_fd_peer_address(((Stream *) stream)->e.fd, addr, len);
}

static void
glib_stream_close(ProtobufCGrpcIoSystem *io, void *stream)
{
	Stream *s = stream;
	(void) io;

	if (s->e.closing)
		return;
	if (s->woff < s->wlen)
		stream_flush(s);	/* best effort */
	entry_close(&s->e);
	if (task_post(s->e.ctx, stream_closed_task, s) != 0)
		abort();		/* cannot report completion */
}

static void
stream_dispatch(Stream *s, unsigned events)
{
	if ((events & EV_WRITE) && s->woff < s->wlen) {
		stream_flush(s);	/* on failure the read side reports it */
		stream_update_events(s);
	}
	if (s->e.closing)
		return;
	if ((events & EV_READ) && s->started && !s->eof_seen) {
		ssize_t n = read(s->e.fd, s->rbuf, sizeof s->rbuf);

		if (n > 0) {
			s->handler.received(s->handler.data, (size_t) n, s->rbuf);
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK &&
				      errno != EINTR)) {
			int err = n == 0 ? 0 : errno;

			s->eof_seen = true;
			stream_update_events(s);
			s->handler.eof(s->handler.data, err);
		}
	}
	if (!s->e.closing)
		stream_update_events(s);
}

/* ---- listening ---- */

static int
glib_listen(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	    void (*accepted)(void *, void *), void *accepted_data, void **out)
{
	GMainContext *ctx = ((GlibIo *) io)->ctx;
	struct sockaddr_storage addr;
	socklen_t alen;
	Listener *l;
	int fd, one = 1;
	const char *upath;

	memset(&addr, 0, sizeof addr);
	if (port > 65535)
		return -1;
	upath = protobuf_c_grpc_io_unix_path(host);
	if (upath != NULL) {
		if (protobuf_c_grpc_io_unix_sockaddr(upath, &addr, &alen) != 0)
			return -1;
		protobuf_c_grpc_io_unix_unlink_stale(upath);
	} else if (inet_pton(AF_INET, host, &((struct sockaddr_in *) &addr)->sin_addr) == 1) {
		struct sockaddr_in *a = (struct sockaddr_in *) &addr;

		a->sin_family = AF_INET;
		a->sin_port = htons((uint16_t) port);
		alen = sizeof *a;
	} else if (inet_pton(AF_INET6, host,
			     &((struct sockaddr_in6 *) &addr)->sin6_addr) == 1) {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *) &addr;

		a->sin6_family = AF_INET6;
		a->sin6_port = htons((uint16_t) port);
		alen = sizeof *a;
	} else {
		return -1;
	}
	fd = socket(addr.ss_family, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (set_nonblock(fd) != 0 ||
	    bind(fd, (struct sockaddr *) &addr, alen) != 0 ||
	    listen(fd, 128) != 0) {
		close(fd);
		return -1;
	}
	l = calloc(1, sizeof(*l));
	if (l == NULL) {
		close(fd);
		return -1;
	}
	l->accepted = accepted;
	l->accepted_data = accepted_data;
	l->unix_path = upath != NULL ? strdup(upath) : NULL;
	entry_init(&l->e, ctx, K_LISTENER, fd);
	entry_watch(&l->e, EV_READ);
	*out = l;
	return 0;
}

static void
listener_free_task(void *arg)
{
	Listener *l = arg;

	protobuf_c_grpc_io_unix_remove(l->unix_path);
	free(l);
}

static void
glib_unlisten(ProtobufCGrpcIoSystem *io, void *listener)
{
	Listener *l = listener;
	(void) io;

	if (l->e.closing)
		return;
	entry_close(&l->e);
	if (task_post(l->e.ctx, listener_free_task, l) != 0)
		abort();
}

static void
listener_dispatch(Listener *l)
{
	int i;

	for (i = 0; i < 64 && !l->e.closing; i++) {
		int fd = accept(l->e.fd, NULL, NULL);
		Stream *s;

		if (fd < 0)
			break;		/* EAGAIN, or nothing we can do */
		if (set_nonblock(fd) != 0 ||
		    (s = stream_new(l->e.ctx, fd)) == NULL) {
			close(fd);
			continue;
		}
		socket_setup(fd);
		l->accepted(l->accepted_data, s);
	}
}

/* ---- connecting ---- */

static void
connect_free(Connect *c)
{
	g_list_free_full(c->addrs, g_object_unref);
	free(c->unix_path);
	if (c->cancellable != NULL)
		g_object_unref(c->cancellable);
	free(c);
}

static void
connect_free_task(void *arg)
{
	connect_free(arg);
}

static void
connect_report_task(void *arg)
{
	Connect *c = arg;
	void (*cb)(void *, void *, int) = c->connected;
	void *data = c->data;
	int err = c->last_error ? c->last_error : EIO;
	bool cancelled = c->cancelled;

	connect_free(c);
	if (!cancelled)
		cb(data, NULL, err);
}

static void connect_try_next(Connect *c);

/* every address failed (or none resolved): report from a task, never from
 * inside the call that started or continued the attempt */
static void
connect_fail(Connect *c)
{
	if (task_post(c->e.ctx, connect_report_task, c) != 0)
		abort();
}

static void
connect_try_next(Connect *c)
{
	for (; c->cur != NULL; c->cur = c->cur->next) {
		struct sockaddr_storage ss;
		GSocketAddress *sa = g_inet_socket_address_new(
			(GInetAddress *) c->cur->data, (guint16) c->port);
		int fd, rv;
		int family;
		socklen_t len;

		memset(&ss, 0, sizeof ss);
		len = (socklen_t) g_socket_address_get_native_size(sa);
		if (len > sizeof ss ||
		    !g_socket_address_to_native(sa, &ss, sizeof ss, NULL)) {
			g_object_unref(sa);
			c->last_error = EAFNOSUPPORT;
			continue;
		}
		g_object_unref(sa);
		family = ss.ss_family;
		fd = socket(family, SOCK_STREAM, 0);
		if (fd < 0) {
			c->last_error = errno;
			continue;
		}
		if (set_nonblock(fd) != 0) {
			c->last_error = errno;
			close(fd);
			continue;
		}
		socket_setup(fd);
		rv = connect(fd, (struct sockaddr *) &ss, len);
		if (rv == 0 || errno == EINPROGRESS || errno == EINTR) {
			/* completion (even an immediate one) is seen as
			 * writability, from the loop; an error may show as
			 * either direction */
			entry_init(&c->e, c->e.ctx, K_CONNECT, fd);
			entry_watch(&c->e, EV_WRITE | EV_READ);
			return;
		}
		c->last_error = errno;
		close(fd);
	}
	connect_fail(c);
}

/* A source that exists while a lookup is under way. The resolver works in a
 * thread and puts nothing in the context until it has finished, so without
 * this a loop that is waiting for the answer would look as if it had nothing
 * left to wait for. It never becomes ready; asking for a timeout is how it
 * shows that the context is still expecting something. */
static gboolean
guard_prepare(GSource *s, gint *timeout)
{
	(void) s;
	*timeout = 1000;
	return FALSE;
}

static gboolean
guard_dispatch(GSource *s, GSourceFunc cb, gpointer data)
{
	(void) s; (void) cb; (void) data;
	return G_SOURCE_CONTINUE;
}

static GSourceFuncs guard_funcs = { guard_prepare, NULL, guard_dispatch,
				    NULL, NULL, NULL };

static void
resolved(GObject *source, GAsyncResult *result, gpointer user_data)
{
	Connect *c = user_data;
	GError *error = NULL;
	GList *list;

	list = g_resolver_lookup_by_name_finish(G_RESOLVER(source), result, &error);
	c->resolving = false;
	g_source_destroy(c->guard);
	g_source_unref(c->guard);
	c->guard = NULL;
	if (c->cancelled) {		/* nobody is waiting: just clean up */
		g_list_free_full(list, g_object_unref);
		g_clear_error(&error);
		connect_free(c);
		return;
	}
	if (list == NULL) {
		/* resolver errors are reported as -1000 - G_RESOLVER_ERROR_* */
		c->last_error = error != NULL ? -1000 - error->code : EINVAL;
		g_clear_error(&error);
		connect_fail(c);
		return;
	}
	c->addrs = c->cur = list;
	connect_try_next(c);
}

/* Connecting to a socket: no lookup, one attempt, reported from the loop. */
static void
connect_unix(Connect *c)
{
	struct sockaddr_storage ss;
	socklen_t len;
	int fd;

	if (protobuf_c_grpc_io_unix_sockaddr(c->unix_path, &ss, &len) != 0) {
		c->last_error = ENAMETOOLONG;
		connect_fail(c);
		return;
	}
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || set_nonblock(fd) != 0) {
		c->last_error = errno;
		if (fd >= 0)
			close(fd);
		connect_fail(c);
		return;
	}
	socket_setup(fd);
	if (connect(fd, (struct sockaddr *) &ss, len) == 0 || errno == EINPROGRESS ||
	    errno == EINTR) {
		entry_init(&c->e, c->e.ctx, K_CONNECT, fd);
		entry_watch(&c->e, EV_WRITE | EV_READ);
		return;
	}
	c->last_error = errno;
	close(fd);
	connect_fail(c);
}

static int
glib_connect(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	     void (*connected)(void *, void *, int), void *data, void **handle)
{
	GMainContext *ctx = ((GlibIo *) io)->ctx;
	Connect *c;

	if (port > 65535)
		return -1;
	c = calloc(1, sizeof(*c));
	if (c == NULL)
		return -1;
	c->port = port;
	c->connected = connected;
	c->data = data;
	entry_init(&c->e, ctx, K_CONNECT, -1);
	if (protobuf_c_grpc_io_unix_path(host) != NULL) {
		c->unix_path = strdup(protobuf_c_grpc_io_unix_path(host));
		if (c->unix_path == NULL) {
			free(c);
			return -1;
		}
		connect_unix(c);
		*handle = c;
		return 0;
	}
	c->cancellable = g_cancellable_new();
	c->guard = g_source_new(&guard_funcs, sizeof(GSource));
	g_source_attach(c->guard, ctx);
	c->resolving = true;
	/* The answer is delivered to the thread-default context of whoever
	 * asks, which must be ours. Resolving a numeric address does not block
	 * or use a thread, but its answer too arrives from the loop. */
	g_main_context_push_thread_default(ctx);
	g_resolver_lookup_by_name_async(g_resolver_get_default(), host,
					c->cancellable, resolved, c);
	g_main_context_pop_thread_default(ctx);
	*handle = c;
	return 0;
}

static void
glib_cancel_connect(ProtobufCGrpcIoSystem *io, void *handle)
{
	Connect *c = handle;
	(void) io;

	if (c->cancelled)
		return;
	c->cancelled = true;
	if (c->resolving) {
		/* the lookup always calls back, once, and that frees it */
		g_cancellable_cancel(c->cancellable);
		return;
	}
	if (c->e.fd >= 0) {
		/* in flight: nobody else will report it */
		entry_close(&c->e);
		if (task_post(c->e.ctx, connect_free_task, c) != 0)
			abort();
	}
	/* otherwise a report task is already queued; it sees `cancelled` */
}

static void
connect_dispatch(Connect *c)
{
	int err = 0;
	socklen_t elen = sizeof err;
	void (*cb)(void *, void *, int);
	void *data;
	Stream *s;
	int fd;

	if (getsockopt(c->e.fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0)
		err = errno;
	if (err != 0) {
		c->last_error = err;
		entry_close(&c->e);
		c->cur = c->cur != NULL ? c->cur->next : NULL;
		connect_try_next(c);	/* re-initialises the entry */
		return;
	}
	/* connected: the descriptor becomes a stream */
	entry_watch(&c->e, 0);
	fd = c->e.fd;
	c->e.fd = -1;		/* keep entry_close from closing it */
	entry_close(&c->e);
	cb = c->connected;
	data = c->data;
	s = stream_new(c->e.ctx, fd);
	if (s == NULL) {
		close(fd);
		c->last_error = ENOMEM;
		connect_fail(c);
		return;
	}
	connect_free(c);
	cb(data, s, 0);
}

/* ---- the source callback ---- */

static void
entry_event(Entry *e, unsigned events)
{
	switch (e->kind) {
	case K_STREAM:
		stream_dispatch((Stream *) e, events);
		break;
	case K_LISTENER:
		listener_dispatch((Listener *) e);
		break;
	case K_CONNECT:
		connect_dispatch((Connect *) e);
		break;
	}
}

/* ---- timers ---- */

/* Not g_source_set_ready_time(): every change of it wakes the context up, and
 * the core restarts its timers from the iteration hook, which would keep the
 * loop from ever sleeping. The deadline is kept here and turned into a poll
 * timeout by `prepare`; the hook has a higher priority than the timers, so a
 * deadline it sets is seen in the same iteration. */
static gboolean
timer_prepare(GSource *s, gint *timeout)
{
	Timer *t = (Timer *) s;
	gint64 diff;

	if (t->deadline < 0) {
		*timeout = -1;
		return FALSE;
	}
	diff = t->deadline - g_get_monotonic_time();
	if (diff <= 0) {
		*timeout = 0;
		return TRUE;
	}
	diff = (diff + 999) / 1000;
	*timeout = diff > G_MAXINT ? G_MAXINT : (gint) diff;
	return FALSE;
}

static gboolean
timer_check(GSource *s)
{
	Timer *t = (Timer *) s;

	return t->deadline >= 0 && g_get_monotonic_time() >= t->deadline;
}

static gboolean
timer_dispatch(GSource *s, GSourceFunc callback, gpointer user_data)
{
	Timer *t = (Timer *) s;
	void (*cb)(void *) = t->callback;
	void *data = t->data;
	(void) callback;
	(void) user_data;

	/* one-shot: asleep again unless the callback starts it */
	t->deadline = -1;
	cb(data);
	return G_SOURCE_CONTINUE;
}

static GSourceFuncs timer_funcs = { timer_prepare, timer_check, timer_dispatch,
				    NULL, NULL, NULL };

static void *
glib_timer_new(ProtobufCGrpcIoSystem *io, void (*cb)(void *), void *data)
{
	Timer *t = (Timer *) g_source_new(&timer_funcs, sizeof(Timer));

	t->callback = cb;
	t->data = data;
	t->deadline = -1;
	g_source_attach(&t->base, ((GlibIo *) io)->ctx);
	return t;
}

static void
glib_timer_stop(ProtobufCGrpcIoSystem *io, void *timer)
{
	(void) io;
	((Timer *) timer)->deadline = -1;
}

static void
glib_timer_start(ProtobufCGrpcIoSystem *io, void *timer, uint64_t ms)
{
	gint64 now = g_get_monotonic_time();
	(void) io;

	/* A timer started from a timer callback with 0 ms is due at once but
	 * runs in the next iteration: one that restarts itself cannot starve
	 * the loop. */
	if (ms > (uint64_t) ((G_MAXINT64 - now) / 1000))
		ms = (uint64_t) ((G_MAXINT64 - now) / 1000);
	((Timer *) timer)->deadline = now + (gint64) ms * 1000;
}

static void
glib_timer_free(ProtobufCGrpcIoSystem *io, void *timer)
{
	Timer *t = timer;
	(void) io;

	g_source_destroy(&t->base);
	g_source_unref(&t->base);
}

/* ---- hooks ---- */

static gboolean
hook_prepare(GSource *s, gint *timeout)
{
	Hook *h = (Hook *) s;

	*timeout = -1;
	h->hook(h->data);
	return FALSE;		/* never ready itself */
}

static gboolean
hook_dispatch(GSource *s, GSourceFunc callback, gpointer user_data)
{
	(void) s;
	(void) callback;
	(void) user_data;
	return G_SOURCE_CONTINUE;
}

static GSourceFuncs hook_funcs = { hook_prepare, NULL, hook_dispatch, NULL, NULL, NULL };

static void *
glib_add_hook(ProtobufCGrpcIoSystem *io, void (*hook)(void *), void *data)
{
	Hook *h = (Hook *) g_source_new(&hook_funcs, sizeof(Hook));

	h->hook = hook;
	h->data = data;
	/* prepared before everything else, so that a ready source of higher
	 * priority cannot keep it from running */
	g_source_set_priority(&h->base, G_PRIORITY_HIGH);
	g_source_attach(&h->base, ((GlibIo *) io)->ctx);
	return h;
}

static void
glib_remove_hook(ProtobufCGrpcIoSystem *io, void *hook)
{
	Hook *h = hook;
	(void) io;

	/* safe from inside the hook itself: the context holds a reference to
	 * the source while it prepares it */
	g_source_destroy(&h->base);
	g_source_unref(&h->base);
}

/* ---- posting from other threads ---- */

/* Sources may be attached to a context from any thread, which wakes it up, and
 * idle sources of one priority run in the order they were attached. */
static int
glib_post(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *data)
{
	return task_post(((GlibIo *) io)->ctx, func, data);
}

/* ---- background work: a GThreadPool ---- */

#define BACKGROUND_THREADS 4

typedef struct {
	GlibIo *io;
	void *(*run)(void *);
	void *data;
	void *output;
	void (*done)(void *, void *);
	void *done_data;
} GlibWork;

static void
work_finish(void *arg)			/* on the context's thread */
{
	GlibWork *w = arg;
	void (*done)(void *, void *) = w->done;
	void *output = w->output, *done_data = w->done_data;

	free(w);
	done(output, done_data);
}

static void
work_run(gpointer arg, gpointer unused)	/* on a pool thread */
{
	GlibWork *w = arg;

	(void) unused;
	w->output = w->run(w->data);
	if (task_post(w->io->ctx, work_finish, w) != 0)
		free(w);
}

static int
glib_run_in_background(ProtobufCGrpcIoSystem *io, void *(*run)(void *),
		       void *data, void (*done)(void *, void *),
		       void *done_data)
{
	GlibIo *p = (GlibIo *) io;
	GlibWork *w;

	if (p->pool == NULL) {
		p->pool = g_thread_pool_new(work_run, NULL, BACKGROUND_THREADS,
					    FALSE, NULL);
		if (p->pool == NULL)
			return -1;
	}
	w = calloc(1, sizeof(*w));
	if (w == NULL)
		return -1;
	w->io = p;
	w->run = run;
	w->data = data;
	w->done = done;
	w->done_data = done_data;
	if (!g_thread_pool_push(p->pool, w, NULL)) {
		free(w);
		return -1;
	}
	return 0;
}

/* ---- the I/O system ---- */

/* Like g_object_ref_sink(): the first reference taken claims the creation
 * reference instead of adding one. */
static void
glib_ref(ProtobufCGrpcIoSystem *io)
{
	GlibIo *p = (GlibIo *) io;

	if (p->floating)
		p->floating = false;
	else
		p->refs++;
}

static void
glib_destroy(ProtobufCGrpcIoSystem *io)
{
	GlibIo *p = (GlibIo *) io;

	if (--p->refs > 0)
		return;
	if (p->pool != NULL)
		g_thread_pool_free(p->pool, FALSE, TRUE);	/* waits */
	g_main_context_unref(p->ctx);
	free(p);
}

static void
glib_describe_error(ProtobufCGrpcIoSystem *io, int error,
		    ProtobufCGrpcIoFailure *out, size_t size, char *buf)
{
	(void) io;
	if (error <= -1000) {		/* -1000 - G_RESOLVER_ERROR_* */
		static const char *const names[] = {
			"host not found", "temporary failure in name resolution",
			"internal resolver error"
		};
		int code = -(error + 1000);

		out->adapter = "glib";
		out->operation = PROTOBUF_C_GRPC_IO_RESOLVE;
		out->code = error;
		out->os_errno = 0;
		out->message = buf;
		snprintf(buf, size, "%s", code >= 0 && code < 3 ? names[code]
			 : "name resolution failed");
		return;
	}
	protobuf_c_grpc_io_describe_posix_error("glib", error, out, size, buf);
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_try_new_glib(const ProtobufCGrpcGlibOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcGlibOptions o;
	GlibIo *io;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	io = calloc(1, sizeof(*io));

	if (io == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	io->ctx = g_main_context_ref(o.context != NULL
				     ? o.context : g_main_context_default());
	io->base.listen = glib_listen;
	io->base.unlisten = glib_unlisten;
	io->base.connect = glib_connect;
	io->base.cancel_connect = glib_cancel_connect;
	io->base.stream_start = glib_stream_start;
	io->base.stream_write = glib_stream_write;
	io->base.stream_close = glib_stream_close;
	io->base.stream_peer_address = glib_stream_peer_address;
	io->base.timer_new = glib_timer_new;
	io->base.timer_start = glib_timer_start;
	io->base.timer_stop = glib_timer_stop;
	io->base.timer_free = glib_timer_free;
	io->base.add_iteration_hook = glib_add_hook;
	io->base.remove_iteration_hook = glib_remove_hook;
	io->base.destroy = glib_destroy;
	io->base.ref = glib_ref;
	io->base.post = glib_post;
	io->base.run_in_background = glib_run_in_background;
	io->base.describe_error = glib_describe_error;
	io->refs = 1;
	io->floating = true;
	return &io->base;
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_glib(const ProtobufCGrpcGlibOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcIoSystem *made =
		protobuf_c_grpc_io_system_try_new_glib(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("io_system_new_glib", &error);
	return made;
}
