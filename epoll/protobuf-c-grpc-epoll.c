/*
 * epoll(7) implementation of ProtobufCGrpcIoSystem (Linux).
 *
 * One iteration of the loop is:
 *   1. run the deferred tasks (completion callbacks, deferred frees),
 *   2. run the expired timers,
 *   3. run the iteration hooks (where the core flushes its output),
 *   4. epoll_wait() for as long as the next timer allows (not at all while
 *      tasks are pending),
 *   5. dispatch the ready descriptors.
 * The loop is alive while it has a task pending, an active timer or an
 * active descriptor. Hooks do not keep it alive.
 *
 * Nothing the loop does on its own account takes time in proportion to the
 * number of connections: a descriptor is registered with the kernel when what
 * it waits for changes, the active timers are a binary heap, and the active
 * descriptors are counted.
 *
 * Objects are never freed from inside a dispatch: closing something takes its
 * descriptor out of the epoll set, closes it and queues a task that reports
 * completion and frees the memory. The events being dispatched may therefore
 * name entries that were closed by an earlier callback; they are skipped.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-epoll.h"
#include "protobuf-c-grpc-threadpool.h"

#define SEND_FLAGS MSG_NOSIGNAL
#define MAX_EVENTS 256

enum { K_STREAM, K_LISTENER, K_CONNECT };

typedef struct EpollLoop EpollLoop;
typedef struct Entry Entry;
struct Entry {
	int kind;
	int fd;			/* -1 once closed */
	uint32_t events;	/* what is waited for; 0: not in the epoll set */
	bool closing;
};

typedef struct Task Task;
struct Task {
	Task *next;
	void (*func)(void *);
	void *arg;
};

typedef struct Timer Timer;
struct Timer {
	void (*callback)(void *);
	void *data;
	size_t slot;		/* 1 + its place in the heap; 0: not active */
	uint64_t deadline;	/* ms, monotonic */
	uint64_t seq;		/* orders timers of the same deadline */
	uint64_t fired_pass;
};

typedef struct Hook Hook;
struct Hook {
	Hook *next;
	void (*hook)(void *);
	void *data;
	bool removed;
};

struct EpollLoop {
	/* post(): the only thing other threads touch */
	pthread_mutex_t post_mutex;
	Task *posted, *posted_tail;
	int wake;		/* eventfd: written by post(), watched here */

	int epfd;
	size_t n_watched;	/* entries in the epoll set */
	Timer **heap;		/* the active timers, earliest first */
	size_t n_active, n_timers, heap_cap;
	uint64_t timer_seq;
	Hook *hooks;
	Task *tasks, *tasks_tail;
	size_t n_objects;	/* everything not yet freed, for loop_close */
	bool stopped;
	bool in_hooks;
	bool running;		/* an iteration is under way */
	uint64_t pass;
};

typedef struct {
	ProtobufCGrpcIoSystem base;	/* must be first */
	EpollLoop *loop;
	int refs;
	bool floating;		/* the creation reference is not yet claimed */
	unsigned pool_size;
	ProtobufCGrpcThreadPool *pool;	/* made when first needed */
} EpollIo;

typedef struct {
	Entry e;			/* must be first */
	EpollLoop *loop;
	ProtobufCGrpcIoHandler handler;
	bool started;
	bool eof_seen;
	uint8_t *wbuf;			/* unsent output */
	size_t wlen, woff, wcap;
	uint8_t rbuf[16384];
} Stream;

typedef struct {
	Entry e;			/* must be first */
	EpollLoop *loop;
	void (*accepted)(void *, void *);
	void *accepted_data;
	char *unix_path;		/* of a socket file to remove when it stops */
} Listener;

typedef struct {
	Entry e;			/* must be first; fd: current attempt */
	EpollLoop *loop;
	struct addrinfo *res, *cur;
	unsigned port;
	void (*connected)(void *, void *, int);
	void *data;
	bool cancelled;
	int last_error;
} Connect;

static uint64_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}

/* ---- tasks ---- */

static int
task_post(EpollLoop *loop, void (*func)(void *), void *arg)
{
	Task *t = malloc(sizeof(*t));

	if (t == NULL)
		return -1;
	t->next = NULL;
	t->func = func;
	t->arg = arg;
	if (loop->tasks_tail != NULL)
		loop->tasks_tail->next = t;
	else
		loop->tasks = t;
	loop->tasks_tail = t;
	return 0;
}

static void
tasks_run(EpollLoop *loop)
{
	while (loop->tasks != NULL) {
		Task *t = loop->tasks;

		loop->tasks = t->next;
		if (loop->tasks == NULL)
			loop->tasks_tail = NULL;
		t->func(t->arg);
		free(t);
	}
}

/* ---- posting from other threads ---- */

static int
epoll_post(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *arg)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	Task *t = malloc(sizeof(*t));
	uint64_t one = 1;

	if (t == NULL)
		return -1;
	t->next = NULL;
	t->func = func;
	t->arg = arg;
	pthread_mutex_lock(&loop->post_mutex);
	if (loop->posted_tail != NULL)
		loop->posted_tail->next = t;
	else
		loop->posted = t;
	loop->posted_tail = t;
	pthread_mutex_unlock(&loop->post_mutex);
	/* a counter that cannot grow means a wake-up is pending anyway */
	if (write(loop->wake, &one, sizeof one) < 0) {
		/* EAGAIN or EINTR: nothing to do */
	}
	return 0;
}

/* Move what other threads posted to the end of the deferred tasks. */
static void
posted_collect(EpollLoop *loop)
{
	Task *list, *tail;

	pthread_mutex_lock(&loop->post_mutex);
	list = loop->posted;
	tail = loop->posted_tail;
	loop->posted = loop->posted_tail = NULL;
	pthread_mutex_unlock(&loop->post_mutex);
	if (list == NULL)
		return;
	if (loop->tasks_tail != NULL)
		loop->tasks_tail->next = list;
	else
		loop->tasks = list;
	loop->tasks_tail = tail;
}

static void
wake_drain(EpollLoop *loop)
{
	uint64_t n;

	if (read(loop->wake, &n, sizeof n) < 0) {
		/* nothing there */
	}
}

/* ---- entries ---- */

static void
entry_init(Entry *e, int kind, int fd)
{
	e->kind = kind;
	e->fd = fd;
	e->events = 0;
	e->closing = false;
}

/* Change what the entry waits for. An entry that waits for nothing is not in
 * the epoll set at all, since epoll reports hang-ups unasked. */
static void
entry_watch(EpollLoop *loop, Entry *e, uint32_t events)
{
	struct epoll_event ev;
	int op;

	if (events == e->events)
		return;
	op = e->events == 0 ? EPOLL_CTL_ADD :
		events == 0 ? EPOLL_CTL_DEL : EPOLL_CTL_MOD;
	memset(&ev, 0, sizeof ev);
	ev.events = events;
	ev.data.ptr = e;
	if (epoll_ctl(loop->epfd, op, e->fd, &ev) != 0)
		abort();		/* no memory: it would never wake */
	if (op == EPOLL_CTL_ADD)
		loop->n_watched++;
	else if (op == EPOLL_CTL_DEL)
		loop->n_watched--;
	e->events = events;
}

/* Stop watching the entry and close its descriptor. The memory stays valid
 * until the task that frees it runs. */
static void
entry_close(EpollLoop *loop, Entry *e)
{
	if (e->closing)
		return;
	e->closing = true;
	if (e->fd >= 0) {
		entry_watch(loop, e, 0);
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
stream_new(EpollLoop *loop, int fd)
{
	Stream *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	s->loop = loop;
	entry_init(&s->e, K_STREAM, fd);
	loop->n_objects++;
	return s;
}

static void
stream_update_events(Stream *s)
{
	if (s->e.closing)
		return;
	entry_watch(s->loop, &s->e,
		    (uint32_t) (((s->started && !s->eof_seen) ? EPOLLIN : 0) |
				(s->woff < s->wlen ? EPOLLOUT : 0)));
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
epoll_stream_start(ProtobufCGrpcIoSystem *io, void *stream,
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
epoll_stream_write(ProtobufCGrpcIoSystem *io, void *stream,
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
	EpollLoop *loop = s->loop;
	void (*closed)(void *) = s->handler.closed;
	void *data = s->handler.data;
	bool started = s->started;

	free(s->wbuf);
	free(s);
	loop->n_objects--;
	if (started && closed != NULL)
		closed(data);
}

static int
epoll_stream_peer_address(ProtobufCGrpcIoSystem *io, void *stream,
		      struct sockaddr_storage *addr, socklen_t *len)
{
	(void) io;
	return protobuf_c_grpc_io_fd_peer_address(((Stream *) stream)->e.fd, addr, len);
}

static void
epoll_stream_close(ProtobufCGrpcIoSystem *io, void *stream)
{
	Stream *s = stream;
	(void) io;

	if (s->e.closing)
		return;
	if (s->woff < s->wlen)
		stream_flush(s);	/* best effort */
	entry_close(s->loop, &s->e);
	if (task_post(s->loop, stream_closed_task, s) != 0)
		abort();		/* cannot report completion */
}

static void
stream_dispatch(Stream *s, uint32_t revents)
{
	if ((revents & EPOLLOUT) && s->woff < s->wlen) {
		stream_flush(s);	/* on failure the read side reports it */
		stream_update_events(s);
	}
	if (s->e.closing)
		return;
	if ((revents & (EPOLLIN | EPOLLHUP | EPOLLERR)) && s->started &&
	    !s->eof_seen) {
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
epoll_listen(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	    void (*accepted)(void *, void *), void *accepted_data, void **out)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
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
	l->loop = loop;
	l->accepted = accepted;
	l->accepted_data = accepted_data;
	l->unix_path = upath != NULL ? strdup(upath) : NULL;
	entry_init(&l->e, K_LISTENER, fd);
	entry_watch(loop, &l->e, EPOLLIN);
	loop->n_objects++;
	*out = l;
	return 0;
}

static void
listener_free_task(void *arg)
{
	Listener *l = arg;

	l->loop->n_objects--;
	protobuf_c_grpc_io_unix_remove(l->unix_path);
	free(l);
}

static void
epoll_unlisten(ProtobufCGrpcIoSystem *io, void *listener)
{
	Listener *l = listener;
	(void) io;

	if (l->e.closing)
		return;
	entry_close(l->loop, &l->e);
	if (task_post(l->loop, listener_free_task, l) != 0)
		abort();
}

static void
listener_dispatch(Listener *l)
{
	int i;

	for (i = 0; i < 64 && !l->e.closing; i++) {
		int fd = accept4(l->e.fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		Stream *s;

		if (fd < 0)
			break;		/* EAGAIN, or nothing we can do */
		if ((s = stream_new(l->loop, fd)) == NULL) {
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
	if (c->res != NULL)
		protobuf_c_grpc_io_freeaddrinfo(c->res);
	c->loop->n_objects--;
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
	if (task_post(c->loop, connect_report_task, c) != 0)
		abort();
}

static void
connect_try_next(Connect *c)
{
	for (; c->cur != NULL; c->cur = c->cur->ai_next) {
		struct addrinfo *a = c->cur;
		int fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
		int rv;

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
		rv = connect(fd, a->ai_addr, a->ai_addrlen);
		if (rv == 0 || errno == EINPROGRESS || errno == EINTR) {
			/* completion (even an immediate one) is seen as
			 * writability, from the loop */
			entry_init(&c->e, K_CONNECT, fd);
			entry_watch(c->loop, &c->e, EPOLLOUT);
			return;
		}
		c->last_error = errno;
		close(fd);
	}
	connect_fail(c);
}

static int
epoll_connect(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	     void (*connected)(void *, void *, int), void *data, void **handle)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	struct addrinfo hints;
	char portstr[16];
	Connect *c;
	int rv;

	if (port > 65535)
		return -1;
	c = calloc(1, sizeof(*c));
	if (c == NULL)
		return -1;
	c->loop = loop;
	c->port = port;
	c->connected = connected;
	c->data = data;
	c->e.kind = K_CONNECT;
	c->e.fd = -1;
	c->e.closing = true;		/* not linked yet */
	snprintf(portstr, sizeof portstr, "%u", port);
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	rv = protobuf_c_grpc_io_getaddrinfo(host, portstr, &hints, &c->res);	/* may block */
	loop->n_objects++;
	c->e.closing = false;
	c->cur = c->res;
	if (rv != 0 || c->res == NULL) {
		/* resolver errors are reported as -1000 - EAI_*, apart from
		 * the errno values of connect failures */
		c->last_error = rv != 0 ? -1000 - (rv < 0 ? -rv : rv) : EINVAL;
		c->res = NULL;
		connect_fail(c);
	} else {
		connect_try_next(c);
	}
	*handle = c;
	return 0;
}

static void
epoll_cancel_connect(ProtobufCGrpcIoSystem *io, void *handle)
{
	Connect *c = handle;
	(void) io;

	if (c->cancelled)
		return;
	c->cancelled = true;
	if (c->e.fd >= 0) {
		/* in flight: nobody else will report it */
		entry_close(c->loop, &c->e);
		if (task_post(c->loop, connect_free_task, c) != 0)
			abort();
	}
	/* otherwise a report task is already queued; it sees `cancelled` */
}

static void
connect_dispatch(Connect *c, uint32_t revents)
{
	int err = 0;
	socklen_t elen = sizeof err;
	void (*cb)(void *, void *, int);
	void *data;
	Stream *s;
	int fd;

	if (!(revents & (EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLIN)))
		return;
	if (getsockopt(c->e.fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0)
		err = errno;
	if (err != 0) {
		c->last_error = err;
		entry_close(c->loop, &c->e);
		c->e.closing = false;	/* may be watched again for the next try */
		c->cur = c->cur->ai_next;
		connect_try_next(c);
		return;
	}
	/* connected: the descriptor becomes a stream */
	fd = c->e.fd;
	entry_watch(c->loop, &c->e, 0);
	c->e.fd = -1;
	entry_close(c->loop, &c->e);
	cb = c->connected;
	data = c->data;
	s = stream_new(c->loop, fd);
	if (s == NULL) {
		close(fd);
		c->last_error = ENOMEM;
		connect_fail(c);
		return;
	}
	connect_free(c);
	cb(data, s, 0);
}

/* ---- timers ---- */

/* The active timers are a binary heap, ordered by (deadline, seq). */

static bool
timer_before(const Timer *a, const Timer *b)
{
	return a->deadline < b->deadline ||
		(a->deadline == b->deadline && a->seq < b->seq);
}

static void
heap_put(EpollLoop *loop, size_t i, Timer *t)
{
	loop->heap[i] = t;
	t->slot = i + 1;
}

/* Move the timer at `i`, whose key may have changed, to where it belongs. */
static void
heap_settle(EpollLoop *loop, size_t i)
{
	Timer *t = loop->heap[i];

	while (i > 0 && timer_before(t, loop->heap[(i - 1) / 2])) {
		heap_put(loop, i, loop->heap[(i - 1) / 2]);
		i = (i - 1) / 2;
	}
	for (;;) {
		size_t c = 2 * i + 1;

		if (c >= loop->n_active)
			break;
		if (c + 1 < loop->n_active &&
		    timer_before(loop->heap[c + 1], loop->heap[c]))
			c++;
		if (!timer_before(loop->heap[c], t))
			break;
		heap_put(loop, i, loop->heap[c]);
		i = c;
	}
	heap_put(loop, i, t);
}

static void
heap_remove(EpollLoop *loop, Timer *t)
{
	size_t i = t->slot - 1;
	Timer *last = loop->heap[--loop->n_active];

	t->slot = 0;
	if (last == t)
		return;
	heap_put(loop, i, last);
	heap_settle(loop, i);
}

static void *
epoll_timer_new(ProtobufCGrpcIoSystem *io, void (*cb)(void *), void *data)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	Timer *t;

	/* room for every timer, so that starting one cannot fail */
	if (loop->n_timers == loop->heap_cap) {
		size_t cap = loop->heap_cap ? loop->heap_cap * 2 : 16;
		Timer **heap = realloc(loop->heap, cap * sizeof(*heap));

		if (heap == NULL)
			return NULL;
		loop->heap = heap;
		loop->heap_cap = cap;
	}
	t = calloc(1, sizeof(*t));
	if (t == NULL)
		return NULL;
	t->callback = cb;
	t->data = data;
	loop->n_timers++;
	loop->n_objects++;
	return t;
}

static void
epoll_timer_start(ProtobufCGrpcIoSystem *io, void *timer, uint64_t ms)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	Timer *t = timer;

	t->deadline = now_ms() + ms;
	t->seq = ++loop->timer_seq;
	if (t->slot == 0)
		heap_put(loop, loop->n_active++, t);
	heap_settle(loop, t->slot - 1);
}

static void
epoll_timer_stop(ProtobufCGrpcIoSystem *io, void *timer)
{
	Timer *t = timer;

	if (t->slot != 0)
		heap_remove(((EpollIo *) io)->loop, t);
}

static void
epoll_timer_free(ProtobufCGrpcIoSystem *io, void *timer)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;

	epoll_timer_stop(io, timer);
	loop->n_timers--;
	loop->n_objects--;
	free(timer);
}

/* Run the timers that are due. Nothing is remembered across a callback, so
 * callbacks may start, stop and free any timer. Each timer runs at most
 * once per pass: one that restarts itself with 0 ms goes behind the others
 * that are due, and ends the pass when its turn comes again. */
static void
timers_run(EpollLoop *loop)
{
	uint64_t now = now_ms();
	uint64_t pass = ++loop->pass;

	while (loop->n_active > 0) {
		Timer *t = loop->heap[0];

		if (t->deadline > now || t->fired_pass == pass)
			break;
		heap_remove(loop, t);
		t->fired_pass = pass;
		t->callback(t->data);
	}
}

/* ms until the first active timer, or -1 */
static int64_t
timers_next_ms(EpollLoop *loop)
{
	uint64_t now = now_ms();

	if (loop->n_active == 0)
		return -1;
	return loop->heap[0]->deadline <= now ? 0 :
		(int64_t) (loop->heap[0]->deadline - now);
}

/* ---- hooks ---- */

static void *
epoll_add_hook(ProtobufCGrpcIoSystem *io, void (*hook)(void *), void *data)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	Hook *h = calloc(1, sizeof(*h));

	if (h == NULL)
		return NULL;
	h->hook = hook;
	h->data = data;
	h->next = loop->hooks;
	loop->hooks = h;
	loop->n_objects++;
	return h;
}

static void
hooks_sweep(EpollLoop *loop)
{
	Hook **pp = &loop->hooks;

	while (*pp != NULL) {
		Hook *h = *pp;

		if (h->removed) {
			*pp = h->next;
			loop->n_objects--;
			free(h);
		} else {
			pp = &h->next;
		}
	}
}

static void
epoll_remove_hook(ProtobufCGrpcIoSystem *io, void *hook)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;
	Hook *h = hook;

	h->removed = true;
	if (!loop->in_hooks)
		hooks_sweep(loop);
}

static void
hooks_run(EpollLoop *loop)
{
	Hook *h;

	loop->in_hooks = true;
	/* hooks added by a hook go to the front and run next time */
	for (h = loop->hooks; h != NULL; h = h->next)
		if (!h->removed)
			h->hook(h->data);
	loop->in_hooks = false;
	hooks_sweep(loop);
}

/* ---- the loop ---- */

static int
loop_alive(EpollLoop *loop)
{
	bool posted;

	pthread_mutex_lock(&loop->post_mutex);
	posted = loop->posted != NULL;
	pthread_mutex_unlock(&loop->post_mutex);
	return loop->tasks != NULL || posted || loop->n_active > 0 ||
		loop->n_watched > 0;
}

static void
dispatch(Entry *e, uint32_t events)
{
	if (e->closing)
		return;
	switch (e->kind) {
	case K_STREAM:
		stream_dispatch((Stream *) e, events);
		break;
	case K_LISTENER:
		listener_dispatch((Listener *) e);
		break;
	case K_CONNECT:
		connect_dispatch((Connect *) e, events);
		break;
	}
}

static int
loop_iterate(EpollLoop *loop,
				    int timeout_ms)
{
	struct epoll_event events[MAX_EVENTS];
	int64_t wait;
	int64_t tn;
	int i, n;

	posted_collect(loop);
	tasks_run(loop);
	timers_run(loop);
	hooks_run(loop);
	if (!loop_alive(loop))
		return 0;

	wait = timeout_ms;
	if (loop->tasks != NULL)
		wait = 0;
	tn = timers_next_ms(loop);
	if (tn >= 0 && (wait < 0 || tn < wait))
		wait = tn;
	if (wait > 0x7fffffff)
		wait = 0x7fffffff;

	n = epoll_wait(loop->epfd, events, MAX_EVENTS, (int) wait);
	for (i = 0; i < n; i++) {
		if (events[i].data.ptr == NULL)	/* the wake-up descriptor */
			wake_drain(loop);
		else
			dispatch(events[i].data.ptr, events[i].events);
	}
	posted_collect(loop);
	return loop_alive(loop);
}

/* A callback that runs its own loop would pull the ground from under the
 * iteration that called it: its arrays, and what it is about to dispatch. */
static void
check_not_running(const EpollLoop *loop)
{
	if (loop->running) {
		fprintf(stderr, "protobuf-c-grpc: epoll: the loop was run again from "
			"inside itself\n");
		abort();
	}
}

static int
loop_run_once(EpollLoop *loop, int timeout_ms)
{
	int alive;

	check_not_running(loop);
	loop->running = true;
	alive = loop_iterate(loop, timeout_ms);
	loop->running = false;
	return alive;
}

static EpollLoop *
loop_try_new(ProtobufCError *error)
{
	EpollLoop *loop = calloc(1, sizeof(*loop));
	struct epoll_event ev;

	if (loop == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	loop->epfd = epoll_create1(EPOLL_CLOEXEC);
	loop->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	memset(&ev, 0, sizeof ev);
	ev.events = EPOLLIN;
	ev.data.ptr = NULL;
	if (loop->epfd < 0 || loop->wake < 0 ||
	    epoll_ctl(loop->epfd, EPOLL_CTL_ADD, loop->wake, &ev) != 0 ||
	    pthread_mutex_init(&loop->post_mutex, NULL) != 0) {
		if (loop->epfd >= 0)
			close(loop->epfd);
		if (loop->wake >= 0)
			close(loop->wake);
		free(loop);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"cannot set up epoll: %s", strerror(errno));
		return NULL;
	}
	return loop;
}

static int
loop_close(EpollLoop *loop)
{
	if (loop->n_objects != 0 || loop->tasks != NULL)
		return -1;
	while (loop->posted != NULL) {		/* never run: not delivered */
		Task *t = loop->posted;

		loop->posted = t->next;
		free(t);
	}
	free(loop->heap);
	close(loop->epfd);
	close(loop->wake);
	pthread_mutex_destroy(&loop->post_mutex);
	free(loop);
	return 0;
}

/* ---- the I/O system ---- */

/* Like g_object_ref_sink(): the first reference taken claims the creation
 * reference instead of adding one. */
static void
epoll_ref(ProtobufCGrpcIoSystem *io)
{
	EpollIo *p = (EpollIo *) io;

	if (p->floating)
		p->floating = false;
	else
		p->refs++;
}

static void
epoll_destroy(ProtobufCGrpcIoSystem *io)
{
	EpollIo *p = (EpollIo *) io;

	/* what is freed here is what is made again if the object is used again;
	 * the object itself goes with protobuf_c_grpc_epoll_close() */
	if (p->floating) {
		p->floating = false;
		p->refs = 0;
	} else if (p->refs > 0) {
		p->refs--;
	}
	if (p->refs > 0)
		return;
	protobuf_c_grpc_thread_pool_free(p->pool);
	p->pool = NULL;
}

static int
epoll_io_run_once(ProtobufCGrpcIoSystem *io, int timeout_ms)
{
	return loop_run_once(((EpollIo *) io)->loop,
						   timeout_ms);
}

static int
epoll_run_in_background(ProtobufCGrpcIoSystem *io, void *(*run)(void *),
		     void *data, void (*done)(void *, void *), void *done_data)
{
	EpollIo *p = (EpollIo *) io;

	if (p->pool == NULL) {
		ProtobufCGrpcThreadPoolOptions to =
			PROTOBUF_C_GRPC_THREAD_POOL_OPTIONS_INIT;

		to.max_threads = p->pool_size;
		p->pool = protobuf_c_grpc_thread_pool_try_new(&to, NULL);
	}
	return protobuf_c_grpc_thread_pool_run_for_loop(p->pool, io, run, data,
							 done, done_data);
}

static void
epoll_describe_error(ProtobufCGrpcIoSystem *io, int error,
		  ProtobufCGrpcIoFailure *out, size_t size, char *buf)
{
	(void) io;
	protobuf_c_grpc_io_describe_posix_error("epoll", error, out, size, buf);
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_try_new_epoll(const ProtobufCGrpcEpollOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcEpollOptions o;
	EpollIo *io;
	EpollLoop *loop;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: struct_size is not set");
		return NULL;
	}
	loop = loop_try_new(error);
	if (loop == NULL)
		return NULL;
	io = calloc(1, sizeof(*io));
	if (io == NULL) {
		loop_close(loop);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	io->loop = loop;
	io->base.listen = epoll_listen;
	io->base.unlisten = epoll_unlisten;
	io->base.connect = epoll_connect;
	io->base.cancel_connect = epoll_cancel_connect;
	io->base.stream_start = epoll_stream_start;
	io->base.stream_write = epoll_stream_write;
	io->base.stream_close = epoll_stream_close;
	io->base.stream_peer_address = epoll_stream_peer_address;
	io->base.timer_new = epoll_timer_new;
	io->base.timer_start = epoll_timer_start;
	io->base.timer_stop = epoll_timer_stop;
	io->base.timer_free = epoll_timer_free;
	io->base.add_iteration_hook = epoll_add_hook;
	io->base.remove_iteration_hook = epoll_remove_hook;
	io->base.destroy = epoll_destroy;
	io->base.ref = epoll_ref;
	io->base.post = epoll_post;
	io->base.run_in_background = epoll_run_in_background;
	io->base.describe_error = epoll_describe_error;
	io->pool_size = o.thread_pool_size;
	io->base.run_once = epoll_io_run_once;
	io->refs = 1;
	io->floating = true;
	return &io->base;
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_epoll(const ProtobufCGrpcEpollOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcIoSystem *made =
		protobuf_c_grpc_io_system_try_new_epoll(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("io_system_new_epoll", &error);
	return made;
}

void
protobuf_c_grpc_epoll_run(ProtobufCGrpcIoSystem *io)
{
	EpollLoop *loop = ((EpollIo *) io)->loop;

	check_not_running(loop);
	while (!loop->stopped && loop_run_once(loop, -1))
		;
	loop->stopped = false;
}

int
protobuf_c_grpc_epoll_run_once(ProtobufCGrpcIoSystem *io, int timeout_ms)
{
	return loop_run_once(((EpollIo *) io)->loop, timeout_ms);
}

void
protobuf_c_grpc_epoll_stop(ProtobufCGrpcIoSystem *io)
{
	((EpollIo *) io)->loop->stopped = true;
}

int
protobuf_c_grpc_epoll_close(ProtobufCGrpcIoSystem *io)
{
	EpollIo *p = (EpollIo *) io;

	if (p->loop->running || (!p->floating && p->refs > 0))
		return -1;
	protobuf_c_grpc_thread_pool_free(p->pool);	/* it posts to the loop */
	p->pool = NULL;
	if (loop_close(p->loop) != 0)
		return -1;
	free(p);
	return 0;
}
