/*
 * io_uring implementation of ProtobufCGrpcIoSystem.
 *
 * One iteration of the loop is:
 *   1. run the deferred tasks (completion callbacks, deferred frees),
 *   2. run the expired timers,
 *   3. run the iteration hooks (where the core flushes its output),
 *   4. submit what was queued on the ring and wait for completions, for as
 *      long as the next timer allows (not at all while tasks are pending),
 *   5. dispatch the completions.
 * The loop is alive while it has a task pending, an active timer or an
 * operation in flight. Hooks do not keep it alive.
 *
 * What is in flight, per object:
 *   stream    one RECV (while started and not at end of file) and one SEND
 *             (only while the socket's buffer is full: output is first tried
 *             with send(2) directly, as the poll adapter does)
 *   listener  one ACCEPT
 *   connect   one CONNECT
 *   the loop  one READ of the eventfd that `post` writes
 *
 * Objects are never freed from inside a dispatch, and never while the kernel
 * may still use their memory: closing something cancels its operations and
 * waits until every one of them has completed (they all do, with ECANCELED or
 * with their own result) before it closes the descriptor and queues a task
 * that reports completion and frees the memory.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-uring.h"
#include "protobuf-c-grpc-threadpool.h"

/* What the kernel reports back for one operation: `done(obj, result)`. */
typedef struct UringLoop UringLoop;
typedef struct Op Op;
struct Op {
	void (*done)(void *obj, int res);
	void *obj;
};

typedef struct Task Task;
struct Task {
	Task *next;
	void (*func)(void *);
	void *arg;
};

typedef struct Timer Timer;
struct Timer {
	Timer *prev, *next;
	void (*callback)(void *);
	void *data;
	bool active;
	uint64_t deadline;	/* ms, monotonic */
	uint64_t fired_pass;
};

typedef struct Hook Hook;
struct Hook {
	Hook *next;
	void (*hook)(void *);
	void *data;
	bool removed;
};

struct UringLoop {
	struct io_uring ring;

	/* post(): the only thing other threads touch */
	pthread_mutex_t post_mutex;
	Task *posted, *posted_tail;
	int wake_fd;		/* eventfd: written by post(), read through the ring */
	uint64_t wake_buf;
	Op wake_op;
	bool wake_pending;

	Timer *timers;
	Hook *hooks;
	Task *tasks, *tasks_tail;
	size_t n_objects;	/* everything not yet freed, for loop_close */
	size_t n_ops;		/* operations in flight, but the eventfd's */
	bool stopped;
	bool in_hooks;
	bool running;		/* an iteration is under way */
	bool closing;
	uint64_t pass;
};

typedef struct UringLoop Loop;

typedef struct {
	ProtobufCGrpcIoSystem base;	/* must be first */
	Loop *loop;
	int refs;
	bool floating;		/* the creation reference is not yet claimed */
	unsigned pool_size;
	ProtobufCGrpcThreadPool *pool;	/* made when first needed */
} UringIo;

typedef struct {
	Loop *loop;
	int fd;
	ProtobufCGrpcIoHandler handler;
	bool started;
	bool closing;
	bool finalized;
	bool eof_seen;
	Op recv_op, send_op;
	bool recv_pending, send_pending;
	uint8_t *sbuf;			/* being sent: the kernel reads it */
	size_t slen, soff, scap;
	uint8_t *qbuf;			/* queued behind it */
	size_t qlen, qcap;
	uint8_t rbuf[16384];
} Stream;

typedef struct {
	Loop *loop;
	int fd;
	void (*accepted)(void *, void *);
	void *accepted_data;
	bool closing;
	bool finalized;
	Op op;
	bool pending;
	Timer *retry;			/* after a failure that will not go away at once */
	char *unix_path;		/* of a socket file to remove when it stops */
} Listener;

typedef struct {
	Loop *loop;
	struct addrinfo *res, *cur;
	int fd;				/* the current attempt, or -1 */
	void (*connected)(void *, void *, int);
	void *data;
	Op op;
	bool pending;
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

/* ---- the ring ---- */

static struct io_uring_sqe *
get_sqe(Loop *loop)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(&loop->ring);

	if (sqe == NULL) {		/* the queue is full: hand it over, retry */
		io_uring_submit(&loop->ring);
		sqe = io_uring_get_sqe(&loop->ring);
	}
	return sqe;
}

/* The operation `op` is now in flight (its entry is prepared by the caller). */
static void
op_started(Loop *loop)
{
	loop->n_ops++;
}

static void
op_finished(Loop *loop)
{
	loop->n_ops--;
}

/* Ask the kernel to end `op`. Its own completion still arrives (with
 * ECANCELED, or with its result if it had finished already); the completion
 * of the cancellation itself is ignored (no user data). */
static void
op_cancel(Loop *loop, Op *op)
{
	struct io_uring_sqe *sqe = get_sqe(loop);

	if (sqe == NULL)
		abort();		/* cannot end the operation */
	io_uring_prep_cancel(sqe, op, 0);
	io_uring_sqe_set_data(sqe, NULL);
}

/* ---- tasks ---- */

static int
task_post(Loop *loop, void (*func)(void *), void *arg)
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
tasks_run(Loop *loop)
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
uring_post(ProtobufCGrpcIoSystem *io, void (*func)(void *), void *arg)
{
	Loop *loop = ((UringIo *) io)->loop;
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
	/* the counter only overflows if the loop has not read it in ages, in
	 * which case a wake-up is pending anyway */
	if (write(loop->wake_fd, &one, sizeof one) < 0) {
		/* EAGAIN or EINTR: nothing to do */
	}
	return 0;
}

/* Move what other threads posted to the end of the deferred tasks. */
static void
posted_collect(Loop *loop)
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
wake_arm(Loop *loop)
{
	struct io_uring_sqe *sqe;

	if (loop->wake_pending || loop->closing)
		return;
	sqe = get_sqe(loop);
	if (sqe == NULL)
		abort();		/* posting would no longer wake the loop */
	io_uring_prep_read(sqe, loop->wake_fd, &loop->wake_buf,
			   sizeof loop->wake_buf, 0);
	io_uring_sqe_set_data(sqe, &loop->wake_op);
	loop->wake_pending = true;
}

static void
wake_done(void *obj, int res)
{
	Loop *loop = obj;

	(void) res;
	loop->wake_pending = false;
	wake_arm(loop);
}

/* ---- sockets ---- */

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

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

/* ---- streams ---- */

static void stream_recv_done(void *obj, int res);
static void stream_send_done(void *obj, int res);

static Stream *
stream_new(Loop *loop, int fd)
{
	Stream *s = calloc(1, sizeof(*s));

	if (s == NULL)
		return NULL;
	s->loop = loop;
	s->fd = fd;
	s->recv_op.done = stream_recv_done;
	s->recv_op.obj = s;
	s->send_op.done = stream_send_done;
	s->send_op.obj = s;
	loop->n_objects++;
	return s;
}

static void
stream_closed_task(void *arg)
{
	Stream *s = arg;
	Loop *loop = s->loop;
	void (*closed)(void *) = s->handler.closed;
	void *data = s->handler.data;
	bool started = s->started;

	free(s->sbuf);
	free(s->qbuf);
	free(s);
	loop->n_objects--;
	if (started && closed != NULL)
		closed(data);
}

/* A closing stream is released once the kernel is done with it. */
static void
stream_maybe_finalize(Stream *s)
{
	if (!s->closing || s->finalized || s->recv_pending || s->send_pending)
		return;
	s->finalized = true;
	close(s->fd);
	s->fd = -1;
	if (task_post(s->loop, stream_closed_task, s) != 0)
		abort();		/* cannot report completion */
}

static int
stream_arm_recv(Stream *s)
{
	struct io_uring_sqe *sqe;

	if (!s->started || s->closing || s->eof_seen || s->recv_pending)
		return 0;
	sqe = get_sqe(s->loop);
	if (sqe == NULL)
		return -1;
	io_uring_prep_recv(sqe, s->fd, s->rbuf, sizeof s->rbuf, 0);
	io_uring_sqe_set_data(sqe, &s->recv_op);
	s->recv_pending = true;
	op_started(s->loop);
	return 0;
}

static void
stream_eof(Stream *s, int err)
{
	s->eof_seen = true;
	s->handler.eof(s->handler.data, err);
}

static void
stream_recv_done(void *obj, int res)
{
	Stream *s = obj;

	s->recv_pending = false;
	op_finished(s->loop);
	if (s->closing) {
		stream_maybe_finalize(s);
		return;
	}
	if (res > 0) {
		s->handler.received(s->handler.data, (size_t) res, s->rbuf);
		if (!s->closing && stream_arm_recv(s) != 0)
			stream_eof(s, ENOMEM);
	} else if (res == 0) {
		stream_eof(s, 0);
	} else if (res == -EINTR || res == -EAGAIN) {
		if (stream_arm_recv(s) != 0)
			stream_eof(s, ENOMEM);
	} else {
		stream_eof(s, -res);
	}
}

/* Submit the unsent part of the buffer being sent. */
static int
stream_submit_send(Stream *s)
{
	struct io_uring_sqe *sqe = get_sqe(s->loop);

	if (sqe == NULL)
		return -1;
	io_uring_prep_send(sqe, s->fd, s->sbuf + s->soff, s->slen - s->soff,
			   MSG_NOSIGNAL);
	io_uring_sqe_set_data(sqe, &s->send_op);
	s->send_pending = true;
	op_started(s->loop);
	return 0;
}

/* Send what is queued, if nothing is being sent. */
static int
stream_start_send(Stream *s)
{
	uint8_t *b;
	size_t c;

	if (s->send_pending || s->qlen == 0)
		return 0;
	b = s->sbuf;
	c = s->scap;
	s->sbuf = s->qbuf;
	s->scap = s->qcap;
	s->qbuf = b;
	s->qcap = c;
	s->slen = s->qlen;
	s->soff = 0;
	s->qlen = 0;
	return stream_submit_send(s);
}

static void
stream_send_done(void *obj, int res)
{
	Stream *s = obj;

	s->send_pending = false;
	op_finished(s->loop);
	if (s->closing) {
		stream_maybe_finalize(s);
		return;
	}
	if (res > 0) {
		s->soff += (size_t) res;
		if (s->soff < s->slen) {
			if (stream_submit_send(s) == 0)
				return;
		} else {
			s->slen = s->soff = 0;
			if (stream_start_send(s) == 0)
				return;
		}
	} else if (res == -EINTR || res == -EAGAIN) {
		if (stream_submit_send(s) == 0)
			return;
	}
	/* failed: drop the output; the receiving side reports the error */
	s->slen = s->soff = s->qlen = 0;
}

static int
uring_stream_start(ProtobufCGrpcIoSystem *io, void *stream,
		   const ProtobufCGrpcIoHandler *handler)
{
	Stream *s = stream;
	(void) io;

	if (s->closing)
		return -1;
	s->handler = *handler;
	s->started = true;		/* from now on `closed` is reported */
	return stream_arm_recv(s);
}

static int
uring_stream_write(ProtobufCGrpcIoSystem *io, void *stream,
		   size_t len, const uint8_t *data)
{
	Stream *s = stream;
	(void) io;

	if (s->closing)
		return -1;
	if (len == 0)
		return 0;
	if (!s->send_pending && s->qlen == 0) {
		/* nothing in the way: write directly, queue what does not fit */
		while (len > 0) {
			ssize_t n = send(s->fd, data, len, MSG_NOSIGNAL);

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
	if (s->qlen + len > s->qcap) {
		size_t cap = s->qcap ? s->qcap : 4096;
		uint8_t *nb;

		while (cap < s->qlen + len)
			cap *= 2;
		nb = realloc(s->qbuf, cap);
		if (nb == NULL)
			return -1;
		s->qbuf = nb;
		s->qcap = cap;
	}
	memcpy(s->qbuf + s->qlen, data, len);
	s->qlen += len;
	return stream_start_send(s);
}

static int
uring_stream_peer_address(ProtobufCGrpcIoSystem *io, void *stream,
		      struct sockaddr_storage *addr, socklen_t *len)
{
	(void) io;
	return protobuf_c_grpc_io_fd_peer_address(((Stream *) stream)->fd, addr, len);
}

static void
uring_stream_close(ProtobufCGrpcIoSystem *io, void *stream)
{
	Stream *s = stream;
	(void) io;

	if (s->closing)
		return;
	s->closing = true;
	if (s->recv_pending)
		op_cancel(s->loop, &s->recv_op);
	if (s->send_pending)
		op_cancel(s->loop, &s->send_op);
	stream_maybe_finalize(s);
}

/* ---- timers ---- */

static Timer *
timer_create_(Loop *loop, void (*cb)(void *), void *data)
{
	Timer *t = calloc(1, sizeof(*t));

	if (t == NULL)
		return NULL;
	t->callback = cb;
	t->data = data;
	t->next = loop->timers;
	if (loop->timers != NULL)
		loop->timers->prev = t;
	loop->timers = t;
	loop->n_objects++;
	return t;
}

static void
timer_destroy(Loop *loop, Timer *t)
{
	if (t->prev != NULL)
		t->prev->next = t->next;
	else
		loop->timers = t->next;
	if (t->next != NULL)
		t->next->prev = t->prev;
	loop->n_objects--;
	free(t);
}

static void
timer_arm(Timer *t, uint64_t ms)
{
	t->deadline = now_ms() + ms;
	t->active = true;
}

static void *
uring_timer_new(ProtobufCGrpcIoSystem *io, void (*cb)(void *), void *data)
{
	return timer_create_(((UringIo *) io)->loop, cb, data);
}

static void
uring_timer_start(ProtobufCGrpcIoSystem *io, void *timer, uint64_t ms)
{
	(void) io;
	timer_arm(timer, ms);
}

static void
uring_timer_stop(ProtobufCGrpcIoSystem *io, void *timer)
{
	Timer *t = timer;
	(void) io;

	t->active = false;
}

static void
uring_timer_free(ProtobufCGrpcIoSystem *io, void *timer)
{
	timer_destroy(((UringIo *) io)->loop, timer);
}

/* Run the timers that are due. Nothing is remembered across a callback, so
 * callbacks may start, stop and free any timer. Each timer runs at most
 * once per pass, so a timer that restarts itself with 0 ms cannot starve the
 * rest of the loop. */
static void
timers_run(Loop *loop)
{
	uint64_t now = now_ms();
	uint64_t pass = ++loop->pass;

	for (;;) {
		Timer *t, *due = NULL;

		for (t = loop->timers; t != NULL; t = t->next)
			if (t->active && t->deadline <= now &&
			    t->fired_pass != pass &&
			    (due == NULL || t->deadline < due->deadline))
				due = t;
		if (due == NULL)
			break;
		due->active = false;
		due->fired_pass = pass;
		due->callback(due->data);
	}
}

/* ms until the first active timer, or -1 */
static int64_t
timers_next_ms(Loop *loop)
{
	uint64_t now = now_ms();
	bool have = false;
	uint64_t best = 0;
	Timer *t;

	for (t = loop->timers; t != NULL; t = t->next)
		if (t->active && (!have || t->deadline < best)) {
			best = t->deadline;
			have = true;
		}
	if (!have)
		return -1;
	return best <= now ? 0 : (int64_t) (best - now);
}

/* ---- listening ---- */

static void listener_arm(Listener *l);

static void
listener_closed_task(void *arg)
{
	Listener *l = arg;

	if (l->retry != NULL)
		timer_destroy(l->loop, l->retry);
	l->loop->n_objects--;
	protobuf_c_grpc_io_unix_remove(l->unix_path);
	free(l);
}

static void
listener_maybe_finalize(Listener *l)
{
	if (!l->closing || l->finalized || l->pending)
		return;
	l->finalized = true;
	close(l->fd);
	l->fd = -1;
	if (task_post(l->loop, listener_closed_task, l) != 0)
		abort();
}

static void
listener_retry(void *arg)
{
	listener_arm(arg);
}

static void
listener_arm(Listener *l)
{
	struct io_uring_sqe *sqe;

	if (l->closing || l->pending)
		return;
	sqe = get_sqe(l->loop);
	if (sqe == NULL) {		/* try again shortly */
		if (l->retry != NULL)
			timer_arm(l->retry, 100);
		return;
	}
	io_uring_prep_accept(sqe, l->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
	io_uring_sqe_set_data(sqe, &l->op);
	l->pending = true;
	op_started(l->loop);
}

static void
listener_done(void *obj, int res)
{
	Listener *l = obj;

	l->pending = false;
	op_finished(l->loop);
	if (l->closing) {
		if (res >= 0)
			close(res);	/* accepted too late: nobody wants it */
		listener_maybe_finalize(l);
		return;
	}
	if (res >= 0) {
		int i;

		/* The kernel told us about one connection; take the others that
		 * wait as well (the listening socket does not block), as the
		 * next operation would only be submitted in the next iteration,
		 * which a busy loop may reach late. */
		for (i = 0; i < 64 && !l->closing; i++) {
			Stream *s;

			if (i > 0) {
				res = accept4(l->fd, NULL, NULL,
					      SOCK_NONBLOCK | SOCK_CLOEXEC);
				if (res < 0)
					break;	/* EAGAIN, or nothing we can do */
			}
			s = stream_new(l->loop, res);
			if (s == NULL) {
				close(res);
				continue;
			}
			socket_setup(res);
			l->accepted(l->accepted_data, s);
		}
		listener_arm(l);
	} else if (res == -EINTR || res == -ECONNABORTED || res == -EAGAIN ||
		   res == -EPROTO) {
		listener_arm(l);
	} else if (l->retry != NULL) {
		/* out of descriptors or memory, say: do not spin on it */
		timer_arm(l->retry, 100);
	}
}

static int
uring_listen(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	     void (*accepted)(void *, void *), void *accepted_data, void **out)
{
	Loop *loop = ((UringIo *) io)->loop;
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
	l->fd = fd;
	l->unix_path = upath != NULL ? strdup(upath) : NULL;
	l->accepted = accepted;
	l->accepted_data = accepted_data;
	l->op.done = listener_done;
	l->op.obj = l;
	loop->n_objects++;
	l->retry = timer_create_(loop, listener_retry, l);
	if (l->retry == NULL) {
		loop->n_objects--;
		close(fd);
		protobuf_c_grpc_io_unix_remove(l->unix_path);
		free(l);
		return -1;
	}
	listener_arm(l);
	if (!l->pending) {
		timer_destroy(loop, l->retry);
		loop->n_objects--;
		close(fd);
		protobuf_c_grpc_io_unix_remove(l->unix_path);
		free(l);
		return -1;
	}
	*out = l;
	return 0;
}

static void
uring_unlisten(ProtobufCGrpcIoSystem *io, void *listener)
{
	Listener *l = listener;
	(void) io;

	if (l->closing)
		return;
	l->closing = true;
	/* The socket is closed only when the pending accept has been cancelled,
	 * some turns of the loop from now; but the port must be free to listen on
	 * again as soon as this returns. shutdown() stops the listening at once. */
	(void) shutdown(l->fd, SHUT_RDWR);
	if (l->retry != NULL)
		l->retry->active = false;
	if (l->pending)
		op_cancel(l->loop, &l->op);
	listener_maybe_finalize(l);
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
		struct io_uring_sqe *sqe;
		int fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);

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
		sqe = get_sqe(c->loop);
		if (sqe == NULL) {
			c->last_error = ENOMEM;
			close(fd);
			break;
		}
		io_uring_prep_connect(sqe, fd, a->ai_addr, a->ai_addrlen);
		io_uring_sqe_set_data(sqe, &c->op);
		c->fd = fd;
		c->pending = true;
		op_started(c->loop);
		return;
	}
	connect_fail(c);
}

static void
connect_done(void *obj, int res)
{
	Connect *c = obj;
	void (*cb)(void *, void *, int);
	void *data;
	Stream *s;
	int fd = c->fd;

	c->pending = false;
	c->fd = -1;
	op_finished(c->loop);
	if (c->cancelled) {
		/* nobody else will free it */
		close(fd);
		connect_free(c);
		return;
	}
	if (res != 0) {
		c->last_error = -res;
		close(fd);
		c->cur = c->cur->ai_next;
		connect_try_next(c);
		return;
	}
	/* connected: the descriptor becomes a stream */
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

static int
uring_connect(ProtobufCGrpcIoSystem *io, const char *host, unsigned port,
	      void (*connected)(void *, void *, int), void *data, void **handle)
{
	Loop *loop = ((UringIo *) io)->loop;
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
	c->fd = -1;
	c->connected = connected;
	c->data = data;
	c->op.done = connect_done;
	c->op.obj = c;
	snprintf(portstr, sizeof portstr, "%u", port);
	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	rv = protobuf_c_grpc_io_getaddrinfo(host, portstr, &hints, &c->res);	/* may block */
	loop->n_objects++;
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
uring_cancel_connect(ProtobufCGrpcIoSystem *io, void *handle)
{
	Connect *c = handle;
	(void) io;

	if (c->cancelled)
		return;
	c->cancelled = true;
	/* in flight: its completion frees it; otherwise a report task is
	 * already queued, and it sees `cancelled` */
	if (c->pending)
		op_cancel(c->loop, &c->op);
}

/* ---- hooks ---- */

static void *
uring_add_hook(ProtobufCGrpcIoSystem *io, void (*hook)(void *), void *data)
{
	Loop *loop = ((UringIo *) io)->loop;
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
hooks_sweep(Loop *loop)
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
uring_remove_hook(ProtobufCGrpcIoSystem *io, void *hook)
{
	Loop *loop = ((UringIo *) io)->loop;
	Hook *h = hook;

	h->removed = true;
	if (!loop->in_hooks)
		hooks_sweep(loop);
}

static void
hooks_run(Loop *loop)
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

static bool
loop_alive(Loop *loop)
{
	Timer *t;
	bool posted;

	pthread_mutex_lock(&loop->post_mutex);
	posted = loop->posted != NULL;
	pthread_mutex_unlock(&loop->post_mutex);
	if (loop->tasks != NULL || posted || loop->n_ops != 0)
		return true;
	for (t = loop->timers; t != NULL; t = t->next)
		if (t->active)
			return true;
	return false;
}

/* Hand the completions that are there to their operations. */
static void
reap(Loop *loop)
{
	struct io_uring_cqe *cqe;

	while (io_uring_peek_cqe(&loop->ring, &cqe) == 0) {
		Op *op = io_uring_cqe_get_data(cqe);
		int res = cqe->res;

		io_uring_cqe_seen(&loop->ring, cqe);
		if (op != NULL)
			op->done(op->obj, res);
	}
}

static int
loop_iterate(UringLoop *loop,
				     int timeout_ms)
{
	int64_t wait, tn;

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

	if (wait == 0) {
		io_uring_submit(&loop->ring);
	} else if (wait < 0) {
		io_uring_submit_and_wait(&loop->ring, 1);
	} else {
		struct io_uring_cqe *cqe;
		struct __kernel_timespec ts;

		ts.tv_sec = wait / 1000;
		ts.tv_nsec = (wait % 1000) * 1000000;
#if defined(IO_URING_VERSION_MAJOR) && \
    (IO_URING_VERSION_MAJOR > 2 || \
     (IO_URING_VERSION_MAJOR == 2 && IO_URING_VERSION_MINOR >= 2))
		io_uring_submit_and_wait_timeout(&loop->ring, &cqe, 1, &ts, NULL);
#else
		/* the wait does not submit what is queued */
		io_uring_submit(&loop->ring);
		io_uring_wait_cqe_timeout(&loop->ring, &cqe, &ts);
#endif
	}
	reap(loop);
	posted_collect(loop);
	return loop_alive(loop);
}

/* A callback that runs its own loop would pull the ground from under the
 * iteration that called it: its arrays, and what it is about to dispatch. */
static void
check_not_running(const UringLoop *loop)
{
	if (loop->running) {
		fprintf(stderr, "protobuf-c-grpc: uring: the loop was run again from "
			"inside itself\n");
		abort();
	}
}

static int
loop_run_once(UringLoop *loop, int timeout_ms)
{
	int alive;

	check_not_running(loop);
	loop->running = true;
	alive = loop_iterate(loop, timeout_ms);
	loop->running = false;
	return alive;
}

static UringLoop *
loop_try_new(unsigned entries, ProtobufCError *error)
{
	Loop *loop;
	struct io_uring_probe *probe;
	int rv, i;
	static const int needed[] = {
		IORING_OP_ACCEPT, IORING_OP_CONNECT, IORING_OP_RECV,
		IORING_OP_SEND, IORING_OP_ASYNC_CANCEL, IORING_OP_READ
	};

	loop = calloc(1, sizeof(*loop));
	if (loop == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	rv = io_uring_queue_init(entries != 0 ? entries : 256, &loop->ring, 0);
	if (rv < 0) {
		free(loop);
		errno = -rv;
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"cannot set up io_uring: %s", strerror(-rv));
		return NULL;
	}
	probe = io_uring_get_probe_ring(&loop->ring);
	if (probe != NULL) {
		for (i = 0; i < (int) (sizeof needed / sizeof needed[0]); i++)
			if (!io_uring_opcode_supported(probe, needed[i]))
				break;
		io_uring_free_probe(probe);
		if (i < (int) (sizeof needed / sizeof needed[0])) {
			io_uring_queue_exit(&loop->ring);
			free(loop);
			errno = ENOSYS;
			protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNIMPLEMENTED,
				"this kernel\'s io_uring lacks what is needed");
			return NULL;
		}
	}
	loop->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (loop->wake_fd < 0 ||
	    pthread_mutex_init(&loop->post_mutex, NULL) != 0) {
		int e = errno;

		if (loop->wake_fd >= 0)
			close(loop->wake_fd);
		io_uring_queue_exit(&loop->ring);
		free(loop);
		errno = e;
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"cannot set up io_uring: %s", strerror(e));
		return NULL;
	}
	loop->wake_op.done = wake_done;
	loop->wake_op.obj = loop;
	wake_arm(loop);
	return loop;
}

static int
loop_close(UringLoop *loop)
{
	if (loop->n_objects != 0 || loop->tasks != NULL || loop->n_ops != 0)
		return -1;
	/* end the read of the eventfd, and wait until the kernel is done with
	 * the buffer it reads into */
	loop->closing = true;
	if (loop->wake_pending) {
		op_cancel(loop, &loop->wake_op);
		while (loop->wake_pending) {
			io_uring_submit_and_wait(&loop->ring, 1);
			reap(loop);
		}
	}
	io_uring_queue_exit(&loop->ring);
	while (loop->posted != NULL) {		/* never run: not delivered */
		Task *t = loop->posted;

		loop->posted = t->next;
		free(t);
	}
	close(loop->wake_fd);
	pthread_mutex_destroy(&loop->post_mutex);
	free(loop);
	return 0;
}

/* ---- the I/O system ---- */

/* Like g_object_ref_sink(): the first reference taken claims the creation
 * reference instead of adding one. */
static void
uring_ref(ProtobufCGrpcIoSystem *io)
{
	UringIo *p = (UringIo *) io;

	if (p->floating)
		p->floating = false;
	else
		p->refs++;
}

static void
uring_destroy(ProtobufCGrpcIoSystem *io)
{
	UringIo *p = (UringIo *) io;

	/* what is freed here is what is made again if the object is used again;
	 * the object itself goes with protobuf_c_grpc_uring_close() */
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
uring_run_in_background(ProtobufCGrpcIoSystem *io, void *(*run)(void *),
		     void *data, void (*done)(void *, void *), void *done_data)
{
	UringIo *p = (UringIo *) io;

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
uring_describe_error(ProtobufCGrpcIoSystem *io, int error,
		  ProtobufCGrpcIoFailure *out, size_t size, char *buf)
{
	(void) io;
	protobuf_c_grpc_io_describe_posix_error("uring", error, out, size, buf);
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_try_new_uring(const ProtobufCGrpcUringOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcUringOptions o;
	UringIo *io;
	UringLoop *loop;

	if (protobuf_c_grpc_options_copy(&o, sizeof o, options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: struct_size is not set");
		return NULL;
	}
	loop = loop_try_new(o.entries, error);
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
	io->base.listen = uring_listen;
	io->base.unlisten = uring_unlisten;
	io->base.connect = uring_connect;
	io->base.cancel_connect = uring_cancel_connect;
	io->base.stream_start = uring_stream_start;
	io->base.stream_write = uring_stream_write;
	io->base.stream_close = uring_stream_close;
	io->base.stream_peer_address = uring_stream_peer_address;
	io->base.timer_new = uring_timer_new;
	io->base.timer_start = uring_timer_start;
	io->base.timer_stop = uring_timer_stop;
	io->base.timer_free = uring_timer_free;
	io->base.add_iteration_hook = uring_add_hook;
	io->base.remove_iteration_hook = uring_remove_hook;
	io->base.destroy = uring_destroy;
	io->base.ref = uring_ref;
	io->base.post = uring_post;
	io->base.run_in_background = uring_run_in_background;
	io->base.describe_error = uring_describe_error;
	io->pool_size = o.thread_pool_size;
	io->refs = 1;
	io->floating = true;
	return &io->base;
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_io_system_new_uring(const ProtobufCGrpcUringOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcIoSystem *made =
		protobuf_c_grpc_io_system_try_new_uring(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("io_system_new_uring", &error);
	return made;
}

void
protobuf_c_grpc_uring_run(ProtobufCGrpcIoSystem *io)
{
	UringLoop *loop = ((UringIo *) io)->loop;

	check_not_running(loop);
	while (!loop->stopped && loop_run_once(loop, -1))
		;
	loop->stopped = false;
}

int
protobuf_c_grpc_uring_run_once(ProtobufCGrpcIoSystem *io, int timeout_ms)
{
	return loop_run_once(((UringIo *) io)->loop, timeout_ms);
}

void
protobuf_c_grpc_uring_stop(ProtobufCGrpcIoSystem *io)
{
	((UringIo *) io)->loop->stopped = true;
}

int
protobuf_c_grpc_uring_close(ProtobufCGrpcIoSystem *io)
{
	UringIo *p = (UringIo *) io;

	if (p->loop->running || (!p->floating && p->refs > 0))
		return -1;
	protobuf_c_grpc_thread_pool_free(p->pool);	/* it posts to the loop */
	p->pool = NULL;
	if (loop_close(p->loop) != 0)
		return -1;
	free(p);
	return 0;
}
