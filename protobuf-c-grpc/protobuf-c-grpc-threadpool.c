/*
 * The thread pool, and the generic versions of the I/O system's optional
 * defer() and run_in_background().
 */
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-threadpool.h"

typedef struct Job Job;
struct Job {
	void *(*run)(void *);
	void *data;
	void (*done)(void *, void *);
	void *done_data;
	Job *next;
};

struct ProtobufCGrpcThreadPool {
	pthread_mutex_t mutex;
	pthread_cond_t work;		/* a job was queued, or closing */
	pthread_cond_t gone;		/* n_threads fell to 0 */
	Job *head, *tail;
	unsigned queued;
	unsigned n_threads, n_idle;
	unsigned max_threads, idle_timeout_ms;
	bool closing;
};

static void
deadline_after(struct timespec *ts, unsigned ms)
{
	clock_gettime(CLOCK_REALTIME, ts);
	ts->tv_sec += ms / 1000;
	ts->tv_nsec += (long) (ms % 1000) * 1000000L;
	if (ts->tv_nsec >= 1000000000L) {
		ts->tv_sec++;
		ts->tv_nsec -= 1000000000L;
	}
}

static void *
worker(void *arg)
{
	ProtobufCGrpcThreadPool *p = arg;

	pthread_mutex_lock(&p->mutex);
	for (;;) {
		Job *j;

		while (p->head == NULL) {
			struct timespec ts;
			int rv;

			if (p->closing)
				goto out;
			deadline_after(&ts, p->idle_timeout_ms);
			p->n_idle++;
			rv = pthread_cond_timedwait(&p->work, &p->mutex, &ts);
			p->n_idle--;
			if (rv != 0 && p->head == NULL)
				goto out;
		}
		j = p->head;
		p->head = j->next;
		if (p->head == NULL)
			p->tail = NULL;
		p->queued--;
		pthread_mutex_unlock(&p->mutex);
		{
			void *output = j->run(j->data);

			if (j->done != NULL)
				j->done(output, j->done_data);
		}
		free(j);
		pthread_mutex_lock(&p->mutex);
	}
out:
	if (--p->n_threads == 0)
		pthread_cond_broadcast(&p->gone);
	pthread_mutex_unlock(&p->mutex);
	return NULL;
}

ProtobufCGrpcThreadPool *
protobuf_c_grpc_thread_pool_try_new(const ProtobufCGrpcThreadPoolOptions *options,
			ProtobufCError *error)
{
	ProtobufCGrpcThreadPoolOptions o;
	ProtobufCGrpcThreadPool *p;

	if (protobuf_c_grpc_options_copy(&o, sizeof(o), options) != 0) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"bad options: none, or struct_size is not set");
		return NULL;
	}
	p = calloc(1, sizeof(*p));
	if (p == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return NULL;
	}
	pthread_mutex_init(&p->mutex, NULL);
	pthread_cond_init(&p->work, NULL);
	pthread_cond_init(&p->gone, NULL);
	p->max_threads = o.max_threads != 0 ? o.max_threads : 4;
	p->idle_timeout_ms = o.idle_timeout_ms != 0 ? o.idle_timeout_ms : 10000;
	return p;
}

ProtobufCGrpcThreadPool *
protobuf_c_grpc_thread_pool_new(const ProtobufCGrpcThreadPoolOptions *options)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCGrpcThreadPool *made =
		protobuf_c_grpc_thread_pool_try_new(options, &error);

	if (made == NULL)
		protobuf_c_grpc__fatal("thread_pool_new", &error);
	return made;
}

int
protobuf_c_grpc_thread_pool_submit(ProtobufCGrpcThreadPool *p,
				    void *(*run)(void *), void *data,
				    void (*done)(void *, void *), void *done_data)
{
	Job *j = calloc(1, sizeof(*j));

	if (j == NULL)
		return -1;
	j->run = run;
	j->data = data;
	j->done = done;
	j->done_data = done_data;

	pthread_mutex_lock(&p->mutex);
	if (p->tail != NULL)
		p->tail->next = j;
	else
		p->head = j;
	p->tail = j;
	p->queued++;
	if (p->queued > p->n_idle && p->n_threads < p->max_threads) {
		pthread_t t;

		if (pthread_create(&t, NULL, worker, p) == 0) {
			pthread_detach(t);
			p->n_threads++;
		} else if (p->n_threads == 0) {
			/* nothing could ever run it: take it back (it is
			 * the only job, as no thread has ever taken the
			 * others) */
			p->head = p->tail = NULL;
			p->queued = 0;
			pthread_mutex_unlock(&p->mutex);
			free(j);
			return -1;
		}
	}
	pthread_cond_signal(&p->work);
	pthread_mutex_unlock(&p->mutex);
	return 0;
}

void
protobuf_c_grpc_thread_pool_free(ProtobufCGrpcThreadPool *p)
{
	if (p == NULL)
		return;
	pthread_mutex_lock(&p->mutex);
	p->closing = true;
	pthread_cond_broadcast(&p->work);
	while (p->n_threads > 0)
		pthread_cond_wait(&p->gone, &p->mutex);
	pthread_mutex_unlock(&p->mutex);
	pthread_mutex_destroy(&p->mutex);
	pthread_cond_destroy(&p->work);
	pthread_cond_destroy(&p->gone);
	free(p);
}

static pthread_once_t default_once = PTHREAD_ONCE_INIT;
static ProtobufCGrpcThreadPool *default_pool;

static void
default_init(void)
{
	default_pool = protobuf_c_grpc_thread_pool_try_new(NULL, NULL);
}

ProtobufCGrpcThreadPool *
protobuf_c_grpc_thread_pool_default(void)
{
	pthread_once(&default_once, default_init);
	return default_pool;
}

/* ---- the generic defer() and run_in_background() ---- */

typedef struct {
	ProtobufCGrpcIoSystem *io;
	void (*func)(void *);
	void *data;
	void *hook;
} Deferral;

static void
deferral_fire(void *arg)
{
	Deferral *d = arg;
	void (*func)(void *) = d->func;
	void *data = d->data;

	d->io->remove_iteration_hook(d->io, d->hook);
	free(d);
	func(data);
}

int
protobuf_c_grpc_io_defer(ProtobufCGrpcIoSystem *io, void (*func)(void *),
			  void *data)
{
	Deferral *d;

	if (io->defer != NULL)
		return io->defer(io, func, data);
	d = calloc(1, sizeof(*d));
	if (d == NULL)
		return -1;
	d->io = io;
	d->func = func;
	d->data = data;
	d->hook = io->add_iteration_hook(io, deferral_fire, d);
	if (d->hook == NULL) {
		free(d);
		return -1;
	}
	return 0;
}

typedef struct {
	ProtobufCGrpcIoSystem *io;
	void *output;
	void (*done)(void *, void *);
	void *done_data;
} Background;

static void
background_finish(void *arg)		/* on the loop thread */
{
	Background *b = arg;
	void (*done)(void *, void *) = b->done;
	void *output = b->output, *done_data = b->done_data;

	free(b);
	done(output, done_data);
}

static void
background_ran(void *output, void *arg)	/* on a pool thread */
{
	Background *b = arg;
	int tries;

	b->output = output;
	/* post() only fails when out of memory: try for a while */
	for (tries = 0; tries < 1000; tries++) {
		struct timespec ts = { 0, 1000000 };

		if (b->io->post(b->io, background_finish, b) == 0)
			return;
		nanosleep(&ts, NULL);
	}
	free(b);			/* give up: nobody is told */
}

int
protobuf_c_grpc_thread_pool_run_for_loop(ProtobufCGrpcThreadPool *pool,
					  ProtobufCGrpcIoSystem *io,
					  void *(*run)(void *), void *data,
					  void (*done)(void *, void *),
					  void *done_data)
{
	Background *b;

	if (pool == NULL || io->post == NULL)
		return -1;
	b = calloc(1, sizeof(*b));
	if (b == NULL)
		return -1;
	b->io = io;
	b->done = done;
	b->done_data = done_data;
	if (protobuf_c_grpc_thread_pool_submit(pool, run, data, background_ran,
						b) != 0) {
		free(b);
		return -1;
	}
	return 0;
}

int
protobuf_c_grpc_io_run_in_background(ProtobufCGrpcIoSystem *io,
				      void *(*run)(void *), void *data,
				      void (*done)(void *, void *),
				      void *done_data)
{
	if (io->run_in_background != NULL)
		return io->run_in_background(io, run, data, done, done_data);
	return protobuf_c_grpc_thread_pool_run_for_loop(
		protobuf_c_grpc_thread_pool_default(), io, run, data, done,
		done_data);
}
