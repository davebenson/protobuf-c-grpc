/*
 * ProtobufCGrpcIoSystem defer() and run_in_background() (through the
 * protobuf_c_grpc_io_* helpers, so the generic versions are tested on
 * every backend that has no native ones), and the thread pool under them.
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-threadpool.h"
#include "loop-backend.h"

static pthread_t main_thread;
static ProtobufCGrpcIoSystem *io;
static void *keepalive;			/* a timer: keeps the loop running */

/* ---- the pool alone ---- */

static atomic_int running, max_running, ran, finished;

static void *
job(void *arg)
{
	int now = atomic_fetch_add(&running, 1) + 1, seen;

	while ((seen = atomic_load(&max_running)) < now &&
	       !atomic_compare_exchange_weak(&max_running, &seen, now))
		;
	usleep(2000);
	atomic_fetch_sub(&running, 1);
	atomic_fetch_add(&ran, 1);
	return arg;
}

static void
job_done(void *output, void *done_data)
{
	test_assert(output == done_data);
	atomic_fetch_add(&finished, 1);
}

static int order[16], n_order;
static pthread_mutex_t order_mutex = PTHREAD_MUTEX_INITIALIZER;

static void *
ordered(void *arg)
{
	pthread_mutex_lock(&order_mutex);
	order[n_order++] = (int) (long) arg;
	pthread_mutex_unlock(&order_mutex);
	return NULL;
}

static void
test_pool(void)
{
	ProtobufCGrpcThreadPoolOptions o = PROTOBUF_C_GRPC_THREAD_POOL_OPTIONS_INIT;
	ProtobufCGrpcThreadPool *pool;
	int i;

	o.max_threads = 3;
	pool = protobuf_c_grpc_thread_pool_new(&o);
	test_assert(pool != NULL);
	for (i = 0; i < 60; i++)
		test_assert(protobuf_c_grpc_thread_pool_submit(
			       pool, job, (void *) (long) (i + 1), job_done,
			       (void *) (long) (i + 1)) == 0);
	protobuf_c_grpc_thread_pool_free(pool);	/* drains */
	test_assert(atomic_load(&ran) == 60);
	test_assert(atomic_load(&finished) == 60);
	test_assert(atomic_load(&max_running) >= 1 && atomic_load(&max_running) <= 3);

	/* one thread: strictly in order, and idle threads exit and restart */
	o.max_threads = 1;
	o.idle_timeout_ms = 20;
	pool = protobuf_c_grpc_thread_pool_new(&o);
	for (i = 0; i < 8; i++)
		test_assert(protobuf_c_grpc_thread_pool_submit(
			       pool, ordered, (void *) (long) i, NULL, NULL) == 0);
	usleep(100000);			/* the thread times out */
	for (i = 8; i < 16; i++)
		test_assert(protobuf_c_grpc_thread_pool_submit(
			       pool, ordered, (void *) (long) i, NULL, NULL) == 0);
	protobuf_c_grpc_thread_pool_free(pool);
	test_assert(n_order == 16);
	for (i = 0; i < 16; i++)
		test_assert(order[i] == i);

	test_assert(protobuf_c_grpc_thread_pool_default() ==
	       protobuf_c_grpc_thread_pool_default());
}

/* ---- defer ---- */

static int deferred_runs;
static int in_defer_call;
static int again_pending;

static void
on_deferred_again(void *arg)
{
	test_assert(pthread_equal(pthread_self(), main_thread));
	test_assert(arg == &again_pending);
	again_pending = 0;
	deferred_runs++;
}

static void
on_deferred(void *arg)
{
	test_assert(pthread_equal(pthread_self(), main_thread));
	test_assert(!in_defer_call);		/* never from inside the call */
	deferred_runs++;
	if (arg != NULL) {		/* defers once more, from the callback */
		again_pending = 1;
		test_assert(protobuf_c_grpc_io_defer(io, on_deferred_again,
						 &again_pending) == 0);
		test_assert(again_pending == 1);
	}
}

/* ---- run_in_background ---- */

#define N_BG 20
static atomic_int bg_ran, bg_done;
static int bg_seen[N_BG];

static void *
bg_run(void *arg)
{
	test_assert(!pthread_equal(pthread_self(), main_thread));
	usleep(1000);
	atomic_fetch_add(&bg_ran, 1);
	return (void *) ((long) arg * 2);
}

static void
bg_finished(void *output, void *done_data)
{
	long i = (long) done_data;

	test_assert(pthread_equal(pthread_self(), main_thread));
	test_assert((long) output == i * 2);
	test_assert(bg_seen[i]++ == 0);
	if (atomic_fetch_add(&bg_done, 1) + 1 == N_BG)
		io->timer_stop(io, keepalive);	/* ends the loop */
}

static void
no_timeout(void *arg)
{
	(void) arg;
	fprintf(stderr, "timeout\n");
	abort();
}

int
main(void)
{
	TestLoop *loop;
	long i;

	main_thread = pthread_self();
	test_pool();

	loop = test_loop_new();
	test_assert(loop != NULL);
	io = test_loop_new_io(loop);
	test_assert(io != NULL);
	if (io->ref != NULL)
		io->ref(io);			/* floating: claim it */
	keepalive = io->timer_new(io, no_timeout, NULL);
	io->timer_start(io, keepalive, 20000);

	in_defer_call = 1;
	test_assert(protobuf_c_grpc_io_defer(io, on_deferred, NULL) == 0);
	test_assert(protobuf_c_grpc_io_defer(io, on_deferred, &deferred_runs) == 0);
	in_defer_call = 0;
	test_assert(deferred_runs == 0);

	if (io->post != NULL)
		for (i = 0; i < N_BG; i++)
			test_assert(protobuf_c_grpc_io_run_in_background(
				       io, bg_run, (void *) i, bg_finished,
				       (void *) i) == 0);
	else
		io->timer_stop(io, keepalive);

	test_loop_run(loop);
	test_assert(deferred_runs == 3);		/* two, and the second's own */
	test_assert(again_pending == 0);
	if (io->post != NULL) {
		test_assert(atomic_load(&bg_ran) == N_BG);
		test_assert(atomic_load(&bg_done) == N_BG);
	}
	io->timer_free(io, keepalive);
	if (io->destroy != NULL)
		io->destroy(io);
	test_loop_run(loop);			/* lets the closing finish */
	test_assert(test_loop_close(loop) == 0);
	printf("defer (%s): ok\n", test_backend_name());
	return 0;
}
