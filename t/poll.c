/*
 * The poll(2) event loop itself: timers, hooks, run_once/stop/close, and the
 * connect contract (completion is never reported from inside the call;
 * cancelling reports nothing).
 */
#include "t/test-assert.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"

static ProtobufCGrpcIoSystem *
new_io(ProtobufCGrpcPollLoop *loop)
{
	ProtobufCGrpcPollOptions o = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;

	o.loop = loop;
	return protobuf_c_grpc_io_system_new_poll(&o);
}

static ProtobufCGrpcPollLoop *loop;
static ProtobufCGrpcIoSystem *io;

static int fired[8], n_fired;
static void *timers[8];

static void
on_timer(void *arg)
{
	fired[n_fired++] = (int) (long) arg;
}

static void
free_other(void *arg)			/* frees timer 2 from timer 1's callback */
{
	on_timer(arg);
	io->timer_free(io, timers[2]);
	timers[2] = NULL;
}

static int rearmed;
static void
rearm(void *arg)			/* restarts itself with 0 ms: must not starve */
{
	(void) arg;
	if (++rearmed < 3)
		io->timer_start(io, timers[3], 0);
}

static void
test_timers(void)
{
	n_fired = 0;
	timers[0] = io->timer_new(io, on_timer, (void *) 10L);
	timers[1] = io->timer_new(io, free_other, (void *) 11L);
	timers[2] = io->timer_new(io, on_timer, (void *) 12L);
	timers[3] = io->timer_new(io, rearm, NULL);
	io->timer_start(io, timers[0], 60);
	io->timer_start(io, timers[1], 20);
	io->timer_start(io, timers[2], 40);	/* freed before it is due */
	io->timer_start(io, timers[3], 0);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(n_fired == 2 && fired[0] == 11 && fired[1] == 10);
	test_assert(rearmed == 3);

	/* stop cancels; restart works */
	n_fired = 0;
	io->timer_start(io, timers[0], 10000);
	io->timer_stop(io, timers[0]);
	protobuf_c_grpc_poll_loop_run(loop);	/* returns at once: idle */
	test_assert(n_fired == 0);
	io->timer_start(io, timers[0], 1);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(n_fired == 1);

	io->timer_free(io, timers[0]);
	io->timer_free(io, timers[1]);
	io->timer_free(io, timers[3]);
	puts("poll: timers ok");
}

static int hook_calls;
static void
hook(void *arg)
{
	(void) arg;
	hook_calls++;
}

static void
test_hooks_and_run_once(void)
{
	void *h = io->add_iteration_hook(io, hook, NULL);
	void *t = io->timer_new(io, on_timer, (void *) 1L);
	int before;

	test_assert(h != NULL && t != NULL);
	n_fired = 0;
	io->timer_start(io, t, 30);
	before = hook_calls;
	/* nothing is due: run_once waits at most the given time */
	test_assert(protobuf_c_grpc_poll_loop_run_once(loop, 0) == 1);
	test_assert(n_fired == 0 && hook_calls > before);
	/* the hook runs after the timer callback of the same iteration, before
	 * the loop would block again */
	while (protobuf_c_grpc_poll_loop_run_once(loop, 100))
		;
	test_assert(n_fired == 1);
	/* hooks alone do not keep the loop alive */
	protobuf_c_grpc_poll_loop_run(loop);
	io->remove_iteration_hook(io, h);
	io->timer_free(io, t);
	puts("poll: hooks and run_once ok");
}

static void
stopper(void *arg)
{
	(void) arg;
	protobuf_c_grpc_poll_loop_stop(loop);
}

static void
test_stop_and_close(void)
{
	void *t = io->timer_new(io, stopper, NULL);
	void *t2 = io->timer_new(io, on_timer, (void *) 2L);

	n_fired = 0;
	io->timer_start(io, t, 10);
	io->timer_start(io, t2, 200);
	protobuf_c_grpc_poll_loop_run(loop);	/* returns when stopped */
	test_assert(n_fired == 0);
	/* still alive: the loop cannot be closed */
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == -1);
	io->timer_free(io, t);
	io->timer_free(io, t2);
	puts("poll: stop and close ok");
}

static int connect_calls;
static int connect_error;
static void *connect_stream;
static int in_call;

static void
on_connected(void *data, void *stream, int error)
{
	(void) data;
	test_assert(!in_call);	/* never from inside the connect() call */
	connect_calls++;
	connect_error = error;
	connect_stream = stream;
}

static void
test_connect(void)
{
	void *handle;
	ProtobufCGrpcPollLoop *l2;

	/* nothing listens on port 1: failure, reported from the loop */
	connect_calls = 0;
	in_call = 1;
	test_assert(io->connect(io, "127.0.0.1", 1, on_connected, NULL, &handle) == 0);
	in_call = 0;
	test_assert(connect_calls == 0);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(connect_calls == 1 && connect_error != 0 && connect_stream == NULL);

	/* a name that does not resolve fails the same way */
	connect_calls = 0;
	in_call = 1;
	test_assert(io->connect(io, "no-such-host.invalid", 80, on_connected, NULL,
			   &handle) == 0);
	in_call = 0;
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(connect_calls == 1 && connect_error != 0);

	/* cancelling reports nothing, whether or not the attempt had failed */
	connect_calls = 0;
	test_assert(io->connect(io, "127.0.0.1", 1, on_connected, NULL, &handle) == 0);
	io->cancel_connect(io, handle);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(connect_calls == 0);
	test_assert(io->connect(io, "no-such-host.invalid", 80, on_connected, NULL,
			   &handle) == 0);
	io->cancel_connect(io, handle);
	protobuf_c_grpc_poll_loop_run(loop);
	test_assert(connect_calls == 0);

	/* a second loop is independent */
	l2 = protobuf_c_grpc_poll_loop_new();
	test_assert(l2 != NULL && protobuf_c_grpc_poll_loop_close(l2) == 0);
	puts("poll: connect ok");
}

/* run_in_background on the poll system's own pool: `thread_pool_size` limits
 * how many run at once, and the answers come on the loop's thread */
static atomic_int bg_now, bg_max, bg_done;
static pthread_t bg_loop_thread;

static void *
bg_run(void *arg)
{
	int now = atomic_fetch_add(&bg_now, 1) + 1, seen;

	while ((seen = atomic_load(&bg_max)) < now &&
	       !atomic_compare_exchange_weak(&bg_max, &seen, now))
		;
	usleep(5000);
	atomic_fetch_sub(&bg_now, 1);
	return arg;
}

static void
bg_finished(void *output, void *done_data)
{
	test_assert(pthread_equal(pthread_self(), bg_loop_thread));
	test_assert(output == done_data);
	atomic_fetch_add(&bg_done, 1);
}

static void
bg_noop(void *arg)
{
	(void) arg;
}

static void
test_thread_pool_size(void)
{
	ProtobufCGrpcPollLoop *l = protobuf_c_grpc_poll_loop_new();
	ProtobufCGrpcPollOptions o = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcIoSystem *i2;
	void *t;
	long k;

	test_assert(l != NULL);
	o.loop = l;
	o.thread_pool_size = 2;
	i2 = protobuf_c_grpc_io_system_new_poll(&o);
	test_assert(i2 != NULL && i2->run_in_background != NULL);
	i2->ref(i2);
	bg_loop_thread = pthread_self();
	t = i2->timer_new(i2, bg_noop, NULL);
	i2->timer_start(i2, t, 400);		/* keeps the loop running */
	for (k = 1; k <= 10; k++)
		test_assert(i2->run_in_background(i2, bg_run, (void *) k,
						  bg_finished, (void *) k) == 0);
	protobuf_c_grpc_poll_loop_run(l);
	test_assert(atomic_load(&bg_done) == 10);
	test_assert(atomic_load(&bg_max) >= 1 && atomic_load(&bg_max) <= 2);
	i2->timer_free(i2, t);
	i2->destroy(i2);
	test_assert(protobuf_c_grpc_poll_loop_close(l) == 0);
}

int
main(void)
{
	/* options are required, and so is a loop in them */
	{
		ProtobufCGrpcPollOptions none = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
		ProtobufCGrpcPollOptions bad = { 0 };

		test_assert(protobuf_c_grpc_io_system_try_new_poll(NULL, NULL) == NULL);
		test_assert(protobuf_c_grpc_io_system_try_new_poll(&none, NULL) == NULL);
		test_assert(protobuf_c_grpc_io_system_try_new_poll(&bad, NULL) == NULL);
	}

	loop = protobuf_c_grpc_poll_loop_new();
	test_assert(loop != NULL);
	io = new_io(loop);
	test_assert(io != NULL);
	io->ref(io);	/* claims the floating creation reference */

	test_timers();
	test_hooks_and_run_once();
	test_stop_and_close();
	test_connect();
	test_thread_pool_size();

	/* reference counting: our ref is the last one */
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);

	/* the first ref claims the creation ref; the second adds one */
	loop = protobuf_c_grpc_poll_loop_new();
	io = new_io(loop);
	io->ref(io);
	io->ref(io);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);

	/* a system nobody took is freed by one release */
	loop = protobuf_c_grpc_poll_loop_new();
	io = new_io(loop);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_poll_loop_close(loop) == 0);
	puts("poll: ok");
	return 0;
}
