/*
 * The io_uring event loop itself: timers, hooks, run_once/stop/close, and the
 * connect contract (completion is never reported from inside the call;
 * cancelling reports nothing).
 */
#include "t/test-assert.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "protobuf-c-grpc/protobuf-c-grpc-uring.h"

static ProtobufCGrpcIoSystem *
new_io(ProtobufCGrpcUringLoop *loop)
{
	ProtobufCGrpcUringOptions o = PROTOBUF_C_GRPC_URING_OPTIONS_INIT;

	o.loop = loop;
	return protobuf_c_grpc_io_system_new_uring(&o);
}

static ProtobufCGrpcUringLoop *loop;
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
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(n_fired == 2 && fired[0] == 11 && fired[1] == 10);
	test_assert(rearmed == 3);

	/* stop cancels; restart works */
	n_fired = 0;
	io->timer_start(io, timers[0], 10000);
	io->timer_stop(io, timers[0]);
	protobuf_c_grpc_uring_loop_run(loop);	/* returns at once: idle */
	test_assert(n_fired == 0);
	io->timer_start(io, timers[0], 1);
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(n_fired == 1);

	io->timer_free(io, timers[0]);
	io->timer_free(io, timers[1]);
	io->timer_free(io, timers[3]);
	puts("uring: timers ok");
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
	test_assert(protobuf_c_grpc_uring_loop_run_once(loop, 0) == 1);
	test_assert(n_fired == 0 && hook_calls > before);
	/* the hook runs after the timer callback of the same iteration, before
	 * the loop would block again */
	while (protobuf_c_grpc_uring_loop_run_once(loop, 100))
		;
	test_assert(n_fired == 1);
	/* hooks alone do not keep the loop alive */
	protobuf_c_grpc_uring_loop_run(loop);
	io->remove_iteration_hook(io, h);
	io->timer_free(io, t);
	puts("uring: hooks and run_once ok");
}

static void
stopper(void *arg)
{
	(void) arg;
	protobuf_c_grpc_uring_loop_stop(loop);
}

static void
test_stop_and_close(void)
{
	void *t = io->timer_new(io, stopper, NULL);
	void *t2 = io->timer_new(io, on_timer, (void *) 2L);

	n_fired = 0;
	io->timer_start(io, t, 10);
	io->timer_start(io, t2, 200);
	protobuf_c_grpc_uring_loop_run(loop);	/* returns when stopped */
	test_assert(n_fired == 0);
	/* still alive: the loop cannot be closed */
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == -1);
	io->timer_free(io, t);
	io->timer_free(io, t2);
	puts("uring: stop and close ok");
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
	ProtobufCGrpcUringLoop *l2;

	/* nothing listens on port 1: failure, reported from the loop */
	connect_calls = 0;
	in_call = 1;
	test_assert(io->connect(io, "127.0.0.1", 1, on_connected, NULL, &handle) == 0);
	in_call = 0;
	test_assert(connect_calls == 0);
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(connect_calls == 1 && connect_error != 0 && connect_stream == NULL);

	/* a name that does not resolve fails the same way */
	connect_calls = 0;
	in_call = 1;
	test_assert(io->connect(io, "no-such-host.invalid", 80, on_connected, NULL,
			   &handle) == 0);
	in_call = 0;
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(connect_calls == 1 && connect_error != 0);

	/* cancelling reports nothing, whether or not the attempt had failed */
	connect_calls = 0;
	test_assert(io->connect(io, "127.0.0.1", 1, on_connected, NULL, &handle) == 0);
	io->cancel_connect(io, handle);
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(connect_calls == 0);
	test_assert(io->connect(io, "no-such-host.invalid", 80, on_connected, NULL,
			   &handle) == 0);
	io->cancel_connect(io, handle);
	protobuf_c_grpc_uring_loop_run(loop);
	test_assert(connect_calls == 0);

	/* a second loop is independent */
	l2 = protobuf_c_grpc_uring_loop_new(NULL);
	test_assert(l2 != NULL && protobuf_c_grpc_uring_loop_close(l2) == 0);
	puts("uring: connect ok");
}

int
main(void)
{
	/* options are required, and so is a loop in them */
	{
		ProtobufCGrpcUringOptions none = PROTOBUF_C_GRPC_URING_OPTIONS_INIT;
		ProtobufCGrpcUringOptions bad = { 0 };

		test_assert(protobuf_c_grpc_io_system_try_new_uring(NULL, NULL) == NULL);
		test_assert(protobuf_c_grpc_io_system_try_new_uring(&none, NULL) == NULL);
		test_assert(protobuf_c_grpc_io_system_try_new_uring(&bad, NULL) == NULL);
	}

	loop = protobuf_c_grpc_uring_loop_new(NULL);
	test_assert(loop != NULL);
	io = new_io(loop);
	test_assert(io != NULL);
	io->ref(io);	/* claims the floating creation reference */

	test_timers();
	test_hooks_and_run_once();
	test_stop_and_close();
	test_connect();

	/* reference counting: our ref is the last one */
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == 0);

	/* the first ref claims the creation ref; the second adds one */
	loop = protobuf_c_grpc_uring_loop_new(NULL);
	io = new_io(loop);
	io->ref(io);
	io->ref(io);
	io->destroy(io);
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == 0);

	/* a system nobody took is freed by one release */
	loop = protobuf_c_grpc_uring_loop_new(NULL);
	io = new_io(loop);
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == -1);
	io->destroy(io);
	test_assert(protobuf_c_grpc_uring_loop_close(loop) == 0);
	puts("uring: ok");
	return 0;
}
