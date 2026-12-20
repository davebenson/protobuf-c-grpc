#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "protobuf-c-grpc-internal.h"
#include "protobuf-c-grpc-main.h"
#ifdef PROTOBUF_C_GRPC_HAVE_EPOLL
#include "protobuf-c-grpc-epoll.h"
#else
#include "protobuf-c-grpc-poll.h"
#endif

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static ProtobufCGrpcIoSystem *main_io;	/* never released */
static int stop_requested;		/* atomic */

static ProtobufCGrpcIoSystem *
make_default(void)
{
#ifdef PROTOBUF_C_GRPC_HAVE_EPOLL
	ProtobufCGrpcEpollOptions o;

	memset(&o, 0, sizeof o);
	o.struct_size = sizeof o;
	o.loop = protobuf_c_grpc_epoll_loop_try_new(NULL);
	return o.loop != NULL ? protobuf_c_grpc_io_system_try_new_epoll(&o, NULL) : NULL;
#else
	ProtobufCGrpcPollOptions o;

	memset(&o, 0, sizeof o);
	o.struct_size = sizeof o;
	o.loop = protobuf_c_grpc_poll_loop_try_new(NULL);
	return o.loop != NULL ? protobuf_c_grpc_io_system_try_new_poll(&o, NULL) : NULL;
#endif
}

int
protobuf_c_grpc_main_try_set_io(ProtobufCGrpcIoSystem *io,
			ProtobufCError *error)
{
	int rv = -1;

	if (io == NULL || io->ref == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"no I/O system, or one without ref()");
		return -1;
	}
	pthread_mutex_lock(&mu);
	if (main_io == NULL) {
		io->ref(io);
		main_io = io;
		rv = 0;
	} else {
		protobuf_c_grpc__error_set(error,
			PROTOBUF_C_ERROR_FAILED_PRECONDITION,
			"there is a default I/O system already");
	}
	pthread_mutex_unlock(&mu);
	return rv;
}

void
protobuf_c_grpc_main_set_io(ProtobufCGrpcIoSystem *io)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	if (protobuf_c_grpc_main_try_set_io(io, &error) != 0)
		protobuf_c_grpc__fatal("main_set_io", &error);
}

ProtobufCGrpcIoSystem *
protobuf_c_grpc_main_get_io(void)
{
	ProtobufCGrpcIoSystem *io;

	pthread_mutex_lock(&mu);
	if (main_io == NULL) {
		main_io = make_default();
		if (main_io != NULL)
			main_io->ref(main_io);	/* claims the creation reference */
	}
	io = main_io;
	pthread_mutex_unlock(&mu);
	return io;
}

int
protobuf_c_grpc_main_run(void)
{
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc_main_get_io();

	if (io == NULL || io->run_once == NULL)
		return -1;
	while (!__atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE) && io->run_once(io, -1))
		;
	__atomic_store_n(&stop_requested, 0, __ATOMIC_RELEASE);
	return 0;
}

static void
nothing(void *data)
{
	(void) data;
}

void
protobuf_c_grpc_main_stop(void)
{
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc_main_get_io();

	__atomic_store_n(&stop_requested, 1, __ATOMIC_RELEASE);
	if (io != NULL && io->post != NULL)
		(void) io->post(io, nothing, NULL);	/* ends the wait */
}

typedef struct {
	uint64_t millis;
	void (*callback)(void *);
	void *data;
	void *timer;
} Periodic;

static void
periodic_fired(void *data)
{
	Periodic *p = data;

	/* again first, so that the callback may take as long as it likes */
	main_io->timer_start(main_io, p->timer, p->millis);
	p->callback(p->data);
}

int
protobuf_c_grpc_main_try_add_periodic(uint64_t millis, void (*callback)(void *), void *data,
			ProtobufCError *error)
{
	ProtobufCGrpcIoSystem *io = protobuf_c_grpc_main_get_io();
	Periodic *p;

	if (io == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_UNAVAILABLE,
			"cannot make the default I/O system");
		return -1;
	}
	if (millis == 0 || callback == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			"it needs a period and a callback");
		return -1;
	}
	if ((p = malloc(sizeof *p)) == NULL) {
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			"out of memory");
		return -1;
	}
	p->millis = millis;
	p->callback = callback;
	p->data = data;
	p->timer = io->timer_new(io, periodic_fired, p);
	if (p->timer == NULL) {
		free(p);
		protobuf_c_grpc__error_set(error, PROTOBUF_C_ERROR_INTERNAL,
			"the I/O system cannot make a timer");
		return -1;
	}
	io->timer_start(io, p->timer, millis);
	return 0;
}

void
protobuf_c_grpc_main_add_periodic(uint64_t millis, void (*callback)(void *), void *data)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	if (protobuf_c_grpc_main_try_add_periodic(millis, callback, data, &error) != 0)
		protobuf_c_grpc__fatal("main_add_periodic", &error);
}
