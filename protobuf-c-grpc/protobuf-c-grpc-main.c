#include <pthread.h>
#include <string.h>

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
	o.loop = protobuf_c_grpc_epoll_loop_new();
	return o.loop != NULL ? protobuf_c_grpc_io_system_new_epoll(&o) : NULL;
#else
	ProtobufCGrpcPollOptions o;

	memset(&o, 0, sizeof o);
	o.struct_size = sizeof o;
	o.loop = protobuf_c_grpc_poll_loop_new();
	return o.loop != NULL ? protobuf_c_grpc_io_system_new_poll(&o) : NULL;
#endif
}

int
protobuf_c_grpc_main_set_io(ProtobufCGrpcIoSystem *io)
{
	int rv = -1;

	if (io == NULL || io->ref == NULL)
		return -1;
	pthread_mutex_lock(&mu);
	if (main_io == NULL) {
		io->ref(io);
		main_io = io;
		rv = 0;
	}
	pthread_mutex_unlock(&mu);
	return rv;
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
