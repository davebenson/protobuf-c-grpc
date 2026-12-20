#include "protobuf-c-grpc/protobuf-c-grpc-uring.h"
#include "loop-backend.h"

struct TestLoop {
	ProtobufCGrpcIoSystem *io;	/* servers and clients share it */
};

#include <stdlib.h>

const char *
test_backend_name(void)
{
	return "uring";
}

TestLoop *
test_loop_new(void)
{
	TestLoop *l = calloc(1, sizeof(*l));

	if (l == NULL)
		return NULL;
	l->io = protobuf_c_grpc_io_system_try_new_uring(NULL, NULL);
	if (l->io == NULL) {
		free(l);
		return NULL;
	}
	return l;
}

ProtobufCGrpcIoSystem *
test_loop_new_io(TestLoop *l)
{
	return l->io;
}

void
test_loop_run(TestLoop *l)
{
	protobuf_c_grpc_uring_run(l->io);
}

void
test_loop_stop(TestLoop *l)
{
	protobuf_c_grpc_uring_stop(l->io);
}

int
test_loop_close(TestLoop *l)
{
	int rv = protobuf_c_grpc_uring_close(l->io);	/* -1: leaked */

	if (rv == 0)
		free(l);
	return rv;
}
