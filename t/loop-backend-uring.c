#include "protobuf-c-grpc/protobuf-c-grpc-uring.h"
#include "loop-backend.h"

struct TestLoop {
	ProtobufCGrpcUringLoop *loop;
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
	l->loop = protobuf_c_grpc_uring_loop_try_new(NULL, NULL);
	if (l->loop == NULL) {
		free(l);
		return NULL;
	}
	return l;
}

ProtobufCGrpcIoSystem *
test_loop_new_io(TestLoop *l)
{
	ProtobufCGrpcUringOptions o = PROTOBUF_C_GRPC_URING_OPTIONS_INIT;

	o.loop = l->loop;
	return protobuf_c_grpc_io_system_new_uring(&o);
}

void
test_loop_run(TestLoop *l)
{
	protobuf_c_grpc_uring_loop_run(l->loop);
}

int
test_loop_close(TestLoop *l)
{
	int rv = protobuf_c_grpc_uring_loop_close(l->loop);	/* -1: leaked */

	if (rv == 0)
		free(l);
	return rv;
}
