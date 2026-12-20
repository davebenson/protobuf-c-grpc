#include "protobuf-c-grpc/protobuf-c-grpc-poll.h"
#include "loop-backend.h"

struct TestLoop {
	ProtobufCGrpcPollLoop *loop;
};

#include <stdlib.h>

const char *
test_backend_name(void)
{
	return "poll";
}

TestLoop *
test_loop_new(void)
{
	TestLoop *l = calloc(1, sizeof(*l));

	if (l == NULL)
		return NULL;
	l->loop = protobuf_c_grpc_poll_loop_try_new(NULL);
	if (l->loop == NULL) {
		free(l);
		return NULL;
	}
	return l;
}

ProtobufCGrpcIoSystem *
test_loop_new_io(TestLoop *l)
{
	ProtobufCGrpcPollOptions o = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;

	o.loop = l->loop;
	return protobuf_c_grpc_io_system_new_poll(&o);
}

void
test_loop_run(TestLoop *l)
{
	protobuf_c_grpc_poll_loop_run(l->loop);
}

void
test_loop_stop(TestLoop *l)
{
	protobuf_c_grpc_poll_loop_stop(l->loop);
}

int
test_loop_close(TestLoop *l)
{
	int rv = protobuf_c_grpc_poll_loop_close(l->loop);	/* -1: leaked */

	if (rv == 0)
		free(l);
	return rv;
}
