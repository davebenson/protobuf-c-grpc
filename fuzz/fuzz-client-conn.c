/*
 * Fuzz the client end of a connection: the bytes are what a server sends,
 * while calls of every kind are in progress (stream 1 is the unary call, 3
 * the next, and so on; see fuzz_issue_calls()).
 */
#include "fuzz/fuzz-common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ProtobufCGrpcConnOptions o;
	ProtobufCGrpcConn *conn;
	ProtobufCAsyncSvc *svc;

	fuzz_conn_options(&o);
	conn = protobuf_c_grpc_conn_client_new(&o);
	if (conn == NULL)
		abort();
	svc = protobuf_c_grpc_conn_client_service(conn, &loopback__counter__svc_descriptor);
	if (svc == NULL)
		abort();
	fuzz_issue_calls(svc, "fuzz");
	fuzz_feed(conn, data, size, NULL, 0);
	return 0;
}
