/*
 * Fuzz the server end of a connection: the bytes are what a client sends.
 * The harness supplies the HTTP/2 preface (unless asked not to: see
 * fuzz-common.h), so that the fuzzer works on frames.
 */
#include "fuzz/fuzz-common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ProtobufCGrpcConnOptions o;
	ProtobufCGrpcConn *conn;

	fuzz_conn_options(&o);
	conn = protobuf_c_grpc_conn_server_new(fuzz_server(), &o);
	if (conn == NULL)
		abort();
	fuzz_feed(conn, data, size, (const uint8_t *) FUZZ_PREFACE, FUZZ_PREFACE_LEN);
	return 0;
}
