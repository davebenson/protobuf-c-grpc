/*
 * The reflection service: called through a loopback connection, for the
 * files of the generated services (the descriptors it serves are built by
 * protobuf-c, which tests them).
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "grpc-reflection.svc.pb-c.h"
#include "protobuf-c-grpc.h"
#include "protobuf-c-grpc-conn.h"
#include <protobuf-c-grpc/google/protobuf/descriptor.pb-c.h>
#include "main.svc.pb-c.h"
#include "test-assert.h"
#include "t/stream-helpers.h"

typedef Google__Protobuf__FileDescriptorProto File;

static int
same_str(const char *a, const char *b)
{
	return a != NULL && b != NULL && strcmp(a, b) == 0;
}

/* ---- the service ---- */

typedef PbcGrpc__Reflection__ServerReflectionRequest Request;
typedef PbcGrpc__Reflection__ServerReflectionResponse Response;

static Response *last;
static int ended;

static void
on_response(const ProtobufCMessage *m, const ProtobufCError *error, void *data)
{
	uint8_t *packed;
	size_t len;

	(void) data;
	if (m == NULL) {
		test_assert(error == NULL);
		ended++;
		return;
	}
	len = protobuf_c_message_get_packed_size(m);
	packed = malloc(len + 1);
	protobuf_c_message_pack(m, packed);
	if (last != NULL)
		pbc_grpc__reflection__server_reflection_response__free_unpacked(
			last, NULL);
	last = pbc_grpc__reflection__server_reflection_response__unpack(
		NULL, len, packed);
	free(packed);
}

static void
pump(ProtobufCGrpcConn *a, ProtobufCGrpcConn *b)
{
	uint8_t buf[16384];
	int moved;

	do {
		ssize_t n;

		moved = 0;
		while ((n = protobuf_c_grpc_conn_write(a, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(b, n, buf) == 0);
			moved = 1;
		}
		while ((n = protobuf_c_grpc_conn_write(b, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(a, n, buf) == 0);
			moved = 1;
		}
	} while (moved);
}

/* The name of the first file of the last response. */
static int
first_file_has(const char *message_name)
{
	const ProtobufCBinaryData *d;
	File *f;
	size_t i;
	int found = 0;

	test_assert(last->message_response_case == 4);
	d = &last->file_descriptor_response->file_descriptor_proto[0];
	f = google__protobuf__file_descriptor_proto__unpack(NULL, d->len, d->data);
	test_assert(f != NULL);
	for (i = 0; i < f->n_message_type; i++)
		if (same_str(f->message_type[i]->name, message_name))
			found = 1;
	google__protobuf__file_descriptor_proto__free_unpacked(f, NULL);
	return found;
}

static void
test_service(const ProtobufCSvcDescriptor *descriptor, const char *name)
{
	static Rc__Deep__Thing__AsyncSvc thing;	/* never called */
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcServer *server;
	ProtobufCGrpcConn *sc, *cc;
	ProtobufCSvcDescriptor d = *descriptor;
	ProtobufCAsyncSvc *client;
	TestUp *in;
	ProtobufCAsyncInvokeData invoke;
	Request req = PBC_GRPC__REFLECTION__SERVER_REFLECTION_REQUEST__INIT;
	size_t i;
	int found = 0;

	rc__deep__thing__async_svc_init(&thing, NULL);
	so.reflection = true;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	/* added after the reflection services, and still described */
	test_assert(protobuf_c_grpc_server_try_add_service(server, &thing.base, NULL, NULL) == 0);
	sc = protobuf_c_grpc_conn_server_new(server, NULL);
	cc = protobuf_c_grpc_conn_client_new(NULL);
	d.name = name;
	client = protobuf_c_grpc_conn_client_service(cc, &d);
	in = test_up(&pbc_grpc__reflection__server_reflection_request__descriptor);
	memset(&invoke, 0, sizeof invoke);
	invoke.struct_size = sizeof invoke;
	invoke.requests = in->stream;
	invoke.responses = test_responses(
		&pbc_grpc__reflection__server_reflection_response__descriptor,
		on_response, NULL);
	client->invoke(client, &invoke);
	ended = 0;

#define ASK(which, field, value) do { \
		req.message_request_case = which; \
		req.field = value; \
		test_assert(test_send(in, &req.base)); \
		pump(cc, sc); \
		test_assert(last != NULL); \
	} while (0)

	ASK(7, list_services, "");
	test_assert(last->message_response_case == 6);
	test_assert(last->list_services_response->n_service == 3);
	for (i = 0; i < 3; i++)
		if (same_str(last->list_services_response->service[i]->name,
			     "rc.deep.Thing"))
			found = 1;
	test_assert(found);

	ASK(4, file_containing_symbol, "rc.deep.Thing");
	test_assert(first_file_has("Req"));
	/* with everything it imports */
	test_assert(last->file_descriptor_response->n_file_descriptor_proto == 5);
	ASK(4, file_containing_symbol, "rc.deep.Thing.Both");
	test_assert(first_file_has("Rsp"));
	ASK(4, file_containing_symbol, ".rc.deep.Outer.Middle.Kind");
	test_assert(first_file_has("Outer"));
	ASK(4, file_containing_symbol, "rb.Y.by_name");
	test_assert(first_file_has("Y"));
	ASK(4, file_containing_symbol, "grpc.reflection.v1.ErrorResponse");
	test_assert(first_file_has("ErrorResponse"));
	ASK(4, file_containing_symbol, "rc.deep.Nothing");
	test_assert(last->message_response_case == 7 &&
		    last->error_response->error_code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(same_str(last->original_request->file_containing_symbol,
			     "rc.deep.Nothing"));
	ASK(3, file_by_filename, "protobuf_c/rc.deep/p3.proto");
	test_assert(first_file_has("Req"));
	ASK(3, file_by_filename, "main.proto");
	test_assert(last->message_response_case == 7);
	ASK(6, all_extension_numbers_of_type, "rc.deep.Req");
	test_assert(last->message_response_case == 5);

	test_assert(test_end(in));
	pump(cc, sc);
	test_assert(ended == 1);

	pbc_grpc__reflection__server_reflection_response__free_unpacked(last, NULL);
	last = NULL;
	protobuf_c_grpc_conn_free(cc);
	protobuf_c_grpc_conn_free(sc);
	protobuf_c_grpc_server_free(server);
	printf("reflection service ok (%s)\n", name);
}

/* The application's own service under a reflection name: the v1 name is taken,
 * the v1alpha one is the application's to serve. */
static void
test_own_names(void)
{
	ProtobufCGrpcServerOptions so = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCSvcDescriptor alpha =
		pbc_grpc__reflection__server_reflection__svc_descriptor;
	ProtobufCAsyncSvc mine = { 0 };
	ProtobufCGrpcServer *server;

	so.reflection = true;
	server = protobuf_c_grpc_server_new(&so);
	test_assert(server != NULL);
	mine.descriptor = &pbc_grpc__reflection__server_reflection__svc_descriptor;
	test_assert(protobuf_c_grpc_server_try_add_service(server, &mine, NULL, NULL) == -1);
	alpha.name = "grpc.reflection.v1alpha.ServerReflection";
	mine.descriptor = &alpha;
	test_assert(protobuf_c_grpc_server_try_add_service(server, &mine, NULL, NULL) == 0);
	/* but only once */
	test_assert(protobuf_c_grpc_server_try_add_service(server, &mine, NULL, NULL) == -1);
	protobuf_c_grpc_server_free(server);
}

int
main(void)
{
	test_own_names();
	test_service(&pbc_grpc__reflection__server_reflection__svc_descriptor,
		     "grpc.reflection.v1.ServerReflection");
	test_service(&pbc_grpc__reflection__server_reflection__svc_descriptor,
		     "grpc.reflection.v1alpha.ServerReflection");
	return 0;
}
