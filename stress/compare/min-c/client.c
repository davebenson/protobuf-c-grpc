/* A minimal client of Stress.Lookup: one lookup, its records printed. */
#include <stdio.h>
#include <stdlib.h>

#include <protobuf-c-grpc/protobuf-c-grpc.h>
#include <protobuf-c-grpc/protobuf-c-grpc-epoll.h>

#include "stress.svc.pb-c.h"

static ProtobufCGrpcEpollLoop *loop;
static int status = 1;

static void
on_address(ProtobufCPushStream *responses, const ProtobufCMessage *message)
{
	const Stress__Address *a = (const Stress__Address *) message;

	(void) responses;
	printf("%s %s, %s, %s %s %s, %s\n", a->first_name, a->last_name,
	       a->street, a->city, a->state, a->zip, a->phone);
}

/* The records arrive on a stream: how it finishes is for on_done(). */
static void
on_address_end(ProtobufCPushStream *responses)
{
	(void) responses;
}

static void
on_address_error(ProtobufCPushStream *responses, const ProtobufCError *error)
{
	(void) responses; (void) error;
}

static ProtobufCPushStream *
address_stream(void *data)
{
	ProtobufCPushStream *s = protobuf_c_push_stream_alloc(
		&stress__address__descriptor, NULL);

	if (s == NULL)
		abort();
	s->message = on_address;
	s->end = on_address_end;
	s->error = on_address_error;
	s->consumer_data = data;
	return s;
}

static void
on_done(const ProtobufCSvcMethodDescriptor *method,
	const ProtobufCGrpcCallStatus *call_status, void *user_data)
{
	ProtobufCErrorCode code = call_status->code;
	const char *message = call_status->message;

	(void) method;
	(void) user_data;
	if (code != PROTOBUF_C_ERROR_OK)
		fprintf(stderr, "lookup failed: %s\n", message ? message : "");
	status = code != PROTOBUF_C_ERROR_OK;
	protobuf_c_grpc_epoll_loop_stop(loop);
}

int
main(int argc, char **argv)
{
	ProtobufCGrpcEpollOptions po = PROTOBUF_C_GRPC_EPOLL_OPTIONS_INIT;
	ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcClient *client;
	ProtobufCAsyncSvc *service;
	Stress__Query q = STRESS__QUERY__INIT;

	if (argc != 4) {
		fprintf(stderr, "usage: %s PORT FIRST LAST\n", argv[0]);
		return 2;
	}
	loop = protobuf_c_grpc_epoll_loop_new();
	po.loop = loop;
	o.io = protobuf_c_grpc_io_system_new_epoll(&po);
	o.host = "127.0.0.1";
	o.port = (unsigned) atoi(argv[1]);
	o.on_call_done = on_done;
	client = protobuf_c_grpc_client_new(&o);
	if (client == NULL)
		return 1;
	service = protobuf_c_grpc_client_get_service(client,
						      &stress__stress__svc_descriptor);
	q.first_name = argv[2];
	q.last_name = argv[3];
	stress__stress__async_svc__lookup(service, &q, address_stream(NULL));
	protobuf_c_grpc_epoll_loop_run(loop);
	protobuf_c_grpc_client_free(client);
	return status;
}
