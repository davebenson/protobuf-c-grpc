/*
 * files-client-async: the file store, from a program that runs an event loop.
 *
 *   files-client-async PORT OPERATION...
 *
 * with operations "list", "get NAME FILE" and "put FILE NAME". They all run at
 * once, on one thread and one connection.
 */
#include <stdio.h>
#include <stdlib.h>

#include <protobuf-c-grpc/protobuf-c-grpc-pipe.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>

#include "common.h"

#define MAX_OPS 32

static ProtobufCGrpcClient *client;
static ProtobufCGrpcIoSystem *io;
static ProtobufCAsyncSvc *store;
static int pending, failures;

static void
finish_client(void *unused)
{
	(void) unused;
	protobuf_c_grpc_client_free(client);	/* then the loop runs out */
}

static void
op_done(const FilesOp *op, const ProtobufCError *error)
{
	files_report(op, error);
	if (error != NULL)
		failures++;
	if (--pending == 0)
		io->post(io, finish_client, NULL);
}

static void
on_listing(const Files__Listing *listing, const ProtobufCError *error,
	   void *data)
{
	size_t i;

	for (i = 0; listing != NULL && i < listing->n_names; i++)
		printf("%s\n", listing->names[i]);
	op_done(data, error);
}

static void
on_saved(const ProtobufCError *error, void *data)
{
	op_done(data, error);
}

static void
on_summary(const Files__Summary *summary, const ProtobufCError *error,
	   void *data)
{
	(void) summary;
	op_done(data, error);
}

static const ProtobufCError no_memory =
	PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			      "out of memory");

static void
start(const FilesOp *op)
{
	pending++;
	if (op->kind == OP_LIST) {
		Files__Empty empty = FILES__EMPTY__INIT;

		files__file_store__async_svc__list(store, &empty, on_listing, (void *) op);
	} else if (op->kind == OP_GET) {
		ProtobufCGrpcFileOptions format = files_format(op->path);
		ProtobufCPushStream *responses =
			protobuf_c_push_stream_alloc(&files__record__descriptor,
						     NULL);
		Files__Name name = FILES__NAME__INIT;

		/* the responses go straight into the file */
		if (responses == NULL ||
		    protobuf_c_grpc_file_writer(responses, op->path, &format,
						 on_saved, (void *) op) != 0) {
			op_done(op, &no_memory);
			return;
		}
		name.name = (char *) op->name;
		files__file_store__async_svc__download(store, &name, responses);
	} else {
		ProtobufCPullStream *source =
			files_upload_source(op->path, op->name);
		ProtobufCPushStream *requests = protobuf_c_push_stream_alloc(
			&files__upload_item__descriptor, NULL);

		/* piped first, then the call: see protobuf-c-grpc-pipe.h */
		if (source == NULL || requests == NULL ||
		    protobuf_c_grpc_pipe(source, requests,
					  protobuf_c_grpc_schedule_post,
					  io) != 0) {
			op_done(op, &no_memory);
			return;
		}
		files__file_store__async_svc__upload(store, requests, on_summary,
					  (void *) op);
	}
}

int
main(int argc, char **argv)
{
	static FilesOp ops[MAX_OPS];
	ProtobufCGrpcClientOptions o = PROTOBUF_C_GRPC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcPollLoop *loop;
	int n, i;

	n = argc < 3 ? -1 : files_parse_ops(argc - 2, argv + 2, ops, MAX_OPS);
	if (n <= 0) {
		fprintf(stderr, "usage: files-client-async PORT "
			"(list | get NAME FILE | put FILE NAME)...\n");
		return 2;
	}
	loop = protobuf_c_grpc_poll_loop_new();
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	io->ref(io);		/* ours, to post with */
	o.host = "127.0.0.1";
	o.port = (unsigned) atoi(argv[1]);
	o.io = io;
	client = protobuf_c_grpc_client_new(&o);
	if (client == NULL)
		return 1;
	store = protobuf_c_grpc_client_get_service(
		client, &files__file_store__svc_descriptor);
	for (i = 0; i < n; i++)
		start(&ops[i]);
	protobuf_c_grpc_poll_loop_run(loop);
	io->destroy(io);
	protobuf_c_grpc_poll_loop_run_once(loop, 0);
	protobuf_c_grpc_poll_loop_close(loop);
	return failures != 0 || pending != 0;
}
