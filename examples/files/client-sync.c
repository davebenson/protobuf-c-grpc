/*
 * files-client-sync: the file store, with calls that wait.
 *
 *   files-client-sync [-j THREADS] PORT OPERATION...
 *
 * with operations "list", "get NAME FILE" and "put FILE NAME".
 *
 * The client is a ProtobufCGrpcSyncClient: no event loop of ours, and the
 * calls are those protoc-gen-c generates for a ProtobufCSyncSvc. -j has
 * that many threads share the client, taking operations in turn.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <protobuf-c-grpc/protobuf-c-grpc-pipe.h>
#include <protobuf-c-grpc/protobuf-c-grpc-synchronous.h>

#include "common.h"

#define MAX_OPS 32
#define MAX_THREADS 16

static ProtobufCSyncSvc *store;
static FilesOp ops[MAX_OPS];
static int n_ops, next_op, failures;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

static const ProtobufCError no_memory =
	PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			      "out of memory");

/* ---- the operations ---- */

static void
report(const FilesOp *op, const ProtobufCError *error)
{
	pthread_mutex_lock(&mu);
	files_report(op, error);
	if (error != NULL && error->code != PROTOBUF_C_ERROR_OK)
		failures++;
	pthread_mutex_unlock(&mu);
}

static void
do_list(const FilesOp *op)
{
	Files__Empty empty = FILES__EMPTY__INIT;
	ProtobufCError error;
	Files__Listing *l = files__file_store__sync_svc__list(store, &empty,
							  &error);
	size_t i;

	if (l != NULL)
		for (i = 0; i < l->n_names; i++)
			printf("%s\n", l->names[i]);
	report(op, &error);
	protobuf_c_sync_svc_free_message(store, l);
	protobuf_c_error_clear(&error);
}

typedef struct {
	const FilesOp *op;
} Saved;

static void
on_saved(const ProtobufCError *error, void *data)
{
	report(((Saved *) data)->op, error);
}

static void
do_get(const FilesOp *op)
{
	ProtobufCGrpcFileOptions format = files_format(op->path);
	ProtobufCPushStream *file =
		protobuf_c_push_stream_alloc(&files__record__descriptor, NULL);
	Files__Name name = FILES__NAME__INIT;
	ProtobufCPullStream *responses;
	Saved saved = { op };

	name.name = (char *) op->name;
	if (file == NULL ||
	    protobuf_c_grpc_file_writer(file, op->path, &format, on_saved,
					 &saved) != 0) {
		report(op, &no_memory);
		return;
	}
	responses = files__file_store__sync_svc__download(store, &name);
	if (responses == NULL) {
		protobuf_c_push_stream_error(file, &no_memory);
		return;
	}
	/* every response into the file; its end, or the call's error, too */
	protobuf_c_grpc_copy(responses, file);
}

static void
do_put(const FilesOp *op)
{
	ProtobufCPullStream *source = files_upload_source(op->path, op->name);
	ProtobufCError error;
	Files__Summary *summary;

	if (source == NULL) {
		report(op, &no_memory);
		return;
	}
	/* the call reads the file, and closes it */
	summary = files__file_store__sync_svc__upload(store, source, &error);
	report(op, &error);
	protobuf_c_sync_svc_free_message(store, summary);
	protobuf_c_error_clear(&error);
}

static void *
worker(void *unused)
{
	(void) unused;
	for (;;) {
		const FilesOp *op;

		pthread_mutex_lock(&mu);
		op = next_op < n_ops ? &ops[next_op++] : NULL;
		pthread_mutex_unlock(&mu);
		if (op == NULL)
			return NULL;
		if (op->kind == OP_LIST)
			do_list(op);
		else if (op->kind == OP_GET)
			do_get(op);
		else
			do_put(op);
	}
}

static void
run_ops(int n_threads)
{
	pthread_t threads[MAX_THREADS];
	int i, started = 0;

	for (i = 1; i < n_threads; i++)
		if (pthread_create(&threads[started], NULL, worker, NULL) == 0)
			started++;
	worker(NULL);		/* this thread is one of them */
	for (i = 0; i < started; i++)
		pthread_join(threads[i], NULL);
}

static int
run(unsigned port, int n_threads)
{
	ProtobufCGrpcSyncClientOptions o =
		PROTOBUF_C_GRPC_SYNC_CLIENT_OPTIONS_INIT;
	ProtobufCGrpcSyncClient *client;

	o.host = "127.0.0.1";
	o.port = port;
	client = protobuf_c_grpc_sync_client_new(&o);
	if (client == NULL)
		return -1;
	store = protobuf_c_grpc_sync_client_get_service(
		client, &files__file_store__svc_descriptor);
	run_ops(n_threads);
	protobuf_c_grpc_sync_client_free(client);
	return 0;
}

int
main(int argc, char **argv)
{
	int n_threads = 1, rv;
	int i = 1;

	for (; i < argc && argv[i][0] == '-'; i++) {
		if (strcmp(argv[i], "-j") == 0 && i + 1 < argc)
			n_threads = atoi(argv[++i]);
		else
			break;
	}
	n_ops = argc - i < 2 ? -1 : files_parse_ops(argc - i - 1, argv + i + 1,
						    ops, MAX_OPS);
	if (n_ops <= 0 || n_threads < 1 || n_threads > MAX_THREADS) {
		fprintf(stderr, "usage: files-client-sync [-j THREADS] "
			"PORT (list | get NAME FILE | put FILE NAME)...\n");
		return 2;
	}
	rv = run((unsigned) atoi(argv[i]), n_threads);
	return rv != 0 || failures != 0;
}
