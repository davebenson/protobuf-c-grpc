/* See common.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"

static bool
ends_with(const char *s, const char *ending)
{
	size_t n = strlen(s), e = strlen(ending);

	return n > e && strcmp(s + n - e, ending) == 0;
}

ProtobufCGrpcFileOptions
files_format(const char *name)
{
	ProtobufCGrpcFileOptions o = PROTOBUF_C_GRPC_FILE_OPTIONS_INIT;

	if (ends_with(name, ".json"))
		o.format = PROTOBUF_C_GRPC_FILE_JSON_LINES;
	else if (ends_with(name, ".tfrecord"))
		o.format = PROTOBUF_C_GRPC_FILE_TFRECORD;
	else
		o.format = PROTOBUF_C_GRPC_FILE_DELIMITED;
	return o;
}

bool
files_name_ok(const char *name)
{
	size_t i, n = strlen(name);

	/* a name from a client must never become a path of its choosing */
	if (n == 0 || n > 100 || name[0] == '.')
		return false;
	for (i = 0; i < n; i++)
		if (!(name[i] == '.' || name[i] == '-' || name[i] == '_' ||
		      (name[i] >= 'a' && name[i] <= 'z') ||
		      (name[i] >= 'A' && name[i] <= 'Z') ||
		      (name[i] >= '0' && name[i] <= '9')))
			return false;
	return ends_with(name, ".pb") || ends_with(name, ".tfrecord") ||
	       ends_with(name, ".json");
}

/* ------------------------------------------------------------------ */
/*
 * The source of an upload: a ProtobufCPullStream of UploadItems, made from one
 * of Records. It shows what writing such a stream takes.
 */

typedef struct {
	ProtobufCPullStream *records;
	char *name;
	bool named;			/* the first item has been given */
} Upload;

/* One item, and the record in it, if it is not the name. */
typedef struct {
	Files__UploadItem item;		/* first */
	ProtobufCMessage *record;
} Item;

static ProtobufCPullResult
upload_get(ProtobufCPullStream *stream, ProtobufCMessage **message_out,
	   ProtobufCError *error_out)
{
	Upload *u = stream->producer_data;
	ProtobufCMessage *record = NULL;
	Item *item;

	if (u->named) {
		ProtobufCPullResult r = protobuf_c_pull_stream_get_message(
			u->records, &record, error_out);

		if (r != PROTOBUF_C_PULL_MESSAGE)
			return r;	/* the file's end, or its error */
	}
	item = malloc(sizeof(*item));
	if (item == NULL) {
		if (record != NULL)
			protobuf_c_pull_stream_free_message(u->records, record);
		error_out->code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		error_out->message = "out of memory";
		return PROTOBUF_C_PULL_ERROR;
	}
	files__upload_item__init(&item->item);
	item->record = record;
	if (record == NULL) {
		item->item.item_case = FILES__UPLOAD_ITEM__ITEM_NAME;
		item->item.name = u->name;
		u->named = true;
	} else {
		item->item.item_case = FILES__UPLOAD_ITEM__ITEM_RECORD;
		item->item.record = (Files__Record *) record;
	}
	*message_out = &item->item.base;
	return PROTOBUF_C_PULL_MESSAGE;
}

static void
upload_free_message(ProtobufCPullStream *stream, ProtobufCMessage *message)
{
	Upload *u = stream->producer_data;
	Item *item = (Item *) message;

	if (item->record != NULL)
		protobuf_c_pull_stream_free_message(u->records, item->record);
	free(item);
}

static void
upload_destroy(ProtobufCPullStream *stream)
{
	Upload *u = stream->producer_data;

	protobuf_c_pull_stream_close(u->records);
	free(u->name);
	free(u);
}

ProtobufCPullStream *
files_upload_source(const char *path, const char *name)
{
	ProtobufCGrpcFileOptions format = files_format(path);
	ProtobufCPullStream *stream = protobuf_c_pull_stream_alloc(
		&files__upload_item__descriptor, NULL);
	Upload *u = calloc(1, sizeof(*u));

	if (u != NULL) {
		u->name = strdup(name);
		u->records = protobuf_c_grpc_file_reader(
			path, &files__record__descriptor, &format);
	}
	if (stream == NULL || u == NULL || u->name == NULL ||
	    u->records == NULL) {
		if (u != NULL) {
			if (u->records != NULL)
				protobuf_c_pull_stream_close(u->records);
			free(u->name);
			free(u);
		}
		if (stream != NULL)
			protobuf_c_pull_stream_free(stream);
		return NULL;
	}
	stream->get_message = upload_get;
	stream->free_message = upload_free_message;
	stream->producer_data = u;
	stream->producer_destroy = upload_destroy;
	return stream;
}

/* ------------------------------------------------------------------ */

int
files_parse_ops(int argc, char **argv, FilesOp *ops, int max)
{
	int i = 0, n = 0;

	while (i < argc) {
		FilesOp *op = &ops[n];

		if (n == max)
			return -1;
		if (strcmp(argv[i], "list") == 0) {
			op->kind = OP_LIST;
			op->name = op->path = NULL;
			i += 1;
		} else if (strcmp(argv[i], "get") == 0 && i + 2 < argc) {
			op->kind = OP_GET;
			op->name = argv[i + 1];
			op->path = argv[i + 2];
			i += 3;
		} else if (strcmp(argv[i], "put") == 0 && i + 2 < argc) {
			op->kind = OP_PUT;
			op->path = argv[i + 1];
			op->name = argv[i + 2];
			i += 3;
		} else {
			return -1;
		}
		n++;
	}
	return n;
}

void
files_report(const FilesOp *op, const ProtobufCError *error)
{
	static const char *const verbs[] = { "list", "get", "put" };

	if (error == NULL || error->code == PROTOBUF_C_ERROR_OK)
		printf("%s %s: OK\n", verbs[op->kind],
		       op->name != NULL ? op->name : "");
	else
		printf("%s %s: %s: %s\n", verbs[op->kind],
		       op->name != NULL ? op->name : "",
		       protobuf_c_grpc_status_name(error->code),
		       error->message != NULL ? error->message : "");
	fflush(stdout);
}
