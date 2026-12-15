/*
 * files-server: serve a directory of record files.
 *
 *   files-server [-t] PORT DIRECTORY
 *
 * One thread runs everything: the loop, and the reading and writing of files.
 * With -t, each download is read and sent by a thread of its own, so that a
 * slow disk holds up that call only.
 */
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <protobuf-c-grpc/protobuf-c-grpc-pipe.h>
#include <protobuf-c-grpc/protobuf-c-grpc-poll.h>

#include "common.h"

static const char *directory;
static ProtobufCGrpcIoSystem *io;
static int threaded;

static const ProtobufCError bad_name =
	PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_INVALID_ARGUMENT,
			      "not a name the store accepts");
static const ProtobufCError no_memory =
	PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
			      "out of memory");

/* to be freed */
static char *
path_of(const char *name)
{
	size_t n = strlen(directory) + strlen(name) + 2;
	char *path = malloc(n);

	if (path != NULL)
		snprintf(path, n, "%s/%s", directory, name);
	return path;
}

/* ---- List ---- */

static int
compare_names(const void *a, const void *b)
{
	return strcmp(*(char *const *) a, *(char *const *) b);
}

static void
store_list(Files__FileStore_AsyncSvc *s, const Files__Empty *in,
	   Files__Listing_AsyncSvcClosure closure, void *closure_data)
{
	static const ProtobufCError unreadable =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE,
				      "the store cannot be read");
	Files__Listing listing = FILES__LISTING__INIT;
	DIR *d = opendir(directory);
	struct dirent *e;
	size_t cap = 0, i;
	(void) s; (void) in;

	if (d == NULL) {
		closure(NULL, &unreadable, closure_data);
		return;
	}
	while ((e = readdir(d)) != NULL) {
		if (!files_name_ok(e->d_name))
			continue;	/* temporaries, among others */
		if (listing.n_names == cap) {
			cap = cap ? cap * 2 : 16;
			listing.names = realloc(listing.names,
						cap * sizeof(char *));
		}
		listing.names[listing.n_names++] = strdup(e->d_name);
	}
	closedir(d);
	if (listing.n_names > 0)
		qsort(listing.names, listing.n_names, sizeof(char *),
		      compare_names);
	closure(&listing, NULL, closure_data);
	for (i = 0; i < listing.n_names; i++)
		free(listing.names[i]);
	free(listing.names);
}

/* ---- Download, on the loop thread ---- */

static void
download_on_loop(ProtobufCPullStream *file, ProtobufCPushStream *responses)
{
	/* the pipe reads the file as fast as the client takes it */
	if (protobuf_c_grpc_pipe(file, responses,
				  protobuf_c_grpc_schedule_post, io) != 0) {
		protobuf_c_pull_stream_close(file);
		protobuf_c_push_stream_error(responses, &no_memory);
	}
}

/* ---- Download, on a thread of its own ---- */

typedef struct {
	pthread_mutex_t mu;
	pthread_cond_t cond;
	int paused, cancelled;
	ProtobufCPullStream *file;
	ProtobufCPushStream *responses;
} Download;

/* pause() and cancel() are called on the loop thread: they only say. */
static void
download_pause(ProtobufCPushStream *responses, protobuf_c_boolean paused)
{
	Download *d = responses->producer_data;

	pthread_mutex_lock(&d->mu);
	d->paused = paused;
	pthread_cond_signal(&d->cond);
	pthread_mutex_unlock(&d->mu);
}

static void
download_cancel(ProtobufCPushStream *responses)
{
	Download *d = responses->producer_data;

	pthread_mutex_lock(&d->mu);
	d->cancelled = 1;
	pthread_cond_signal(&d->cond);
	pthread_mutex_unlock(&d->mu);
}

static void *
download_run(void *arg)
{
	static const ProtobufCError cancelled =
		PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED,
				      "cancelled");
	Download *d = arg;

	for (;;) {
		ProtobufCMessage *record;
		ProtobufCError error;
		ProtobufCPullResult r;
		int stop;

		pthread_mutex_lock(&d->mu);
		while (d->paused && !d->cancelled)
			pthread_cond_wait(&d->cond, &d->mu);
		stop = d->cancelled;
		pthread_mutex_unlock(&d->mu);
		if (stop) {
			protobuf_c_push_stream_error(d->responses, &cancelled);
			break;
		}
		r = protobuf_c_pull_stream_get_message(d->file, &record,
						       &error);
		if (r == PROTOBUF_C_PULL_MESSAGE) {
			protobuf_c_push_stream_message(d->responses, record);
			protobuf_c_pull_stream_free_message(d->file, record);
			continue;
		}
		if (r == PROTOBUF_C_PULL_END)
			protobuf_c_push_stream_end(d->responses);
		else
			protobuf_c_push_stream_error(d->responses, &error);
		break;
	}
	/* once the stream is finished, pause() and cancel() are not called */
	protobuf_c_pull_stream_close(d->file);
	pthread_cond_destroy(&d->cond);
	pthread_mutex_destroy(&d->mu);
	free(d);
	return NULL;
}

static void
download_on_thread(ProtobufCPullStream *file, ProtobufCPushStream *responses)
{
	Download *d = calloc(1, sizeof(*d));
	pthread_attr_t attr;
	pthread_t thread;

	if (d != NULL) {
		pthread_mutex_init(&d->mu, NULL);
		pthread_cond_init(&d->cond, NULL);
		d->file = file;
		d->responses = responses;
		responses->pause = download_pause;
		responses->cancel = download_cancel;
		responses->producer_data = d;
		pthread_attr_init(&attr);
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
		if (pthread_create(&thread, &attr, download_run, d) == 0) {
			pthread_attr_destroy(&attr);
			return;
		}
		pthread_attr_destroy(&attr);
		responses->pause = NULL;
		responses->cancel = NULL;
		free(d);
	}
	protobuf_c_pull_stream_close(file);
	protobuf_c_push_stream_error(responses, &no_memory);
}

static void
store_download(Files__FileStore_AsyncSvc *s, const Files__Name *in,
	       ProtobufCPushStream *responses)
{
	ProtobufCGrpcFileOptions format;
	ProtobufCPullStream *file;
	char *path;
	(void) s;

	if (!files_name_ok(in->name)) {
		protobuf_c_push_stream_error(responses, &bad_name);
		return;
	}
	format = files_format(in->name);
	path = path_of(in->name);
	/* a file that is not there is the stream's first, and only, news */
	file = path != NULL ? protobuf_c_grpc_file_reader(
				      path, &files__record__descriptor, &format)
			    : NULL;
	free(path);
	if (file == NULL)
		protobuf_c_push_stream_error(responses, &no_memory);
	else if (threaded)
		download_on_thread(file, responses);
	else
		download_on_loop(file, responses);
}

/* ---- Upload ---- */

/*
 * The first item names the file; a writer is then made for it, and the records
 * are passed on. `to_file` is a stream of our own that the writer consumes:
 * only its end() puts the file in place.
 */
typedef struct {
	ProtobufCPushStream *to_file;	/* once named */
	Files__Summary_AsyncSvcClosure closure;	/* NULL once answered */
	void *closure_data;
	long long records;
} Upload;

static void
upload_answer(Upload *u, const ProtobufCError *error)
{
	Files__Summary summary = FILES__SUMMARY__INIT;

	if (u->closure == NULL)
		return;
	summary.records = u->records;
	u->closure(error == NULL ? &summary : NULL, error, u->closure_data);
	u->closure = NULL;
}

static void
upload_saved(const ProtobufCError *error, void *data)
{
	upload_answer(data, error);
}

static void
upload_message(ProtobufCPushStream *requests, const ProtobufCMessage *message)
{
	const Files__UploadItem *item = (const Files__UploadItem *) message;
	Upload *u = requests->consumer_data;

	if (u->closure == NULL)
		return;			/* refused already */
	if (u->to_file == NULL) {
		ProtobufCGrpcFileOptions format;
		char *path;

		if (item->item_case != FILES__UPLOAD_ITEM__ITEM_NAME ||
		    !files_name_ok(item->name)) {
			upload_answer(u, &bad_name);
			return;
		}
		format = files_format(item->name);
		path = path_of(item->name);
		u->to_file = protobuf_c_push_stream_alloc(
			&files__record__descriptor, NULL);
		if (path == NULL || u->to_file == NULL ||
		    protobuf_c_grpc_file_writer(u->to_file, path, &format,
						 upload_saved, u) != 0) {
			if (u->to_file != NULL)
				protobuf_c_push_stream_free(u->to_file);
			u->to_file = NULL;
			upload_answer(u, &no_memory);
		}
		free(path);
	} else if (item->item_case == FILES__UPLOAD_ITEM__ITEM_RECORD &&
		   protobuf_c_push_stream_message(u->to_file,
						  &item->record->base)) {
		u->records++;
	}
}

static void
upload_end(ProtobufCPushStream *requests)
{
	Upload *u = requests->consumer_data;

	if (u->to_file != NULL) {
		protobuf_c_push_stream_end(u->to_file);	/* upload_saved() */
		u->to_file = NULL;
	} else {
		upload_answer(u, &bad_name);		/* nothing sent */
	}
}

/* The client gave up, or the connection was lost: keep nothing. */
static void
upload_error(ProtobufCPushStream *requests, const ProtobufCError *error)
{
	Upload *u = requests->consumer_data;

	if (u->to_file != NULL) {
		protobuf_c_push_stream_error(u->to_file, error);
		u->to_file = NULL;
	}
	upload_answer(u, error);
}

static void
upload_destroy(ProtobufCPushStream *requests)
{
	free(requests->consumer_data);
}

static void
store_upload(Files__FileStore_AsyncSvc *s, ProtobufCPushStream *requests,
	     Files__Summary_AsyncSvcClosure closure, void *closure_data)
{
	Upload *u = calloc(1, sizeof(*u));
	(void) s;

	if (u == NULL) {
		protobuf_c_push_stream_discard(requests);
		closure(NULL, &no_memory, closure_data);
		return;
	}
	u->closure = closure;
	u->closure_data = closure_data;
	requests->message = upload_message;
	requests->end = upload_end;
	requests->error = upload_error;
	requests->consumer_data = u;
	requests->consumer_destroy = upload_destroy;
}

/* ------------------------------------------------------------------ */

int
main(int argc, char **argv)
{
	static Files__FileStore_AsyncSvc store =
		FILES__FILE_STORE__ASYNC_SVC_INIT(store_);
	ProtobufCAsyncSvc *services[] = { &store.base };
	ProtobufCGrpcServerOptions o = PROTOBUF_C_GRPC_SERVER_OPTIONS_INIT;
	ProtobufCGrpcPollOptions po = PROTOBUF_C_GRPC_POLL_OPTIONS_INIT;
	ProtobufCGrpcPollLoop *loop;
	ProtobufCGrpcServer *server;

	if (argc > 1 && strcmp(argv[1], "-t") == 0) {
		threaded = 1;
		argc--;
		argv++;
	}
	if (argc != 3) {
		fprintf(stderr, "usage: files-server [-t] PORT DIRECTORY\n");
		return 2;
	}
	directory = argv[2];
	loop = protobuf_c_grpc_poll_loop_new();
	po.loop = loop;
	io = protobuf_c_grpc_io_system_new_poll(&po);
	o.services = services;
	o.n_services = 1;
	o.io = io;
	o.thread_safe = threaded;	/* handlers' threads may answer */
	server = protobuf_c_grpc_server_new(&o);
	if (server == NULL ||
	    protobuf_c_grpc_server_listen(server, "127.0.0.1",
					   (unsigned) atoi(argv[1])) != 0) {
		fprintf(stderr, "files-server: cannot listen on %s\n", argv[1]);
		return 1;
	}
	fprintf(stderr, "files-server: serving %s on port %s%s\n", directory,
		argv[1], threaded ? " (a thread for each download)" : "");
	protobuf_c_grpc_poll_loop_run(loop);	/* until killed */
	return 0;
}
