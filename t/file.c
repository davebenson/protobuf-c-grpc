/*
 * Files of messages (protobuf-c-grpc-file.h): the formats, what is wrong with
 * damaged ones, writing all or nothing, and a file served both ways over a
 * connection in memory.
 */
#include "t/test-assert.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "protobuf-c-grpc/protobuf-c-grpc.h"
#include "protobuf-c-grpc/protobuf-c-grpc-conn.h"
#include "protobuf-c-grpc/protobuf-c-grpc-file.h"
#include "protobuf-c-grpc/protobuf-c-grpc-pipe.h"
#include "t/loopback.svc.pb-c.h"

static char dir[] = "/tmp/grpc-file-XXXXXX";

static const char *
in_dir(const char *name)
{
	static char paths[8][256];
	static int i;
	char *p = paths[i++ % 8];

	snprintf(p, sizeof paths[0], "%s/%s", dir, name);
	return p;
}

/* how many files the directory holds: temporaries must not linger */
static int
n_files(void)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	test_assert(d != NULL);
	while ((e = readdir(d)) != NULL)
		n += e->d_name[0] != '.';
	closedir(d);
	return n;
}

static size_t
slurp(const char *path, uint8_t *out, size_t max)
{
	FILE *f = fopen(path, "rb");
	size_t n;

	test_assert(f != NULL);
	n = fread(out, 1, max, f);
	fclose(f);
	return n;
}

static void
spit(const char *path, size_t len, const void *data)
{
	FILE *f = fopen(path, "wb");

	test_assert(f != NULL && fwrite(data, 1, len, f) == len);
	fclose(f);
}

/* ---- how a write came out ---- */

typedef struct {
	int calls;
	ProtobufCErrorCode code;
} Outcome;

static void
on_done(const ProtobufCError *error, void *data)
{
	Outcome *o = data;

	o->calls++;
	o->code = error != NULL ? error->code : PROTOBUF_C_ERROR_OK;
}

static ProtobufCGrpcFileOptions
format(ProtobufCGrpcFileFormat f)
{
	ProtobufCGrpcFileOptions o = PROTOBUF_C_GRPC_FILE_OPTIONS_INIT;

	o.format = f;
	return o;
}

static ProtobufCPushStream *
writer(const char *path, const ProtobufCGrpcFileOptions *o, Outcome *out)
{
	ProtobufCPushStream *s =
		protobuf_c_push_stream_alloc(&loopback__rsp__descriptor, NULL);

	memset(out, 0, sizeof *out);
	test_assert(protobuf_c_grpc_file_writer(s, path, o, on_done, out) == 0);
	return s;
}

static void
put(ProtobufCPushStream *s, int n)
{
	Loopback__Rsp rsp = LOOPBACK__RSP__INIT;
	char text[40];

	/* the first is all defaults: an empty message */
	snprintf(text, sizeof text, "number %d\n\"quoted\"", n);
	rsp.n = n;
	rsp.text = n == 0 ? (char *) "" : text;
	test_assert(protobuf_c_push_stream_message(s, &rsp.base));
}

static void
write_file(const char *path, const ProtobufCGrpcFileOptions *o, int count)
{
	Outcome out;
	ProtobufCPushStream *s = writer(path, o, &out);
	int i;

	for (i = 0; i < count; i++)
		put(s, i);
	test_assert(out.calls == 0);
	protobuf_c_push_stream_end(s);
	test_assert(out.calls == 1 && out.code == PROTOBUF_C_ERROR_OK);
}

/* Read a file; the number of messages, which must be 0, 1, ...; how it ended. */
static int
read_file(const char *path, const ProtobufCGrpcFileOptions *o,
	  ProtobufCErrorCode *code)
{
	ProtobufCPullStream *s = protobuf_c_grpc_file_reader(
		path, &loopback__rsp__descriptor, o);
	ProtobufCMessage *m;
	ProtobufCError error;
	ProtobufCPullResult r;
	int n = 0;

	test_assert(s != NULL);
	while ((r = protobuf_c_pull_stream_get_message(s, &m, &error)) ==
	       PROTOBUF_C_PULL_MESSAGE) {
		test_assert(((Loopback__Rsp *) m)->n == n);
		n++;
		protobuf_c_pull_stream_free_message(s, m);
	}
	test_assert(r == PROTOBUF_C_PULL_END || r == PROTOBUF_C_PULL_ERROR);
	*code = r == PROTOBUF_C_PULL_END ? PROTOBUF_C_ERROR_OK : error.code;
	if (r == PROTOBUF_C_PULL_ERROR)
		test_assert(error.message != NULL &&
			    strstr(error.message, dir) == NULL);
	protobuf_c_pull_stream_close(s);
	return n;
}

static void
test_format(ProtobufCGrpcFileFormat f, const char *name)
{
	ProtobufCGrpcFileOptions o = format(f);
	const char *path = in_dir(name);
	static uint8_t bytes[100000];
	ProtobufCErrorCode code;
	Outcome out;
	ProtobufCPushStream *s;
	size_t len;
	int n;

	write_file(path, &o, 1000);
	test_assert(read_file(path, &o, &code) == 1000 && code == 0);
	write_file(path, &o, 0);		/* replaces it */
	test_assert(read_file(path, &o, &code) == 0 && code == 0);

	/* cut off inside the last record: never a quiet end */
	write_file(path, &o, 3);
	len = slurp(path, bytes, sizeof bytes);
	spit(path, len - 3, bytes);
	n = read_file(path, &o, &code);
	test_assert(n == 2 && code == PROTOBUF_C_ERROR_DATA_LOSS);

	/* a message over the limit, written or read */
	write_file(path, &o, 2);
	o.max_record_size = 8;
	test_assert(read_file(path, &o, &code) <= 1 &&
		    code == PROTOBUF_C_ERROR_DATA_LOSS);
	s = writer(path, &o, &out);
	put(s, 5);
	protobuf_c_push_stream_end(s);
	test_assert(out.code == PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED);
	o.max_record_size = 0;
	test_assert(read_file(path, &o, &code) == 2);	/* left as it was */

	/* a stream that fails leaves no file, and an old one as it was */
	s = writer(path, &o, &out);
	put(s, 0);
	{
		ProtobufCError e =
			PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_ABORTED,
					      "no");

		protobuf_c_push_stream_error(s, &e);
	}
	test_assert(out.calls == 1 && out.code == PROTOBUF_C_ERROR_ABORTED);
	test_assert(read_file(path, &o, &code) == 2 && code == 0);
	test_assert(n_files() == 1);

	/* nowhere to write */
	s = writer(in_dir("no/such"), &o, &out);
	put(s, 0);
	protobuf_c_push_stream_end(s);
	test_assert(out.code == PROTOBUF_C_ERROR_NOT_FOUND);

	test_assert(read_file(in_dir("missing"), &o, &code) == 0 &&
		    code == PROTOBUF_C_ERROR_NOT_FOUND);
	unlink(path);
	test_assert(n_files() == 0);
}

/* CRC-32C bit by bit, to check the library's against */
static uint32_t
crc32c(size_t n, const uint8_t *p)
{
	uint32_t c = 0xffffffffu;
	size_t i;
	int k;

	for (i = 0; i < n; i++) {
		c ^= p[i];
		for (k = 0; k < 8; k++)
			c = (c & 1) ? 0x82f63b78u ^ (c >> 1) : c >> 1;
	}
	return c ^ 0xffffffffu;
}

static uint32_t
mask(uint32_t c)
{
	return ((c >> 15) | (c << 17)) + 0xa282ead8u;
}

static uint32_t
le32(const uint8_t *p)
{
	return p[0] | (uint32_t) p[1] << 8 | (uint32_t) p[2] << 16 |
	       (uint32_t) p[3] << 24;
}

static void
test_layouts(void)
{
	ProtobufCGrpcFileOptions o;
	const char *path = in_dir("layout");
	uint8_t b[256];
	ProtobufCErrorCode code;
	size_t len, size;

	test_assert(crc32c(9, (const uint8_t *) "123456789") == 0xe3069283u);

	/* delimited: a varint, then the message */
	o = format(PROTOBUF_C_GRPC_FILE_DELIMITED);
	write_file(path, &o, 2);
	len = slurp(path, b, sizeof b);
	test_assert(b[0] == 0);			/* the empty message */
	test_assert(len == 2 + (size_t) b[1]);

	/* TFRecord: length, its checksum, data, its checksum */
	o = format(PROTOBUF_C_GRPC_FILE_TFRECORD);
	write_file(path, &o, 2);
	len = slurp(path, b, sizeof b);
	test_assert(le32(b) == 0 && le32(b + 4) == 0);
	test_assert(le32(b + 8) == mask(crc32c(8, b)));
	test_assert(le32(b + 12) == mask(crc32c(0, b)));
	size = le32(b + 16);
	test_assert(len == 16 + 12 + size + 4);
	test_assert(le32(b + 24) == mask(crc32c(8, b + 16)));
	test_assert(le32(b + 28 + size) == mask(crc32c(size, b + 28)));
	/* any damage is seen: in the data, and in the length */
	b[30] ^= 1;
	spit(path, len, b);
	test_assert(read_file(path, &o, &code) == 1 &&
		    code == PROTOBUF_C_ERROR_DATA_LOSS);
	b[30] ^= 1;
	b[16] ^= 1;
	spit(path, len, b);
	test_assert(read_file(path, &o, &code) == 1 &&
		    code == PROTOBUF_C_ERROR_DATA_LOSS);

	/* JSON lines: one to a line, even with newlines in its strings */
	o = format(PROTOBUF_C_GRPC_FILE_JSON_LINES);
	write_file(path, &o, 3);
	len = slurp(path, b, sizeof b - 1);
	b[len] = 0;
	{
		int lines = 0;
		size_t i;

		for (i = 0; i < len; i++)
			lines += b[i] == '\n';
		test_assert(lines == 3 && b[0] == '{');
	}
	/* as written by hand, and then with a bad line */
	{
		static const char by_hand[] =
			"{\"n\": 0}\n\n{\"n\":1,\"text\":\"x\"}";

		spit(path, sizeof by_hand - 1, by_hand);
	}
	test_assert(read_file(path, &o, &code) == 2 && code == 0);
	{
		static const char bad[] = "{\"n\":0}\n{oops}\n";

		spit(path, sizeof bad - 1, bad);
	}
	test_assert(read_file(path, &o, &code) == 1 &&
		    code == PROTOBUF_C_ERROR_DATA_LOSS);
	unlink(path);
}

static void
test_copy(void)
{
	ProtobufCGrpcFileOptions json = format(PROTOBUF_C_GRPC_FILE_JSON_LINES);
	const char *from = in_dir("from"), *to = in_dir("to");
	ProtobufCErrorCode code;
	Outcome out;

	write_file(from, NULL, 100);
	protobuf_c_grpc_copy(protobuf_c_grpc_file_reader(
			from, &loopback__rsp__descriptor, NULL),
		writer(to, &json, &out));
	test_assert(out.calls == 1 && out.code == 0);
	test_assert(read_file(to, &json, &code) == 100 && code == 0);
	unlink(to);

	/* a source that fails leaves nothing */
	protobuf_c_grpc_copy(protobuf_c_grpc_file_reader(
			in_dir("missing"), &loopback__rsp__descriptor, NULL),
		writer(to, &json, &out));
	test_assert(out.code == PROTOBUF_C_ERROR_NOT_FOUND);
	unlink(from);
	test_assert(n_files() == 0);
}

/* ---- served over a connection ---- */

#define MAX_TASKS 16
static struct {
	void (*func)(void *);
	void *arg;
} tasks[MAX_TASKS];
static int n_tasks;

static int
schedule(void *data, void (*func)(void *), void *arg)
{
	(void) data;
	test_assert(n_tasks < MAX_TASKS);
	tasks[n_tasks].func = func;
	tasks[n_tasks++].arg = arg;
	return 0;
}

static void
impl_wide(Loopback__Counter__AsyncSvc *s, const Loopback__Req *in,
	  ProtobufCPushStream *responses)
{
	ProtobufCPullStream *source = protobuf_c_grpc_file_reader(
		in_dir(in->text), &loopback__rsp__descriptor, NULL);
	(void) s;

	test_assert(protobuf_c_grpc_pipe(source, responses, schedule,
					  NULL) == 0);
}

/* an upload: the requests of Both are saved, and one response says how many */
typedef struct {
	ProtobufCPushStream *responses;
} Upload;

static void
upload_saved(const ProtobufCError *error, void *data)
{
	Upload *u = data;

	if (error != NULL)
		protobuf_c_push_stream_error(u->responses, error);
	else
		protobuf_c_push_stream_end(u->responses);
	free(u);
}

static void
impl_both(Loopback__Counter__AsyncSvc *s, ProtobufCPushStream *requests,
	  ProtobufCPushStream *responses)
{
	Upload *u = malloc(sizeof(*u));
	(void) s;

	u->responses = responses;
	test_assert(protobuf_c_grpc_file_writer(requests, in_dir("received"),
						 NULL, upload_saved, u) == 0);
}

static void
move(ProtobufCGrpcConn *a, ProtobufCGrpcConn *b)
{
	uint8_t buf[16384];
	int moved;

	do {
		ssize_t n;

		moved = 0;
		while ((n = protobuf_c_grpc_conn_write(a, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(b, (size_t) n,
							       buf) == 0);
			moved = 1;
		}
		while ((n = protobuf_c_grpc_conn_write(b, sizeof buf, buf)) > 0) {
			test_assert(protobuf_c_grpc_conn_read(a, (size_t) n,
							       buf) == 0);
			moved = 1;
		}
	} while (moved);
}

static void
settle(ProtobufCGrpcConn *cc, ProtobufCGrpcConn *sc)
{
	int rounds = 0;

	for (;;) {
		void (*func)(void *);
		void *arg;

		test_assert(++rounds < 10000);
		move(cc, sc);
		if (n_tasks == 0)
			break;
		func = tasks[0].func;
		arg = tasks[0].arg;
		memmove(tasks, tasks + 1, (size_t) --n_tasks * sizeof tasks[0]);
		func(arg);
	}
}

static int upload_ok, upload_failed;

static void
ignore_message(ProtobufCPushStream *s, const ProtobufCMessage *m)
{
	(void) s; (void) m;
}

static void
saw_end(ProtobufCPushStream *s)
{
	(void) s;
	upload_ok++;
}

static void
saw_error(ProtobufCPushStream *s, const ProtobufCError *e)
{
	(void) s; (void) e;
	upload_failed++;
}

static ProtobufCPushStream *
status_stream(void)
{
	ProtobufCPushStream *s =
		protobuf_c_push_stream_alloc(&loopback__rsp__descriptor, NULL);

	s->message = ignore_message;
	s->end = saw_end;
	s->error = saw_error;
	return s;
}

static void
download(ProtobufCAsyncSvc *client, ProtobufCGrpcConn *cc,
	 ProtobufCGrpcConn *sc, const char *name, Outcome *out)
{
	Loopback__Req req = LOOPBACK__REQ__INIT;

	req.text = (char *) name;
	loopback__counter__async_svc__wide(client, &req,
				writer(in_dir("downloaded"), NULL, out));
	settle(cc, sc);
}

/* Both takes Req and answers Rsp; for the upload, requests are what we have */
static void
test_served(void)
{
	static Loopback__Counter__AsyncSvc impl;
	ProtobufCGrpcServer *server = protobuf_c_grpc_server_new(NULL);
	ProtobufCGrpcConn *cc, *sc;
	ProtobufCAsyncSvc *client;
	ProtobufCPushStream *requests;
	ProtobufCErrorCode code;
	ProtobufCPullStream *source;
	ProtobufCMessage *m;
	ProtobufCError error;
	Outcome out;
	FILE *f;
	int i;

	loopback__counter__async_svc_init(&impl, NULL);
	impl.wide = impl_wide;
	impl.both = impl_both;
	test_assert(protobuf_c_grpc_server_try_add_service(server, &impl.base, NULL, NULL) == 0);
	sc = protobuf_c_grpc_conn_server_new(server, NULL);
	cc = protobuf_c_grpc_conn_client_new(NULL);
	client = protobuf_c_grpc_conn_client_service(cc,
					&loopback__counter__svc_descriptor);

	write_file(in_dir("big"), NULL, 5000);
	download(client, cc, sc, "big", &out);
	test_assert(out.calls == 1 && out.code == PROTOBUF_C_ERROR_OK);
	test_assert(read_file(in_dir("downloaded"), NULL, &code) == 5000);
	unlink(in_dir("downloaded"));

	/* what is wrong with the file reaches the client; nothing is left */
	download(client, cc, sc, "missing", &out);
	test_assert(out.code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(n_files() == 1);

	/* upload: requests of numbers 0..999 */
	f = fopen(in_dir("outgoing"), "wb");
	for (i = 0; i < 1000; i++) {
		Loopback__Req req = LOOPBACK__REQ__INIT;
		uint8_t buf[16];
		size_t n;

		req.n = i;
		n = loopback__req__pack(&req, buf);
		fputc((int) n, f);
		fwrite(buf, 1, n, f);
	}
	fclose(f);
	requests = protobuf_c_push_stream_alloc(&loopback__req__descriptor,
						NULL);
	test_assert(protobuf_c_grpc_pipe(protobuf_c_grpc_file_reader(
				in_dir("outgoing"), &loopback__req__descriptor,
				NULL),
			requests, schedule, NULL) == 0);
	loopback__counter__async_svc__both(client, requests, status_stream());
	settle(cc, sc);
	test_assert(upload_ok == 1 && upload_failed == 0);
	source = protobuf_c_grpc_file_reader(in_dir("received"),
					      &loopback__req__descriptor, NULL);
	for (i = 0; protobuf_c_pull_stream_get_message(source, &m, &error) ==
		    PROTOBUF_C_PULL_MESSAGE; i++) {
		test_assert(((Loopback__Req *) m)->n == i);
		protobuf_c_pull_stream_free_message(source, m);
	}
	protobuf_c_pull_stream_close(source);
	test_assert(i == 1000);
	unlink(in_dir("received"));

	/* an upload of a damaged file leaves nothing on the server */
	test_assert(truncate(in_dir("outgoing"), 1000) == 0);
	requests = protobuf_c_push_stream_alloc(&loopback__req__descriptor,
						NULL);
	protobuf_c_grpc_pipe(protobuf_c_grpc_file_reader(
			in_dir("outgoing"), &loopback__req__descriptor, NULL),
		requests, schedule, NULL);
	loopback__counter__async_svc__both(client, requests, status_stream());
	settle(cc, sc);
	protobuf_c_grpc_conn_handle_expiry(cc);
	settle(cc, sc);
	test_assert(upload_ok == 1 && upload_failed == 1);
	unlink(in_dir("outgoing"));
	unlink(in_dir("big"));
	test_assert(n_files() == 0);

	protobuf_c_grpc_conn_free(cc);
	protobuf_c_grpc_conn_free(sc);
	protobuf_c_grpc_server_free(server);
}

int
main(void)
{
	test_assert(mkdtemp(dir) != NULL);
	test_format(PROTOBUF_C_GRPC_FILE_DELIMITED, "delimited");
	puts("delimited ok");
	test_format(PROTOBUF_C_GRPC_FILE_TFRECORD, "tfrecord");
	puts("tfrecord ok");
	test_format(PROTOBUF_C_GRPC_FILE_JSON_LINES, "json");
	puts("json lines ok");
	test_layouts();
	puts("layouts and damage ok");
	test_copy();
	puts("copy ok");
	test_served();
	puts("served ok");
	test_assert(rmdir(dir) == 0);
	puts("file: ok");
	return 0;
}
