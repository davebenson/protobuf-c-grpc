/* See protobuf-c-grpc-file.h. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <protobuf-c-grpc/protobuf-c-json.h>

#include "protobuf-c-grpc-file.h"
#include "protobuf-c-grpc-internal.h"

#define DEFAULT_MAX_RECORD ((size_t) 4 * 1024 * 1024)
#define CHUNK 4096

/* ---- CRC-32C (Castagnoli), masked as TFRecord does ---- */

static uint32_t crc_table[256];

static void
crc_init(void)
{
	uint32_t i;

	for (i = 0; i < 256; i++) {
		uint32_t c = i;
		int k;

		for (k = 0; k < 8; k++)
			c = (c & 1) ? 0x82f63b78u ^ (c >> 1) : c >> 1;
		crc_table[i] = c;
	}
}

static uint32_t
masked_crc(size_t len, const uint8_t *data)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	uint32_t c = 0xffffffffu;
	size_t i;

	pthread_once(&once, crc_init);
	for (i = 0; i < len; i++)
		c = crc_table[(c ^ data[i]) & 0xff] ^ (c >> 8);
	c ^= 0xffffffffu;
	return ((c >> 15) | (c << 17)) + 0xa282ead8u;
}

static void
put_le(uint8_t *out, uint64_t v, int bytes)
{
	int i;

	for (i = 0; i < bytes; i++)
		out[i] = (uint8_t) (v >> (8 * i));
}

static uint64_t
get_le(const uint8_t *in, int bytes)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < bytes; i++)
		v |= (uint64_t) in[i] << (8 * i);
	return v;
}

static int
copy_options(ProtobufCGrpcFileOptions *o,
	     const ProtobufCGrpcFileOptions *given)
{
	if (protobuf_c_grpc_options_copy(o, sizeof *o, given) != 0 ||
	    (o->format != PROTOBUF_C_GRPC_FILE_DELIMITED &&
	     o->format != PROTOBUF_C_GRPC_FILE_TFRECORD &&
	     o->format != PROTOBUF_C_GRPC_FILE_JSON_LINES))
		return -1;
	if (o->max_record_size == 0)
		o->max_record_size = DEFAULT_MAX_RECORD;
	return 0;
}

static ProtobufCErrorCode
code_of_errno(int e)
{
	switch (e) {
	case ENOENT: case ENOTDIR: return PROTOBUF_C_ERROR_NOT_FOUND;
	case EACCES: case EPERM: case EROFS:
		return PROTOBUF_C_ERROR_PERMISSION_DENIED;
	case ENOSPC: case EDQUOT: case ENOMEM: case EMFILE: case ENFILE:
		return PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
	default: return PROTOBUF_C_ERROR_UNKNOWN;
	}
}

/* The first thing to go wrong. */
typedef struct {
	ProtobufCErrorCode code;	/* OK: nothing has */
	char text[128];
} Failure;

static void
fail(Failure *f, ProtobufCErrorCode code, const char *text)
{
	if (f->code != PROTOBUF_C_ERROR_OK)
		return;
	f->code = code;
	snprintf(f->text, sizeof f->text, "%s", text);
}

static void
fail_errno(Failure *f, const char *what, int e)
{
	char text[128];

	snprintf(text, sizeof text, "%s: %s", what, strerror(e));
	fail(f, code_of_errno(e), text);
}

/* ------------------------------------------------------------------ */
/* reading */

typedef struct Parsed Parsed;
struct Parsed {
	Parsed *next;
	ProtobufCMessage *message;
};

typedef struct {
	FILE *file;
	const ProtobufCMessageDescriptor *descriptor;
	ProtobufCGrpcFileFormat format;
	size_t max_record;
	unsigned long record;		/* the number of the next, from 1 */
	Failure failure;
	/* JSON: its reader, and what it has found but we have not given */
	ProtobufCJsonParser *json;
	Parsed *first, *last;
	bool at_end;
} Reader;

static void
damaged(Reader *r, const char *what)
{
	char text[128];

	snprintf(text, sizeof text, "record %lu: %s", r->record, what);
	fail(&r->failure, PROTOBUF_C_ERROR_DATA_LOSS, text);
}

/* Read exactly `len` bytes, or say what is wrong. */
static bool
read_all(Reader *r, size_t len, uint8_t *out)
{
	if (fread(out, 1, len, r->file) == len)
		return true;
	if (ferror(r->file))
		fail_errno(&r->failure, "cannot read", errno);
	else
		damaged(r, "cut off");
	return false;
}

/* Is the file at its end, between two records? */
static bool
no_more(Reader *r)
{
	int c = getc(r->file);

	if (c != EOF) {
		ungetc(c, r->file);
		return false;
	}
	if (ferror(r->file))
		fail_errno(&r->failure, "cannot read", errno);
	return true;
}

/* The next record of a binary format: its bytes, to be freed, or NULL. */
static uint8_t *
read_record(Reader *r, size_t *len_out)
{
	uint8_t head[12], crc[4];
	uint8_t *data;
	uint64_t len = 0;

	if (r->format == PROTOBUF_C_GRPC_FILE_DELIMITED) {
		int shift = 0;
		uint8_t b;

		do {
			if (shift > 28) {
				damaged(r, "bad length");
				return NULL;
			}
			if (!read_all(r, 1, &b))
				return NULL;
			len |= (uint64_t) (b & 0x7f) << shift;
			shift += 7;
		} while (b & 0x80);
	} else {
		if (!read_all(r, sizeof head, head))
			return NULL;
		if (get_le(head + 8, 4) != masked_crc(8, head)) {
			damaged(r, "bad checksum of the length");
			return NULL;
		}
		len = get_le(head, 8);
	}
	if (len > r->max_record) {
		damaged(r, "too large");
		return NULL;
	}
	data = malloc(len ? (size_t) len : 1);
	if (data == NULL) {
		fail(&r->failure, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		     "out of memory");
		return NULL;
	}
	if (!read_all(r, (size_t) len, data)) {
		free(data);
		return NULL;
	}
	if (r->format == PROTOBUF_C_GRPC_FILE_TFRECORD) {
		if (!read_all(r, sizeof crc, crc) ||
		    (get_le(crc, 4) != masked_crc((size_t) len, data) &&
		     (damaged(r, "bad checksum"), true))) {
			free(data);
			return NULL;
		}
	}
	*len_out = (size_t) len;
	return data;
}

static protobuf_c_boolean
on_json_message(const ProtobufCMessage *message, void *data)
{
	Reader *r = data;
	Parsed *p = malloc(sizeof(*p));

	if (p == NULL)
		return 0;
	p->next = NULL;
	p->message = protobuf_c_grpc_message_copy(message, NULL);
	if (p->message == NULL) {
		free(p);
		return 0;
	}
	if (r->last != NULL)
		r->last->next = p;
	else
		r->first = p;
	r->last = p;
	return 1;
}

static void
json_failed(Reader *r)
{
	const ProtobufCJsonError *e = protobuf_c_json_parser_error(r->json);
	char text[128];

	snprintf(text, sizeof text, "line %llu: %.100s",
		 (unsigned long long) e->line, e->message);
	fail(&r->failure,
	     e->code == PROTOBUF_C_JSON_ERROR_ABORTED ||
	     e->code == PROTOBUF_C_JSON_ERROR_NOMEM
		? PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED
		: PROTOBUF_C_ERROR_DATA_LOSS, text);
}

/* Read on until there is a message to give, or nothing more will come. */
static void
read_json(Reader *r)
{
	while (r->first == NULL && !r->at_end &&
	       r->failure.code == PROTOBUF_C_ERROR_OK) {
		char chunk[CHUNK];
		size_t n = fread(chunk, 1, sizeof chunk, r->file);

		if (n > 0) {
			if (!protobuf_c_json_parser_feed(r->json, n, chunk))
				json_failed(r);
		} else if (ferror(r->file)) {
			fail_errno(&r->failure, "cannot read", errno);
		} else {
			r->at_end = true;
			if (!protobuf_c_json_parser_finish(r->json))
				json_failed(r);
		}
	}
}

static ProtobufCPullResult
reader_get(ProtobufCPullStream *stream, ProtobufCMessage **message_out,
	   ProtobufCError *error_out)
{
	Reader *r = stream->producer_data;
	ProtobufCMessage *message = NULL;

	if (r->format == PROTOBUF_C_GRPC_FILE_JSON_LINES) {
		/* what was read before a failure is given first */
		if (r->file != NULL)
			read_json(r);
		if (r->first != NULL) {
			Parsed *p = r->first;

			r->first = p->next;
			if (r->first == NULL)
				r->last = NULL;
			message = p->message;
			free(p);
		}
	} else if (r->failure.code == PROTOBUF_C_ERROR_OK && !no_more(r)) {
		size_t len;
		uint8_t *data = read_record(r, &len);

		if (data != NULL) {
			message = protobuf_c_message_unpack(r->descriptor,
							    NULL, len, data);
			free(data);
			if (message == NULL)
				damaged(r, "does not parse");
		}
	}
	if (message != NULL) {
		r->record++;
		*message_out = message;
		return PROTOBUF_C_PULL_MESSAGE;
	}
	if (r->failure.code == PROTOBUF_C_ERROR_OK)
		return PROTOBUF_C_PULL_END;
	error_out->code = r->failure.code;
	error_out->message = r->failure.text;
	return PROTOBUF_C_PULL_ERROR;
}

static void
reader_free_message(ProtobufCPullStream *stream, ProtobufCMessage *message)
{
	Reader *r = stream->producer_data;

	if (r->format == PROTOBUF_C_GRPC_FILE_JSON_LINES)
		protobuf_c_grpc_message_copy_free(message, NULL);
	else
		protobuf_c_message_free_unpacked(message, NULL);
}

static void
reader_free(Reader *r)
{
	while (r->first != NULL) {
		Parsed *p = r->first;

		r->first = p->next;
		protobuf_c_grpc_message_copy_free(p->message, NULL);
		free(p);
	}
	protobuf_c_json_parser_free(r->json);
	if (r->file != NULL)
		fclose(r->file);
	free(r);
}

static void
reader_destroy(ProtobufCPullStream *stream)
{
	reader_free(stream->producer_data);
}

ProtobufCPullStream *
protobuf_c_grpc_file_reader(const char *path,
			     const ProtobufCMessageDescriptor *descriptor,
			     const ProtobufCGrpcFileOptions *options)
{
	ProtobufCGrpcFileOptions o;
	ProtobufCPullStream *stream;
	Reader *r;

	if (path == NULL || descriptor == NULL || copy_options(&o, options) != 0)
		return NULL;
	r = calloc(1, sizeof(*r));
	if (r == NULL)
		return NULL;
	r->descriptor = descriptor;
	r->format = o.format;
	r->max_record = o.max_record_size;
	r->record = 1;
	if (o.format == PROTOBUF_C_GRPC_FILE_JSON_LINES) {
		ProtobufCJsonParserOptions jo;

		memset(&jo, 0, sizeof jo);
		jo.struct_size = sizeof jo;
		jo.descriptor = descriptor;
		jo.on_message = on_json_message;
		jo.user_data = r;
		jo.max_value_size = o.max_record_size;
		r->json = protobuf_c_json_parser_new(&jo);
		if (r->json == NULL) {
			free(r);
			return NULL;
		}
	}
	r->file = fopen(path, "rbe");
	if (r->file == NULL)
		fail_errno(&r->failure, "cannot open", errno);
	stream = protobuf_c_pull_stream_alloc(descriptor, NULL);
	if (stream == NULL) {
		reader_free(r);
		return NULL;
	}
	stream->get_message = reader_get;
	stream->free_message = reader_free_message;
	stream->producer_data = r;
	stream->producer_destroy = reader_destroy;
	return stream;
}

/* ------------------------------------------------------------------ */
/* writing */

typedef struct {
	FILE *file;			/* NULL if it could not be made */
	char *path, *temporary;
	ProtobufCGrpcFileFormat format;
	size_t max_record;
	Failure failure;
	ProtobufCGrpcFileDoneFunc done;
	void *data;
} Writer;

static bool
write_all(Writer *w, size_t len, const void *bytes)
{
	if (fwrite(bytes, 1, len, w->file) == len)
		return true;
	fail_errno(&w->failure, "cannot write", errno);
	return false;
}

static void
write_json(Writer *w, const ProtobufCMessage *message)
{
	uint8_t pad[256];
	ProtobufCBufferSimple out = PROTOBUF_C_BUFFER_SIMPLE_INIT(pad);

	if (!protobuf_c_json_print(message, &out.base, NULL))
		fail(&w->failure, PROTOBUF_C_ERROR_INVALID_ARGUMENT,
		     "a message that JSON cannot hold");
	else if (out.len > w->max_record)
		fail(&w->failure, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		     "message too large");
	else if (write_all(w, out.len, out.data))
		write_all(w, 1, "\n");
	PROTOBUF_C_BUFFER_SIMPLE_CLEAR(&out);
}

static void
write_binary(Writer *w, const ProtobufCMessage *message)
{
	size_t len = protobuf_c_message_get_packed_size(message);
	uint8_t head[12], crc[4];
	uint8_t *data;
	size_t n = 0;

	if (len > w->max_record) {
		fail(&w->failure, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		     "message too large");
		return;
	}
	data = malloc(len ? len : 1);
	if (data == NULL) {
		fail(&w->failure, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED,
		     "out of memory");
		return;
	}
	protobuf_c_message_pack(message, data);
	if (w->format == PROTOBUF_C_GRPC_FILE_DELIMITED) {
		size_t v = len;

		do {
			head[n++] = (uint8_t) ((v & 0x7f) |
					       (v > 0x7f ? 0x80 : 0));
			v >>= 7;
		} while (v != 0);
		if (write_all(w, n, head))
			write_all(w, len, data);
	} else {
		put_le(head, len, 8);
		put_le(head + 8, masked_crc(8, head), 4);
		put_le(crc, masked_crc(len, data), 4);
		if (write_all(w, sizeof head, head) && write_all(w, len, data))
			write_all(w, sizeof crc, crc);
	}
	free(data);
}

static void
writer_message(ProtobufCPushStream *stream, const ProtobufCMessage *message)
{
	Writer *w = stream->consumer_data;

	if (w->failure.code != PROTOBUF_C_ERROR_OK)
		return;
	if (w->format == PROTOBUF_C_GRPC_FILE_JSON_LINES)
		write_json(w, message);
	else
		write_binary(w, message);
	if (w->failure.code != PROTOBUF_C_ERROR_OK)
		protobuf_c_push_stream_cancel(stream);
}

/* Close the temporary file; put it in place, or remove it; and say. */
static void
writer_finish(Writer *w, const ProtobufCError *error)
{
	if (w->file != NULL) {
		bool keep = error == NULL &&
			    w->failure.code == PROTOBUF_C_ERROR_OK;

		/* on the disk before it takes the name of the old one */
		if (keep && (fflush(w->file) != 0 ||
			     fsync(fileno(w->file)) != 0)) {
			fail_errno(&w->failure, "cannot write", errno);
			keep = false;
		}
		if (fclose(w->file) != 0 && keep) {
			fail_errno(&w->failure, "cannot write", errno);
			keep = false;
		}
		w->file = NULL;
		if (keep && rename(w->temporary, w->path) != 0) {
			fail_errno(&w->failure, "cannot rename", errno);
			keep = false;
		}
		if (!keep)
			unlink(w->temporary);
	}
	if (w->done == NULL)
		return;
	if (error != NULL) {
		w->done(error, w->data);
	} else if (w->failure.code != PROTOBUF_C_ERROR_OK) {
		ProtobufCError e =
			PROTOBUF_C_ERROR_MAKE(w->failure.code,
					      w->failure.text);

		w->done(&e, w->data);
	} else {
		w->done(NULL, w->data);
	}
}

static void
writer_end(ProtobufCPushStream *stream)
{
	writer_finish(stream->consumer_data, NULL);
}

static void
writer_error(ProtobufCPushStream *stream, const ProtobufCError *error)
{
	writer_finish(stream->consumer_data, error);
}

static void
writer_free(Writer *w)
{
	free(w->path);
	free(w->temporary);
	free(w);
}

static void
writer_destroy(ProtobufCPushStream *stream)
{
	writer_free(stream->consumer_data);
}

int
protobuf_c_grpc_file_writer(ProtobufCPushStream *stream, const char *path,
			     const ProtobufCGrpcFileOptions *options,
			     ProtobufCGrpcFileDoneFunc done, void *data)
{
	ProtobufCGrpcFileOptions o;
	Writer *w;
	size_t n;
	int fd;

	if (stream == NULL || path == NULL || copy_options(&o, options) != 0)
		return -1;
	w = calloc(1, sizeof(*w));
	if (w == NULL)
		return -1;
	n = strlen(path);
	w->path = malloc(n + 1);
	w->temporary = malloc(n + 8);
	if (w->path == NULL || w->temporary == NULL) {
		writer_free(w);
		return -1;
	}
	memcpy(w->path, path, n + 1);
	memcpy(w->temporary, path, n);
	memcpy(w->temporary + n, ".XXXXXX", 8);
	w->format = o.format;
	w->max_record = o.max_record_size;
	w->done = done;
	w->data = data;
	fd = mkstemp(w->temporary);
	if (fd >= 0) {
		fchmod(fd, 0644);	/* mkstemp() makes it private */
		fcntl(fd, F_SETFD, FD_CLOEXEC);
		w->file = fdopen(fd, "wb");
		if (w->file == NULL) {
			close(fd);
			unlink(w->temporary);
		}
	}
	if (w->file == NULL)
		fail_errno(&w->failure, "cannot create", errno);
	stream->message = writer_message;
	stream->end = writer_end;
	stream->error = writer_error;
	stream->consumer_data = w;
	stream->consumer_destroy = writer_destroy;
	return 0;
}
