/*
 * A configuration server made from a service descriptor: see config-service.h.
 *
 * A hash table from the serialized key to a value; each entry has the watchers of its
 * key, which are the response streams of the Watch calls that are open. The key and value
 * types are not known here, only their descriptors: the key is told apart by its serialized
 * bytes (protobuf-c serializes a message the same way each time), and a message is copied by
 * serializing and unpacking it.
 *
 * With a directory the values are also files, one for each key. A file is read the first time
 * that its key is used (an entry is made for the key, and kept if it has a value or a watcher),
 * and written by Set before the table changes.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config-service.h"

typedef struct Entry Entry;
typedef struct Config Config;

/* What reading the file of a key found. */
typedef enum { LOAD_ABSENT = 0, LOAD_OK, LOAD_CORRUPT } LoadStatus;

/* One open Watch: the stream that its caller gave, in the list of its key's entry. */
typedef struct Watcher {
	ProtobufCPushStream *stream;
	Config *config;
	Entry *entry;
	struct Watcher *prev, *next;		/* the entry's watchers */
	struct Watcher *next_cancelled;		/* Config::cancelled, once its caller has gone */
	int cancelled;
} Watcher;

struct Entry {
	uint8_t *key;				/* the serialized key */
	size_t key_len;
	uint32_t hash;
	ProtobufCMessage *value;		/* NULL: none (yet): the entry is here for its watchers, or to be loaded */
	uint8_t *value_bytes;			/* the value, serialized, to see whether Set changes it */
	size_t value_len;
	int loaded;				/* the file has been read (always, with no directory) */
	LoadStatus status;			/* what it held, once loaded */
	Entry *next;				/* in its bucket */
	Watcher *watchers;
};

struct Config {
	ProtobufCAsyncSvc base;			/* first */
	unsigned i_get, i_watch, i_set;		/* the indices of the methods */
	const ProtobufCMessageDescriptor *value_desc;
	const ProtobufCMessageDescriptor *ov_desc;	/* what Set answers */
	unsigned kv_key_offset, kv_value_offset;	/* of the fields of what Set is given */
	unsigned ov_value_offset;
	char *dir;				/* NULL: in memory only */
	char *(*key_to_filename)(const ProtobufCMessage *key, void *data);
	void *key_to_filename_data;
	unsigned tmp_counter;
	Entry **table;
	size_t table_size;			/* a power of two */
	size_t n_entries;			/* in the table, with a value or not */
	size_t n_keys;				/* those with a value */
	size_t n_watchers;			/* open, not counting the cancelled */
	Watcher *cancelled;			/* to be finished at the next call */
};

/* ---- errors ---- */

static void
set_error(ProtobufCError *error, const char *fmt, ...)
{
	char text[400];
	va_list ap;

	if (error == NULL)
		return;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	protobuf_c_error_init(error);
	error->code = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
	error->message = strdup(text);
	if (error->message != NULL)
		error->flags |= PROTOBUF_C_ERROR_FLAG_MESSAGE_OWNED;
}

static void
fail_call(const ProtobufCAsyncInvokeData *data, ProtobufCErrorCode code, const char *text)
{
	ProtobufCError error = PROTOBUF_C_ERROR_MAKE(code, text);

	if (data->closure != NULL)
		data->closure(NULL, &error, data->closure_data);
	else if (data->responses != NULL)
		protobuf_c_push_stream_error(data->responses, &error);
}

/* ---- messages as bytes ---- */

static uint8_t *
pack_message(const ProtobufCMessage *message, size_t *len)
{
	size_t n = protobuf_c_message_get_packed_size(message);
	uint8_t *buf = malloc(n != 0 ? n : 1);

	if (buf != NULL) {
		protobuf_c_message_pack(message, buf);
		*len = n;
	}
	return buf;
}

static uint32_t
hash_bytes(const uint8_t *p, size_t n)		/* FNV-1a */
{
	uint32_t h = 2166136261u;

	while (n-- > 0)
		h = (h ^ *p++) * 16777619u;
	return h;
}

/* ---- the names of files ---- */

static char *
base64url(const uint8_t *p, size_t n)
{
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	char *s = malloc((n + 2) / 3 * 4 + 1), *out = s;

	if (s == NULL)
		return NULL;
	for (; n >= 3; n -= 3, p += 3) {
		*out++ = alphabet[p[0] >> 2];
		*out++ = alphabet[(p[0] & 3) << 4 | p[1] >> 4];
		*out++ = alphabet[(p[1] & 15) << 2 | p[2] >> 6];
		*out++ = alphabet[p[2] & 63];
	}
	if (n == 1) {
		*out++ = alphabet[p[0] >> 2];
		*out++ = alphabet[(p[0] & 3) << 4];
	} else if (n == 2) {
		*out++ = alphabet[p[0] >> 2];
		*out++ = alphabet[(p[0] & 3) << 4 | p[1] >> 4];
		*out++ = alphabet[(p[1] & 15) << 2];
	}
	*out = 0;
	return s;
}

char *
config_service_default_key_to_filename(const ProtobufCMessage *key, void *data)
{
	size_t len;
	uint8_t *bytes = pack_message(key, &len);
	char *name;

	(void) data;
	if (bytes == NULL)
		return NULL;
	name = base64url(bytes, len);
	free(bytes);
	if (name != NULL && name[0] == 0) {	/* the empty key: a name that is not empty, and not a key of any size */
		free(name);
		name = strdup("_");
	}
	return name;
}

/* The path of the file of `key`, from malloc(). Returns 0, or -1 with the error set. */
static int
key_path(Config *c, const ProtobufCMessage *key, char **path, ProtobufCErrorCode *code, char *text, size_t tsize)
{
	char *name = c->key_to_filename(key, c->key_to_filename_data);
	size_t n, dn;

	if (name == NULL) {
		*code = PROTOBUF_C_ERROR_INTERNAL;
		snprintf(text, tsize, "the key has no file name");
		return -1;
	}
	n = strlen(name);
	if (n == 0 || n > 255 || name[0] == '.' || strchr(name, '/') != NULL) {
		free(name);
		*code = PROTOBUF_C_ERROR_INVALID_ARGUMENT;
		snprintf(text, tsize, "the key cannot be the name of a file (it is too long, or not a plain name)");
		return -1;
	}
	dn = strlen(c->dir);
	*path = malloc(dn + 1 + n + 1);
	if (*path == NULL) {
		free(name);
		*code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
		snprintf(text, tsize, "out of memory");
		return -1;
	}
	memcpy(*path, c->dir, dn);
	(*path)[dn] = '/';
	memcpy(*path + dn + 1, name, n + 1);
	free(name);
	return 0;
}

/* ---- the files ---- */

#define MAX_FILE_SIZE (64u << 20)

/* Read and unpack the value of `path`. LOAD_OK with *out, LOAD_ABSENT, or LOAD_CORRUPT; -1 if it could not be
 * read, with `text` set. */
static int
file_read(Config *c, const char *path, ProtobufCMessage **out, char *text, size_t tsize)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	uint8_t *buf;
	size_t len = 0, cap;
	ssize_t n;

	if (fd < 0) {
		if (errno == ENOENT)
			return LOAD_ABSENT;
		snprintf(text, tsize, "cannot read the stored value: %s", strerror(errno));
		return -1;
	}
	cap = fstat(fd, &st) == 0 && st.st_size > 0 && (uintmax_t) st.st_size < MAX_FILE_SIZE ? (size_t) st.st_size + 1 : 256;
	buf = malloc(cap);
	while (buf != NULL) {
		if (len == cap) {
			uint8_t *bigger;

			if (cap >= MAX_FILE_SIZE) {
				close(fd);
				free(buf);
				return LOAD_CORRUPT;
			}
			bigger = realloc(buf, cap * 2);
			if (bigger == NULL) {
				free(buf);
				buf = NULL;
				break;
			}
			buf = bigger;
			cap *= 2;
		}
		n = read(fd, buf + len, cap - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0) {
			snprintf(text, tsize, "cannot read the stored value: %s", strerror(errno));
			close(fd);
			free(buf);
			return -1;
		}
		if (n == 0)
			break;
		len += (size_t) n;
	}
	close(fd);
	if (buf == NULL) {
		snprintf(text, tsize, "out of memory");
		return -1;
	}
	*out = protobuf_c_message_unpack(c->value_desc, NULL, len, buf);
	free(buf);
	return *out != NULL ? LOAD_OK : LOAD_CORRUPT;
}

/* Make the file `path` hold `bytes`, all at once: a temporary file is written and synced, and renamed. */
static int
file_write(Config *c, const char *path, const uint8_t *bytes, size_t len, char *text, size_t tsize)
{
	size_t tmp_size = strlen(c->dir) + 64;
	char *tmp = malloc(tmp_size);
	size_t done = 0;
	int fd;

	if (tmp == NULL) {
		snprintf(text, tsize, "out of memory");
		return -1;
	}
	snprintf(tmp, tmp_size, "%s/.tmp-%ld-%u", c->dir, (long) getpid(), c->tmp_counter++);
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0)
		goto fail;
	while (done < len) {
		ssize_t n = write(fd, bytes + done, len - done);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0) {
			close(fd);
			goto fail;
		}
		done += (size_t) n;
	}
	if (fsync(fd) != 0 || close(fd) != 0 || rename(tmp, path) != 0)
		goto fail_closed;
	{
		int dfd = open(c->dir, O_RDONLY);	/* so that the rename is not lost either: if it can */

		if (dfd >= 0) {
			(void) fsync(dfd);
			close(dfd);
		}
	}
	free(tmp);
	return 0;
fail:
fail_closed:
	snprintf(text, tsize, "cannot store the value: %s", strerror(errno));
	unlink(tmp);
	free(tmp);
	return -1;
}

/* ---- the table ---- */

static int
table_grow(Config *c)
{
	size_t size = c->table_size * 2, i;
	Entry **table = calloc(size, sizeof *table);

	if (table == NULL)
		return -1;
	for (i = 0; i < c->table_size; i++) {
		Entry *e = c->table[i], *next;

		for (; e != NULL; e = next) {
			next = e->next;
			e->next = table[e->hash & (size - 1)];
			table[e->hash & (size - 1)] = e;
		}
	}
	free(c->table);
	c->table = table;
	c->table_size = size;
	return 0;
}

static Entry *
find_entry(Config *c, const uint8_t *key, size_t key_len, int create)
{
	uint32_t hash = hash_bytes(key, key_len);
	Entry *e;

	for (e = c->table[hash & (c->table_size - 1)]; e != NULL; e = e->next)
		if (e->hash == hash && e->key_len == key_len && memcmp(e->key, key, key_len) == 0)
			return e;
	if (!create)
		return NULL;
	if (c->n_entries >= c->table_size)
		(void) table_grow(c);		/* if it cannot, the chains are longer */
	e = calloc(1, sizeof *e);
	if (e == NULL)
		return NULL;
	e->key = malloc(key_len != 0 ? key_len : 1);
	if (e->key == NULL) {
		free(e);
		return NULL;
	}
	memcpy(e->key, key, key_len);
	e->key_len = key_len;
	e->hash = hash;
	e->loaded = c->dir == NULL;
	e->next = c->table[hash & (c->table_size - 1)];
	c->table[hash & (c->table_size - 1)] = e;
	c->n_entries++;
	return e;
}

static void
entry_free(Entry *e)
{
	if (e->value != NULL)
		protobuf_c_message_free_unpacked(e->value, NULL);
	free(e->value_bytes);
	free(e->key);
	free(e);
}

/* An entry with no value and nobody watching is nothing: take it out. */
static void
entry_drop_if_empty(Config *c, Entry *e)
{
	Entry **p;

	if (e->value != NULL || e->watchers != NULL)
		return;
	for (p = &c->table[e->hash & (c->table_size - 1)]; *p != NULL; p = &(*p)->next)
		if (*p == e) {
			*p = e->next;
			c->n_entries--;
			entry_free(e);
			return;
		}
}

/*
 * Have the value of the entry, as the file of `key` says (the first time: with no directory there is
 * nothing to read). Returns 0, or -1 with `*code` and `text`: DATA_LOSS if the file is not a value
 * (Get and Watch say so, and Set replaces it), or why the file could not be used.
 */
static int
entry_load(Config *c, Entry *e, const ProtobufCMessage *key, ProtobufCErrorCode *code, char *text, size_t tsize)
{
	if (!e->loaded) {
		char *path;
		ProtobufCMessage *value = NULL;
		int st;

		if (key_path(c, key, &path, code, text, tsize) != 0)
			return -1;
		st = file_read(c, path, &value, text, tsize);
		free(path);
		if (st < 0) {
			*code = PROTOBUF_C_ERROR_INTERNAL;	/* not marked: it is tried again */
			return -1;
		}
		if (st == LOAD_OK) {
			e->value_bytes = pack_message(value, &e->value_len);
			if (e->value_bytes == NULL) {
				protobuf_c_message_free_unpacked(value, NULL);
				*code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED;
				snprintf(text, tsize, "out of memory");
				return -1;
			}
			e->value = value;
			c->n_keys++;
		}
		e->loaded = 1;
		e->status = (LoadStatus) st;
	}
	if (e->value == NULL && e->status == LOAD_CORRUPT) {
		*code = PROTOBUF_C_ERROR_DATA_LOSS;
		snprintf(text, tsize, "the stored value is not a valid %s", c->value_desc->name);
		return -1;
	}
	return 0;
}

/* ---- watchers ---- */

static void
watcher_unlink(Watcher *w)
{
	if (w->prev != NULL)
		w->prev->next = w->next;
	else
		w->entry->watchers = w->next;
	if (w->next != NULL)
		w->next->prev = w->prev;
	w->prev = w->next = NULL;
}

/* The caller wants no more. The stream must still be finished, but not from here (and
 * not while this may be inside message()): it is done at the next call of the service. */
static void
watcher_cancel(ProtobufCPushStream *stream)
{
	Watcher *w = stream->producer_data;
	Config *c = w->config;

	if (w->cancelled)
		return;
	w->cancelled = 1;
	w->next_cancelled = c->cancelled;
	c->cancelled = w;
	c->n_watchers--;
}

/* Finish the streams of the watchers whose callers have gone. */
static void
sweep(Config *c)
{
	Watcher *list = c->cancelled, *w, *next;

	c->cancelled = NULL;
	for (w = list; w != NULL; w = w->next_cancelled) {
		Entry *e = w->entry;

		watcher_unlink(w);
		entry_drop_if_empty(c, e);
	}
	/* a finished stream may call back into the program, which may call the service */
	for (w = list; w != NULL; w = next) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_CANCELLED, "watch cancelled");

		next = w->next_cancelled;
		protobuf_c_push_stream_error(w->stream, &error);
		free(w);
	}
}

/* ---- the methods ---- */

static void
do_get(Config *c, const ProtobufCAsyncInvokeData *data)
{
	size_t len;
	uint8_t *key = pack_message(data->input, &len);
	Entry *e;
	ProtobufCErrorCode code;
	char text[300];

	if (key == NULL) {
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	e = find_entry(c, key, len, c->dir != NULL);	/* with a directory, the file may have it */
	free(key);
	if (e != NULL && entry_load(c, e, data->input, &code, text, sizeof text) != 0) {
		entry_drop_if_empty(c, e);
		fail_call(data, code, text);
		return;
	}
	if (e == NULL || e->value == NULL) {
		if (e != NULL)
			entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_NOT_FOUND, "no such key");
	} else {
		data->closure(e->value, NULL, data->closure_data);
	}
}

static void
do_set(Config *c, const ProtobufCAsyncInvokeData *data)
{
	const ProtobufCMessage *key = *(ProtobufCMessage *const *) ((const char *) data->input + c->kv_key_offset);
	const ProtobufCMessage *value = *(ProtobufCMessage *const *) ((const char *) data->input + c->kv_value_offset);
	size_t key_len, value_len;
	uint8_t *key_bytes, *value_bytes;
	ProtobufCMessage *new_value = NULL, *old_value, *reply;
	Entry *e;
	int changed;
	ProtobufCErrorCode code;
	char text[300];

	if (key == NULL || value == NULL) {
		fail_call(data, PROTOBUF_C_ERROR_INVALID_ARGUMENT, "Set needs a key and a value");
		return;
	}
	key_bytes = pack_message(key, &key_len);
	value_bytes = pack_message(value, &value_len);
	e = key_bytes != NULL && value_bytes != NULL ? find_entry(c, key_bytes, key_len, 1) : NULL;
	free(key_bytes);
	if (e == NULL) {
		free(value_bytes);
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	/* what is there: a file that is not a value is replaced, but one that cannot be read is not */
	if (entry_load(c, e, key, &code, text, sizeof text) != 0 && code != PROTOBUF_C_ERROR_DATA_LOSS) {
		free(value_bytes);
		entry_drop_if_empty(c, e);
		fail_call(data, code, text);
		return;
	}
	changed = e->value == NULL || e->value_len != value_len || memcmp(e->value_bytes, value_bytes, value_len) != 0;
	old_value = e->value;
	if (changed) {
		/* the table has its own copy of the value */
		new_value = protobuf_c_message_unpack(c->value_desc, NULL, value_len, value_bytes);
		if (new_value == NULL) {
			free(value_bytes);
			entry_drop_if_empty(c, e);
			fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			return;
		}
		if (c->dir != NULL) {
			/* the file first: if it cannot be written, nothing has changed */
			char *path = NULL;
			int bad = key_path(c, key, &path, &code, text, sizeof text) != 0;

			if (!bad && file_write(c, path, value_bytes, value_len, text, sizeof text) != 0) {
				bad = 1;
				code = PROTOBUF_C_ERROR_INTERNAL;
			}
			if (bad) {
				free(path);
				protobuf_c_message_free_unpacked(new_value, NULL);
				free(value_bytes);
				entry_drop_if_empty(c, e);
				fail_call(data, code, text);
				return;
			}
			free(path);
		}
		free(e->value_bytes);
		e->value = new_value;
		e->value_bytes = value_bytes;
		e->value_len = value_len;
		e->loaded = 1;
		e->status = LOAD_OK;
		if (old_value == NULL)
			c->n_keys++;
		{
			Watcher *w;

			for (w = e->watchers; w != NULL; w = w->next)
				if (!w->cancelled)
					protobuf_c_push_stream_message(w->stream, new_value);
		}
	} else {
		free(value_bytes);
	}

	/* the answer: what was there (the same value, if Set changed nothing) */
	reply = calloc(1, c->ov_desc->sizeof_message);
	if (reply == NULL) {
		if (changed && old_value != NULL)
			protobuf_c_message_free_unpacked(old_value, NULL);
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	protobuf_c_message_init(c->ov_desc, reply);
	*(const ProtobufCMessage **) ((char *) reply + c->ov_value_offset) = old_value;	/* borrowed */
	data->closure(reply, NULL, data->closure_data);
	free(reply);
	if (changed && old_value != NULL)
		protobuf_c_message_free_unpacked(old_value, NULL);
}

static void
do_watch(Config *c, const ProtobufCAsyncInvokeData *data)
{
	size_t len;
	uint8_t *key = pack_message(data->input, &len);
	Entry *e = key != NULL ? find_entry(c, key, len, 1) : NULL;
	Watcher *w;
	ProtobufCErrorCode code;
	char text[300];

	free(key);
	if (e == NULL) {
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	if (entry_load(c, e, data->input, &code, text, sizeof text) != 0) {
		entry_drop_if_empty(c, e);
		fail_call(data, code, text);
		return;
	}
	w = calloc(1, sizeof *w);
	if (w == NULL) {
		entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	w->stream = data->responses;
	w->config = c;
	w->entry = e;
	w->next = e->watchers;
	if (e->watchers != NULL)
		e->watchers->prev = w;
	e->watchers = w;
	c->n_watchers++;
	data->responses->cancel = watcher_cancel;
	data->responses->producer_data = w;
	if (e->value != NULL)
		protobuf_c_push_stream_message(data->responses, e->value);
}

static void
config_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	Config *c = (Config *) service;

	sweep(c);
	if (data->method_index == c->i_get && data->closure != NULL && data->input != NULL)
		do_get(c, data);
	else if (data->method_index == c->i_set && data->closure != NULL && data->input != NULL)
		do_set(c, data);
	else if (data->method_index == c->i_watch && data->responses != NULL && data->input != NULL)
		do_watch(c, data);
	else
		fail_call(data, PROTOBUF_C_ERROR_UNIMPLEMENTED, "not a method of this service");
}

static void
config_destroy(ProtobufCAsyncSvc *service)
{
	Config *c = (Config *) service;
	Watcher *all = NULL, *w, *next;
	size_t i;

	sweep(c);
	/* every watcher that is left, and then the table */
	for (i = 0; i < c->table_size; i++) {
		Entry *e = c->table[i], *enext;

		for (; e != NULL; e = enext) {
			enext = e->next;
			while ((w = e->watchers) != NULL) {
				watcher_unlink(w);
				w->next_cancelled = all;
				all = w;
			}
			entry_free(e);
		}
	}
	free(c->table);
	free(c->dir);
	for (w = all; w != NULL; w = next) {
		ProtobufCError error = PROTOBUF_C_ERROR_MAKE(PROTOBUF_C_ERROR_UNAVAILABLE,
							     "the configuration service has been shut down");

		next = w->next_cancelled;
		protobuf_c_push_stream_error(w->stream, &error);
		free(w);
	}
	free(c);
}

/* ---- checking the descriptor ---- */

static int
same_message(const ProtobufCMessageDescriptor *a, const ProtobufCMessageDescriptor *b)
{
	return a == b || (a != NULL && b != NULL && strcmp(a->name, b->name) == 0);
}

static const ProtobufCFieldDescriptor *
field_named(const ProtobufCMessageDescriptor *m, const char *name)
{
	unsigned i;

	for (i = 0; i < m->n_fields; i++)
		if (strcmp(m->fields[i].name, name) == 0)
			return &m->fields[i];
	return NULL;
}

/* `m` must have the field `name`, number `id`, a message of `of`, and a label that is not repeated
 * (or exactly `label`, if `exact_label`). Returns its offset, or -1 with the error set. */
static int
check_field(ProtobufCError *error, const ProtobufCMessageDescriptor *m, const char *name, unsigned id,
	    const ProtobufCMessageDescriptor *of, int exact_label, ProtobufCLabel label)
{
	const ProtobufCFieldDescriptor *f = field_named(m, name);

	if (f == NULL) {
		set_error(error, "%s has no field \"%s\"", m->name, name);
		return -1;
	}
	if (f->id != id || f->type != PROTOBUF_C_TYPE_MESSAGE || f->label == PROTOBUF_C_LABEL_REPEATED ||
	    (exact_label && f->label != label) || !same_message(f->descriptor, of)) {
		set_error(error, "field \"%s\" of %s must be %s %s %s = %u", name, m->name,
			  exact_label && label == PROTOBUF_C_LABEL_OPTIONAL ? "optional" : "required",
			  of->name, name, id);
		return -1;
	}
	return (int) f->offset;
}

/* The directory exists, or is made (one level). */
static int
prepare_directory(ProtobufCError *error, const char *dir)
{
	struct stat st;

	if (dir[0] == 0) {
		set_error(error, "the directory has no name");
		return -1;
	}
	if (stat(dir, &st) != 0) {
		if (errno != ENOENT || mkdir(dir, 0755) != 0) {
			set_error(error, "cannot use the directory \"%s\": %s", dir, strerror(errno));
			return -1;
		}
	} else if (!S_ISDIR(st.st_mode)) {
		set_error(error, "\"%s\" is not a directory", dir);
		return -1;
	}
	return 0;
}

ProtobufCAsyncSvc *
config_service_implement(const ProtobufCSvcDescriptor *d, const ConfigServiceOptions *options, ProtobufCError *error)
{
	const ProtobufCSvcMethodDescriptor *get = NULL, *watch = NULL, *set = NULL;
	ConfigServiceOptions o;
	Config *c;
	unsigned i, i_get = 0, i_watch = 0, i_set = 0;
	int off;

	if (error != NULL)
		protobuf_c_error_init(error);
	memset(&o, 0, sizeof o);
	if (options != NULL && options->struct_size >= sizeof(size_t))
		memcpy(&o, options, options->struct_size < sizeof o ? options->struct_size : sizeof o);
	if (d == NULL || d->magic != PROTOBUF_C__SVC_DESCRIPTOR_MAGIC) {
		set_error(error, "not a service descriptor");
		return NULL;
	}
	if (d->n_methods != 3) {
		set_error(error, "%s has %u methods: a config service has Get, Watch and Set", d->name, d->n_methods);
		return NULL;
	}
	for (i = 0; i < 3; i++) {
		const ProtobufCSvcMethodDescriptor *m = &d->methods[i];

		if (strcmp(m->name, "Get") == 0 && get == NULL) {
			get = m;
			i_get = i;
		} else if (strcmp(m->name, "Watch") == 0 && watch == NULL) {
			watch = m;
			i_watch = i;
		} else if (strcmp(m->name, "Set") == 0 && set == NULL) {
			set = m;
			i_set = i;
		} else {
			set_error(error, "%s has a method \"%s\": a config service has Get, Watch and Set",
				  d->name, m->name);
			return NULL;
		}
	}
	if (get->flags != 0) {
		set_error(error, "%s.Get must not stream", d->name);
		return NULL;
	}
	if (watch->flags != PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING) {
		set_error(error, "%s.Watch must return a stream, and take only one request", d->name);
		return NULL;
	}
	if (set->flags != 0) {
		set_error(error, "%s.Set must not stream", d->name);
		return NULL;
	}
	if (!same_message(watch->input, get->input) || !same_message(watch->output, get->output)) {
		set_error(error, "%s.Watch must take the key and return the value types of Get (%s -> %s)", d->name,
			  get->input->name, get->output->name);
		return NULL;
	}
	if (set->input->n_fields != 2 || set->output->n_fields != 1) {
		set_error(error, "%s.Set must take a message of a key and a value, and return one of an optional value",
			  d->name);
		return NULL;
	}
	c = calloc(1, sizeof *c);
	if (c == NULL) {
		set_error(error, "out of memory");
		return NULL;
	}
	if ((off = check_field(error, set->input, "key", 1, get->input, 0, PROTOBUF_C_LABEL_REQUIRED)) < 0)
		goto fail;
	c->kv_key_offset = (unsigned) off;
	if ((off = check_field(error, set->input, "value", 2, get->output, 0, PROTOBUF_C_LABEL_REQUIRED)) < 0)
		goto fail;
	c->kv_value_offset = (unsigned) off;
	if ((off = check_field(error, set->output, "value", 1, get->output, 1, PROTOBUF_C_LABEL_OPTIONAL)) < 0)
		goto fail;
	c->ov_value_offset = (unsigned) off;
	if (o.directory != NULL) {
		if (prepare_directory(error, o.directory) != 0)
			goto fail;
		c->dir = strdup(o.directory);
		if (c->dir == NULL) {
			set_error(error, "out of memory");
			goto fail;
		}
	}
	c->key_to_filename = o.key_to_filename != NULL ? o.key_to_filename : config_service_default_key_to_filename;
	c->key_to_filename_data = o.key_to_filename_data;
	c->table_size = 64;
	c->table = calloc(c->table_size, sizeof *c->table);
	if (c->table == NULL) {
		set_error(error, "out of memory");
		goto fail;
	}
	c->base.descriptor = d;
	c->base.invoke = config_invoke;
	c->base.destroy = config_destroy;
	c->i_get = i_get;
	c->i_watch = i_watch;
	c->i_set = i_set;
	c->value_desc = get->output;
	c->ov_desc = set->output;
	return &c->base;
fail:
	free(c->dir);
	free(c);
	return NULL;
}

size_t
config_service_n_keys(const ProtobufCAsyncSvc *service)
{
	return ((const Config *) service)->n_keys;
}

size_t
config_service_n_watchers(const ProtobufCAsyncSvc *service)
{
	return ((const Config *) service)->n_watchers;
}
