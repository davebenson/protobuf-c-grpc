/*
 * A configuration server made from a service descriptor: see config-service.h.
 *
 * A hash table from the serialized key to an entry: the value (or a tombstone), its version, its size and when it was stored. Each entry has
 * the watchers of its key, which are the response streams of the Watch calls that are open. The key and value types are not known here,
 * only their descriptors: the key is told apart by its serialized bytes (protobuf-c serializes a message the same way each time), and
 * a message is copied by serializing and unpacking it. The messages that go out (an Entry, a SetReply) are made from their descriptors, with
 * the values that they hold borrowed.
 *
 * With a directory the entries are also files, one for each key, each the serialized Entry message of the table. A file is read the first
 * time that its key is used (an entry is made for the key, and kept if it has an entry or a watcher), and written by a write before the table changes.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "config-meta.pb-c.h"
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
	int exists;				/* the key has an entry: a value, or a tombstone */
	int deleted;				/* ... a tombstone */
	uint64_t version;
	uint64_t stored_time_us;		/* by this node's clock */
	ProtobufCMessage *value;		/* NULL if there is none (a tombstone, or no entry) */
	uint8_t *value_bytes;			/* the value, serialized: what orders entries of the same version */
	size_t value_len;
	int loaded;				/* the file has been read (always, with no directory) */
	LoadStatus status;			/* what it held, once loaded */
	Entry *next;				/* in its bucket */
	Watcher *watchers;
};

struct Config {
	ProtobufCAsyncSvc base;			/* first */
	unsigned i_get, i_get_meta, i_set, i_delete, i_watch, i_get_time;	/* the indices of the methods */
	const ProtobufCMessageDescriptor *value_desc, *entry_desc, *reply_desc;
	/* where the fields are, in the messages that are given and made */
	unsigned e_meta, e_value;				/* Entry */
	unsigned s_key, s_value, s_version, s_version_has, s_expected, s_expected_has;	/* the request of Set */
	unsigned d_key, d_version, d_version_has, d_expected, d_expected_has;		/* the request of Delete */
	unsigned r_meta, r_replaced;				/* the reply of Set and Delete */
	char *dir;				/* NULL: in memory only */
	char *(*key_to_filename)(const ProtobufCMessage *key, void *data);
	void *key_to_filename_data;
	uint64_t (*now)(void *data);
	void *now_data;
	uint64_t max_skew_us;
	unsigned tmp_counter;
	Entry **table;
	size_t table_size;			/* a power of two */
	size_t n_entries;			/* in the table, with an entry or not */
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

/* ---- time, order, and messages as bytes ---- */

static uint64_t
now_us(Config *c)
{
	struct timespec ts;

	if (c->now != NULL)
		return c->now(c->now_data);
	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t) ts.tv_sec * 1000000u + (uint64_t) ts.tv_nsec / 1000u;
}

/* The order of two entries of a key: the version; then a delete is greater than a value; then the bytes of the value, as unsigned bytes. */
static int
compare_entries(uint64_t v1, int deleted1, const uint8_t *b1, size_t n1,
		uint64_t v2, int deleted2, const uint8_t *b2, size_t n2)
{
	size_t n = n1 < n2 ? n1 : n2;
	int r;

	if (v1 != v2)
		return v1 < v2 ? -1 : 1;
	if ((deleted1 != 0) != (deleted2 != 0))
		return deleted1 ? 1 : -1;
	r = n != 0 ? memcmp(b1, b2, n) : 0;
	if (r != 0)
		return r < 0 ? -1 : 1;
	return n1 == n2 ? 0 : n1 < n2 ? -1 : 1;
}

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

static void *
field_at(const void *message, unsigned offset)
{
	return (char *) message + offset;
}

/* an optional uint64 of a request: 1 and the value, or 0 */
static int
optional_u64(const void *message, unsigned offset, unsigned has_offset, uint64_t *out)
{
	if (!*(const protobuf_c_boolean *) field_at(message, has_offset))
		return 0;
	*out = *(const uint64_t *) field_at(message, offset);
	return 1;
}

/* ---- the messages that go out ---- */

static void
fill_meta(const Entry *e, ConfigServer__Meta *m)
{
	config_server__meta__init(m);
	m->version = e->version;
	m->value_size = e->deleted || e->value == NULL ? 0 : (uint32_t) e->value_len;
	m->deleted = e->deleted != 0;
	m->stored_time_us = e->stored_time_us;
}

/* The Entry message of `e`, which borrows `meta` and the value: free() it, and nothing else. NULL if out of memory. */
static ProtobufCMessage *
entry_message(Config *c, const Entry *e, ConfigServer__Meta *meta)
{
	ProtobufCMessage *m = calloc(1, c->entry_desc->sizeof_message);

	if (m == NULL)
		return NULL;
	protobuf_c_message_init(c->entry_desc, m);
	fill_meta(e, meta);
	*(ConfigServer__Meta **) field_at(m, c->e_meta) = meta;
	*(ProtobufCMessage **) field_at(m, c->e_value) = e->deleted ? NULL : e->value;
	return m;
}

/* The reply of Set and Delete: the metadata of `now`, and the entry that it `replaced` (NULL: none). */
static void
reply_write(Config *c, const ProtobufCAsyncInvokeData *data, const Entry *now, const Entry *replaced)
{
	ConfigServer__Meta meta, old_meta;
	ProtobufCMessage *reply = calloc(1, c->reply_desc->sizeof_message);
	ProtobufCMessage *old_entry = replaced != NULL ? entry_message(c, replaced, &old_meta) : NULL;

	if (reply == NULL || (replaced != NULL && old_entry == NULL)) {
		free(reply);
		free(old_entry);
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	protobuf_c_message_init(c->reply_desc, reply);
	fill_meta(now, &meta);
	*(ConfigServer__Meta **) field_at(reply, c->r_meta) = &meta;
	*(ProtobufCMessage **) field_at(reply, c->r_replaced) = old_entry;
	data->closure(reply, NULL, data->closure_data);
	free(reply);
	free(old_entry);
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

	*path = NULL;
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

/*
 * Read the Entry of `path` into `out` (its version, time, deletion, value and the value's bytes). Returns LOAD_OK, LOAD_ABSENT, or LOAD_CORRUPT
 * (not an Entry, or one that is not consistent); -1 if it could not be read, with `text` set.
 */
static int
file_read(Config *c, const char *path, Entry *out, char *text, size_t tsize)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	uint8_t *buf;
	size_t len = 0, cap;
	ssize_t n;
	ProtobufCMessage *m;
	const ConfigServer__Meta *meta;
	ProtobufCMessage *value;

	if (fd < 0) {
		if (errno == ENOENT)
			return LOAD_ABSENT;
		snprintf(text, tsize, "cannot read the stored entry: %s", strerror(errno));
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
			snprintf(text, tsize, "cannot read the stored entry: %s", strerror(errno));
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
	m = protobuf_c_message_unpack(c->entry_desc, NULL, len, buf);
	free(buf);
	if (m == NULL)
		return LOAD_CORRUPT;
	meta = *(ConfigServer__Meta *const *) field_at(m, c->e_meta);
	value = *(ProtobufCMessage **) field_at(m, c->e_value);
	if (meta == NULL || meta->version == 0 || (meta->deleted != 0) != (value == NULL)) {
		protobuf_c_message_free_unpacked(m, NULL);
		return LOAD_CORRUPT;
	}
	memset(out, 0, sizeof *out);
	out->exists = 1;
	out->deleted = meta->deleted != 0;
	out->version = meta->version;
	out->stored_time_us = meta->stored_time_us;
	if (value != NULL) {
		out->value_bytes = pack_message(value, &out->value_len);
		if (out->value_bytes == NULL) {
			protobuf_c_message_free_unpacked(m, NULL);
			snprintf(text, tsize, "out of memory");
			return -1;
		}
		out->value = value;
		*(ProtobufCMessage **) field_at(m, c->e_value) = NULL;		/* the entry has it now */
	}
	protobuf_c_message_free_unpacked(m, NULL);
	return LOAD_OK;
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
		goto fail;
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
	snprintf(text, tsize, "cannot store the entry: %s", strerror(errno));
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

/* An entry that has nothing (no entry of the key, and no watcher) is nothing: take it out. */
static void
entry_drop_if_empty(Config *c, Entry *e)
{
	Entry **p;

	if (e->exists || e->watchers != NULL)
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
 * Have the entry as the file of `key` says (the first time: with no directory there is nothing to read). Returns 0, or -1 with `*code` and `text`:
 * DATA_LOSS if the file is not an Entry (Get and Watch say so, and a write replaces it), or why the file could not be used.
 */
static int
entry_load(Config *c, Entry *e, const ProtobufCMessage *key, ProtobufCErrorCode *code, char *text, size_t tsize)
{
	if (!e->loaded) {
		char *path;
		Entry read;
		int st;

		if (key_path(c, key, &path, code, text, tsize) != 0)
			return -1;
		st = file_read(c, path, &read, text, tsize);
		free(path);
		if (st < 0) {
			*code = PROTOBUF_C_ERROR_INTERNAL;	/* not marked: it is tried again */
			return -1;
		}
		if (st == LOAD_OK) {
			e->exists = 1;
			e->deleted = read.deleted;
			e->version = read.version;
			e->stored_time_us = read.stored_time_us;
			e->value = read.value;
			e->value_bytes = read.value_bytes;
			e->value_len = read.value_len;
			if (!e->deleted)
				c->n_keys++;
		}
		e->loaded = 1;
		e->status = (LoadStatus) st;
	}
	if (!e->exists && e->status == LOAD_CORRUPT) {
		*code = PROTOBUF_C_ERROR_DATA_LOSS;
		snprintf(text, tsize, "the stored entry is not a valid entry of this table");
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
	if (e == NULL || !e->exists || e->deleted) {
		if (e != NULL)
			entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_NOT_FOUND, "no such key");
	} else {
		ConfigServer__Meta meta;
		ProtobufCMessage *entry = entry_message(c, e, &meta);

		if (entry == NULL) {
			fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
			return;
		}
		data->closure(entry, NULL, data->closure_data);
		free(entry);
	}
}

static void
do_get_meta(Config *c, const ProtobufCAsyncInvokeData *data)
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
	e = find_entry(c, key, len, c->dir != NULL);
	free(key);
	if (e != NULL && entry_load(c, e, data->input, &code, text, sizeof text) != 0) {
		entry_drop_if_empty(c, e);
		fail_call(data, code, text);
		return;
	}
	if (e == NULL || !e->exists) {
		if (e != NULL)
			entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_NOT_FOUND, "no such key");
	} else {
		ConfigServer__Meta meta;

		fill_meta(e, &meta);
		data->closure(&meta.base, NULL, data->closure_data);
	}
}

/*
 * Set (is_delete 0, with `value`) and Delete (with none): the same rules. The write is made if it is greater than the entry that the key has, in
 * the order of config-service.h; the file is made first, and the table changes only if that worked.
 */
static void
do_write(Config *c, const ProtobufCAsyncInvokeData *data, const ProtobufCMessage *key, int is_delete,
	 const ProtobufCMessage *value, int has_version, uint64_t version, int has_expected, uint64_t expected)
{
	size_t key_len, value_len = 0;
	uint8_t *key_bytes, *value_bytes = NULL;
	ProtobufCMessage *new_value = NULL;
	Entry *e, old, next;
	ProtobufCErrorCode code;
	char text[300];
	uint64_t now = now_us(c), cur_version, new_version;
	int cmp, was_live;

	if (key == NULL || (!is_delete && value == NULL)) {
		fail_call(data, PROTOBUF_C_ERROR_INVALID_ARGUMENT, is_delete ? "Delete needs a key" : "Set needs a key and a value");
		return;
	}
	if (has_version && version == 0) {
		fail_call(data, PROTOBUF_C_ERROR_INVALID_ARGUMENT, "a version is a time, and is not 0");
		return;
	}
	if (has_version && version > now && version - now > c->max_skew_us) {
		fail_call(data, PROTOBUF_C_ERROR_OUT_OF_RANGE, "the version is too far ahead of this server's clock");
		return;
	}
	key_bytes = pack_message(key, &key_len);
	if (key_bytes == NULL)
		goto oom;
	if (!is_delete) {
		value_bytes = pack_message(value, &value_len);
		if (value_bytes == NULL) {
			free(key_bytes);
			goto oom;
		}
	}
	e = find_entry(c, key_bytes, key_len, 1);
	free(key_bytes);
	if (e == NULL) {
		free(value_bytes);
		goto oom;
	}
	/* what is there: a file that is not an entry is replaced, but one that cannot be read is not */
	if (entry_load(c, e, key, &code, text, sizeof text) != 0 && code != PROTOBUF_C_ERROR_DATA_LOSS) {
		free(value_bytes);
		entry_drop_if_empty(c, e);
		fail_call(data, code, text);
		return;
	}
	cur_version = e->exists ? e->version : 0;
	if (has_expected && expected != cur_version) {
		snprintf(text, sizeof text, "the key is at version %llu, not %llu", (unsigned long long) cur_version,
			 (unsigned long long) expected);
		free(value_bytes);
		entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_FAILED_PRECONDITION, text);
		return;
	}
	if (is_delete && !has_version && (!e->exists || e->deleted)) {
		/* a delete that the server dates: there is nothing to delete. (One with a version is a replicated delete: it is kept as a tombstone.) */
		const char *why = e->exists ? "the key is deleted already" : "no such key";

		entry_drop_if_empty(c, e);
		fail_call(data, PROTOBUF_C_ERROR_NOT_FOUND, why);
		return;
	}
	new_version = has_version ? version : now > cur_version ? now : cur_version + 1;
	if (e->exists) {
		cmp = compare_entries(new_version, is_delete, value_bytes, value_len,
				      e->version, e->deleted, e->value_bytes, e->deleted ? 0 : e->value_len);
		if (cmp == 0) {			/* the entry that it has: nothing changes */
			free(value_bytes);
			reply_write(c, data, e, NULL);
			return;
		}
		if (cmp < 0) {
			snprintf(text, sizeof text, "the key has a newer entry (version %llu)", (unsigned long long) e->version);
			free(value_bytes);
			fail_call(data, PROTOBUF_C_ERROR_ALREADY_EXISTS, text);
			return;
		}
	}
	if (!is_delete) {
		/* the table has its own copy of the value */
		new_value = protobuf_c_message_unpack(c->value_desc, NULL, value_len, value_bytes);
		if (new_value == NULL) {
			free(value_bytes);
			entry_drop_if_empty(c, e);
			goto oom;
		}
	}
	next = *e;
	next.exists = 1;
	next.deleted = is_delete;
	next.version = new_version;
	next.stored_time_us = now;
	next.value = new_value;
	next.value_bytes = value_bytes;
	next.value_len = value_len;
	if (c->dir != NULL) {
		/* the file first: if it cannot be written, nothing has changed */
		char *path = NULL;
		ConfigServer__Meta meta;
		ProtobufCMessage *entry = entry_message(c, &next, &meta);
		size_t len = 0;
		uint8_t *bytes = entry != NULL ? pack_message(entry, &len) : NULL;
		int bad = bytes == NULL ? (code = PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, snprintf(text, sizeof text, "out of memory"), 1)
					: key_path(c, key, &path, &code, text, sizeof text) != 0;

		if (!bad && file_write(c, path, bytes, len, text, sizeof text) != 0) {
			bad = 1;
			code = PROTOBUF_C_ERROR_INTERNAL;
		}
		free(path);
		free(bytes);
		free(entry);
		if (bad) {
			if (new_value != NULL)
				protobuf_c_message_free_unpacked(new_value, NULL);
			free(value_bytes);
			entry_drop_if_empty(c, e);
			fail_call(data, code, text);
			return;
		}
	}
	old = *e;
	was_live = old.exists && !old.deleted;
	e->exists = 1;
	e->deleted = is_delete;
	e->version = new_version;
	e->stored_time_us = now;
	e->value = new_value;
	e->value_bytes = value_bytes;
	e->value_len = value_len;
	e->loaded = 1;
	e->status = LOAD_OK;
	if (was_live && is_delete)
		c->n_keys--;
	else if (!was_live && !is_delete)
		c->n_keys++;
	{
		/* the watchers are told: the same entry for all */
		ConfigServer__Meta meta;
		ProtobufCMessage *entry = entry_message(c, e, &meta);
		Watcher *w;

		if (entry != NULL) {
			for (w = e->watchers; w != NULL; w = w->next)
				if (!w->cancelled)
					protobuf_c_push_stream_message(w->stream, entry);
			free(entry);
		}
	}
	reply_write(c, data, e, old.exists ? &old : NULL);
	if (old.value != NULL)
		protobuf_c_message_free_unpacked(old.value, NULL);
	free(old.value_bytes);
	return;
oom:
	fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
}

static void
do_set(Config *c, const ProtobufCAsyncInvokeData *data)
{
	const ProtobufCMessage *request = data->input;
	const ProtobufCMessage *key = *(ProtobufCMessage *const *) field_at(request, c->s_key);
	const ProtobufCMessage *value = *(ProtobufCMessage *const *) field_at(request, c->s_value);
	uint64_t version = 0, expected = 0;
	int has_version = optional_u64(request, c->s_version, c->s_version_has, &version);
	int has_expected = optional_u64(request, c->s_expected, c->s_expected_has, &expected);

	do_write(c, data, key, 0, value, has_version, version, has_expected, expected);
}

static void
do_delete(Config *c, const ProtobufCAsyncInvokeData *data)
{
	const ProtobufCMessage *request = data->input;
	const ProtobufCMessage *key = *(ProtobufCMessage *const *) field_at(request, c->d_key);
	uint64_t version = 0, expected = 0;
	int has_version = optional_u64(request, c->d_version, c->d_version_has, &version);
	int has_expected = optional_u64(request, c->d_expected, c->d_expected_has, &expected);

	do_write(c, data, key, 1, NULL, has_version, version, has_expected, expected);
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
	if (e->exists) {			/* the entry now: a tombstone too */
		ConfigServer__Meta meta;
		ProtobufCMessage *entry = entry_message(c, e, &meta);

		if (entry != NULL) {
			protobuf_c_push_stream_message(data->responses, entry);
			free(entry);
		}
	}
}

static void
do_get_time(Config *c, const ProtobufCAsyncInvokeData *data)
{
	ConfigServer__TimeReply reply = CONFIG_SERVER__TIME_REPLY__INIT;

	reply.time_us = now_us(c);
	data->closure(&reply.base, NULL, data->closure_data);
}

static void
config_invoke(ProtobufCAsyncSvc *service, const ProtobufCAsyncInvokeData *data)
{
	Config *c = (Config *) service;
	unsigned m = data->method_index;

	sweep(c);
	if (m == c->i_watch && data->responses != NULL && data->input != NULL)
		do_watch(c, data);
	else if (data->closure == NULL || (data->input == NULL && m != c->i_get_time))
		fail_call(data, PROTOBUF_C_ERROR_UNIMPLEMENTED, "not a method of this service");
	else if (m == c->i_get)
		do_get(c, data);
	else if (m == c->i_get_meta)
		do_get_meta(c, data);
	else if (m == c->i_set)
		do_set(c, data);
	else if (m == c->i_delete)
		do_delete(c, data);
	else if (m == c->i_get_time)
		do_get_time(c, data);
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

/* `m` must have the field `name`, number `id`, a message of `of`, and exactly the label `label`. Returns its offset, or -1 with the error set. */
static int
check_field(ProtobufCError *error, const ProtobufCMessageDescriptor *m, const char *name, unsigned id,
	    const ProtobufCMessageDescriptor *of, ProtobufCLabel label)
{
	const ProtobufCFieldDescriptor *f = field_named(m, name);

	if (f == NULL) {
		set_error(error, "%s has no field \"%s\"", m->name, name);
		return -1;
	}
	if (f->id != id || f->type != PROTOBUF_C_TYPE_MESSAGE || f->label != label || !same_message(f->descriptor, of)) {
		set_error(error, "field \"%s\" of %s must be %s %s %s = %u", name, m->name,
			  label == PROTOBUF_C_LABEL_OPTIONAL ? "optional" : "required", of->name, name, id);
		return -1;
	}
	return (int) f->offset;
}

/* The same, for a uint64 that is `optional` (and then `*has_offset` is where its has_ flag is) or `required`. */
static int
check_u64(ProtobufCError *error, const ProtobufCMessageDescriptor *m, const char *name, unsigned id,
	  ProtobufCLabel label, unsigned *has_offset)
{
	const ProtobufCFieldDescriptor *f = field_named(m, name);

	if (f == NULL) {
		set_error(error, "%s has no field \"%s\"", m->name, name);
		return -1;
	}
	if (f->id != id || f->type != PROTOBUF_C_TYPE_UINT64 || f->label != label) {
		set_error(error, "field \"%s\" of %s must be %s uint64 %s = %u", name, m->name,
			  label == PROTOBUF_C_LABEL_OPTIONAL ? "optional" : "required", name, id);
		return -1;
	}
	if (has_offset != NULL)
		*has_offset = f->quantifier_offset;
	return (int) f->offset;
}

static const ProtobufCSvcMethodDescriptor *
find_method(const ProtobufCSvcDescriptor *d, const char *name, unsigned *index)
{
	unsigned i;

	for (i = 0; i < d->n_methods; i++)
		if (strcmp(d->methods[i].name, name) == 0) {
			*index = i;
			return &d->methods[i];
		}
	return NULL;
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

#define CHECK(expr) do { if ((expr) < 0) goto fail; } while (0)

ProtobufCAsyncSvc *
config_service_implement(const ProtobufCSvcDescriptor *d, const ConfigServiceOptions *options, ProtobufCError *error)
{
	const ProtobufCSvcMethodDescriptor *get, *get_meta, *set, *del, *watch, *get_time;
	ConfigServiceOptions o;
	Config *c;
	unsigned i;
	const ProtobufCMessageDescriptor *key_desc, *entry_desc, *set_desc, *del_desc, *reply_desc, *value_desc;
	const ProtobufCMessageDescriptor *meta_desc = &config_server__meta__descriptor;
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
	if (d->n_methods != 6) {
		set_error(error, "%s has %u methods: a config service has Get, GetMeta, Set, Delete, Watch and GetTime", d->name, d->n_methods);
		return NULL;
	}
	c = calloc(1, sizeof *c);
	if (c == NULL) {
		set_error(error, "out of memory");
		return NULL;
	}
	get = find_method(d, "Get", &c->i_get);
	get_meta = find_method(d, "GetMeta", &c->i_get_meta);
	set = find_method(d, "Set", &c->i_set);
	del = find_method(d, "Delete", &c->i_delete);
	watch = find_method(d, "Watch", &c->i_watch);
	get_time = find_method(d, "GetTime", &c->i_get_time);
	if (get == NULL || get_meta == NULL || set == NULL || del == NULL || watch == NULL || get_time == NULL) {
		set_error(error, "%s must have the methods Get, GetMeta, Set, Delete, Watch and GetTime", d->name);
		goto fail;
	}
	for (i = 0; i < d->n_methods; i++) {
		const ProtobufCSvcMethodDescriptor *m = &d->methods[i];
		unsigned want = m == watch ? PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING : 0;

		if (m->flags != want) {
			set_error(error, "%s.%s must %s", d->name, m->name,
				  want != 0 ? "return a stream, and take only one request" : "not stream");
			goto fail;
		}
	}
	key_desc = get->input;
	entry_desc = get->output;
	set_desc = set->input;
	del_desc = del->input;
	reply_desc = set->output;
	if (!same_message(get_meta->input, key_desc) || !same_message(get_meta->output, meta_desc) ||
	    !same_message(watch->input, key_desc) || !same_message(watch->output, entry_desc) ||
	    !same_message(del->output, reply_desc) ||
	    !same_message(get_time->input, &config_server__time_request__descriptor) ||
	    !same_message(get_time->output, &config_server__time_reply__descriptor)) {
		set_error(error, "%s: the methods must take and return what gen-services.py writes (Get(K) -> Entry, GetMeta(K) -> config_server.Meta, "
			  "Watch(K) -> stream Entry, Set and Delete -> the same reply, GetTime(config_server.TimeRequest) -> config_server.TimeReply)", d->name);
		goto fail;
	}
	if (entry_desc->n_fields != 2 || set_desc->n_fields != 4 || del_desc->n_fields != 3 || reply_desc->n_fields != 2) {
		set_error(error, "%s: the entry, the requests and the reply must have the fields that gen-services.py writes", d->name);
		goto fail;
	}
	CHECK(off = check_field(error, entry_desc, "meta", 1, meta_desc, PROTOBUF_C_LABEL_REQUIRED));
	c->e_meta = (unsigned) off;
	{
		const ProtobufCFieldDescriptor *vf = field_named(entry_desc, "value");

		if (vf == NULL || vf->type != PROTOBUF_C_TYPE_MESSAGE) {
			set_error(error, "%s has no field \"value\" that is a message", entry_desc->name);
			goto fail;
		}
		value_desc = vf->descriptor;
	}
	CHECK(off = check_field(error, entry_desc, "value", 2, value_desc, PROTOBUF_C_LABEL_OPTIONAL));
	c->e_value = (unsigned) off;
	CHECK(off = check_field(error, set_desc, "key", 1, key_desc, PROTOBUF_C_LABEL_REQUIRED));
	c->s_key = (unsigned) off;
	CHECK(off = check_field(error, set_desc, "value", 2, value_desc, PROTOBUF_C_LABEL_REQUIRED));
	c->s_value = (unsigned) off;
	CHECK(off = check_u64(error, set_desc, "version", 3, PROTOBUF_C_LABEL_OPTIONAL, &c->s_version_has));
	c->s_version = (unsigned) off;
	CHECK(off = check_u64(error, set_desc, "expected_version", 4, PROTOBUF_C_LABEL_OPTIONAL, &c->s_expected_has));
	c->s_expected = (unsigned) off;
	CHECK(off = check_field(error, del_desc, "key", 1, key_desc, PROTOBUF_C_LABEL_REQUIRED));
	c->d_key = (unsigned) off;
	CHECK(off = check_u64(error, del_desc, "version", 2, PROTOBUF_C_LABEL_OPTIONAL, &c->d_version_has));
	c->d_version = (unsigned) off;
	CHECK(off = check_u64(error, del_desc, "expected_version", 3, PROTOBUF_C_LABEL_OPTIONAL, &c->d_expected_has));
	c->d_expected = (unsigned) off;
	CHECK(off = check_field(error, reply_desc, "meta", 1, meta_desc, PROTOBUF_C_LABEL_REQUIRED));
	c->r_meta = (unsigned) off;
	CHECK(off = check_field(error, reply_desc, "replaced", 2, entry_desc, PROTOBUF_C_LABEL_OPTIONAL));
	c->r_replaced = (unsigned) off;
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
	c->now = o.now_us;
	c->now_data = o.now_us_data;
	c->max_skew_us = (o.max_clock_skew_ms != 0 ? o.max_clock_skew_ms : 5u * 60u * 1000u) * 1000u;
	c->table_size = 64;
	c->table = calloc(c->table_size, sizeof *c->table);
	if (c->table == NULL) {
		set_error(error, "out of memory");
		goto fail;
	}
	c->base.descriptor = d;
	c->base.invoke = config_invoke;
	c->base.destroy = config_destroy;
	c->value_desc = value_desc;
	c->entry_desc = entry_desc;
	c->reply_desc = reply_desc;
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
