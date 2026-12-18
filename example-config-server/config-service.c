/*
 * A configuration server made from a service descriptor: see config-service.h.
 *
 * A hash table from the serialized key to a value; each entry has the watchers of its
 * key, which are the response streams of the Watch calls that are open. The key and value
 * types are not known here, only their descriptors: the key is told apart by its serialized
 * bytes (protobuf-c serializes a message the same way each time), and a message is copied by
 * serializing and unpacking it.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config-service.h"

typedef struct Entry Entry;
typedef struct Config Config;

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
	ProtobufCMessage *value;		/* NULL: no value yet: the entry is here for its watchers */
	uint8_t *value_bytes;			/* the value, serialized, to see whether Set changes it */
	size_t value_len;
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

	if (key == NULL) {
		fail_call(data, PROTOBUF_C_ERROR_RESOURCE_EXHAUSTED, "out of memory");
		return;
	}
	e = find_entry(c, key, len, 0);
	free(key);
	if (e == NULL || e->value == NULL)
		fail_call(data, PROTOBUF_C_ERROR_NOT_FOUND, "no such key");
	else
		data->closure(e->value, NULL, data->closure_data);
}

static void
do_set(Config *c, const ProtobufCAsyncInvokeData *data)
{
	const ProtobufCMessage *key = *(ProtobufCMessage *const *) ((const char *) data->input + c->kv_key_offset);
	const ProtobufCMessage *value = *(ProtobufCMessage *const *) ((const char *) data->input + c->kv_value_offset);
	size_t key_len, value_len;
	uint8_t *key_bytes, *value_bytes;
	ProtobufCMessage *new_value, *old_value, *reply;
	Entry *e;
	int changed;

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
		free(e->value_bytes);
		e->value = new_value;
		e->value_bytes = value_bytes;
		e->value_len = value_len;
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
	Watcher *w = e != NULL ? calloc(1, sizeof *w) : NULL;

	free(key);
	if (w == NULL) {
		if (e != NULL)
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

/* `m` must have exactly the one field `name`, number `id`, a message of `of`, and a label that is not repeated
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

ProtobufCAsyncSvc *
config_service_implement(const ProtobufCSvcDescriptor *d, ProtobufCError *error)
{
	const ProtobufCSvcMethodDescriptor *get = NULL, *watch = NULL, *set = NULL;
	Config *c;
	unsigned i, i_get = 0, i_watch = 0, i_set = 0;
	int off;

	if (error != NULL)
		protobuf_c_error_init(error);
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
