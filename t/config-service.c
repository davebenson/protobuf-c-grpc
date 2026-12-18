/*
 * config_service_implement() (examples/config-server/config-service.h): the service of a table from keys
 * to values that gen-services.py makes the .proto of, called in-process through the generated helpers, with a clock
 * that the test sets. Get, GetMeta, Set, Delete, Watch and GetTime; the order of versions (a write that is
 * older, the same, and greater; a delete and a value at one time; the bytes of the value); compare-and-set; the limit
 * on the clock; watchers, cancelling, and destroying the service with watchers; files; and the descriptors that are not
 * a config service.
 */
#include "t/test-assert.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "config-service.h"
#include "services.output.svc.pb-c.h"
#include "stream-helpers.h"

#define SVC cfgtest__settings__svc_descriptor

/* ---- the clock of the service: the test's ---- */

static uint64_t fake_now;

static uint64_t
test_clock(void *data)
{
	(void) data;
	return fake_now;
}

static ProtobufCAsyncSvc *
new_service(const ConfigServiceOptions *base)
{
	ConfigServiceOptions o = CONFIG_SERVICE_OPTIONS_INIT;
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *svc;

	if (base != NULL)
		o = *base;
	o.now_us = test_clock;
	svc = config_service_implement(&SVC, &o, &error);
	if (svc == NULL)
		fprintf(stderr, "config_service_implement: %s\n", error.message != NULL ? error.message : "?");
	test_assert(svc != NULL);
	return svc;
}

/* ---- calling it ---- */

typedef struct {
	int done;
	int code;				/* of the error, if any */
	char msg[200];
	int has_meta;				/* what the call had of the entry that it is about: */
	uint64_t version, stored;
	uint32_t size;
	int deleted;
	int has_value;
	char text[32];
	int num;
	int has_replaced;			/* Set and Delete: the entry that was replaced */
	uint64_t replaced_version;
	int replaced_deleted;
	char replaced_text[32];
	uint64_t time_us;			/* GetTime */
} Reply;

static void
take_meta(Reply *r, const ConfigServer__Meta *m)
{
	r->has_meta = m != NULL;
	if (m != NULL) {
		r->version = m->version;
		r->size = m->value_size;
		r->deleted = m->deleted;
		r->stored = m->stored_time_us;
	}
}

static void
take_error(Reply *r, const ProtobufCError *e)
{
	r->done++;
	r->code = e != NULL ? e->code : 0;
	if (e != NULL && e->message != NULL)
		snprintf(r->msg, sizeof r->msg, "%s", e->message);
}

static void
take_entry(Reply *r, const Cfgtest__SettingsEntry *e)
{
	take_meta(r, e != NULL ? e->meta : NULL);
	r->has_value = e != NULL && e->value != NULL;
	if (r->has_value) {
		snprintf(r->text, sizeof r->text, "%s", e->value->text != NULL ? e->value->text : "");
		r->num = e->value->num;
	}
}

static void
on_entry(const Cfgtest__SettingsEntry *e, const ProtobufCError *error, void *d)
{
	take_error(d, error);
	take_entry(d, e);
}

static void
on_meta(const ConfigServer__Meta *m, const ProtobufCError *error, void *d)
{
	take_error(d, error);
	take_meta(d, m);
}

static void
on_reply(const Cfgtest__SettingsSetReply *rep, const ProtobufCError *error, void *d)
{
	Reply *r = d;

	take_error(r, error);
	if (rep == NULL)
		return;
	take_meta(r, rep->meta);
	r->has_replaced = rep->replaced != NULL;
	if (r->has_replaced) {
		r->replaced_version = rep->replaced->meta->version;
		r->replaced_deleted = rep->replaced->meta->deleted;
		snprintf(r->replaced_text, sizeof r->replaced_text, "%s",
			 rep->replaced->value != NULL && rep->replaced->value->text != NULL ? rep->replaced->value->text : "");
	}
}

static void
on_time(const ConfigServer__TimeReply *t, const ProtobufCError *error, void *d)
{
	Reply *r = d;

	take_error(r, error);
	if (t != NULL)
		r->time_us = t->time_us;
}

static Cfgtest__Key
key_of(const char *name, unsigned n)
{
	Cfgtest__Key k = CFGTEST__KEY__INIT;

	k.name = (char *) name;
	k.has_n = 1;
	k.n = n;
	return k;
}

static Reply
get(ProtobufCAsyncSvc *svc, const char *name, unsigned n)
{
	Cfgtest__Key k = key_of(name, n);
	Reply r;

	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__get(svc, &k, on_entry, &r);
	test_assert(r.done == 1);		/* the answer came before the call returned */
	return r;
}

static Reply
get_meta(ProtobufCAsyncSvc *svc, const char *name, unsigned n)
{
	Cfgtest__Key k = key_of(name, n);
	Reply r;

	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__get_meta(svc, &k, on_meta, &r);
	test_assert(r.done == 1);
	return r;
}

/* version and expected: 0 for none */
static Reply
set_with(ProtobufCAsyncSvc *svc, const char *name, unsigned n, const char *text, int num, uint64_t version, int has_expected,
	 uint64_t expected)
{
	Cfgtest__Key k = key_of(name, n);
	Cfgtest__Value v = CFGTEST__VALUE__INIT;
	Cfgtest__SettingsSetRequest req = CFGTEST__SETTINGS__SET_REQUEST__INIT;
	Reply r;

	v.text = (char *) text;
	v.has_num = 1;
	v.num = num;
	req.key = &k;
	req.value = &v;
	req.has_version = version != 0;
	req.version = version;
	req.has_expected_version = has_expected;
	req.expected_version = expected;
	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__set(svc, &req, on_reply, &r);
	test_assert(r.done == 1);
	return r;
}

static Reply
set(ProtobufCAsyncSvc *svc, const char *name, unsigned n, const char *text, int num)
{
	return set_with(svc, name, n, text, num, 0, 0, 0);
}

static Reply
del_with(ProtobufCAsyncSvc *svc, const char *name, unsigned n, uint64_t version, int has_expected, uint64_t expected)
{
	Cfgtest__Key k = key_of(name, n);
	Cfgtest__SettingsDeleteRequest req = CFGTEST__SETTINGS__DELETE_REQUEST__INIT;
	Reply r;

	req.key = &k;
	req.has_version = version != 0;
	req.version = version;
	req.has_expected_version = has_expected;
	req.expected_version = expected;
	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__delete(svc, &req, on_reply, &r);
	test_assert(r.done == 1);
	return r;
}

static Reply
del(ProtobufCAsyncSvc *svc, const char *name, unsigned n)
{
	return del_with(svc, name, n, 0, 0, 0);
}

static Reply
get_time(ProtobufCAsyncSvc *svc)
{
	ConfigServer__TimeRequest req = CONFIG_SERVER__TIME_REQUEST__INIT;
	Reply r;

	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__get_time(svc, &req, on_time, &r);
	test_assert(r.done == 1);
	return r;
}

/* ---- watching it ---- */

typedef struct {
	int n;
	uint64_t version[8];
	int deleted[8];
	char text[8][32];
	int ended;			/* its stream is finished */
	int code;			/* with this error */
} Watch;

static void
on_watch(const ProtobufCMessage *m, const ProtobufCError *e, void *d)
{
	Watch *w = d;

	test_assert(!w->ended);
	if (m != NULL) {
		const Cfgtest__SettingsEntry *entry = (const Cfgtest__SettingsEntry *) m;

		test_assert(w->n < 8);
		w->version[w->n] = entry->meta->version;
		w->deleted[w->n] = entry->meta->deleted;
		snprintf(w->text[w->n], 32, "%s", entry->value != NULL && entry->value->text != NULL ? entry->value->text : "");
		w->n++;
	} else {
		w->ended = 1;
		w->code = e != NULL ? e->code : 0;
	}
}

static ProtobufCPushStream *
watch(ProtobufCAsyncSvc *svc, const char *name, unsigned n, Watch *w)
{
	Cfgtest__Key k = key_of(name, n);
	ProtobufCPushStream *s = test_responses(&cfgtest__settings__entry__descriptor, on_watch, w);

	memset(w, 0, sizeof *w);
	cfgtest__settings__async_svc__watch(svc, &k, s);
	return s;
}

/* ---- tests ---- */

/* the size that a value of these fields has serialized: the text, and the number if it is small */
static uint32_t
value_size(const char *text, int num)
{
	Cfgtest__Value v = CFGTEST__VALUE__INIT;

	v.text = (char *) text;
	v.has_num = 1;
	v.num = num;
	return (uint32_t) protobuf_c_message_get_packed_size(&v.base);
}

static void
test_get_set(ProtobufCAsyncSvc *svc)
{
	Reply r;

	fake_now = 1000000;
	test_assert(get(svc, "volume", 1).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(get_meta(svc, "volume", 1).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(config_service_n_keys(svc) == 0);
	test_assert(get_time(svc).time_us == 1000000);

	/* a Set that gives no version is dated by the server's clock */
	r = set(svc, "volume", 1, "loud", 11);
	test_assert(r.code == 0 && r.has_meta && r.version == 1000000 && !r.deleted && !r.has_replaced);
	test_assert(r.size == value_size("loud", 11) && r.stored == 1000000);
	test_assert(config_service_n_keys(svc) == 1);
	r = get(svc, "volume", 1);
	test_assert(r.code == 0 && r.has_value && strcmp(r.text, "loud") == 0 && r.num == 11);
	test_assert(r.version == 1000000 && r.size == value_size("loud", 11));
	r = get_meta(svc, "volume", 1);
	test_assert(r.code == 0 && r.version == 1000000 && !r.deleted && r.size == value_size("loud", 11));

	/* another key (the same name, another n) is another key */
	test_assert(get(svc, "volume", 2).code == PROTOBUF_C_ERROR_NOT_FOUND);

	/* later, and what it replaced is told, with its own meta */
	fake_now = 2000000;
	r = set(svc, "volume", 1, "quiet", 3);
	test_assert(r.code == 0 && r.version == 2000000 && r.has_replaced);
	test_assert(r.replaced_version == 1000000 && strcmp(r.replaced_text, "loud") == 0 && !r.replaced_deleted);
	test_assert(config_service_n_keys(svc) == 1);

	/* a clock that goes back does not make a version go back: the next is one above the key's */
	fake_now = 500;
	r = set(svc, "volume", 1, "mid", 5);
	test_assert(r.code == 0 && r.version == 2000001 && r.stored == 500);	/* the time that this node stored it is the clock's */
	r = get(svc, "volume", 1);
	test_assert(strcmp(r.text, "mid") == 0 && r.version == 2000001);
	test_assert(get_time(svc).time_us == 500);

	/* many keys: the table grows, and finds them all */
	{
		char name[16];
		unsigned i;

		fake_now = 10000000;
		for (i = 0; i < 500; i++) {
			snprintf(name, sizeof name, "k%u", i);
			test_assert(set(svc, name, i, name, (int) i).code == 0);
		}
		test_assert(config_service_n_keys(svc) == 501);
		for (i = 0; i < 500; i++) {
			snprintf(name, sizeof name, "k%u", i);
			r = get(svc, name, i);
			test_assert(r.code == 0 && strcmp(r.text, name) == 0 && r.num == (int) i);
		}
	}
}

/* the order of writes, compare-and-set, deletes, and the limit on the clock */
static void
test_versions(ProtobufCAsyncSvc *svc)
{
	Reply r;

	fake_now = 1000000000;				/* 1000 seconds */

	/* a writer gives the version, and it is the one that is stored */
	r = set_with(svc, "k", 0, "b", 1, 5000000, 0, 0);
	test_assert(r.code == 0 && r.version == 5000000 && !r.has_replaced);

	/* an older one is refused, and the entry is not changed */
	r = set_with(svc, "k", 0, "z", 1, 4000000, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_ALREADY_EXISTS && strstr(r.msg, "5000000") != NULL);
	test_assert(strcmp(get(svc, "k", 0).text, "b") == 0);

	/* the same entry again succeeds, and replaces nothing */
	r = set_with(svc, "k", 0, "b", 1, 5000000, 0, 0);
	test_assert(r.code == 0 && r.version == 5000000 && !r.has_replaced);

	/* the same version: the greater bytes win, wherever they come from, in either order */
	r = set_with(svc, "k", 0, "c", 1, 5000000, 0, 0);
	test_assert(r.code == 0 && r.has_replaced && strcmp(r.replaced_text, "b") == 0);
	r = set_with(svc, "k", 0, "a", 1, 5000000, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	test_assert(strcmp(get(svc, "k", 0).text, "c") == 0);

	/* a delete beats a value of the same version, and a value does not bring the key back */
	r = del_with(svc, "k", 0, 5000000, 0, 0);
	test_assert(r.code == 0 && r.deleted && r.version == 5000000 && r.size == 0);
	test_assert(r.has_replaced && strcmp(r.replaced_text, "c") == 0);
	test_assert(get(svc, "k", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);			/* a deleted key is not found ... */
	r = get_meta(svc, "k", 0);
	test_assert(r.code == 0 && r.deleted && r.version == 5000000 && r.size == 0);	/* ... and has a tombstone */
	test_assert(config_service_n_keys(svc) == 0);
	r = set_with(svc, "k", 0, "d", 1, 5000000, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	r = set_with(svc, "k", 0, "d", 1, 4999999, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	test_assert(get(svc, "k", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	/* a newer value brings it back, and what it replaced is the tombstone */
	r = set_with(svc, "k", 0, "e", 1, 5000001, 0, 0);
	test_assert(r.code == 0 && r.has_replaced && r.replaced_deleted && r.replaced_version == 5000000);
	test_assert(strcmp(get(svc, "k", 0).text, "e") == 0 && config_service_n_keys(svc) == 1);
	/* deleting again, and a delete of a deleted key, that the server dates */
	r = del(svc, "k", 0);
	test_assert(r.code == 0 && r.version == 1000000000);
	test_assert(del(svc, "k", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(del(svc, "never", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	/* a delete with a version of a key that has no entry is a tombstone: it orders the writes that come after it */
	r = del_with(svc, "never", 0, 7000000, 0, 0);
	test_assert(r.code == 0 && r.deleted && !r.has_replaced);
	test_assert(get_meta(svc, "never", 0).deleted);
	test_assert(set_with(svc, "never", 0, "late", 1, 6000000, 0, 0).code == PROTOBUF_C_ERROR_ALREADY_EXISTS);

	/* compare-and-set */
	r = set_with(svc, "cas", 0, "one", 1, 0, 1, 0);			/* expected: no entry */
	test_assert(r.code == 0 && r.version == 1000000000);
	r = set_with(svc, "cas", 0, "two", 2, 0, 1, 0);			/* expected: no entry, but there is */
	test_assert(r.code == PROTOBUF_C_ERROR_FAILED_PRECONDITION && strstr(r.msg, "1000000000") != NULL);
	r = set_with(svc, "cas", 0, "two", 2, 0, 1, 12345);
	test_assert(r.code == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	r = set_with(svc, "cas", 0, "two", 2, 0, 1, 1000000000);
	test_assert(r.code == 0 && r.version == 1000000001 && strcmp(r.replaced_text, "one") == 0);	/* above the key's, though the clock has not moved */
	test_assert(del_with(svc, "cas", 0, 0, 1, 1000000000).code == PROTOBUF_C_ERROR_FAILED_PRECONDITION);
	test_assert(del_with(svc, "cas", 0, 0, 1, 1000000001).code == 0);

	/* the limit on the clock: 5 minutes ahead is too far, and a version of 0 is no version */
	r = set_with(svc, "skew", 0, "x", 1, fake_now + 301ull * 1000000, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_OUT_OF_RANGE);
	test_assert(get_meta(svc, "skew", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);		/* nothing was made */
	r = set_with(svc, "skew", 0, "x", 1, fake_now + 299ull * 1000000, 0, 0);
	test_assert(r.code == 0);
	r = del_with(svc, "skew2", 0, fake_now + 400ull * 1000000, 0, 0);
	test_assert(r.code == PROTOBUF_C_ERROR_OUT_OF_RANGE);
}

static void
test_watch(ProtobufCAsyncSvc *svc)
{
	Watch on_key, on_same, on_absent, on_other;
	Watch late;				/* its stream is finished by a later call: it must outlive this block */
	ProtobufCPushStream *s_key, *s_same, *s_absent, *s_other;
	Reply r;

	fake_now = 1000;
	set(svc, "color", 0, "red", 1);					/* version 1000 */

	/* a watcher is given the entry that the key has, and then each change */
	s_key = watch(svc, "color", 0, &on_key);
	test_assert(on_key.n == 1 && strcmp(on_key.text[0], "red") == 0 && on_key.version[0] == 1000 && !on_key.deleted[0]);
	s_same = watch(svc, "color", 0, &on_same);			/* two on one key */
	test_assert(on_same.n == 1);
	s_absent = watch(svc, "shape", 0, &on_absent);			/* a key that has no entry yet: nothing */
	test_assert(on_absent.n == 0 && !on_absent.ended);
	s_other = watch(svc, "color", 1, &on_other);			/* another key */
	test_assert(on_other.n == 0);
	test_assert(config_service_n_watchers(svc) == 4);

	fake_now = 2000;
	r = set(svc, "color", 0, "green", 2);
	test_assert(r.code == 0 && strcmp(r.replaced_text, "red") == 0);
	test_assert(on_key.n == 2 && strcmp(on_key.text[1], "green") == 0 && on_key.version[1] == 2000);
	test_assert(on_same.n == 2 && on_absent.n == 0 && on_other.n == 0);

	/* the same entry again, or a write that is refused, is not a change */
	test_assert(set_with(svc, "color", 0, "green", 2, 2000, 0, 0).code == 0);
	test_assert(set_with(svc, "color", 0, "stale", 2, 1500, 0, 0).code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	test_assert(on_key.n == 2 && on_same.n == 2);

	/* a delete is an entry that is deleted, with no value */
	fake_now = 3000;
	test_assert(del(svc, "color", 0).code == 0);
	test_assert(on_key.n == 3 && on_key.deleted[2] && on_key.version[2] == 3000 && on_key.text[2][0] == 0);
	test_assert(on_same.n == 3);

	/* a watcher that comes now is given the tombstone: it says that the key was deleted */
	{
		ProtobufCPushStream *sl = watch(svc, "color", 0, &late);

		test_assert(late.n == 1 && late.deleted[0] && late.version[0] == 3000);
		(void) sl;
		set(svc, "color", 0, "back", 4);
		test_assert(late.n == 2 && !late.deleted[1] && strcmp(late.text[1], "back") == 0);
		protobuf_c_push_stream_cancel(sl);
		test_assert(config_service_n_watchers(svc) == 4);
	}
	test_assert(on_key.n == 4 && strcmp(on_key.text[3], "back") == 0);

	/* a key that had no entry: the first one is told */
	set(svc, "shape", 0, "round", 1);
	test_assert(on_absent.n == 1 && strcmp(on_absent.text[0], "round") == 0);

	/* one caller goes away: it is not told of what comes, its stream is finished at the next call (with CANCELLED), and
	 * the other watcher of the key carries on */
	protobuf_c_push_stream_cancel(s_key);
	test_assert(config_service_n_watchers(svc) == 3);
	test_assert(!on_key.ended);				/* not finished from inside its own cancel() */
	set(svc, "color", 0, "blue", 5);
	test_assert(on_key.ended && on_key.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(on_key.n == 4);				/* it was not given "blue" */
	test_assert(on_same.n == 5 && strcmp(on_same.text[4], "blue") == 0);

	/* the service is destroyed with watchers: they are told, and every stream is finished once */
	test_assert(!on_same.ended && !on_absent.ended && !on_other.ended);
	(void) s_same;
	(void) s_absent;
	(void) s_other;
	protobuf_c_async_svc_destroy(svc);
	test_assert(on_same.ended && on_same.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(on_absent.ended && on_absent.code == PROTOBUF_C_ERROR_UNAVAILABLE);
	test_assert(on_other.ended && on_other.code == PROTOBUF_C_ERROR_UNAVAILABLE);
}

/* a caller that goes away before the service is called again, and then the service is destroyed */
static void
test_cancel_then_destroy(ProtobufCAsyncSvc *svc)
{
	Watch w;
	ProtobufCPushStream *s = watch(svc, "x", 0, &w);

	protobuf_c_push_stream_cancel(s);
	protobuf_c_async_svc_destroy(svc);
	test_assert(w.ended && w.code == PROTOBUF_C_ERROR_CANCELLED);
}

static void
test_unknown_method(ProtobufCAsyncSvc *svc)
{
	Cfgtest__Key k = key_of("a", 0);
	Reply r;
	ProtobufCAsyncInvokeData data;

	memset(&r, 0, sizeof r);
	memset(&data, 0, sizeof data);
	data.struct_size = sizeof data;
	data.method_index = 9;
	data.input = &k.base;
	data.closure = (ProtobufCAsyncSvcClosure) on_entry;
	data.closure_data = &r;
	svc->invoke(svc, &data);
	test_assert(r.done == 1 && r.code == PROTOBUF_C_ERROR_UNIMPLEMENTED);
}

/* ---- what is not a config service ---- */

static void
expect_refused(const ProtobufCSvcDescriptor *d, const char *what)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;

	test_assert(config_service_implement(d, NULL, &error) == NULL);
	test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && error.message != NULL);
	if (what != NULL && strstr(error.message, what) == NULL) {
		fprintf(stderr, "wanted \"%s\" in \"%s\"\n", what, error.message);
		test_assert(0);
	}
	protobuf_c_error_clear(&error);
	test_assert(config_service_implement(d, NULL, NULL) == NULL);	/* the error is optional */
}

/* the methods: Get, GetMeta, Set, Delete, Watch, GetTime */
enum { M_GET, M_GET_META, M_SET, M_DELETE, M_WATCH, M_GET_TIME };

static void
test_bad_descriptors(void)
{
	ProtobufCSvcMethodDescriptor methods[6];
	ProtobufCSvcDescriptor d;
	ProtobufCSvcMethodDescriptor orig[6];
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *svc;

	memcpy(orig, SVC.methods, sizeof orig);
	d = SVC;

	/* it is one, as it stands */
	svc = config_service_implement(&SVC, NULL, &error);
	test_assert(svc != NULL && error.code == PROTOBUF_C_ERROR_OK);
	protobuf_c_async_svc_destroy(svc);

	expect_refused(NULL, "not a service");
	d.magic = 0;
	expect_refused(&d, "not a service");
	d = SVC;
	d.n_methods = 5;
	expect_refused(&d, "has 5 methods");
	d = SVC;
	d.methods = methods;

	/* a method of another name */
	memcpy(methods, orig, sizeof methods);
	methods[M_GET].name = "Fetch";
	expect_refused(&d, "must have the methods");

	/* the kinds of the methods */
	memcpy(methods, orig, sizeof methods);
	methods[M_GET].flags = PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING;
	expect_refused(&d, "Get must not stream");
	memcpy(methods, orig, sizeof methods);
	methods[M_WATCH].flags = 0;
	expect_refused(&d, "Watch must return a stream");
	memcpy(methods, orig, sizeof methods);
	methods[M_WATCH].flags |= PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING;
	expect_refused(&d, "Watch must return a stream");
	memcpy(methods, orig, sizeof methods);
	methods[M_SET].flags = PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING;
	expect_refused(&d, "Set must not stream");

	/* the types that the methods must agree on */
	memcpy(methods, orig, sizeof methods);
	methods[M_WATCH].input = &cfgtest__value__descriptor;
	expect_refused(&d, "what gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_WATCH].output = &cfgtest__key__descriptor;
	expect_refused(&d, "what gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_GET_META].output = &cfgtest__value__descriptor;
	expect_refused(&d, "what gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_DELETE].output = &cfgtest__key__descriptor;
	expect_refused(&d, "what gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_GET_TIME].input = &cfgtest__key__descriptor;
	expect_refused(&d, "what gen-services.py writes");

	/* the shapes of the messages */
	memcpy(methods, orig, sizeof methods);
	methods[M_SET].input = &cfgtest__key__descriptor;	/* two fields, not four */
	expect_refused(&d, "the fields that gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_DELETE].input = &cfgtest__key__descriptor;
	expect_refused(&d, "the fields that gen-services.py writes");
	memcpy(methods, orig, sizeof methods);
	methods[M_GET].output = &cfgtest__value__descriptor;		/* an Entry has to have a meta */
	methods[M_WATCH].output = &cfgtest__value__descriptor;
	expect_refused(&d, "has no field \"meta\"");
	memcpy(methods, orig, sizeof methods);
	methods[M_SET].output = &cfgtest__key__descriptor;		/* a reply of two fields that are not meta and replaced */
	methods[M_DELETE].output = &cfgtest__key__descriptor;
	expect_refused(&d, "has no field \"meta\"");
}

/* ---- persistence ---- */

static char tmpdir[256];

static void
make_tmpdir(void)
{
	snprintf(tmpdir, sizeof tmpdir, "/tmp/config-service-test-XXXXXX");
	test_assert(mkdtemp(tmpdir) != NULL);
}

static void
remove_dir(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;

	if (d == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		char path[600];

		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
			continue;
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		unlink(path);
	}
	closedir(d);
	rmdir(dir);
}

/* what is in the file, or -1 */
static ssize_t
slurp(const char *path, uint8_t *buf, size_t size)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, size);
	close(fd);
	return n;
}

static int
count_files(const char *dir, const char *prefix)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	test_assert(d != NULL);
	while ((e = readdir(d)) != NULL)
		if (strncmp(e->d_name, prefix, strlen(prefix)) == 0 && strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
			n++;
	closedir(d);
	return n;
}

/* a name for a key that you can read: "<name>_<n>" */
static char *
readable_name(const ProtobufCMessage *key, void *data)
{
	const Cfgtest__Key *k = (const Cfgtest__Key *) key;
	char *s = malloc(strlen(k->name != NULL ? k->name : "") + 32);

	test_assert(data == &tmpdir);			/* the data that was given */
	sprintf(s, "%s_%u", k->name != NULL ? k->name : "", k->n);
	return s;
}

static char *
name_that_is_a_path(const ProtobufCMessage *key, void *data)
{
	(void) key;
	(void) data;
	return strdup("../escape");
}

static char *
name_that_is_hidden(const ProtobufCMessage *key, void *data)
{
	(void) key;
	(void) data;
	return strdup(".hidden");
}

static char *
no_name(const ProtobufCMessage *key, void *data)
{
	(void) key;
	(void) data;
	return NULL;
}

/* the file at `path` as an Entry (to free_unpacked), or NULL */
static Cfgtest__SettingsEntry *
read_entry_file(const char *path)
{
	uint8_t buf[512];
	ssize_t n = slurp(path, buf, sizeof buf);

	if (n < 0)
		return NULL;
	return (Cfgtest__SettingsEntry *) protobuf_c_message_unpack(&cfgtest__settings__entry__descriptor, NULL, (size_t) n, buf);
}

static void
test_persistence(void)
{
	ConfigServiceOptions o = CONFIG_SERVICE_OPTIONS_INIT;
	ProtobufCAsyncSvc *svc;
	Reply r;
	Watch w;
	char path[600], dir[400];
	Cfgtest__SettingsEntry *entry;

	make_tmpdir();
	snprintf(dir, sizeof dir, "%s/values", tmpdir);		/* made by the service */
	o.directory = dir;

	/* an entry is a file, named for its key in base64, that holds the table's Entry and nothing else */
	fake_now = 7000000;
	svc = new_service(&o);
	{
		Cfgtest__Key k = CFGTEST__KEY__INIT;			/* {name: "a"}: the bytes 0a 01 61 */
		Cfgtest__Value value = CFGTEST__VALUE__INIT;
		Cfgtest__SettingsSetRequest req = CFGTEST__SETTINGS__SET_REQUEST__INIT;
		Reply r2;

		k.name = "a";
		value.text = "hello";
		value.has_num = 1;
		value.num = 7;
		req.key = &k;
		req.value = &value;
		memset(&r2, 0, sizeof r2);
		cfgtest__settings__async_svc__set(svc, &req, on_reply, &r2);
		test_assert(r2.done == 1 && r2.code == 0 && r2.version == 7000000);
		snprintf(path, sizeof path, "%s/CgFh", dir);		/* base64url of 0a 01 61 */
		entry = read_entry_file(path);
		test_assert(entry != NULL && entry->meta != NULL && entry->value != NULL);
		test_assert(entry->meta->version == 7000000 && !entry->meta->deleted && entry->meta->stored_time_us == 7000000);
		test_assert(entry->meta->value_size == value_size("hello", 7));
		test_assert(strcmp(entry->value->text, "hello") == 0 && entry->value->num == 7);
		protobuf_c_message_free_unpacked(&entry->base, NULL);
	}
	test_assert(count_files(dir, ".tmp") == 0);			/* no temporary file is left */
	fake_now = 7000100;
	test_assert(set(svc, "b", 2, "world", 9).code == 0);
	test_assert(count_files(dir, "") == 2);
	protobuf_c_async_svc_destroy(svc);

	/* a service that starts again has the entries, read when a key is first used: with their versions, and the time that this node stored them */
	fake_now = 8000000;
	svc = new_service(&o);
	test_assert(config_service_n_keys(svc) == 0);
	r = get(svc, "b", 2);
	test_assert(r.code == 0 && strcmp(r.text, "world") == 0 && r.num == 9 && r.version == 7000100 && r.stored == 7000100);
	test_assert(config_service_n_keys(svc) == 1);
	test_assert(get(svc, "nothing", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(get_meta(svc, "nothing", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(count_files(dir, "") == 2);				/* a Get makes no file */

	/* a watcher is given what the file held, and Set answers with it */
	{
		ProtobufCPushStream *s = watch(svc, "b", 2, &w);

		test_assert(w.n == 1 && strcmp(w.text[0], "world") == 0 && w.version[0] == 7000100);
		(void) s;
		r = set_with(svc, "b", 2, "world", 9, 7000100, 0, 0);		/* the same entry: nothing changes */
		test_assert(r.code == 0 && !r.has_replaced && w.n == 1);
		r = set(svc, "b", 2, "hi", 1);
		test_assert(r.code == 0 && r.has_replaced && strcmp(r.replaced_text, "world") == 0 && r.version == 8000000);
		test_assert(w.n == 2 && strcmp(w.text[1], "hi") == 0);
	}

	/* a delete is a tombstone, in a file, which keeps ordering the writes after a restart */
	fake_now = 9000000;
	test_assert(del(svc, "b", 2).code == 0);
	protobuf_c_async_svc_destroy(svc);
	svc = new_service(&o);
	r = get_meta(svc, "b", 2);
	test_assert(r.code == 0 && r.deleted && r.version == 9000000 && r.size == 0);
	test_assert(get(svc, "b", 2).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(set_with(svc, "b", 2, "old", 1, 8500000, 0, 0).code == PROTOBUF_C_ERROR_ALREADY_EXISTS);
	test_assert(set_with(svc, "b", 2, "new", 1, 9000001, 0, 0).code == 0);
	protobuf_c_async_svc_destroy(svc);

	/* the names of files can be the program's */
	o.key_to_filename = readable_name;
	o.key_to_filename_data = &tmpdir;
	svc = new_service(&o);
	test_assert(set(svc, "x", 3, "readable", 1).code == 0);
	snprintf(path, sizeof path, "%s/x_3", dir);
	entry = read_entry_file(path);
	test_assert(entry != NULL && strcmp(entry->value->text, "readable") == 0);
	protobuf_c_message_free_unpacked(&entry->base, NULL);
	protobuf_c_async_svc_destroy(svc);
	svc = new_service(&o);
	r = get(svc, "x", 3);
	test_assert(r.code == 0 && strcmp(r.text, "readable") == 0);
	test_assert(get(svc, "x", 4).code == PROTOBUF_C_ERROR_NOT_FOUND);

	/* a file that is not an entry (not a file at all, or the old format: a value by itself): Get and Watch say so, and Set replaces it */
	{
		static const char *const bad[] = { "\xff\xff\xff", "\x0a\x01x" };
		size_t i;
		ProtobufCPushStream *s;

		for (i = 0; i < 2; i++) {
			char name[32];
			int fd;

			snprintf(name, sizeof name, "bad%zu", i);
			snprintf(path, sizeof path, "%s/%s_1", dir, name);
			fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			test_assert(fd >= 0 && write(fd, bad[i], strlen(bad[i])) == (ssize_t) strlen(bad[i]));
			close(fd);
			test_assert(get(svc, name, 1).code == PROTOBUF_C_ERROR_DATA_LOSS);
			test_assert(get_meta(svc, name, 1).code == PROTOBUF_C_ERROR_DATA_LOSS);
			s = watch(svc, name, 1, &w);
			(void) s;
			test_assert(w.ended && w.code == PROTOBUF_C_ERROR_DATA_LOSS);
			r = set(svc, name, 1, "fixed", 1);
			test_assert(r.code == 0 && !r.has_replaced);
			r = get(svc, name, 1);
			test_assert(r.code == 0 && strcmp(r.text, "fixed") == 0);
		}
	}

	/* a name that cannot be a file's is refused, and nothing is made */
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = name_that_is_a_path;
	svc = new_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(get(svc, "p", 0).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = name_that_is_hidden;
	svc = new_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = no_name;
	svc = new_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(config_service_n_keys(svc) == 0);
	protobuf_c_async_svc_destroy(svc);
	snprintf(path, sizeof path, "%s/../escape", dir);
	test_assert(access(path, F_OK) != 0);

	/* the default name of a key of 200 bytes does not fit in a file name */
	o.key_to_filename = NULL;
	svc = new_service(&o);
	{
		char big[201];

		memset(big, 'k', 200);
		big[200] = 0;
		test_assert(set(svc, big, 0, "v", 1).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		test_assert(get(svc, big, 0).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
		memset(big, 'k', 150);	/* and one of 150 does */
		big[150] = 0;
		test_assert(set(svc, big, 0, "v", 1).code == 0);
	}

	/* a write that cannot be stored is not made (a directory that is read-only: not for root, who can write anywhere) */
	if (geteuid() != 0) {
		fake_now = 20000000;
		test_assert(set(svc, "kept", 0, "before", 1).code == 0);
		test_assert(chmod(dir, 0500) == 0);
		fake_now = 21000000;
		r = set(svc, "kept", 0, "after", 2);
		test_assert(r.code == PROTOBUF_C_ERROR_INTERNAL);
		r = del(svc, "kept", 0);
		test_assert(r.code == PROTOBUF_C_ERROR_INTERNAL);
		chmod(dir, 0700);
		r = get(svc, "kept", 0);
		test_assert(r.code == 0 && strcmp(r.text, "before") == 0 && r.version == 20000000);		/* as it was */
		test_assert(count_files(dir, ".tmp") == 0);
	}
	protobuf_c_async_svc_destroy(svc);

	/* directories that cannot be used */
	{
		ProtobufCError error = PROTOBUF_C_ERROR_INIT;
		ConfigServiceOptions bad = CONFIG_SERVICE_OPTIONS_INIT;
		char name[600];

		snprintf(name, sizeof name, "%s/CgFh", dir);			/* a file */
		bad.directory = name;
		test_assert(config_service_implement(&SVC, &bad, &error) == NULL);
		test_assert(error.code == PROTOBUF_C_ERROR_INVALID_ARGUMENT && strstr(error.message, "not a directory") != NULL);
		protobuf_c_error_clear(&error);
		snprintf(name, sizeof name, "%s/no/such/parent", tmpdir);
		test_assert(config_service_implement(&SVC, &bad, &error) == NULL);
		test_assert(strstr(error.message, "cannot use the directory") != NULL);
		protobuf_c_error_clear(&error);
		bad.directory = "";
		test_assert(config_service_implement(&SVC, &bad, &error) == NULL);
		protobuf_c_error_clear(&error);
	}
	remove_dir(dir);
	remove_dir(tmpdir);
}

int
main(void)
{
	ProtobufCAsyncSvc *svc;

	svc = new_service(NULL);
	test_assert(svc->descriptor == &SVC);
	test_get_set(svc);
	test_unknown_method(svc);
	protobuf_c_async_svc_destroy(svc);

	svc = new_service(NULL);
	test_versions(svc);
	protobuf_c_async_svc_destroy(svc);

	svc = new_service(NULL);
	test_watch(svc);			/* destroys it */

	svc = new_service(NULL);
	test_cancel_then_destroy(svc);

	test_bad_descriptors();
	test_persistence();
	puts("config-service: ok");
	return 0;
}
