/*
 * config_service_implement() (examples/config-server/config-service.h): the service of a table
 * from keys to values that gen-services.py makes the .proto of, called in-process through
 * the generated helpers. Get, Set and Watch; the watchers of one key and of another;
 * a caller that goes away; the service being destroyed with watchers; and the descriptors
 * that are not a config service.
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

/* ---- calling it ---- */

typedef struct {
	int done;
	int code;			/* of the error, if any */
	int has_value;
	char text[32];
	int num;
	int n_replies;
} Reply;

static void
take_value(Reply *r, const Cfgtest__Value *v)
{
	r->has_value = v != NULL;
	r->n_replies++;
	if (v != NULL) {
		snprintf(r->text, sizeof r->text, "%s", v->text != NULL ? v->text : "");
		r->num = v->num;
	}
}

static void
on_get(const Cfgtest__Value *v, const ProtobufCError *e, void *d)
{
	Reply *r = d;

	r->done++;
	r->code = e != NULL ? e->code : 0;
	take_value(r, v);
}

/* what Set answers: the value that it replaced, or none */
static void
on_set(const Cfgtest__SettingsOptionalValue *ov, const ProtobufCError *e, void *d)
{
	Reply *r = d;

	r->done++;
	r->code = e != NULL ? e->code : 0;
	take_value(r, ov != NULL ? ov->value : NULL);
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
	cfgtest__settings__async_svc__get(svc, &k, on_get, &r);
	test_assert(r.done == 1);		/* the answer came before the call returned */
	return r;
}

static Reply
set(ProtobufCAsyncSvc *svc, const char *name, unsigned n, const char *text, int num)
{
	Cfgtest__Key k = key_of(name, n);
	Cfgtest__Value v = CFGTEST__VALUE__INIT;
	Cfgtest__SettingsKeyValue kv = CFGTEST__SETTINGS__KEY_VALUE__INIT;
	Reply r;

	v.text = (char *) text;
	v.has_num = 1;
	v.num = num;
	kv.key = &k;
	kv.value = &v;
	memset(&r, 0, sizeof r);
	cfgtest__settings__async_svc__set(svc, &kv, on_set, &r);
	test_assert(r.done == 1);
	return r;
}

/* ---- watching it ---- */

typedef struct {
	char texts[8][32];
	int n;
	int ended;			/* its stream is finished */
	int code;			/* with this error */
} Watch;

static void
on_watch(const ProtobufCMessage *m, const ProtobufCError *e, void *d)
{
	Watch *w = d;

	test_assert(!w->ended);
	if (m != NULL) {
		const Cfgtest__Value *v = (const Cfgtest__Value *) m;

		test_assert(w->n < 8);
		snprintf(w->texts[w->n++], 32, "%s", v->text != NULL ? v->text : "");
	} else {
		w->ended = 1;
		w->code = e != NULL ? e->code : 0;
	}
}

static ProtobufCPushStream *
watch(ProtobufCAsyncSvc *svc, const char *name, unsigned n, Watch *w)
{
	Cfgtest__Key k = key_of(name, n);
	ProtobufCPushStream *s = test_responses(&cfgtest__value__descriptor, on_watch, w);

	memset(w, 0, sizeof *w);
	cfgtest__settings__async_svc__watch(svc, &k, s);
	return s;
}

/* ---- tests ---- */

static void
test_get_set(ProtobufCAsyncSvc *svc)
{
	Reply r = get(svc, "volume", 1);

	test_assert(r.code == PROTOBUF_C_ERROR_NOT_FOUND && !r.has_value);
	test_assert(config_service_n_keys(svc) == 0);

	r = set(svc, "volume", 1, "loud", 11);
	test_assert(r.code == 0 && !r.has_value);		/* it replaced nothing */
	test_assert(config_service_n_keys(svc) == 1);
	r = get(svc, "volume", 1);
	test_assert(r.code == 0 && r.has_value && strcmp(r.text, "loud") == 0 && r.num == 11);

	/* another key (the same name, another n) is another key */
	test_assert(get(svc, "volume", 2).code == PROTOBUF_C_ERROR_NOT_FOUND);

	r = set(svc, "volume", 1, "quiet", 3);
	test_assert(r.code == 0 && r.has_value && strcmp(r.text, "loud") == 0 && r.num == 11);	/* what it replaced */
	r = get(svc, "volume", 1);
	test_assert(strcmp(r.text, "quiet") == 0 && r.num == 3);
	test_assert(config_service_n_keys(svc) == 1);

	/* many keys: the table grows, and finds them all */
	{
		char name[16];
		unsigned i;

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

static void
test_watch(ProtobufCAsyncSvc *svc)
{
	Watch on_key, on_same, on_absent, on_other;
	ProtobufCPushStream *s_key, *s_same, *s_absent, *s_other;
	Reply r;

	set(svc, "color", 0, "red", 1);

	/* a watcher is told of the value that the key has, and then of each that it is given */
	s_key = watch(svc, "color", 0, &on_key);
	test_assert(on_key.n == 1 && strcmp(on_key.texts[0], "red") == 0);
	s_same = watch(svc, "color", 0, &on_same);			/* two on one key */
	test_assert(on_same.n == 1);
	s_absent = watch(svc, "shape", 0, &on_absent);			/* a key that has no value yet */
	test_assert(on_absent.n == 0 && !on_absent.ended);
	s_other = watch(svc, "color", 1, &on_other);			/* another key */
	test_assert(on_other.n == 0);
	test_assert(config_service_n_watchers(svc) == 4);

	r = set(svc, "color", 0, "green", 2);
	test_assert(r.code == 0 && strcmp(r.text, "red") == 0);
	test_assert(on_key.n == 2 && strcmp(on_key.texts[1], "green") == 0);
	test_assert(on_same.n == 2 && strcmp(on_same.texts[1], "green") == 0);
	test_assert(on_absent.n == 0 && on_other.n == 0);

	/* setting what is there already is not a change */
	r = set(svc, "color", 0, "green", 2);
	test_assert(r.code == 0 && r.has_value && strcmp(r.text, "green") == 0);
	test_assert(on_key.n == 2 && on_same.n == 2);

	/* a value for the key that had none */
	set(svc, "shape", 0, "round", 1);
	test_assert(on_absent.n == 1 && strcmp(on_absent.texts[0], "round") == 0);
	test_assert(config_service_n_keys(svc) >= 2);

	/* one caller goes away: it is not told of what comes, its stream is finished at the next call
	 * (with CANCELLED), and the other watcher of the key carries on */
	protobuf_c_push_stream_cancel(s_key);
	test_assert(config_service_n_watchers(svc) == 3);
	test_assert(!on_key.ended);				/* not finished from inside its own cancel() */
	set(svc, "color", 0, "blue", 3);
	test_assert(on_key.ended && on_key.code == PROTOBUF_C_ERROR_CANCELLED);
	test_assert(on_key.n == 2);				/* it was not given "blue" */
	test_assert(on_same.n == 3 && strcmp(on_same.texts[2], "blue") == 0);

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
	data.closure = (ProtobufCAsyncSvcClosure) on_get;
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

static void
test_bad_descriptors(void)
{
	ProtobufCSvcMethodDescriptor methods[3];
	ProtobufCSvcDescriptor d;
	ProtobufCSvcMethodDescriptor orig[3];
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

	d.n_methods = 2;
	expect_refused(&d, "has 2 methods");
	d = SVC;

	/* a method of another name */
	memcpy(methods, orig, sizeof methods);
	methods[0].name = "Fetch";
	d.methods = methods;
	expect_refused(&d, "\"Fetch\"");

	/* a method twice, another not at all */
	memcpy(methods, orig, sizeof methods);
	methods[1].name = methods[0].name;
	expect_refused(&d, NULL);

	/* the kinds of the methods */
	memcpy(methods, orig, sizeof methods);
	methods[0].flags = PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING;
	expect_refused(&d, "Get must not stream");
	memcpy(methods, orig, sizeof methods);
	methods[1].flags = 0;
	expect_refused(&d, "Watch must return a stream");
	memcpy(methods, orig, sizeof methods);
	methods[1].flags |= PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING;
	expect_refused(&d, "Watch must return a stream");
	memcpy(methods, orig, sizeof methods);
	methods[2].flags = PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING;
	expect_refused(&d, "Set must not stream");

	/* the types of the methods that must agree */
	memcpy(methods, orig, sizeof methods);
	methods[1].input = &cfgtest__value__descriptor;
	expect_refused(&d, "Watch must take the key");
	memcpy(methods, orig, sizeof methods);
	methods[1].output = &cfgtest__key__descriptor;
	expect_refused(&d, "Watch must take the key");
	memcpy(methods, orig, sizeof methods);
	methods[2].input = &cfgtest__key__descriptor;		/* two fields, but not key and value */
	expect_refused(&d, "no field \"key\"");
	memcpy(methods, orig, sizeof methods);
	methods[2].output = &cfgtest__value__descriptor;	/* two fields, not one */
	expect_refused(&d, "Set must take");
	memcpy(methods, orig, sizeof methods);
	methods[0].output = &cfgtest__key__descriptor;		/* Get returns another type than Set's value */
	methods[1].output = &cfgtest__key__descriptor;
	expect_refused(&d, "must be required");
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

static ProtobufCAsyncSvc *
open_service(const ConfigServiceOptions *o)
{
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *svc = config_service_implement(&SVC, o, &error);

	if (svc == NULL)
		fprintf(stderr, "config_service_implement: %s\n", error.message != NULL ? error.message : "?");
	test_assert(svc != NULL);
	return svc;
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

static void
test_persistence(void)
{
	ConfigServiceOptions o = CONFIG_SERVICE_OPTIONS_INIT;
	ProtobufCAsyncSvc *svc;
	Reply r;
	Watch w;
	char path[600], dir[400];
	uint8_t file[64], want[64];
	Cfgtest__Value v = CFGTEST__VALUE__INIT;
	size_t want_len;

	make_tmpdir();
	snprintf(dir, sizeof dir, "%s/values", tmpdir);		/* made by the service */
	o.directory = dir;

	/* a value is a file, named for its key in base64, that holds it and nothing else */
	svc = open_service(&o);
	test_assert(set(svc, "a", 0, "hello", 7).code == 0);
	{
		/* the key {name: "a"} has no n: Set with a key of that form, in the helper's other shape */
		Cfgtest__Key k = CFGTEST__KEY__INIT;
		Cfgtest__Value value = CFGTEST__VALUE__INIT;
		Cfgtest__SettingsKeyValue kv = CFGTEST__SETTINGS__KEY_VALUE__INIT;
		Reply r2;

		k.name = "a";
		value.text = "hello";
		value.has_num = 1;
		value.num = 7;
		kv.key = &k;
		kv.value = &value;
		memset(&r2, 0, sizeof r2);
		cfgtest__settings__async_svc__set(svc, &kv, on_set, &r2);
		test_assert(r2.done == 1 && r2.code == 0);
		snprintf(path, sizeof path, "%s/CgFh", dir);	/* base64url of 0a 01 61 */
		want_len = protobuf_c_message_get_packed_size(&value.base);
		protobuf_c_message_pack(&value.base, want);
		test_assert(slurp(path, file, sizeof file) == (ssize_t) want_len && memcmp(file, want, want_len) == 0);
	}
	test_assert(count_files(dir, ".tmp") == 0);			/* no temporary file is left */
	test_assert(set(svc, "b", 2, "world", 9).code == 0);
	test_assert(count_files(dir, "") == 3);				/* a's two keys, and b */
	protobuf_c_async_svc_destroy(svc);

	/* a service that starts again has the values, read when a key is first used */
	svc = open_service(&o);
	test_assert(config_service_n_keys(svc) == 0);
	r = get(svc, "b", 2);
	test_assert(r.code == 0 && strcmp(r.text, "world") == 0 && r.num == 9);
	test_assert(config_service_n_keys(svc) == 1);
	test_assert(get(svc, "nothing", 0).code == PROTOBUF_C_ERROR_NOT_FOUND);
	test_assert(config_service_n_keys(svc) == 1);
	test_assert(count_files(dir, "") == 3);				/* a Get makes no file */

	/* a watcher is given what the file held */
	{
		ProtobufCPushStream *s = watch(svc, "a", 0, &w);

		test_assert(w.n == 1 && strcmp(w.texts[0], "hello") == 0);
		(void) s;
		/* Set answers with what the file held, and is a change only if it differs from it */
		r = set(svc, "a", 0, "hello", 7);
		test_assert(r.code == 0 && r.has_value && strcmp(r.text, "hello") == 0);
		test_assert(w.n == 1);
		r = set(svc, "a", 0, "hi", 7);
		test_assert(r.has_value && strcmp(r.text, "hello") == 0 && w.n == 2 && strcmp(w.texts[1], "hi") == 0);
	}
	protobuf_c_async_svc_destroy(svc);

	/* the names of files can be the program's */
	o.key_to_filename = readable_name;
	o.key_to_filename_data = &tmpdir;
	svc = open_service(&o);
	test_assert(set(svc, "x", 3, "readable", 1).code == 0);
	snprintf(path, sizeof path, "%s/x_3", dir);
	v.text = "readable";
	v.has_num = 1;
	v.num = 1;
	want_len = protobuf_c_message_get_packed_size(&v.base);
	protobuf_c_message_pack(&v.base, want);
	test_assert(slurp(path, file, sizeof file) == (ssize_t) want_len && memcmp(file, want, want_len) == 0);
	protobuf_c_async_svc_destroy(svc);
	svc = open_service(&o);
	r = get(svc, "x", 3);
	test_assert(r.code == 0 && strcmp(r.text, "readable") == 0);
	test_assert(get(svc, "x", 4).code == PROTOBUF_C_ERROR_NOT_FOUND);

	/* a file that is not a value: Get and Watch say so, and Set replaces it */
	{
		int fd;
		ProtobufCPushStream *s;

		snprintf(path, sizeof path, "%s/bad_1", dir);
		fd = open(path, O_WRONLY | O_CREAT, 0644);
		test_assert(fd >= 0 && write(fd, "\xff\xff\xff", 3) == 3);
		close(fd);
		test_assert(get(svc, "bad", 1).code == PROTOBUF_C_ERROR_DATA_LOSS);
		s = watch(svc, "bad", 1, &w);
		(void) s;
		test_assert(w.ended && w.code == PROTOBUF_C_ERROR_DATA_LOSS);
		r = set(svc, "bad", 1, "fixed", 1);
		test_assert(r.code == 0 && !r.has_value);
		r = get(svc, "bad", 1);
		test_assert(r.code == 0 && strcmp(r.text, "fixed") == 0);
	}

	/* a name that cannot be a file's is refused, and nothing is made */
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = name_that_is_a_path;
	svc = open_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	test_assert(get(svc, "p", 0).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = name_that_is_hidden;
	svc = open_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INVALID_ARGUMENT);
	protobuf_c_async_svc_destroy(svc);
	o.key_to_filename = no_name;
	svc = open_service(&o);
	test_assert(set(svc, "p", 0, "v", 1).code == PROTOBUF_C_ERROR_INTERNAL);
	test_assert(config_service_n_keys(svc) == 0);
	protobuf_c_async_svc_destroy(svc);
	snprintf(path, sizeof path, "%s/../escape", dir);
	test_assert(access(path, F_OK) != 0);

	/* the default name of a key of 200 bytes does not fit in a file name */
	o.key_to_filename = NULL;
	svc = open_service(&o);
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

	/* a value that cannot be written is not stored (a directory that is read-only: not for root, who can write anywhere) */
	if (geteuid() != 0) {
		test_assert(set(svc, "kept", 0, "before", 1).code == 0);
		test_assert(chmod(dir, 0500) == 0);
		r = set(svc, "kept", 0, "after", 2);
		test_assert(r.code == PROTOBUF_C_ERROR_INTERNAL);
		chmod(dir, 0700);
		r = get(svc, "kept", 0);
		test_assert(r.code == 0 && strcmp(r.text, "before") == 0);		/* as it was */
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
	ProtobufCError error = PROTOBUF_C_ERROR_INIT;
	ProtobufCAsyncSvc *svc;

	svc = config_service_implement(&SVC, NULL, &error);
	test_assert(svc != NULL && svc->descriptor == &SVC);
	test_get_set(svc);
	test_unknown_method(svc);
	protobuf_c_async_svc_destroy(svc);

	svc = config_service_implement(&SVC, NULL, NULL);
	test_assert(svc != NULL);
	test_watch(svc);			/* destroys it */

	svc = config_service_implement(&SVC, NULL, NULL);
	test_assert(svc != NULL);
	test_cancel_then_destroy(svc);

	test_bad_descriptors();
	test_persistence();
	puts("config-service: ok");
	return 0;
}
