/*
 * Manifests: three .proto files (two of them in one package) compiled in one
 * run of protoc with the generator option manifest-tag=mt, which gives the run
 * mt-manifest.pb-c.[ch]: one manifest, mt__manifest, that lists the descriptors
 * of all the files.
 */

#include "t/test-assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mt-manifest.pb-c.h"
#include "mt-svc-manifest.pb-c.h"
#include <protobuf-c-grpc/protobuf-c-registry.h>
#include "t/manifest/a.pb-c.h"
#include "t/manifest/a.svc.pb-c.h"
#include "t/manifest/b.pb-c.h"
#include "t/manifest/sub/c.pb-c.h"

/* ---- an allocator that counts, and can be made to fail ---- */

typedef struct {
	long live, allocs, fail_after;
} Counter;

static void *
count_alloc(void *data, size_t size)
{
	Counter *c = data;

	if (c->fail_after >= 0 && c->allocs >= c->fail_after)
		return NULL;
	c->allocs++;
	c->live++;
	return malloc(size);
}

static void
count_free(void *data, void *p)
{
	Counter *c = data;

	if (p != NULL)
		c->live--;
	free(p);
}

static protobuf_c_boolean
count_message(const ProtobufCMessageDescriptor *d, void *data)
{
	(void) d;
	(*(int *) data)++;
	return 1;
}

static protobuf_c_boolean
count_enum(const ProtobufCEnumDescriptor *d, void *data)
{
	(void) d;
	(*(int *) data)++;
	return 1;
}

static protobuf_c_boolean
count_service(const ProtobufCSvcDescriptor *d, void *data)
{
	(void) d;
	(*(int *) data)++;
	return 1;
}

static void
counts(ProtobufCRegistry *reg, int *messages, int *enums, int *services)
{
	ProtobufCRegistryNamespace *root = protobuf_c_registry_root(reg);

	*messages = *enums = *services = 0;
	protobuf_c_registry_namespace_foreach_message(root, count_message, messages);
	protobuf_c_registry_namespace_foreach_enum(root, count_enum, enums);
	protobuf_c_registry_namespace_foreach_service(root, count_service, services);
}

/* ---- tests ---- */

/* The manifest of the run. */
static protobuf_c_boolean
register_all(ProtobufCRegistry *reg)
{
	return protobuf_c_registry_add_manifest(reg, &mt__manifest, &mt__svc_manifest);
}

/* The manifest of the run in two parts, as those of two libraries would be:
 * a.proto's descriptors, and the rest (b.proto's and sub/c.proto's). */
static ProtobufCManifest first_part, second_part;

static void
split_the_manifest(void)
{
	const ProtobufCManifest *m = &mt__manifest;

	memset(&first_part, 0, sizeof first_part);
	first_part.struct_size = sizeof first_part;
	first_part.n_messages = 4;
	first_part.messages = m->messages;
	first_part.n_enums = 2;
	first_part.enums = m->enums;
	memset(&second_part, 0, sizeof second_part);
	second_part.struct_size = sizeof second_part;
	second_part.n_messages = m->n_messages - 4;
	second_part.messages = m->messages + 4;
	second_part.n_enums = m->n_enums - 2;
	second_part.enums = m->enums + 2;
}

static void
test_the_manifest(void)
{
	const ProtobufCManifest *m = &mt__manifest;

	test_assert(m->struct_size == sizeof(ProtobufCManifest));

	/* the messages, file by file in the order of the command line (a, b,
	 * sub/c), each message before those in it */
	test_assert(m->n_messages == 7);
	test_assert(m->messages[0] == &mt__core__point__descriptor);
	test_assert(m->messages[1] == &mt__core__shape__descriptor);
	test_assert(m->messages[2] == &mt__core__shape__corner__descriptor);
	test_assert(strcmp(m->messages[3]->name, "mt.core.Shape.NamedEntry") == 0);
	test_assert(m->messages[4] == &mt__core__line__descriptor);
	test_assert(m->messages[5] == &mt__core__circle__descriptor);
	test_assert(m->messages[6] == &mt__extra__scene__descriptor);
	/* the enums likewise: a's own, then those nested in a's messages, then
	 * c's (b has none) */
	test_assert(m->n_enums == 3);
	test_assert(m->enums[0] == &mt__core__color__descriptor);
	test_assert(m->enums[1] == &mt__core__shape__kind__descriptor);
	test_assert(m->enums[2] == &mt__extra__mode__descriptor);
	/* the services are in the manifest of protoc-gen-c-svc, with the streaming of their methods */
	test_assert(mt__svc_manifest.struct_size == sizeof(ProtobufCSvcManifest));
	test_assert(mt__svc_manifest.n_services == 1 &&
		    mt__svc_manifest.services[0] == &mt__core__draw__svc_descriptor);
}

static void
test_register_all(void)
{
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCRegistryNamespace *core;
	int m, e, s;

	test_assert(register_all(reg));
	counts(reg, &m, &e, &s);
	test_assert(m == 7 && e == 3 && s == 1);
	test_assert(protobuf_c_registry_find_message(reg, "mt.core.Point") == &mt__core__point__descriptor);
	test_assert(protobuf_c_registry_find_message(reg, "mt.core.Shape.Corner") ==
	       &mt__core__shape__corner__descriptor);
	test_assert(protobuf_c_registry_find_message(reg, "mt.extra.Scene") ==
	       &mt__extra__scene__descriptor);
	test_assert(protobuf_c_registry_find_enum(reg, "mt.core.Shape.Kind") ==
	       &mt__core__shape__kind__descriptor);
	test_assert(protobuf_c_registry_find_service(reg, "mt.core.Draw") == &mt__core__draw__svc_descriptor);

	/* one package in two files is one namespace */
	core = protobuf_c_registry_find_namespace(reg, "mt.core");
	test_assert(core != NULL && protobuf_c_registry_namespace_n_messages(core) == 4);
	test_assert(strcmp(protobuf_c_registry_namespace_message(core, 0)->short_name, "Circle") == 0);
	test_assert(strcmp(protobuf_c_registry_namespace_message(core, 1)->short_name, "Line") == 0);
	test_assert(strcmp(protobuf_c_registry_namespace_message(core, 2)->short_name, "Point") == 0);
	test_assert(strcmp(protobuf_c_registry_namespace_message(core, 3)->short_name, "Shape") == 0);
	test_assert(protobuf_c_registry_namespace_n_enums(core) == 1 &&
	       protobuf_c_registry_namespace_n_services(core) == 1);

	/* again, and by pieces: the same descriptors are fine */
	{
		const ProtobufCManifest *both[] = { &first_part, &second_part };
		const ProtobufCSvcManifest *svcs[] = { &mt__svc_manifest };

		test_assert(register_all(reg));
		test_assert(protobuf_c_registry_add_manifest(reg, &first_part, &mt__svc_manifest));
		test_assert(protobuf_c_registry_add_manifest(reg, &second_part, NULL));
		test_assert(protobuf_c_registry_add_manifests(reg, 2, both, 1, svcs));
	}
	counts(reg, &m, &e, &s);
	test_assert(m == 7 && e == 3 && s == 1);
	protobuf_c_registry_free(reg);

	/* the parts in the other order reach the same */
	reg = protobuf_c_registry_new(NULL);
	test_assert(protobuf_c_registry_add_manifest(reg, &second_part, NULL));
	test_assert(protobuf_c_registry_add_manifest(reg, &first_part, &mt__svc_manifest));
	counts(reg, &m, &e, &s);
	test_assert(m == 7 && e == 3 && s == 1);
	protobuf_c_registry_free(reg);
}

static void
test_conflicts(void)
{
	ProtobufCRegistry *reg = protobuf_c_registry_new(NULL);
	ProtobufCMessageDescriptor other = mt__core__line__descriptor;
	int m, e, s;

	/* another descriptor of the name "mt.core.Line": nothing of the run goes in */
	test_assert(protobuf_c_registry_add_message(reg, &other));
	test_assert(!register_all(reg));
	test_assert(strstr(protobuf_c_registry_error(reg), "mt.core.Line") != NULL);
	test_assert(protobuf_c_registry_find_message(reg, "mt.core.Point") == NULL);
	test_assert(protobuf_c_registry_find_message(reg, "mt.extra.Scene") == NULL);
	test_assert(protobuf_c_registry_find_namespace(reg, "mt.extra") == NULL);
	counts(reg, &m, &e, &s);
	test_assert(m == 1 && e == 0 && s == 0);
	protobuf_c_registry_free(reg);

	/* an enum of a name that a message of the run has */
	reg = protobuf_c_registry_new(NULL);
	{
		ProtobufCEnumDescriptor e2 = mt__core__color__descriptor;

		e2.name = "mt.core.Point";
		test_assert(protobuf_c_registry_add_enum(reg, &e2));
		test_assert(!register_all(reg));
		counts(reg, &m, &e, &s);
		test_assert(m == 0 && e == 1 && s == 0);
	}
	protobuf_c_registry_free(reg);

	/* two manifests that use a name for different descriptors */
	reg = protobuf_c_registry_new(NULL);
	{
		const ProtobufCMessageDescriptor *l1[] = { &mt__core__line__descriptor,
							   &mt__core__point__descriptor };
		const ProtobufCMessageDescriptor *l2[] = { &other };
		ProtobufCManifest m1 = { sizeof(ProtobufCManifest), 2, l1, 0, NULL, 0, NULL };
		ProtobufCManifest m2 = { sizeof(ProtobufCManifest), 1, l2, 0, NULL, 0, NULL };
		const ProtobufCManifest *both[] = { &m1, &m2 };
		const ProtobufCManifest *twice[] = { &m1, &m1 };

		test_assert(!protobuf_c_registry_add_manifests(reg, 2, both, 0, NULL));
		test_assert(strstr(protobuf_c_registry_error(reg), "two descriptors") != NULL);
		counts(reg, &m, &e, &s);
		test_assert(m == 0);
		/* the same one in two is not a conflict */
		test_assert(protobuf_c_registry_add_manifests(reg, 2, twice, 0, NULL));
		counts(reg, &m, &e, &s);
		test_assert(m == 2);
	}
	protobuf_c_registry_free(reg);

	/* what is not a manifest */
	reg = protobuf_c_registry_new(NULL);
	{
		const ProtobufCMessageDescriptor *bad[] = { NULL };
		ProtobufCManifest has_null = { sizeof(ProtobufCManifest), 1, bad, 0, NULL, 0, NULL };
		ProtobufCManifest unnamed_desc;
		ProtobufCMessageDescriptor unnamed = mt__core__point__descriptor;
		const ProtobufCMessageDescriptor *un[] = { &unnamed };
		/* a manifest of an older, smaller structure: only what it covers is read */
		ProtobufCManifest small = { sizeof(size_t), 99, NULL, 99, NULL, 99, NULL };
		const ProtobufCManifest *null_one[] = { NULL };

		test_assert(!protobuf_c_registry_add_manifests(reg, 1, null_one, 0, NULL));
		test_assert(!protobuf_c_registry_add_manifest(reg, &has_null, NULL));
		unnamed.name = "a..b";
		memset(&unnamed_desc, 0, sizeof unnamed_desc);
		unnamed_desc.struct_size = sizeof unnamed_desc;
		unnamed_desc.n_messages = 1;
		unnamed_desc.messages = un;
		test_assert(!protobuf_c_registry_add_manifest(reg, &unnamed_desc, NULL));
		test_assert(protobuf_c_registry_add_manifest(reg, &small, NULL));	/* nothing in it */
		test_assert(protobuf_c_registry_add_manifests(reg, 0, NULL, 0, NULL));
		counts(reg, &m, &e, &s);
		test_assert(m == 0 && e == 0 && s == 0);
	}
	protobuf_c_registry_free(reg);
}

static void
test_memory(void)
{
	Counter c = { 0, 0, -1 };
	ProtobufCAllocator a = { count_alloc, count_free, &c };
	long fail;
	int n_ok = 0;

	for (fail = 0; fail < 300; fail++) {
		ProtobufCRegistry *reg;

		c.live = c.allocs = 0;
		c.fail_after = fail;
		reg = protobuf_c_registry_new(&a);
		if (reg != NULL) {
			if (register_all(reg)) {
				int m, e, s;

				n_ok++;
				counts(reg, &m, &e, &s);
				test_assert(m == 7 && e == 3 && s == 1);
			}
			protobuf_c_registry_free(reg);
		}
		test_assert(c.live == 0);
	}
	test_assert(n_ok > 0);
}

int
main(void)
{
	split_the_manifest();
	test_the_manifest();
	test_register_all();
	test_conflicts();
	test_memory();
	puts("manifest: ok");
	return 0;
}
